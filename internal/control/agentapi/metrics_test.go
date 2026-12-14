package agentapi_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/obs"
)

func metricsServer(t *testing.T) (*agentapi.Server, *clock, *obs.Metrics, *httptest.Server) {
	t.Helper()

	c := &clock{moment: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	backend := store.NewMemory(map[string]string{"sin1": "secret"}, queue.Options{
		Now:      c.now,
		LeaseTTL: 75 * time.Second,
		Backoff:  func(attempt int) time.Duration { return time.Duration(attempt) * time.Second },
	})
	metrics := obs.New()
	server, err := agentapi.New(agentapi.Options{
		Backend:      backend,
		Metrics:      metrics,
		Now:          c.now,
		WorkDeadline: 45 * time.Second,
		Wait:         50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)
	return server, c, metrics, httpServer
}

func TestMetricsQueueDepthAndReclaim(t *testing.T) {
	server, c, metrics, httpServer := metricsServer(t)

	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	lease(t, httpServer)

	scrape := metrics.Scrape()
	if !strings.Contains(scrape, `dn42_queue_depth{node="sin1"} 1`) {
		t.Fatalf("queue depth missing:\n%s", scrape)
	}
	if got := metrics.Value("dn42_work_enqueued_total", "node", "sin1"); got != 1 {
		t.Fatalf("enqueued = %v", got)
	}
	if got := metrics.Value("dn42_work_leased_total", "node", "sin1"); got != 1 {
		t.Fatalf("leased = %v", got)
	}

	c.advance(2 * time.Minute)
	if reclaimed := server.Reap(); reclaimed != 1 {
		t.Fatalf("reclaimed = %d", reclaimed)
	}
	if got := metrics.Value("dn42_lease_reclaimed_total", "node", "sin1"); got != 1 {
		t.Fatalf("reclaimed metric = %v", got)
	}
}

func TestMetricsDeadLetters(t *testing.T) {
	db, err := store.Open(store.Options{
		Path:        filepath.Join(t.TempDir(), "control.db"),
		MaxAttempts: 1,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := db.CreateNode(t.Context(), store.Node{
		ID:            "sin1",
		Name:          "sin1",
		ASN:           4242420000,
		RouterID:      netip.MustParseAddr("172.20.0.1"),
		LocalAddress:  netip.MustParseAddr("fe80::1"),
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		Token:         "secret",
		Enabled:       true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	metrics := obs.New()
	server, err := agentapi.New(agentapi.Options{Backend: db, Metrics: metrics, Wait: time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = server

	task, _, err := db.Enqueue(work(1))
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, ok, err := db.Lease("sin1", time.Minute); err != nil || !ok {
		t.Fatalf("Lease: %v, %v", ok, err)
	}
	if _, err := db.Complete("sin1", task.ID, false); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	scrape := metrics.Scrape()
	if !strings.Contains(scrape, `dn42_dead_letters{node="sin1"} 1`) {
		t.Fatalf("dead letter gauge missing:\n%s", scrape)
	}
}

func TestMetricsReportCounters(t *testing.T) {
	server, _, metrics, httpServer := metricsServer(t)

	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	leased := lease(t, httpServer)

	failed := report(leased, false)
	failed.Phase = "activate"
	failed.Reverted = true
	failed.Observed.Pending = true
	failed.Observed.Dirty = true
	failed.Observed.Missing = []string{"/a"}
	failed.Observed.Mismatched = []string{"/b", "/c"}
	if got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", failed); got.status != http.StatusOK {
		t.Fatalf("report status = %d", got.status)
	}

	checks := []struct {
		name   string
		labels []string
		want   float64
	}{
		{"dn42_apply_failures_total", []string{"node", "sin1", "phase", "activate"}, 1},
		{"dn42_apply_reverted_total", []string{"node", "sin1"}, 1},
		{"dn42_drift_reports_total", []string{"node", "sin1"}, 1},
		{"dn42_drift_files_total", []string{"node", "sin1"}, 3},
		{"dn42_pending_journal_total", []string{"node", "sin1"}, 1},
	}
	for _, check := range checks {
		if got := metrics.Value(check.name, check.labels...); got != check.want {
			t.Errorf("%s = %v, want %v", check.name, got, check.want)
		}
	}

	if _, err := server.Enqueue(work(2)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	leased = lease(t, httpServer)
	success := report(leased, true)
	success.Unchanged = true
	if got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", success); got.status != http.StatusOK {
		t.Fatalf("success report status = %d", got.status)
	}
	if got := metrics.Value("dn42_apply_success_total", "node", "sin1"); got != 1 {
		t.Fatalf("success = %v", got)
	}
	if got := metrics.Value("dn42_apply_unchanged_total", "node", "sin1"); got != 1 {
		t.Fatalf("unchanged = %v", got)
	}

	stale := report(leased, true)
	stale.Revision = 9
	if got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", stale); got.status != http.StatusConflict {
		t.Fatalf("stale status = %d", got.status)
	}
	if got := metrics.Value("dn42_report_stale_total", "node", "sin1"); got != 1 {
		t.Fatalf("stale metric = %v", got)
	}
}
