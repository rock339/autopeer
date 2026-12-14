package agentapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/store"
)

func openStore(t *testing.T, path string) *store.DB {
	t.Helper()

	db, err := store.Open(store.Options{Path: path})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedNode(t *testing.T, db *store.DB) {
	t.Helper()

	_, err := db.CreateNode(context.Background(), store.Node{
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
	})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
}

// TestPendingAndReportSurviveRestart is the restart contract for P5: a queued
// job and the last accepted report live in SQLite, not in process memory.
func TestPendingAndReportSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")

	first := openStore(t, path)
	seedNode(t, first)

	firstServer, err := agentapi.New(agentapi.Options{
		Backend:      first,
		WorkDeadline: 30 * time.Second,
		Wait:         50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("agentapi.New: %v", err)
	}
	if _, err := firstServer.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if firstServer.QueueLen("sin1") != 1 {
		t.Fatalf("queue len = %d", firstServer.QueueLen("sin1"))
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second := openStore(t, path)
	secondServer, err := agentapi.New(agentapi.Options{
		Backend:      second,
		WorkDeadline: 30 * time.Second,
		Wait:         50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("agentapi.New: %v", err)
	}
	httpServer := httptest.NewServer(secondServer.Handler())
	t.Cleanup(httpServer.Close)

	leased := lease(t, httpServer)
	if leased.Revision != 1 {
		t.Fatalf("leased revision = %d after restart", leased.Revision)
	}

	got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", report(leased, true))
	if got.status != http.StatusOK {
		t.Fatalf("report status = %d", got.status)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	third := openStore(t, path)
	thirdServer, err := agentapi.New(agentapi.Options{Backend: third})
	if err != nil {
		t.Fatalf("agentapi.New: %v", err)
	}
	stored, ok := thirdServer.Report("sin1")
	if !ok || !stored.OK || stored.Revision != 1 {
		t.Fatalf("report lost across restart: %+v, %v", stored, ok)
	}
	if thirdServer.QueueLen("sin1") != 0 {
		t.Fatalf("queue len = %d", thirdServer.QueueLen("sin1"))
	}
}
