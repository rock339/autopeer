package agentapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/protocol"
)

type clock struct {
	moment time.Time
}

func (c *clock) now() time.Time          { return c.moment }
func (c *clock) advance(d time.Duration) { c.moment = c.moment.Add(d) }

func newServer(t *testing.T) (*agentapi.Server, *clock, *httptest.Server) {
	t.Helper()

	c := &clock{moment: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	backend := store.NewMemory(map[string]string{"sin1": "secret"}, queue.Options{
		Now:      c.now,
		LeaseTTL: 75 * time.Second,
		Backoff:  func(attempt int) time.Duration { return time.Duration(attempt) * time.Second },
	})
	server, err := agentapi.New(agentapi.Options{
		Backend:      backend,
		Now:          c.now,
		WorkDeadline: 45 * time.Second,
		Wait:         50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	httpServer := httptest.NewServer(server.Handler())
	t.Cleanup(httpServer.Close)
	return server, c, httpServer
}

func work(revision uint64) protocol.Work {
	return protocol.Work{
		Version:           protocol.Version,
		NodeID:            "sin1",
		Revision:          revision,
		DeadlineUnixMilli: time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}
}

type result struct {
	status int
	body   []byte
}

func request(t *testing.T, method, url, token string, body any) result {
	t.Helper()

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return result{status: resp.StatusCode, body: data}
}

func TestAuthRejectsBadTokens(t *testing.T) {
	_, _, httpServer := newServer(t)

	cases := []struct {
		name   string
		method string
		url    string
		token  string
	}{
		{"no token", http.MethodGet, httpServer.URL + "/api/agent/v1/nodes/sin1/next", ""},
		{"wrong token", http.MethodGet, httpServer.URL + "/api/agent/v1/nodes/sin1/next", "wrong"},
		{"unknown node", http.MethodGet, httpServer.URL + "/api/agent/v1/nodes/other/next", "secret"},
		{"report without token", http.MethodPost, httpServer.URL + "/api/agent/v1/nodes/sin1/report", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := request(t, tc.method, tc.url, tc.token, nil)
			if got.status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", got.status)
			}
		})
	}
}

func TestNextReturnsWorkThenBlocks(t *testing.T) {
	server, c, httpServer := newServer(t)

	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	got := request(t, http.MethodGet, httpServer.URL+"/api/agent/v1/nodes/sin1/next", "secret", nil)
	if got.status != http.StatusOK {
		t.Fatalf("status = %d", got.status)
	}

	var leased protocol.Work
	if err := json.Unmarshal(got.body, &leased); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if leased.ID == "" || leased.Revision != 1 {
		t.Fatalf("unexpected work: %+v", leased)
	}
	if !leased.Deadline().Equal(c.now().Add(45 * time.Second)) {
		t.Fatalf("deadline = %s", leased.Deadline())
	}

	second := request(t, http.MethodGet, httpServer.URL+"/api/agent/v1/nodes/sin1/next?wait=1", "secret", nil)
	if second.status != http.StatusNoContent {
		t.Fatalf("second next status = %d, want 204", second.status)
	}
}

func report(work protocol.Work, ok bool) protocol.Report {
	return protocol.Report{
		Version:  protocol.Version,
		NodeID:   work.NodeID,
		WorkID:   work.ID,
		Revision: work.Revision,
		Phase:    "done",
		OK:       ok,
		Observed: protocol.Observed{Revision: work.Revision},
	}
}

func TestReportCompletesWork(t *testing.T) {
	server, _, httpServer := newServer(t)
	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	leased := lease(t, httpServer)
	got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", report(leased, true))
	if got.status != http.StatusOK {
		t.Fatalf("status = %d", got.status)
	}

	var answer struct {
		Accepted bool `json:"accepted"`
		Retry    bool `json:"retry"`
	}
	if err := json.Unmarshal(got.body, &answer); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !answer.Accepted || answer.Retry {
		t.Fatalf("answer = %+v", answer)
	}
	if server.QueueLen("sin1") != 0 {
		t.Fatalf("queue len = %d", server.QueueLen("sin1"))
	}

	stored, ok := server.Report("sin1")
	if !ok || !stored.OK || stored.Revision != 1 {
		t.Fatalf("stored report = %+v, %v", stored, ok)
	}

	// Duplicate delivery is harmless.
	duplicate := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", report(leased, true))
	if duplicate.status != http.StatusOK {
		t.Fatalf("duplicate status = %d", duplicate.status)
	}
}

func TestFailedReportRetries(t *testing.T) {
	server, c, httpServer := newServer(t)
	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	leased := lease(t, httpServer)
	got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", report(leased, false))
	if got.status != http.StatusOK {
		t.Fatalf("status = %d", got.status)
	}

	var answer struct {
		Retry bool `json:"retry"`
	}
	if err := json.Unmarshal(got.body, &answer); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !answer.Retry {
		t.Fatal("failed report did not schedule a retry")
	}
	if server.QueueLen("sin1") != 1 {
		t.Fatalf("queue len = %d", server.QueueLen("sin1"))
	}

	blocked := request(t, http.MethodGet, httpServer.URL+"/api/agent/v1/nodes/sin1/next?wait=1", "secret", nil)
	if blocked.status != http.StatusNoContent {
		t.Fatalf("retry ignored backoff: %d", blocked.status)
	}

	c.advance(2 * time.Second)
	if retried := lease(t, httpServer); retried.Revision != 1 {
		t.Fatalf("retry work = %+v", retried)
	}
}

func TestStaleReportIsRejected(t *testing.T) {
	server, _, httpServer := newServer(t)
	if _, err := server.Enqueue(work(2)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	leased := lease(t, httpServer)
	stale := report(leased, true)
	stale.Revision = 3
	got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", stale)
	if got.status != http.StatusConflict {
		t.Fatalf("status = %d, want 409", got.status)
	}
}

func TestReportNodeMismatch(t *testing.T) {
	server, _, httpServer := newServer(t)
	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	leased := lease(t, httpServer)
	mismatched := report(leased, true)
	mismatched.NodeID = "other"
	got := request(t, http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", "secret", mismatched)
	if got.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", got.status)
	}
}

func TestReportRejectsTrailingData(t *testing.T) {
	server, _, httpServer := newServer(t)
	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	leased := lease(t, httpServer)

	body, err := json.Marshal(report(leased, true))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	body = append(body, []byte(`{"extra":1}`)...)

	req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/api/agent/v1/nodes/sin1/report", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestReapReclaimsExpiredLease(t *testing.T) {
	server, c, httpServer := newServer(t)
	if _, err := server.Enqueue(work(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	lease(t, httpServer)

	c.advance(2 * time.Minute)
	if reclaimed := server.Reap(); reclaimed != 1 {
		t.Fatalf("reclaimed = %d", reclaimed)
	}
	if server.QueueLen("sin1") != 1 {
		t.Fatalf("queue len = %d", server.QueueLen("sin1"))
	}
}

func TestEnqueueRejectsUnknownNode(t *testing.T) {
	server, _, _ := newServer(t)
	unknown := work(1)
	unknown.NodeID = "other"
	if _, err := server.Enqueue(unknown); err == nil || !strings.Contains(err.Error(), "unknown node") {
		t.Fatalf("err = %v", err)
	}
}

func lease(t *testing.T, httpServer *httptest.Server) protocol.Work {
	t.Helper()

	got := request(t, http.MethodGet, httpServer.URL+"/api/agent/v1/nodes/sin1/next", "secret", nil)
	if got.status != http.StatusOK {
		t.Fatalf("lease status = %d", got.status)
	}
	var leased protocol.Work
	if err := json.Unmarshal(got.body, &leased); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return leased
}

func BenchmarkNextAndReport(b *testing.B) {
	c := &clock{moment: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	backend := store.NewMemory(map[string]string{"sin1": "secret"}, queue.Options{
		Now:      c.now,
		LeaseTTL: 75 * time.Second,
	})
	server, err := agentapi.New(agentapi.Options{
		Backend: backend,
		Now:     c.now,
		Wait:    time.Millisecond,
	})
	if err != nil {
		b.Fatal(err)
	}

	handler := server.Handler()

	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		work := work(uint64(index + 1))
		if _, err := server.Enqueue(work); err != nil {
			b.Fatal(err)
		}

		next := httptest.NewRequest(http.MethodGet, "/api/agent/v1/nodes/sin1/next", nil)
		next.Header.Set("Authorization", "Bearer secret")
		nextRecorder := httptest.NewRecorder()
		handler.ServeHTTP(nextRecorder, next)
		if nextRecorder.Code != http.StatusOK {
			b.Fatalf("next status = %d", nextRecorder.Code)
		}

		var leased protocol.Work
		if err := json.Unmarshal(nextRecorder.Body.Bytes(), &leased); err != nil {
			b.Fatal(err)
		}

		payload := protocol.Report{
			Version:  protocol.Version,
			NodeID:   "sin1",
			WorkID:   leased.ID,
			Revision: leased.Revision,
			Phase:    "done",
			OK:       true,
			Observed: protocol.Observed{Revision: leased.Revision},
		}
		body, err := json.Marshal(payload)
		if err != nil {
			b.Fatal(err)
		}

		reportRequest := httptest.NewRequest(http.MethodPost, "/api/agent/v1/nodes/sin1/report", bytes.NewReader(body))
		reportRequest.Header.Set("Authorization", "Bearer secret")
		reportRecorder := httptest.NewRecorder()
		handler.ServeHTTP(reportRecorder, reportRequest)
		if reportRecorder.Code != http.StatusOK {
			b.Fatalf("report status = %d", reportRecorder.Code)
		}
	}
}
