package transport_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dn42-autopeer/internal/agent/transport"
	"dn42-autopeer/internal/protocol"
)

func fixtureWork() protocol.Work {
	return protocol.Work{
		Version:           protocol.Version,
		NodeID:            "sin1",
		Revision:          2,
		DeadlineUnixMilli: time.Now().Add(time.Minute).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}
}

func newClient(t *testing.T, server *httptest.Server) *transport.Client {
	t.Helper()

	client, err := transport.New(server.URL, "sin1", "secret", 2*time.Second)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client
}

func TestNewValidates(t *testing.T) {
	if _, err := transport.New("", "sin1", "secret", 0); err == nil {
		t.Fatal("expected error for empty URL")
	}
	if _, err := transport.New("http://example.net", "", "secret", 0); err == nil {
		t.Fatal("expected error for empty node id")
	}
	if _, err := transport.New("http://example.net", "sin1", "", 0); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestNextHandlesStatuses(t *testing.T) {
	work := fixtureWork()

	cases := []struct {
		name   string
		status int
		body   any
		want   bool
	}{
		{"work", http.StatusOK, work, true},
		{"no content", http.StatusNoContent, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("Authorization"); got != "Bearer secret" {
					t.Errorf("authorization = %q", got)
				}
				if r.URL.Path != "/api/agent/v1/nodes/sin1/next" {
					t.Errorf("path = %q", r.URL.Path)
				}
				if r.URL.Query().Get("wait") != "2" {
					t.Errorf("wait = %q", r.URL.Query().Get("wait"))
				}
				if tc.body == nil {
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tc.body)
			}))
			t.Cleanup(server.Close)

			got, err := newClient(t, server).Next(context.Background())
			if err != nil {
				t.Fatalf("Next: %v", err)
			}
			if tc.want {
				if got == nil || got.Revision != work.Revision {
					t.Fatalf("work = %+v", got)
				}
				return
			}
			if got != nil {
				t.Fatalf("work = %+v, want nil", got)
			}
		})
	}
}

func TestNextErrors(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		want   error
	}{
		"unauthorized": {http.StatusUnauthorized, "", transport.ErrUnauthorized},
		"bad json":     {http.StatusOK, "{not json", nil},
		"server error": {http.StatusInternalServerError, "", nil},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(server.Close)

			_, err := newClient(t, server).Next(context.Background())
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNextOverTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	client, err := transport.NewWithTLS(server.URL, "sin1", "secret", time.Second, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("NewWithTLS: %v", err)
	}
	work, err := client.Next(context.Background())
	if err != nil || work != nil {
		t.Fatalf("Next = %+v, %v", work, err)
	}
}

func TestReport(t *testing.T) {
	work := fixtureWork()
	work.ID = "sin1-1"
	report := protocol.Report{
		Version:  protocol.Version,
		NodeID:   "sin1",
		WorkID:   work.ID,
		Revision: work.Revision,
		Phase:    "done",
		OK:       true,
	}

	cases := []struct {
		name   string
		status int
		want   error
	}{
		{"accepted", http.StatusOK, nil},
		{"unauthorized", http.StatusUnauthorized, transport.ErrUnauthorized},
		{"stale", http.StatusConflict, transport.ErrStale},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var received protocol.Report
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				if r.URL.Path != "/api/agent/v1/nodes/sin1/report" {
					t.Errorf("path = %q", r.URL.Path)
				}
				if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
					t.Errorf("decode: %v", err)
				}
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(server.Close)

			err := newClient(t, server).Report(context.Background(), report)
			if tc.want == nil && err != nil {
				t.Fatalf("Report: %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (received.WorkID != work.ID || !received.OK) {
				t.Fatalf("received report = %+v", received)
			}
		})
	}
}
