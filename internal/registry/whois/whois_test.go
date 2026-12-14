package whois

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const autNumResponse = `% Information related to 'AS4242420090'

aut-num:        AS4242420090
as-name:        WHOIS-AS
mnt-by:         WHOIS-MNT
source:         DN42
`

// fakeServer answers every query with the same body and counts requests.
type fakeServer struct {
	listener net.Listener
	requests atomic.Int64
	body     string
	wg       sync.WaitGroup
}

func newFakeServer(t *testing.T, body string) *fakeServer {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server := &fakeServer{listener: listener, body: body}
	server.wg.Add(1)
	go func() {
		defer server.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.requests.Add(1)

			buffer := make([]byte, 256)
			_, _ = conn.Read(buffer)
			_, _ = conn.Write([]byte(server.body))
			_ = conn.Close()
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		server.wg.Wait()
	})
	return server
}

func (s *fakeServer) dialer() func(ctx context.Context, network, _ string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, s.listener.Addr().String())
	}
}

func TestClientLookup(t *testing.T) {
	server := newFakeServer(t, autNumResponse)
	client := &Client{Dial: server.dialer(), Timeout: 2 * time.Second}

	body, err := client.Lookup(context.Background(), "AS4242420090")
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if body != autNumResponse {
		t.Fatalf("body = %q", body)
	}
}

func TestClientRejectsBadQuery(t *testing.T) {
	client := &Client{}
	for _, key := range []string{"", "AS 1", "AS\n1", string(make([]byte, 300))} {
		if _, err := client.Lookup(context.Background(), key); err == nil {
			t.Fatalf("expected error for %q", key)
		}
	}
}

func TestCacheSingleFlight(t *testing.T) {
	server := newFakeServer(t, autNumResponse)
	cache := NewCache(&Client{Dial: server.dialer(), Timeout: 2 * time.Second}, time.Hour)

	var wait sync.WaitGroup
	errorsCh := make(chan error, 16)
	for range 16 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := cache.Lookup(context.Background(), "as4242420090"); err != nil {
				errorsCh <- err
			}
		}()
	}
	wait.Wait()
	close(errorsCh)
	for err := range errorsCh {
		t.Fatalf("Lookup: %v", err)
	}

	if got := server.requests.Load(); got != 1 {
		t.Fatalf("whois requests = %d, want 1", got)
	}
}

func TestCacheExpiry(t *testing.T) {
	server := newFakeServer(t, autNumResponse)
	cache := NewCache(&Client{Dial: server.dialer(), Timeout: 2 * time.Second}, time.Minute)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cache.now = func() time.Time { return now }

	if _, err := cache.Lookup(context.Background(), "AS4242420090"); err != nil {
		t.Fatalf("first Lookup: %v", err)
	}
	if _, err := cache.Lookup(context.Background(), "AS4242420090"); err != nil {
		t.Fatalf("cached Lookup: %v", err)
	}
	if got := server.requests.Load(); got != 1 {
		t.Fatalf("requests after cache hit = %d, want 1", got)
	}

	now = now.Add(2 * time.Minute)
	if _, err := cache.Lookup(context.Background(), "AS4242420090"); err != nil {
		t.Fatalf("expired Lookup: %v", err)
	}
	if got := server.requests.Load(); got != 2 {
		t.Fatalf("requests after expiry = %d, want 2", got)
	}
}

func TestCacheNil(t *testing.T) {
	var cache *Cache
	if _, err := cache.Lookup(context.Background(), "AS4242420090"); err == nil {
		t.Fatal("expected error for nil cache")
	}
}

func TestClientReportsEmptyResponse(t *testing.T) {
	server := newFakeServer(t, "")
	client := &Client{Dial: server.dialer(), Timeout: 2 * time.Second}
	if _, err := client.Lookup(context.Background(), "AS4242420090"); err == nil {
		t.Fatal("expected error for empty response")
	}
}

func TestClientTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		select {
		case conn := <-accepted:
			_ = conn.Close()
		default:
		}
	})

	client := &Client{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, listener.Addr().String())
		},
		Timeout: 100 * time.Millisecond,
	}
	if _, err := client.Lookup(context.Background(), "AS4242420090"); err == nil {
		t.Fatal("expected timeout error")
	}
}
