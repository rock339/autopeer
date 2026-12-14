// Package whois provides a minimal RPSL whois client with a TTL cache and
// single-flight de-duplication.
//
// It is only a fallback: the git snapshot in package snapshot is canonical and
// whois results never override facts that the snapshot already contains.
package whois

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Defaults for the dn42 whois service.
const (
	DefaultServer  = "whois.dn42:43"
	DefaultTimeout = 5 * time.Second
	maxResponse    = 1 << 20
	maxCacheItems  = 4096
)

// Client talks to a whois server over TCP.
type Client struct {
	// Server is host:port; defaults to DefaultServer.
	Server string
	// Timeout bounds the whole query; defaults to DefaultTimeout.
	Timeout time.Duration
	// Dial overrides the dialer (tests point it at a local listener).
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Lookup sends one query and returns the raw response body.
func (c *Client) Lookup(ctx context.Context, key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("whois: empty query")
	}
	if len(key) > 255 {
		return "", errors.New("whois: query is too long")
	}
	for _, r := range key {
		if r <= ' ' || r > '~' {
			return "", fmt.Errorf("whois: query %q contains unsupported characters", key)
		}
	}

	server := c.Server
	if server == "" {
		server = DefaultServer
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dial := c.Dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: timeout}
		dial = dialer.DialContext
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dial(ctx, "tcp", server)
	if err != nil {
		return "", fmt.Errorf("whois: dial %s: %w", server, err)
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := io.WriteString(conn, key+"\r\n"); err != nil {
		return "", fmt.Errorf("whois: write query: %w", err)
	}

	body, err := io.ReadAll(io.LimitReader(conn, maxResponse))
	if err != nil {
		return "", fmt.Errorf("whois: read response: %w", err)
	}
	if len(body) == 0 {
		return "", errors.New("whois: empty response")
	}
	return string(body), nil
}

type cacheEntry struct {
	body    string
	expires time.Time
}

type flight struct {
	done chan struct{}
	body string
	err  error
}

// Cache wraps a Client with TTL memoisation and single-flight queries, so a
// burst of callers for the same object produces one whois query.
type Cache struct {
	client *Client
	ttl    time.Duration

	mu      sync.Mutex
	now     func() time.Time
	entries map[string]cacheEntry
	flights map[string]*flight
}

// NewCache builds a cache. A non-positive ttl falls back to one hour.
func NewCache(client *Client, ttl time.Duration) *Cache {
	if ttl <= 0 {
		ttl = time.Hour
	}
	return &Cache{
		client:  client,
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]cacheEntry),
		flights: make(map[string]*flight),
	}
}

// Lookup returns the cached body for key, querying at most once per TTL.
func (c *Cache) Lookup(ctx context.Context, key string) (string, error) {
	if c == nil {
		return "", errors.New("whois: cache is not configured")
	}
	key = strings.ToUpper(strings.TrimSpace(key))

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && c.now().Before(entry.expires) {
		c.mu.Unlock()
		return entry.body, nil
	}
	if pending, ok := c.flights[key]; ok {
		c.mu.Unlock()
		select {
		case <-pending.done:
			return pending.body, pending.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}

	current := &flight{done: make(chan struct{})}
	c.flights[key] = current
	client := c.client
	c.mu.Unlock()

	body, err := client.Lookup(ctx, key)

	c.mu.Lock()
	current.body, current.err = body, err
	delete(c.flights, key)
	if err == nil {
		c.entries[key] = cacheEntry{body: body, expires: c.now().Add(c.ttl)}
		c.pruneLocked()
	}
	c.mu.Unlock()
	close(current.done)

	return body, err
}

func (c *Cache) pruneLocked() {
	if len(c.entries) <= maxCacheItems {
		return
	}
	now := c.now()
	for key, entry := range c.entries {
		if now.After(entry.expires) {
			delete(c.entries, key)
		}
	}
	if len(c.entries) > maxCacheItems {
		c.entries = make(map[string]cacheEntry)
	}
}
