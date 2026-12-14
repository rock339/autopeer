// Package transport is the agent-side HTTP client for the control protocol.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dn42-autopeer/internal/protocol"
)

// Typed errors the worker can react to.
var (
	ErrUnauthorized = errors.New("transport: unauthorized")
	ErrStale        = errors.New("transport: control rejected a stale report")
)

// Client talks to one control plane on behalf of one node.
type Client struct {
	BaseURL string
	NodeID  string
	Token   string
	HTTP    *http.Client
	// Wait is the long-poll budget sent to the server.
	Wait time.Duration
}

// New validates the connection parameters.
func New(baseURL, nodeID, token string, wait time.Duration) (*Client, error) {
	return NewWithTLS(baseURL, nodeID, token, wait, nil)
}

// NewWithTLS is New with an optional TLS configuration (CA and/or client
// certificate for mTLS).
func NewWithTLS(baseURL, nodeID, token string, wait time.Duration, tlsConfig *tls.Config) (*Client, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, errors.New("transport: base URL is required")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("transport: invalid base URL %q", baseURL)
	}
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("transport: node id is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("transport: token is required")
	}
	if wait <= 0 {
		wait = 25 * time.Second
	}

	httpClient := &http.Client{Timeout: wait + 15*time.Second}
	if tlsConfig != nil {
		httpClient.Transport = &http.Transport{TLSClientConfig: tlsConfig}
	}

	return &Client{
		BaseURL: strings.TrimSuffix(baseURL, "/"),
		NodeID:  nodeID,
		Token:   token,
		HTTP:    httpClient,
		Wait:    wait,
	}, nil
}

// Next long-polls for work. A nil work item with a nil error means the server
// had nothing to hand out before the wait elapsed.
func (c *Client) Next(ctx context.Context) (*protocol.Work, error) {
	waitSeconds := int(c.Wait / time.Second)
	if waitSeconds < 1 {
		waitSeconds = 1
	}
	endpoint := fmt.Sprintf("%s/api/agent/v1/nodes/%s/next?wait=%d",
		c.BaseURL, url.PathEscape(c.NodeID), waitSeconds)

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("transport: build next request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+c.Token)
	request.Header.Set("Accept", "application/json")

	response, err := c.httpClient().Do(request)
	if err != nil {
		return nil, fmt.Errorf("transport: next: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	switch response.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		var work protocol.Work
		if err := json.NewDecoder(io.LimitReader(response.Body, 9<<20)).Decode(&work); err != nil {
			return nil, fmt.Errorf("transport: decode work: %w", err)
		}
		if err := work.Validate(); err != nil {
			return nil, fmt.Errorf("transport: invalid work: %w", err)
		}
		return &work, nil
	case http.StatusUnauthorized:
		return nil, ErrUnauthorized
	default:
		return nil, fmt.Errorf("transport: next returned HTTP %d", response.StatusCode)
	}
}

// Report posts the outcome of one work item.
func (c *Client) Report(ctx context.Context, report protocol.Report) error {
	if err := report.Validate(); err != nil {
		return fmt.Errorf("transport: invalid report: %w", err)
	}

	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("transport: encode report: %w", err)
	}

	endpoint := fmt.Sprintf("%s/api/agent/v1/nodes/%s/report", c.BaseURL, url.PathEscape(c.NodeID))
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("transport: build report request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+c.Token)
	request.Header.Set("Content-Type", "application/json")

	response, err := c.httpClient().Do(request)
	if err != nil {
		return fmt.Errorf("transport: report: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	switch response.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusConflict:
		return ErrStale
	default:
		return fmt.Errorf("transport: report returned HTTP %d", response.StatusCode)
	}
}

// WaitSeconds is used by callers that log the poll budget.
func (c *Client) WaitSeconds() int {
	return int(c.Wait / time.Second)
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: c.Wait + 15*time.Second}
}
