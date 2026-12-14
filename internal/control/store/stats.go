package store

import (
	"context"
	"fmt"
)

// Stats is the dashboard snapshot shown to operators.
type Stats struct {
	Users           int `json:"users"`
	DisabledUsers   int `json:"disabled_users"`
	ActiveSessions  int `json:"active_sessions"`
	Nodes           int `json:"nodes"`
	Peers           int `json:"peers"`
	PendingRequests int `json:"pending_requests"`
	DeadJobs        int `json:"dead_jobs"`
	AuditEntries    int `json:"audit_entries"`
}

// Stats counts the records an operator needs at a glance.
func (s *DB) Stats(ctx context.Context) (Stats, error) {
	var stats Stats
	counts := []struct {
		query string
		args  []any
		dest  *int
	}{
		{`SELECT COUNT(*) FROM users`, nil, &stats.Users},
		{`SELECT COUNT(*) FROM users WHERE status = 'disabled'`, nil, &stats.DisabledUsers},
		{`SELECT COUNT(*) FROM sessions WHERE revoked_at_ms = 0 AND expires_at_ms > ?`, []any{s.nowMS()}, &stats.ActiveSessions},
		{`SELECT COUNT(*) FROM nodes`, nil, &stats.Nodes},
		{`SELECT COUNT(*) FROM peers`, nil, &stats.Peers},
		{`SELECT COUNT(*) FROM node_requests WHERE status = 'pending'`, nil, &stats.PendingRequests},
		{`SELECT COUNT(*) FROM jobs WHERE state = 'dead'`, nil, &stats.DeadJobs},
		{`SELECT COUNT(*) FROM audit_log`, nil, &stats.AuditEntries},
	}
	for _, item := range counts {
		if err := s.db.QueryRowContext(ctx, item.query, item.args...).Scan(item.dest); err != nil {
			return Stats{}, fmt.Errorf("store: stats: %w", err)
		}
	}
	return stats, nil
}
