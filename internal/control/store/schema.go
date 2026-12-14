package store

import (
	"context"
	"fmt"
)

// schemaV1 is applied with CREATE IF NOT EXISTS, so opening an existing
// database is idempotent. See the package comment for the PostgreSQL port.
var schemaV1 = []string{
	`CREATE TABLE IF NOT EXISTS nodes (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		asn INTEGER NOT NULL,
		router_id TEXT NOT NULL,
		wireguard_public_key TEXT NOT NULL DEFAULT '',
		endpoint_host TEXT NOT NULL DEFAULT '',
		local_address TEXT NOT NULL,
		wireguard_dir TEXT NOT NULL,
		bird_config_dir TEXT NOT NULL,
		bird_peers_dir TEXT NOT NULL,
		own_prefixes4_json TEXT NOT NULL DEFAULT '[]',
		own_prefixes6_json TEXT NOT NULL DEFAULT '[]',
		token TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at_ms INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS peers (
		id TEXT PRIMARY KEY,
		node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
		asn INTEGER NOT NULL,
		public_key TEXT NOT NULL,
		endpoint TEXT NOT NULL DEFAULT '',
		mtu INTEGER NOT NULL,
		peer_address TEXT NOT NULL,
		enable_ipv4 INTEGER NOT NULL,
		enable_ipv6 INTEGER NOT NULL,
		extended_next_hop INTEGER NOT NULL,
		as_set TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '',
		listen_port INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL DEFAULT 'approved',
		created_at_ms INTEGER NOT NULL,
		updated_at_ms INTEGER NOT NULL,
		UNIQUE (node_id, asn)
	)`,
	`CREATE TABLE IF NOT EXISTS node_runtime (
		node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
		revision INTEGER NOT NULL DEFAULT 0,
		desired_json TEXT NOT NULL DEFAULT '',
		last_report_json TEXT NOT NULL DEFAULT '',
		updated_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS jobs (
		id TEXT PRIMARY KEY,
		node_id TEXT NOT NULL,
		revision INTEGER NOT NULL,
		work_json TEXT NOT NULL,
		state TEXT NOT NULL CHECK (state IN ('pending', 'running', 'dead')),
		attempts INTEGER NOT NULL DEFAULT 0,
		not_before_ms INTEGER NOT NULL DEFAULT 0,
		lease_expires_ms INTEGER NOT NULL DEFAULT 0,
		created_at_ms INTEGER NOT NULL,
		updated_at_ms INTEGER NOT NULL
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_pending ON jobs (node_id) WHERE state = 'pending'`,
	`CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_running ON jobs (node_id) WHERE state = 'running'`,
	`CREATE INDEX IF NOT EXISTS jobs_node_state ON jobs (node_id, state)`,
	`CREATE TABLE IF NOT EXISTS sessions (
		token TEXT PRIMARY KEY,
		asn INTEGER NOT NULL,
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (expires_at_ms)`,
	`CREATE TABLE IF NOT EXISTS auth_challenges (
		token TEXT PRIMARY KEY,
		purpose TEXT NOT NULL,
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL,
		consumed_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS auth_challenges_expiry ON auth_challenges (expires_at_ms)`,
	`CREATE TABLE IF NOT EXISTS node_requests (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		asn INTEGER NOT NULL,
		owner_asn INTEGER NOT NULL,
		router_id TEXT NOT NULL,
		endpoint_host TEXT NOT NULL DEFAULT '',
		local_address TEXT NOT NULL,
		wireguard_dir TEXT NOT NULL,
		bird_config_dir TEXT NOT NULL,
		bird_peers_dir TEXT NOT NULL,
		own_prefixes4_json TEXT NOT NULL DEFAULT '[]',
		own_prefixes6_json TEXT NOT NULL DEFAULT '[]',
		status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
		created_at_ms INTEGER NOT NULL,
		decided_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS node_requests_status ON node_requests (status)`,
}

func (s *DB) migrate(ctx context.Context) error {
	for index, statement := range schemaV1 {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("store: migration %d: %w", index, err)
		}
	}
	return nil
}
