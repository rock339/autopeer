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

// schemaV2 adds accounts, hashed sessions, API tokens, settings, the audit
// trail and idempotency records.
//
// The v1 sessions table is keyed by ASN and has no owner, so it is replaced
// rather than altered: a v0.1.0 deployment upgrades cleanly, and its users
// simply sign in again (sessions live for hours, not days).
var schemaV2 = []string{
	`DROP TABLE IF EXISTS sessions`,
	`CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		email TEXT NOT NULL DEFAULT '',
		password_hash TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
		status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
		asn INTEGER NOT NULL DEFAULT 0,
		created_at_ms INTEGER NOT NULL,
		updated_at_ms INTEGER NOT NULL,
		last_login_at_ms INTEGER NOT NULL DEFAULT 0,
		password_changed_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS users_asn_unique ON users (asn) WHERE asn != 0`,
	`CREATE INDEX IF NOT EXISTS users_role ON users (role, status)`,
	`CREATE TABLE IF NOT EXISTS sessions (
		id TEXT PRIMARY KEY,
		token_hash TEXT NOT NULL UNIQUE,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL,
		last_seen_at_ms INTEGER NOT NULL DEFAULT 0,
		ip TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		revoked_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id)`,
	`CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (expires_at_ms)`,
	`CREATE TABLE IF NOT EXISTS api_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		prefix TEXT NOT NULL,
		created_at_ms INTEGER NOT NULL,
		last_used_at_ms INTEGER NOT NULL DEFAULT 0,
		expires_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens (user_id)`,
	`CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at_ms INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS audit_log (
		id TEXT PRIMARY KEY,
		actor_id TEXT NOT NULL DEFAULT '',
		actor_label TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		target_type TEXT NOT NULL DEFAULT '',
		target_id TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		ip TEXT NOT NULL DEFAULT '',
		created_at_ms INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS audit_log_created ON audit_log (created_at_ms)`,
	`CREATE INDEX IF NOT EXISTS audit_log_action ON audit_log (action)`,
	`CREATE TABLE IF NOT EXISTS idempotency_keys (
		key TEXT PRIMARY KEY,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		request_hash TEXT NOT NULL,
		status INTEGER NOT NULL,
		response TEXT NOT NULL,
		content_type TEXT NOT NULL DEFAULT 'application/json',
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idempotency_expiry ON idempotency_keys (expires_at_ms)`,
}

// schemaV3 adds email verification, TOTP state and login challenges.
//
// ALTER TABLE ... ADD COLUMN with a constant default is supported by SQLite and
// keeps the v2 account rows intact.
var schemaV3 = []string{
	`ALTER TABLE users ADD COLUMN email_verified_at_ms INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE users ADD COLUMN totp_enabled_at_ms INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,
	`CREATE TABLE IF NOT EXISTS email_verifications (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		email TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL,
		consumed_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS email_verifications_user ON email_verifications (user_id)`,
	`CREATE INDEX IF NOT EXISTS email_verifications_expiry ON email_verifications (expires_at_ms)`,
	`CREATE TABLE IF NOT EXISTS recovery_codes (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		code_hash TEXT NOT NULL,
		created_at_ms INTEGER NOT NULL,
		used_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS recovery_codes_user ON recovery_codes (user_id)`,
	`CREATE TABLE IF NOT EXISTS login_challenges (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		token_hash TEXT NOT NULL UNIQUE,
		purpose TEXT NOT NULL,
		created_at_ms INTEGER NOT NULL,
		expires_at_ms INTEGER NOT NULL,
		consumed_at_ms INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS login_challenges_expiry ON login_challenges (expires_at_ms)`,
}

type migration struct {
	version    int
	statements []string
}

var migrations = []migration{
	{version: 1, statements: schemaV1},
	{version: 2, statements: schemaV2},
	{version: 3, statements: schemaV3},
}

func (s *DB) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at_ms INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	applied := make(map[int]bool, len(migrations))
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("store: read schema_migrations: %w", err)
	}
	for rows.Next() {
		var version int
		if scanErr := rows.Scan(&version); scanErr != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan schema version: %w", scanErr)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: read schema_migrations: %w", err)
	}
	_ = rows.Close()

	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		if err := s.applyMigration(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

func (s *DB) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin migration %d: %w", m.version, err)
	}
	for index, statement := range m.statements {
		if _, execErr := tx.ExecContext(ctx, statement); execErr != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: migration %d (statement %d): %w", m.version, index, execErr)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?, ?)`,
		m.version, s.nowMS()); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("store: record migration %d: %w", m.version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit migration %d: %w", m.version, err)
	}
	return nil
}
