package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Audit actions. Keeping the vocabulary closed makes the admin filter and
// documentation stable.
const (
	AuditLoginSucceeded  = "auth.login.succeeded"
	AuditLoginFailed     = "auth.login.failed"
	AuditLogout          = "auth.logout"
	AuditRegistered      = "auth.register"
	AuditBootstrap       = "auth.bootstrap"
	AuditPasswordChanged = "auth.password.changed"
	AuditSessionRevoked  = "auth.session.revoked"
	AuditTOTPEnabled     = "auth.totp.enabled"
	AuditTOTPDisabled    = "auth.totp.disabled"
	AuditTOTPReset       = "auth.totp.reset"
	AuditRecoveryCodes   = "auth.recovery.issued"
	AuditAccountDeleted  = "account.deleted"

	AuditEmailVerificationSent = "email.verification.sent"
	AuditEmailVerified         = "email.verified"

	AuditUserCreated       = "user.created"
	AuditUserUpdated       = "user.updated"
	AuditUserDeleted       = "user.deleted"
	AuditPasswordReset     = "user.password.reset"
	AuditNodeCreated       = "node.created"
	AuditNodeApproved      = "node.approved"
	AuditNodeRejected      = "node.rejected"
	AuditNodeTokenRotated  = "node.token.rotated"
	AuditPeerCreated       = "peer.created"
	AuditPeerDeleted       = "peer.deleted"
	AuditSettingsUpdated   = "settings.updated"
	AuditAPITokenCreated   = "api_token.created"
	AuditAPITokenDeleted   = "api_token.deleted"
	AuditNodeReconciled    = "node.reconciled"
	AuditRegistryRefreshed = "registry.refreshed"
)

// AuditEntry is one immutable operation record.
type AuditEntry struct {
	ID         string    `json:"id"`
	ActorID    string    `json:"actor_id,omitempty"`
	ActorLabel string    `json:"actor_label"`
	Action     string    `json:"action"`
	TargetType string    `json:"target_type,omitempty"`
	TargetID   string    `json:"target_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	IP         string    `json:"ip,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// AuditFilter narrows and paginates the audit trail.
type AuditFilter struct {
	Action string
	Actor  string
	Limit  int
	Offset int
}

// AppendAudit records an operation. Failures are returned so callers can log
// them, but they must not abort the operation being audited.
func (s *DB) AppendAudit(ctx context.Context, entry AuditEntry) error {
	if strings.TrimSpace(entry.Action) == "" {
		return fmt.Errorf("store: audit action is required")
	}
	if entry.ID == "" {
		entry.ID = newID()
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO audit_log (
			id, actor_id, actor_label, action, target_type, target_id, detail, ip, created_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?)`,
		entry.ID, entry.ActorID, truncate(entry.ActorLabel, 128), entry.Action,
		truncate(entry.TargetType, 32), truncate(entry.TargetID, 64), truncate(entry.Detail, 1000),
		truncate(entry.IP, 64), s.nowMS(),
	); err != nil {
		return fmt.Errorf("store: append audit: %w", err)
	}
	return nil
}

// AuditLog returns a page of audit entries plus the total matching the filter.
func (s *DB) AuditLog(ctx context.Context, filter AuditFilter) ([]AuditEntry, int, error) {
	limit, offset := clampPage(filter.Limit, filter.Offset)
	where := []string{"1=1"}
	args := []any{}
	if action := strings.TrimSpace(filter.Action); action != "" {
		where = append(where, `action = ?`)
		args = append(args, action)
	}
	if actor := strings.TrimSpace(filter.Actor); actor != "" {
		where = append(where, `(actor_label LIKE ? OR actor_id = ?)`)
		args = append(args, "%"+actor+"%", actor)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count audit: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT id, actor_id, actor_label, action, target_type, target_id,
		detail, ip, created_at_ms FROM audit_log WHERE `+clause+
		` ORDER BY created_at_ms DESC, id LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list audit: %w", err)
	}
	defer func() { _ = rows.Close() }()

	entries := make([]AuditEntry, 0, limit)
	for rows.Next() {
		var (
			entry     AuditEntry
			createdMS int64
		)
		if err := rows.Scan(&entry.ID, &entry.ActorID, &entry.ActorLabel, &entry.Action,
			&entry.TargetType, &entry.TargetID, &entry.Detail, &entry.IP, &createdMS); err != nil {
			return nil, 0, fmt.Errorf("store: scan audit: %w", err)
		}
		entry.CreatedAt = time.UnixMilli(createdMS).UTC()
		entries = append(entries, entry)
	}
	return entries, total, rows.Err()
}
