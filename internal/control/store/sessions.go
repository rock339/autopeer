package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Session is an authenticated browser session. Tokens are stored hashed and
// only returned once, at creation time.
type Session struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	IP         string     `json:"ip,omitempty"`
	UserAgent  string     `json:"user_agent,omitempty"`
}

// SessionOptions describes how a session is issued.
type SessionOptions struct {
	TTL       time.Duration
	IP        string
	UserAgent string
}

const (
	sessionTokenBytes = 32
	sessionTouchEvery = time.Minute
)

// CreateUserSession issues a session token for a user and returns it once.
func (s *DB) CreateUserSession(ctx context.Context, userID string, opts SessionOptions) (string, Session, error) {
	if opts.TTL <= 0 {
		opts.TTL = 12 * time.Hour
	}
	token, err := newSessionToken()
	if err != nil {
		return "", Session{}, err
	}
	now := s.nowMS()
	session := Session{
		ID:        newID(),
		UserID:    userID,
		CreatedAt: time.UnixMilli(now).UTC(),
		ExpiresAt: time.UnixMilli(now + opts.TTL.Milliseconds()).UTC(),
		IP:        truncate(opts.IP, 64),
		UserAgent: truncate(opts.UserAgent, 200),
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions (
			id, token_hash, user_id, created_at_ms, expires_at_ms, last_seen_at_ms, ip, user_agent, revoked_at_ms
		) VALUES (?,?,?,?,?,0,?,?,0)`,
		session.ID, hashToken(token), userID, now, now+opts.TTL.Milliseconds(),
		session.IP, session.UserAgent,
	); err != nil {
		return "", Session{}, fmt.Errorf("store: create session: %w", err)
	}
	return token, session, nil
}

// AuthenticateSession resolves a session token to its session and user. It
// rejects expired, revoked and disabled-account sessions, and refreshes
// last_seen_at at most once a minute.
func (s *DB) AuthenticateSession(ctx context.Context, token string) (Session, User, bool, error) {
	if token == "" {
		return Session{}, User{}, false, nil
	}
	now := s.nowMS()
	var (
		session Session
		created int64
		expires int64
		seen    int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT id, user_id, created_at_ms, expires_at_ms, last_seen_at_ms, ip, user_agent
		FROM sessions WHERE token_hash = ? AND expires_at_ms > ? AND revoked_at_ms = 0`,
		hashToken(token), now,
	).Scan(&session.ID, &session.UserID, &created, &expires, &seen, &session.IP, &session.UserAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, false, nil
	}
	if err != nil {
		return Session{}, User{}, false, fmt.Errorf("store: session lookup: %w", err)
	}
	session.CreatedAt = time.UnixMilli(created).UTC()
	session.ExpiresAt = time.UnixMilli(expires).UTC()
	if seen > 0 {
		stamp := time.UnixMilli(seen).UTC()
		session.LastSeenAt = &stamp
	}

	user, ok, err := s.User(ctx, session.UserID)
	if err != nil {
		return Session{}, User{}, false, err
	}
	if !ok || user.Status != StatusActive {
		return Session{}, User{}, false, nil
	}

	if now-seen >= sessionTouchEvery.Milliseconds() {
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at_ms = ? WHERE id = ?`, now, session.ID); err == nil {
			stamp := time.UnixMilli(now).UTC()
			session.LastSeenAt = &stamp
		}
	}
	return session, user, true, nil
}

// SessionsByUser lists the sessions that are still usable.
func (s *DB) SessionsByUser(ctx context.Context, userID string) ([]Session, error) {
	now := s.nowMS()
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, created_at_ms, expires_at_ms, last_seen_at_ms, ip, user_agent
		FROM sessions WHERE user_id = ? AND revoked_at_ms = 0 AND expires_at_ms > ?
		ORDER BY created_at_ms DESC`, userID, now)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	sessions := make([]Session, 0, 4)
	for rows.Next() {
		var (
			session         Session
			created, expiry int64
			seen            int64
		)
		if err := rows.Scan(&session.ID, &session.UserID, &created, &expiry, &seen, &session.IP, &session.UserAgent); err != nil {
			return nil, fmt.Errorf("store: scan session: %w", err)
		}
		session.CreatedAt = time.UnixMilli(created).UTC()
		session.ExpiresAt = time.UnixMilli(expiry).UTC()
		if seen > 0 {
			stamp := time.UnixMilli(seen).UTC()
			session.LastSeenAt = &stamp
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// RevokeSession ends one session owned by userID.
func (s *DB) RevokeSession(ctx context.Context, userID, sessionID string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at_ms = ?
		WHERE id = ? AND user_id = ? AND revoked_at_ms = 0`, s.nowMS(), sessionID, userID)
	if err != nil {
		return false, fmt.Errorf("store: revoke session: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: revoke session rows: %w", err)
	}
	return affected > 0, nil
}

// RevokeOtherSessions ends every session of userID except keepSessionID.
func (s *DB) RevokeOtherSessions(ctx context.Context, userID, keepSessionID string) (int64, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at_ms = ?
		WHERE user_id = ? AND id != ? AND revoked_at_ms = 0`, s.nowMS(), userID, keepSessionID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke other sessions: %w", err)
	}
	return result.RowsAffected()
}

// RevokeAllSessions ends every live session of userID.
func (s *DB) RevokeAllSessions(ctx context.Context, userID string) (int64, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at_ms = ?
		WHERE user_id = ? AND revoked_at_ms = 0`, s.nowMS(), userID)
	if err != nil {
		return 0, fmt.Errorf("store: revoke sessions: %w", err)
	}
	return result.RowsAffected()
}

// CreateSession issues an ASN-bound session for the legacy Kioubit/demo flows.
// The ASN account is provisioned on first use.
func (s *DB) CreateSession(asn uint32, ttl time.Duration) (string, error) {
	user, err := s.EnsureASNUser(context.Background(), asn)
	if err != nil {
		return "", err
	}
	token, _, err := s.CreateUserSession(context.Background(), user.ID, SessionOptions{TTL: ttl})
	return token, err
}

// Session resolves a token to the ASN of its account.
func (s *DB) Session(token string) (uint32, bool, error) {
	_, user, ok, err := s.AuthenticateSession(context.Background(), token)
	if err != nil || !ok {
		return 0, false, err
	}
	return user.ASN, true, nil
}

// DeleteSession removes a session by token.
func (s *DB) DeleteSession(token string) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(token)); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

func newSessionToken() (string, error) {
	buffer := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("store: read token entropy: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}
