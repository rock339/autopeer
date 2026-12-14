package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// APIToken is a long-lived bearer credential for machine clients.
type APIToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

const (
	apiTokenPrefix = "dn42_"
	apiTokenBytes  = 24
)

// CreateAPIToken issues a bearer token and returns the plaintext exactly once.
func (s *DB) CreateAPIToken(ctx context.Context, userID, name string, ttl time.Duration) (APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return APIToken{}, "", fmt.Errorf("%w: token name must be 1-64 characters", ErrInvalidUserInput)
	}
	raw := make([]byte, apiTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return APIToken{}, "", fmt.Errorf("store: read token entropy: %w", err)
	}
	plain := apiTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)

	now := s.nowMS()
	token := APIToken{
		ID:        newID(),
		UserID:    userID,
		Name:      name,
		Prefix:    plain[:len(apiTokenPrefix)+4],
		CreatedAt: time.UnixMilli(now).UTC(),
	}
	var expiresMS int64
	if ttl > 0 {
		expiresMS = now + ttl.Milliseconds()
		stamp := time.UnixMilli(expiresMS).UTC()
		token.ExpiresAt = &stamp
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens (
			id, user_id, name, token_hash, prefix, created_at_ms, last_used_at_ms, expires_at_ms
		) VALUES (?,?,?,?,?,?,0,?)`,
		token.ID, userID, name, hashToken(plain), token.Prefix, now, expiresMS,
	); err != nil {
		return APIToken{}, "", fmt.Errorf("store: create api token: %w", err)
	}
	return token, plain, nil
}

// APITokens lists a user's tokens, newest first.
func (s *DB) APITokens(ctx context.Context, userID string) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, user_id, name, prefix, created_at_ms, last_used_at_ms, expires_at_ms
		FROM api_tokens WHERE user_id = ? ORDER BY created_at_ms DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list api tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()

	tokens := make([]APIToken, 0, 4)
	for rows.Next() {
		var (
			token              APIToken
			created, used, exp int64
		)
		if err := rows.Scan(&token.ID, &token.UserID, &token.Name, &token.Prefix, &created, &used, &exp); err != nil {
			return nil, fmt.Errorf("store: scan api token: %w", err)
		}
		token.CreatedAt = time.UnixMilli(created).UTC()
		if used > 0 {
			stamp := time.UnixMilli(used).UTC()
			token.LastUsedAt = &stamp
		}
		if exp > 0 {
			stamp := time.UnixMilli(exp).UTC()
			token.ExpiresAt = &stamp
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

// DeleteAPIToken revokes one token owned by userID.
func (s *DB) DeleteAPIToken(ctx context.Context, userID, tokenID string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ? AND user_id = ?`, tokenID, userID)
	if err != nil {
		return false, fmt.Errorf("store: delete api token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: delete api token rows: %w", err)
	}
	return affected > 0, nil
}

// AuthenticateAPIToken resolves a bearer token to its active owner.
func (s *DB) AuthenticateAPIToken(ctx context.Context, plain string) (User, bool, error) {
	if !strings.HasPrefix(plain, apiTokenPrefix) {
		return User{}, false, nil
	}
	now := s.nowMS()
	var (
		tokenID string
		userID  string
		usedMS  int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT t.id, t.user_id, t.last_used_at_ms
		FROM api_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = ? AND u.status = 'active' AND (t.expires_at_ms = 0 OR t.expires_at_ms > ?)`,
		hashToken(plain), now,
	).Scan(&tokenID, &userID, &usedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: api token lookup: %w", err)
	}
	user, ok, err := s.User(ctx, userID)
	if err != nil || !ok {
		return User{}, false, err
	}
	if now-usedMS >= sessionTouchEvery.Milliseconds() {
		_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at_ms = ? WHERE id = ?`, now, tokenID)
	}
	return user, true, nil
}
