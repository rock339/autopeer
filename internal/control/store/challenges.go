package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// CreateLoginChallenge issues a single-use token that carries a partially
// authenticated login across the second factor.
func (s *DB) CreateLoginChallenge(ctx context.Context, userID, purpose string, ttl time.Duration) (string, error) {
	if purpose == "" {
		purpose = "totp"
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("store: read challenge entropy: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.nowMS()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO login_challenges (
			id, user_id, token_hash, purpose, created_at_ms, expires_at_ms, consumed_at_ms
		) VALUES (?,?,?,?,?,?,0)`,
		newID(), userID, hashToken(token), purpose, now, now+ttl.Milliseconds()); err != nil {
		return "", fmt.Errorf("store: create login challenge: %w", err)
	}
	return token, nil
}

// ConsumeLoginChallenge redeems a challenge exactly once.
func (s *DB) ConsumeLoginChallenge(ctx context.Context, token, purpose string) (string, bool, error) {
	if token == "" {
		return "", false, nil
	}
	var userID string
	err := s.db.QueryRowContext(ctx, `UPDATE login_challenges SET consumed_at_ms = ?
		WHERE token_hash = ? AND purpose = ? AND consumed_at_ms = 0 AND expires_at_ms > ?
		RETURNING user_id`,
		s.nowMS(), hashToken(token), purpose, s.nowMS()).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: consume login challenge: %w", err)
	}
	return userID, true, nil
}
