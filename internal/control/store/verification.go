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

// emailVerificationTTL bounds how long a verification link stays valid.
const emailVerificationTTL = 24 * time.Hour

// IssueEmailVerification creates a single-use token for email ownership. Only
// its SHA-256 digest is stored; the plaintext is returned once for the mail.
func (s *DB) IssueEmailVerification(_ context.Context, userID, email string, ttl time.Duration) (string, error) {
	if email == "" {
		return "", fmt.Errorf("%w: email is required", ErrInvalidUserInput)
	}
	if ttl <= 0 {
		ttl = emailVerificationTTL
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("store: read verification entropy: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.nowMS()

	err := s.withTx(func(tx *sql.Tx) error {
		// A new link invalidates older ones so only one is ever active.
		if _, err := tx.Exec(`DELETE FROM email_verifications WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: reset email verifications: %w", err)
		}
		_, err := tx.Exec(`INSERT INTO email_verifications (
				id, user_id, email, token_hash, created_at_ms, expires_at_ms, consumed_at_ms
			) VALUES (?,?,?,?,?,?,0)`,
			newID(), userID, email, hashToken(token), now, now+ttl.Milliseconds())
		if err != nil {
			return fmt.Errorf("store: issue email verification: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// ConsumeEmailVerification redeems a token and returns the account and address
// it was issued for.
func (s *DB) ConsumeEmailVerification(ctx context.Context, token string) (string, string, bool, error) {
	if token == "" {
		return "", "", false, nil
	}
	var (
		userID string
		email  string
	)
	err := s.db.QueryRowContext(ctx, `UPDATE email_verifications SET consumed_at_ms = ?
		WHERE token_hash = ? AND consumed_at_ms = 0 AND expires_at_ms > ?
		RETURNING user_id, email`,
		s.nowMS(), hashToken(token), s.nowMS()).Scan(&userID, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("store: consume email verification: %w", err)
	}
	return userID, email, true, nil
}

// MarkEmailVerified records ownership, but only while the address still
// matches the one the token was issued for.
func (s *DB) MarkEmailVerified(ctx context.Context, userID, email string) (bool, error) {
	now := s.nowMS()
	result, err := s.db.ExecContext(ctx, `UPDATE users SET email_verified_at_ms = ?, updated_at_ms = ?
		WHERE id = ? AND email = ?`, now, now, userID, email)
	if err != nil {
		return false, fmt.Errorf("store: mark email verified: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: mark email verified rows: %w", err)
	}
	return affected > 0, nil
}

// LastEmailVerificationAt reports when the latest link was issued, which the
// resend endpoint uses as a cooldown.
func (s *DB) LastEmailVerificationAt(ctx context.Context, userID string) (time.Time, bool, error) {
	var createdMS int64
	err := s.db.QueryRowContext(ctx, `SELECT created_at_ms FROM email_verifications
		WHERE user_id = ? ORDER BY created_at_ms DESC LIMIT 1`, userID).Scan(&createdMS)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("store: email verification age: %w", err)
	}
	return time.UnixMilli(createdMS).UTC(), true, nil
}

// CanSendEmailVerification applies the resend cooldown using the store clock,
// so callers never mix clocks.
func (s *DB) CanSendEmailVerification(ctx context.Context, userID string, cooldown time.Duration) (bool, error) {
	var createdMS int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(created_at_ms), 0) FROM email_verifications
		WHERE user_id = ?`, userID).Scan(&createdMS)
	if err != nil {
		return false, fmt.Errorf("store: email verification cooldown: %w", err)
	}
	if createdMS == 0 {
		return true, nil
	}
	return s.nowMS()-createdMS >= cooldown.Milliseconds(), nil
}
