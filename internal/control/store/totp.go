package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"

	"dn42-autopeer/internal/auth/totp"
)

// SetTOTPSecret stores a pending secret. Enrolment completes in EnableTOTP
// after the user proves possession with a code.
func (s *DB) SetTOTPSecret(ctx context.Context, userID, secret string) error {
	now := s.nowMS()
	result, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_enabled_at_ms = 0,
		totp_last_step = 0, updated_at_ms = ? WHERE id = ?`, secret, now, userID)
	if err != nil {
		return fmt.Errorf("store: set totp secret: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set totp secret rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: user %s", ErrNotFound, userID)
	}
	return nil
}

// EnableTOTP turns the second factor on for an account with a secret.
func (s *DB) EnableTOTP(ctx context.Context, userID string) error {
	now := s.nowMS()
	result, err := s.db.ExecContext(ctx, `UPDATE users SET totp_enabled_at_ms = ?, totp_last_step = 0,
		updated_at_ms = ? WHERE id = ? AND totp_secret != ''`, now, now, userID)
	if err != nil {
		return fmt.Errorf("store: enable totp: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: enable totp rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: user %s has no pending TOTP secret", ErrNotFound, userID)
	}
	return nil
}

// DisableTOTP removes the secret, the replay counter and every recovery code.
func (s *DB) DisableTOTP(_ context.Context, userID string) error {
	now := s.nowMS()
	return s.withTx(func(tx *sql.Tx) error {
		result, err := tx.Exec(`UPDATE users SET totp_secret = '', totp_enabled_at_ms = 0,
			totp_last_step = 0, updated_at_ms = ? WHERE id = ?`, now, userID)
		if err != nil {
			return fmt.Errorf("store: disable totp: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: disable totp rows: %w", err)
		}
		if affected == 0 {
			return fmt.Errorf("%w: user %s", ErrNotFound, userID)
		}
		if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: clear recovery codes: %w", err)
		}
		return nil
	})
}

// ConsumeTOTPStep advances the replay counter. It returns false when the step
// was already used, so a code cannot be replayed within its window.
func (s *DB) ConsumeTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ?, updated_at_ms = ?
		WHERE id = ? AND totp_last_step < ?`, step, s.nowMS(), userID, step)
	if err != nil {
		return false, fmt.Errorf("store: consume totp step: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume totp step rows: %w", err)
	}
	return affected > 0, nil
}

// ReplaceRecoveryCodes stores hashes for a fresh set of single-use codes.
func (s *DB) ReplaceRecoveryCodes(_ context.Context, userID string, codes []string) error {
	now := s.nowMS()
	return s.withTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: reset recovery codes: %w", err)
		}
		for _, code := range codes {
			normalised := totp.NormaliseRecoveryCode(code)
			if normalised == "" {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO recovery_codes (id, user_id, code_hash, created_at_ms, used_at_ms)
				VALUES (?,?,?,?,0)`, newID(), userID, hashRecoveryCode(normalised), now); err != nil {
				return fmt.Errorf("store: insert recovery code: %w", err)
			}
		}
		return nil
	})
}

// ConsumeRecoveryCode marks one code used and reports whether it was valid.
func (s *DB) ConsumeRecoveryCode(ctx context.Context, userID, code string) (bool, error) {
	normalised := totp.NormaliseRecoveryCode(code)
	if normalised == "" {
		return false, nil
	}
	result, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at_ms = ?
		WHERE user_id = ? AND code_hash = ? AND used_at_ms = 0`,
		s.nowMS(), userID, hashRecoveryCode(normalised))
	if err != nil {
		return false, fmt.Errorf("store: consume recovery code: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume recovery code rows: %w", err)
	}
	return affected > 0, nil
}

// RecoveryCodeCounts returns remaining and total recovery codes.
func (s *DB) RecoveryCodeCounts(ctx context.Context, userID string) (int, int, error) {
	var remaining, total int
	err := s.db.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN used_at_ms = 0 THEN 1 ELSE 0 END), 0),
			COUNT(*)
		FROM recovery_codes WHERE user_id = ?`, userID).Scan(&remaining, &total)
	if err != nil {
		return 0, 0, fmt.Errorf("store: recovery code counts: %w", err)
	}
	return remaining, total, nil
}

func hashRecoveryCode(normalised string) string {
	sum := sha256.Sum256([]byte(normalised))
	return hex.EncodeToString(sum[:])
}
