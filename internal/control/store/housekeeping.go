package store

import (
	"context"
	"fmt"
)

// PurgeExpired deletes expired sessions and auth challenges and returns how
// many rows of each were removed.
func (s *DB) PurgeExpired(ctx context.Context) (sessions int64, challenges int64, err error) {
	now := s.nowMS()

	sessionResult, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at_ms <= ?`, now)
	if err != nil {
		return 0, 0, fmt.Errorf("store: purge sessions: %w", err)
	}
	sessions, err = sessionResult.RowsAffected()
	if err != nil {
		return 0, 0, fmt.Errorf("store: purge sessions rows: %w", err)
	}

	challengeResult, err := s.db.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at_ms <= ?`, now)
	if err != nil {
		return sessions, 0, fmt.Errorf("store: purge challenges: %w", err)
	}
	challenges, err = challengeResult.RowsAffected()
	if err != nil {
		return sessions, 0, fmt.Errorf("store: purge challenges rows: %w", err)
	}
	return sessions, challenges, nil
}

// RotateNodeToken replaces a node's agent token and returns the new value. The
// old token stops working immediately.
func (s *DB) RotateNodeToken(ctx context.Context, nodeID string) (string, error) {
	token := newID()
	result, err := s.db.ExecContext(ctx, `UPDATE nodes SET token = ? WHERE id = ?`, token, nodeID)
	if err != nil {
		return "", fmt.Errorf("store: rotate token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("store: rotate token rows: %w", err)
	}
	if affected == 0 {
		return "", fmt.Errorf("%w: node %s", ErrNotFound, nodeID)
	}
	return token, nil
}
