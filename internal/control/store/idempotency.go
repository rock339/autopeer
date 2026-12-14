package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// IdempotencyRecord is a cached API response keyed by client request key.
type IdempotencyRecord struct {
	Key         string
	Method      string
	Path        string
	RequestHash string
	Status      int
	ContentType string
	Body        []byte
}

// LookupIdempotency returns a stored response for key.
func (s *DB) LookupIdempotency(ctx context.Context, key string) (IdempotencyRecord, bool, error) {
	var (
		record IdempotencyRecord
		body   string
	)
	err := s.db.QueryRowContext(ctx, `SELECT key, method, path, request_hash, status, content_type, response
		FROM idempotency_keys WHERE key = ? AND expires_at_ms > ?`, key, s.nowMS()).
		Scan(&record.Key, &record.Method, &record.Path, &record.RequestHash, &record.Status,
			&record.ContentType, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return IdempotencyRecord{}, false, nil
	}
	if err != nil {
		return IdempotencyRecord{}, false, fmt.Errorf("store: lookup idempotency key: %w", err)
	}
	record.Body = []byte(body)
	return record, true, nil
}

// SaveIdempotency caches a response. A concurrent writer with the same key
// wins; the loser simply replays the stored response on its next attempt.
func (s *DB) SaveIdempotency(ctx context.Context, record IdempotencyRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := s.nowMS()
	_, err := s.db.ExecContext(ctx, `INSERT INTO idempotency_keys (
			key, method, path, request_hash, status, response, content_type, created_at_ms, expires_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(key) DO NOTHING`,
		record.Key, record.Method, record.Path, record.RequestHash, record.Status,
		string(record.Body), record.ContentType, now, now+ttl.Milliseconds())
	if err != nil {
		return fmt.Errorf("store: save idempotency key: %w", err)
	}
	return nil
}
