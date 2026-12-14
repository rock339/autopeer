// Package store persists control-plane state in SQLite and implements the
// queue/desired-state backend the agent API needs.
//
// SQLite specifics (all intentional, all isolated here):
//
//   - WAL journal, normal synchronous mode, a 5 s busy timeout, and immediate
//     write transactions (BEGIN IMMEDIATE). One process opens one connection
//     (MaxOpenConns(1)) so in-process writers serialise; cross-process writers
//     wait on SQLite's own lock.
//   - Per-node serialisation is enforced by two partial unique indexes:
//     at most one 'pending' and one 'running' job per node.
//   - Leases are plain columns on the job row. A lease is claimed inside a
//     write transaction with UPDATE ... WHERE state='pending', so two control
//     replicas can never both lease the same job.
//   - Times are Unix milliseconds; revisions are integers and monotonic per
//     node via INSERT ... ON CONFLICT DO UPDATE ... RETURNING.
//
// Moving to PostgreSQL (the lease/queue contract stays identical):
//
//   - Replace the driver/DSN with pgx; drop the _txlock/_pragma parameters and
//     keep BEGIN (SERIALIZABLE or READ COMMITTED both work because leases are
//     claimed by UPDATE ... WHERE state='pending').
//   - The partial unique indexes (jobs_one_pending/jobs_one_running) are valid
//     PostgreSQL DDL; the CHECK on state is too.
//   - INSERT ... ON CONFLICT ... DO UPDATE and RETURNING are the same syntax.
//     SQLite's two-argument MAX(a,b) becomes GREATEST(a,b).
//   - Booleans become BOOLEAN; Unix-millisecond BIGINT columns stay.
//   - Optionally use SELECT ... FOR UPDATE SKIP LOCKED when scanning pending
//     jobs across nodes; per-node serialisation still comes from the partial
//     unique indexes, so correctness does not depend on it.
//   - Raise MaxOpenConns and run schema migrations with goose/atlas instead of
//     the create-if-not-exists batch in schema.go.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	// Register the pure-Go SQLite driver with database/sql.
	_ "modernc.org/sqlite"
)

// ErrStaleRevision means another control replica already advanced the desired
// revision for this node.
var ErrStaleRevision = errors.New("store: revision is older than the stored desired state")

// ErrNotFound means a requested record does not exist.
var ErrNotFound = errors.New("store: not found")

// Defaults for lease/retry behaviour, matching the in-memory queue.
const (
	DefaultMaxAttempts = 5
	DefaultLeaseTTL    = 75 * time.Second
)

// Options configures a store.
type Options struct {
	// Path is the SQLite database file.
	Path string
	// Now overrides the clock (tests use a fake clock for leases).
	Now func() time.Time
	// MaxAttempts bounds retries before a job is dead-lettered.
	MaxAttempts int
	// Backoff computes the retry delay for an attempt number.
	Backoff func(attempt int) time.Duration
}

// DB is a SQLite-backed control-plane store.
type DB struct {
	db          *sql.DB
	now         func() time.Time
	maxAttempts int
	backoff     func(int) time.Duration
	writeMu     sync.Mutex
}

// Open opens (and migrates) the database at opts.Path.
func Open(opts Options) (*DB, error) {
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errors.New("store: database path is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = DefaultMaxAttempts
	}
	if opts.Backoff == nil {
		opts.Backoff = DefaultBackoff
	}

	dsn := "file:" + opts.Path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_txlock=immediate"

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", opts.Path, err)
	}
	db.SetMaxOpenConns(1)

	store := &DB{db: db, now: opts.Now, maxAttempts: opts.MaxAttempts, backoff: opts.Backoff}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping %s: %w", opts.Path, err)
	}
	if err := store.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

// Close closes the underlying database.
func (s *DB) Close() error {
	return s.db.Close()
}

// DefaultBackoff is the retry delay used when none is configured.
func DefaultBackoff(attempt int) time.Duration {
	delay := time.Second << (attempt - 1)
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay
}

// withTx runs fn in a write transaction, retrying the rare busy error a
// second process can produce before the busy timeout kicks in.
func (s *DB) withTx(fn func(*sql.Tx) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		tx, err := s.db.Begin()
		if err != nil {
			lastErr = err
			if retryable(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return fmt.Errorf("store: begin: %w", err)
		}

		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			if retryable(err) {
				lastErr = err
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			lastErr = err
			if retryable(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return fmt.Errorf("store: commit: %w", err)
		}
		return nil
	}
	return fmt.Errorf("store: transaction kept failing: %w", lastErr)
}

func retryable(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") || strings.Contains(message, "sqlite_busy")
}

func (s *DB) nowMS() int64 {
	return s.now().UnixMilli()
}

func newID() string {
	var buffer [16]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		panic("store: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(buffer[:])
}

func encodePrefixes(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return "[]"
	}
	parts := make([]string, len(prefixes))
	for index, prefix := range prefixes {
		parts[index] = prefix.String()
	}
	data, _ := json.Marshal(parts)
	return string(data)
}

func decodePrefixes(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var parts []string
	if err := json.Unmarshal([]byte(raw), &parts); err != nil {
		return nil, fmt.Errorf("store: decode prefixes: %w", err)
	}
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("store: invalid stored prefix %q: %w", part, err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func encodeStrings(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	data, _ := json.Marshal(values)
	return string(data)
}

func decodeStrings(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var values []string
	_ = json.Unmarshal([]byte(raw), &values)
	return values
}

func parsePrefixStrings(values []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes
}
