package maintenance_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/maintenance"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/obs"
)

type clock struct {
	moment time.Time
}

func (c *clock) now() time.Time          { return c.moment }
func (c *clock) advance(d time.Duration) { c.moment = c.moment.Add(d) }

func TestPurgeCountsAndMetrics(t *testing.T) {
	c := &clock{moment: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	db, err := store.Open(store.Options{Path: filepath.Join(t.TempDir(), "control.db"), Now: c.now})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	metrics := obs.New()
	cleaner, err := maintenance.New(maintenance.Options{Store: db, Metrics: metrics})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := db.CreateSession(4242420090, time.Minute); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := db.CreateChallenge("login", time.Minute); err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	if sessions, challenges, err := cleaner.Purge(context.Background()); err != nil || sessions != 0 || challenges != 0 {
		t.Fatalf("fresh purge = %d, %d, %v", sessions, challenges, err)
	}

	c.advance(2 * time.Minute)
	sessions, challenges, err := cleaner.Purge(context.Background())
	if err != nil || sessions != 1 || challenges != 1 {
		t.Fatalf("purge = %d, %d, %v", sessions, challenges, err)
	}
	if got := metrics.Value("dn42_sessions_purged_total"); got != 1 {
		t.Fatalf("sessions metric = %v", got)
	}
	if got := metrics.Value("dn42_challenges_purged_total"); got != 1 {
		t.Fatalf("challenges metric = %v", got)
	}
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := maintenance.New(maintenance.Options{}); err == nil {
		t.Fatal("expected error for missing store")
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	db, err := store.Open(store.Options{Path: filepath.Join(t.TempDir(), "control.db")})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cleaner, err := maintenance.New(maintenance.Options{Store: db, Interval: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cleaner.Run(ctx)
		close(done)
	}()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
}
