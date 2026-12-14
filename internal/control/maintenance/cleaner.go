// Package maintenance runs periodic control-plane housekeeping.
package maintenance

import (
	"context"
	"errors"
	"time"

	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/obs"
)

// DefaultInterval is how often expired rows are purged.
const DefaultInterval = 10 * time.Minute

// Options configures a cleaner.
type Options struct {
	Store    *store.DB
	Metrics  *obs.Metrics
	Interval time.Duration
	Logf     func(format string, args ...any)
}

// Cleaner removes expired sessions and challenges on a timer.
type Cleaner struct {
	store    *store.DB
	metrics  *obs.Metrics
	interval time.Duration
	logf     func(format string, args ...any)
}

// New validates options.
func New(opts Options) (*Cleaner, error) {
	if opts.Store == nil {
		return nil, errors.New("maintenance: store is required")
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	return &Cleaner{store: opts.Store, metrics: opts.Metrics, interval: opts.Interval, logf: opts.Logf}, nil
}

// Purge removes expired rows and records counters.
func (c *Cleaner) Purge(ctx context.Context) (sessions int64, challenges int64, err error) {
	sessions, challenges, err = c.store.PurgeExpired(ctx)
	if err != nil {
		c.metrics.Inc("dn42_housekeeping_failures_total")
		return 0, 0, err
	}
	if sessions > 0 {
		c.metrics.Add("dn42_sessions_purged_total", float64(sessions))
	}
	if challenges > 0 {
		c.metrics.Add("dn42_challenges_purged_total", float64(challenges))
	}
	if sessions > 0 || challenges > 0 {
		c.logf("purged %d sessions and %d challenges", sessions, challenges)
	}
	return sessions, challenges, nil
}

// Run purges on the configured interval until the context is cancelled.
func (c *Cleaner) Run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, _, err := c.Purge(ctx); err != nil && ctx.Err() == nil {
				c.logf("housekeeping failed: %v", err)
			}
		}
	}
}
