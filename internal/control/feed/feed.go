// Package feed keeps the control plane's registry facts current and exposes
// them through desired.Facts.
package feed

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/facts"
	"dn42-autopeer/internal/registry/roa"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
)

// DefaultInterval is the registry refresh period.
const DefaultInterval = 15 * time.Minute

// refreshTimeout bounds one git fetch + parse + ROA load cycle.
const refreshTimeout = 2 * time.Minute

// Options configures a feed.
type Options struct {
	Store      *snapshot.Store
	ROAFile    string
	ROAURL     string
	HTTPClient *http.Client
	Whois      *whois.Cache
	Interval   time.Duration
	Now        func() time.Time
	Metrics    *obs.Metrics
	Logf       func(format string, args ...any)
}

type state struct {
	facts *facts.Facts
	info  registry.SnapshotInfo
	roaID string
}

// Feed swaps immutable fact snapshots atomically so readers never block on a
// refresh.
type Feed struct {
	opts    Options
	current atomic.Pointer[state]
}

// New validates options and registers registry metrics.
func New(opts Options) (*Feed, error) {
	if opts.Store == nil {
		return nil, errors.New("feed: snapshot store is required")
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}

	f := &Feed{opts: opts}
	f.registerMetrics()
	return f, nil
}

func (f *Feed) registerMetrics() {
	if f.opts.Metrics == nil {
		return
	}

	f.opts.Metrics.GaugeFunc("dn42_registry_ready", "Whether registry facts are loaded", func() []obs.Sample {
		value := 0.0
		if f.Ready() {
			value = 1
		}
		return []obs.Sample{{Value: value}}
	})

	f.opts.Metrics.GaugeFunc("dn42_registry_snapshot_age_seconds", "Age of the loaded registry snapshot", func() []obs.Sample {
		info := f.Snapshot()
		if info.ID == "" {
			return []obs.Sample{{Value: 0}}
		}
		age := f.opts.Now().Sub(info.ParsedAt).Seconds()
		if age < 0 {
			age = 0
		}
		return []obs.Sample{{Value: age}}
	})
}

// Refresh fetches the registry, parses it, loads ROA data and atomically
// replaces the current facts. On any error the previous facts stay in place.
func (f *Feed) Refresh(ctx context.Context) error {
	commit, err := f.opts.Store.Fetch(ctx)
	if err != nil {
		f.failed("fetch", err)
		return err
	}

	index, err := f.opts.Store.LoadAt(ctx, commit)
	if err != nil {
		f.failed("parse", err)
		return err
	}

	var table *roa.Table
	switch {
	case f.opts.ROAFile != "":
		table, err = roa.LoadFile(f.opts.ROAFile)
	case f.opts.ROAURL != "":
		table, err = roa.Fetch(ctx, f.opts.HTTPClient, f.opts.ROAURL)
	}
	if err != nil {
		f.failed("roa", err)
		return err
	}

	roaID := ""
	if table != nil {
		roaID = table.Source() + "@" + strconv.FormatInt(table.LoadedAt().Unix(), 10)
	}

	built := facts.New(index, table, f.opts.Whois, facts.Options{Now: f.opts.Now})
	f.current.Store(&state{facts: built, info: index.Info(), roaID: roaID})

	f.opts.Metrics.Inc("dn42_registry_refresh_total", "result", "success", "stage", "load")
	f.opts.Logf("registry loaded commit=%s asns=%d routes=%d as_sets=%d roa=%d",
		index.Commit(),
		index.Stats().ASNs,
		index.Stats().Routes,
		index.Stats().ASSets,
		table.Len(),
	)
	return nil
}

// Run refreshes on the configured interval until the context is cancelled.
func (f *Feed) Run(ctx context.Context) {
	ticker := time.NewTicker(f.opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshCtx, cancel := context.WithTimeout(ctx, refreshTimeout)
			if err := f.Refresh(refreshCtx); err != nil {
				f.opts.Logf("registry refresh failed: %v", err)
			}
			cancel()
		}
	}
}

// Ready reports whether any facts have been loaded.
func (f *Feed) Ready() bool {
	return f.current.Load() != nil
}

// Snapshot returns the loaded snapshot metadata.
func (f *Feed) Snapshot() registry.SnapshotInfo {
	current := f.current.Load()
	if current == nil {
		return registry.SnapshotInfo{}
	}
	return current.info
}

// ROAID identifies the loaded ROA table.
func (f *Feed) ROAID() string {
	current := f.current.Load()
	if current == nil {
		return ""
	}
	return current.roaID
}

// ASN implements desired.Facts.
func (f *Feed) ASN(ctx context.Context, asn uint32) (registry.ASNFacts, error) {
	current := f.current.Load()
	if current == nil {
		return registry.ASNFacts{}, registry.ErrNotFound
	}
	return current.facts.ASN(ctx, asn)
}

// ExpandASSet implements desired.Facts.
func (f *Feed) ExpandASSet(ctx context.Context, name string) (registry.ASSetFacts, error) {
	current := f.current.Load()
	if current == nil {
		return registry.ASSetFacts{}, registry.ErrNotFound
	}
	return current.facts.ExpandASSet(ctx, name)
}

// ROAStatus implements desired.Facts.
func (f *Feed) ROAStatus(prefix netip.Prefix, origin uint32) registry.ROAStatus {
	current := f.current.Load()
	if current == nil {
		return registry.ROAUnknown
	}
	return current.facts.ROAStatus(prefix, origin)
}

func (f *Feed) failed(stage string, _ error) {
	f.opts.Metrics.Inc("dn42_registry_refresh_total", "result", "failure", "stage", stage)
}
