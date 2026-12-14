// Package worker runs the agent loop: long-poll for work, apply it, report the
// observed state.
package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/protocol"
	"dn42-autopeer/internal/render/wireguard"
)

// Loop tuning.
const (
	DefaultDeadline = 45 * time.Second
	reportTimeout   = 10 * time.Second
	maxOutputBytes  = 16 << 10
	idleDelay       = 200 * time.Millisecond
	maxBackoff      = 30 * time.Second
)

// Transport is the control-plane client the worker polls.
type Transport interface {
	Next(ctx context.Context) (*protocol.Work, error)
	Report(ctx context.Context, report protocol.Report) error
}

// Options configures a worker.
type Options struct {
	Transport Transport
	Applier   *apply.Applier
	Layout    apply.Layout
	// PrivateKey is the node's WireGuard private key. Work payloads carry a
	// placeholder so the control plane never sees it; the worker materialises
	// it before hashing and writing files.
	PrivateKey      string
	Now             func() time.Time
	Logf            func(format string, args ...any)
	DefaultDeadline time.Duration
}

// Worker applies one work item at a time.
type Worker struct {
	transport       Transport
	applier         *apply.Applier
	layout          apply.Layout
	privateKey      string
	now             func() time.Time
	logf            func(format string, args ...any)
	defaultDeadline time.Duration
}

// New validates options and returns a worker.
func New(opts Options) (*Worker, error) {
	if opts.Transport == nil {
		return nil, errors.New("worker: transport is required")
	}
	if opts.Applier == nil {
		return nil, errors.New("worker: applier is required")
	}
	if !wireguard.ValidKey(opts.PrivateKey) {
		return nil, errors.New("worker: a valid WireGuard private key is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.DefaultDeadline <= 0 {
		opts.DefaultDeadline = DefaultDeadline
	}
	return &Worker{
		transport:       opts.Transport,
		applier:         opts.Applier,
		layout:          opts.Layout,
		privateKey:      opts.PrivateKey,
		now:             opts.Now,
		logf:            opts.Logf,
		defaultDeadline: opts.DefaultDeadline,
	}, nil
}

// Run polls until the context is cancelled. Transport errors back off
// exponentially so a control-plane outage does not turn into a busy loop.
func (w *Worker) Run(ctx context.Context) error {
	backoff := time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		worked, err := w.RunOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.logf("worker: %v (retrying in %s)", err, backoff)
			if !sleep(ctx, backoff) {
				return ctx.Err()
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = time.Second
		if !worked && !sleep(ctx, idleDelay) {
			return ctx.Err()
		}
	}
}

// RunOnce polls once and, when work arrives, applies and reports it. The bool
// result says whether work was processed.
func (w *Worker) RunOnce(ctx context.Context) (bool, error) {
	work, err := w.transport.Next(ctx)
	if err != nil {
		return false, err
	}
	if work == nil {
		return false, nil
	}
	if err := work.Validate(); err != nil {
		return false, fmt.Errorf("worker: invalid work: %w", err)
	}

	result, status, applyErr := w.applyWork(ctx, *work)

	reportCtx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	if err := w.transport.Report(reportCtx, w.buildReport(*work, result, status)); err != nil {
		return true, fmt.Errorf("worker: report revision %d: %w", work.Revision, err)
	}
	if applyErr != nil {
		return true, applyErr
	}
	return true, nil
}

func (w *Worker) applyWork(ctx context.Context, work protocol.Work) (apply.Result, apply.Status, error) {
	result := apply.Result{Revision: work.Revision, Phase: apply.PhasePrecheck}

	deadline := work.Deadline()
	if deadline.IsZero() {
		deadline = w.now().Add(w.defaultDeadline)
	}
	applyCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	desired := make(map[string][]byte, len(work.Files))
	for _, file := range work.Files {
		desired[file.Path] = w.materialize(file.Content)
	}

	applied, err := w.applier.Applied()
	if err != nil {
		result.Output = err.Error()
		return result, apply.Status{}, err
	}

	status, err := w.applier.Observe()
	if err != nil {
		result.Output = err.Error()
		return result, apply.Status{}, err
	}
	if status.Pending {
		if err := w.applier.Recover(); err != nil {
			result.Output = err.Error()
			return result, status, err
		}
		status, err = w.applier.Observe()
		if err != nil {
			result.Output = err.Error()
			return result, status, err
		}
	}

	force := append(append([]string{}, status.Mismatched...), status.Missing...)
	request, needed := apply.RequestFor(work.Revision, desired, applied, w.layout, force)

	result = apply.Result{Revision: work.Revision, Phase: apply.PhaseDone, OK: true, Unchanged: true}
	if needed {
		result = w.applier.Apply(applyCtx, request)
	}

	post, err := w.applier.Observe()
	if err != nil {
		result.Output = err.Error()
		return result, apply.Status{}, err
	}
	if !result.OK {
		return result, post, fmt.Errorf("worker: apply failed in phase %s: %s", result.Phase, result.Output)
	}
	if post.Dirty {
		return result, post, fmt.Errorf("worker: node still dirty after apply (pending=%v missing=%v mismatched=%v)",
			post.Pending, post.Missing, post.Mismatched)
	}
	return result, post, nil
}

// materialize replaces the WireGuard private-key placeholder with the local
// key. Doing it before RequestFor keeps hashing, the on-disk comparison and
// the drift check consistent with what wg-quick actually reads.
func (w *Worker) materialize(content []byte) []byte {
	return wireguard.Materialize(content, w.privateKey)
}

func (w *Worker) buildReport(work protocol.Work, result apply.Result, status apply.Status) protocol.Report {
	output := result.Output
	if len(output) > maxOutputBytes {
		output = output[:maxOutputBytes] + "\n[truncated]"
	}

	return protocol.Report{
		Version:           protocol.Version,
		NodeID:            work.NodeID,
		WorkID:            work.ID,
		Revision:          work.Revision,
		Phase:             string(result.Phase),
		OK:                result.OK,
		Reverted:          result.Reverted,
		Unchanged:         result.Unchanged,
		Output:            output,
		Observed:          observedStatus(status),
		ReportedUnixMilli: w.now().UnixMilli(),
	}
}

func observedStatus(status apply.Status) protocol.Observed {
	return protocol.Observed{
		Revision:   status.Revision,
		Pending:    status.Pending,
		Dirty:      status.Dirty,
		Missing:    status.Missing,
		Mismatched: status.Mismatched,
	}
}

func sleep(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
