// Package agentapi exposes the control-plane HTTP endpoints an agent polls.
//
// Endpoints are scoped per node and authenticated with a per-node bearer
// token. The agent long-polls for work, applies it, then posts a report. One
// job per node is in flight at a time; the backend (SQLite or in-memory)
// enforces that serialisation and persists pending work across restarts.
package agentapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/protocol"
)

// Defaults for the control-plane side of the protocol.
const (
	DefaultWorkDeadline = 45 * time.Second
	DefaultWait         = 25 * time.Second
	DefaultLeaseTTL     = 75 * time.Second
	maxReportBytes      = 9 << 20
)

// Backend persists desired work, leases and reports. Both store.DB and
// store.Memory implement it.
type Backend interface {
	Token(nodeID string) (string, bool, error)
	NodeIDs(ctx context.Context) ([]string, error)
	Enqueue(work protocol.Work) (queue.Task, bool, error)
	Lease(nodeID string, ttl time.Duration) (queue.Task, bool, error)
	Complete(nodeID, taskID string, ok bool) (bool, error)
	Expire(now time.Time) ([]queue.Task, error)
	Pending(nodeID string) (int, error)
	DeadCount(nodeID string) (int, error)
	SaveReport(report protocol.Report) (saved bool, stale bool, err error)
	Report(nodeID string) (protocol.Report, bool, error)
}

// Options configures the agent-facing server.
type Options struct {
	Backend      Backend
	Metrics      *obs.Metrics
	Now          func() time.Time
	WorkDeadline time.Duration
	Wait         time.Duration
	LeaseTTL     time.Duration
}

// Server is the control-plane side of the agent protocol.
type Server struct {
	backend      Backend
	metrics      *obs.Metrics
	now          func() time.Time
	workDeadline time.Duration
	wait         time.Duration
	leaseTTL     time.Duration

	mu     sync.Mutex
	notify map[string]chan struct{}
}

// New validates options and returns a server.
func New(opts Options) (*Server, error) {
	if opts.Backend == nil {
		return nil, errors.New("agentapi: backend is required")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.WorkDeadline <= 0 {
		opts.WorkDeadline = DefaultWorkDeadline
	}
	if opts.Wait <= 0 {
		opts.Wait = DefaultWait
	}
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = DefaultLeaseTTL
	}

	server := &Server{
		backend:      opts.Backend,
		metrics:      opts.Metrics,
		now:          opts.Now,
		workDeadline: opts.WorkDeadline,
		wait:         opts.Wait,
		leaseTTL:     opts.LeaseTTL,
		notify:       make(map[string]chan struct{}),
	}
	server.registerMetrics()
	return server, nil
}

// registerMetrics wires gauges that are computed at scrape time.
func (s *Server) registerMetrics() {
	if s.metrics == nil {
		return
	}
	s.metrics.GaugeFunc("dn42_queue_depth", "Apply jobs queued or running per node", func() []obs.Sample {
		nodeIDs, err := s.backend.NodeIDs(context.Background())
		if err != nil {
			return nil
		}
		samples := make([]obs.Sample, 0, len(nodeIDs))
		for _, nodeID := range nodeIDs {
			count, countErr := s.backend.Pending(nodeID)
			if countErr != nil {
				continue
			}
			samples = append(samples, obs.Sample{
				Labels: map[string]string{"node": nodeID},
				Value:  float64(count),
			})
		}
		return samples
	})
	s.metrics.GaugeFunc("dn42_dead_letters", "Dead-lettered apply jobs per node", func() []obs.Sample {
		nodeIDs, err := s.backend.NodeIDs(context.Background())
		if err != nil {
			return nil
		}
		samples := make([]obs.Sample, 0, len(nodeIDs))
		for _, nodeID := range nodeIDs {
			count, countErr := s.backend.DeadCount(nodeID)
			if countErr != nil {
				continue
			}
			samples = append(samples, obs.Sample{
				Labels: map[string]string{"node": nodeID},
				Value:  float64(count),
			})
		}
		return samples
	})
}

// Handler returns the HTTP routes the agent calls.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/agent/v1/nodes/{nodeID}/next", s.handleNext)
	mux.HandleFunc("POST /api/agent/v1/nodes/{nodeID}/report", s.handleReport)
	return mux
}

// Enqueue accepts a new desired state for a node. It replaces any pending
// work and never interrupts a running apply.
func (s *Server) Enqueue(work protocol.Work) (string, error) {
	if err := work.Validate(); err != nil {
		return "", err
	}

	_, known, err := s.backend.Token(work.NodeID)
	if err != nil {
		return "", err
	}
	if !known {
		return "", fmt.Errorf("agentapi: unknown node %q", work.NodeID)
	}

	task, _, err := s.backend.Enqueue(work)
	if err != nil {
		return "", err
	}
	s.metrics.Inc("dn42_work_enqueued_total", "node", work.NodeID)
	s.signal(work.NodeID)
	return task.ID, nil
}

// Report returns the most recent accepted report for a node.
func (s *Server) Report(nodeID string) (protocol.Report, bool) {
	report, ok, err := s.backend.Report(nodeID)
	if err != nil {
		return protocol.Report{}, false
	}
	return report, ok
}

// QueueLen reports how many tasks a node has (running plus queued).
func (s *Server) QueueLen(nodeID string) int {
	count, err := s.backend.Pending(nodeID)
	if err != nil {
		return 0
	}
	return count
}

// Reap reclaims work whose lease elapsed without a report. It returns how many
// tasks were reclaimed.
func (s *Server) Reap() int {
	expired, err := s.backend.Expire(s.now())
	if err != nil {
		return 0
	}
	for _, task := range expired {
		s.metrics.Inc("dn42_lease_reclaimed_total", "node", task.NodeID)
		s.signal(task.NodeID)
	}
	return len(expired)
}

// Run reaps expired leases every second until the context is cancelled.
func (s *Server) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Reap()
		}
	}
}

func (s *Server) handleNext(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("nodeID")
	authorized, err := s.authorize(r, nodeID)
	if err != nil {
		http.Error(w, "authorization unavailable", http.StatusInternalServerError)
		return
	}
	if !authorized {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	wait := s.wait
	if raw := r.URL.Query().Get("wait"); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 {
			requested := time.Duration(seconds) * time.Second
			if requested < wait {
				wait = requested
			}
		}
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()

	for {
		task, ok, leaseErr := s.backend.Lease(nodeID, s.leaseTTL)
		if leaseErr != nil {
			http.Error(w, "lease unavailable", http.StatusInternalServerError)
			return
		}
		if ok {
			s.metrics.Inc("dn42_work_leased_total", "node", nodeID)
			work := task.Work
			work.ID = task.ID
			work.DeadlineUnixMilli = s.now().Add(s.workDeadline).UnixMilli()
			writeJSON(w, http.StatusOK, work)
			return
		}

		select {
		case <-s.notifyChannel(nodeID):
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("nodeID")
	authorized, err := s.authorize(r, nodeID)
	if err != nil {
		http.Error(w, "authorization unavailable", http.StatusInternalServerError)
		return
	}
	if !authorized {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	body := http.MaxBytesReader(w, r.Body, maxReportBytes)
	defer func() { _ = body.Close() }()

	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()

	var report protocol.Report
	if err := decoder.Decode(&report); err != nil {
		if errors.Is(err, io.EOF) {
			http.Error(w, "empty report", http.StatusBadRequest)
			return
		}
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}
	if err := ensureEOF(decoder); err != nil {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}
	if report.NodeID != nodeID {
		http.Error(w, "node mismatch", http.StatusBadRequest)
		return
	}
	if err := report.Validate(); err != nil {
		http.Error(w, "invalid report", http.StatusBadRequest)
		return
	}

	_, stale, err := s.backend.SaveReport(report)
	if err != nil {
		http.Error(w, "report unavailable", http.StatusInternalServerError)
		return
	}
	if stale {
		s.metrics.Inc("dn42_report_stale_total", "node", nodeID)
		http.Error(w, "report is ahead of the desired revision", http.StatusConflict)
		return
	}

	if report.Observed.Pending {
		s.metrics.Inc("dn42_pending_journal_total", "node", nodeID)
	}
	if report.Observed.Dirty {
		s.metrics.Inc("dn42_drift_reports_total", "node", nodeID)
		s.metrics.Add("dn42_drift_files_total",
			float64(len(report.Observed.Missing)+len(report.Observed.Mismatched)),
			"node", nodeID)
	}
	if report.OK {
		s.metrics.Inc("dn42_apply_success_total", "node", nodeID)
		if report.Unchanged {
			s.metrics.Inc("dn42_apply_unchanged_total", "node", nodeID)
		}
	} else {
		s.metrics.Inc("dn42_apply_failures_total", "node", nodeID, "phase", report.Phase)
		if report.Reverted {
			s.metrics.Inc("dn42_apply_reverted_total", "node", nodeID)
		}
	}

	retried, err := s.backend.Complete(nodeID, report.WorkID, report.OK)
	if err != nil {
		http.Error(w, "completion unavailable", http.StatusInternalServerError)
		return
	}
	if retried {
		s.signal(nodeID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true,
		"retry":    retried,
	})
}

func (s *Server) authorize(r *http.Request, nodeID string) (bool, error) {
	token, known, err := s.backend.Token(nodeID)
	if err != nil {
		return false, err
	}
	if !known || token == "" {
		return false, nil
	}

	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false, nil
	}
	provided := header[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1, nil
}

func (s *Server) notifyChannel(nodeID string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()

	channel, ok := s.notify[nodeID]
	if !ok {
		channel = make(chan struct{}, 1)
		s.notify[nodeID] = channel
	}
	return channel
}

func (s *Server) signal(nodeID string) {
	channel := s.notifyChannel(nodeID)
	select {
	case channel <- struct{}{}:
	default:
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// ensureEOF rejects trailing data after the first JSON object.
func ensureEOF(decoder *json.Decoder) error {
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}
