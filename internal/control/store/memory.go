package store

import (
	"context"
	"sort"
	"sync"
	"time"

	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/protocol"
)

// Memory is an in-memory Backend with the same semantics as DB. It is used by
// tests and for short-lived, single-process deployments.
type Memory struct {
	mu      sync.Mutex
	tokens  map[string]string
	queue   *queue.Queue
	desired map[string]protocol.Work
	reports map[string]protocol.Report
}

// NewMemory builds an in-memory backend. The queue keeps its own lease TTL;
// the ttl argument to Lease is ignored.
func NewMemory(tokens map[string]string, opts queue.Options) *Memory {
	copied := make(map[string]string, len(tokens))
	for id, token := range tokens {
		copied[id] = token
	}
	return &Memory{
		tokens:  copied,
		queue:   queue.New(opts),
		desired: make(map[string]protocol.Work),
		reports: make(map[string]protocol.Report),
	}
}

// Token implements the agent API backend.
func (m *Memory) Token(nodeID string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	token, ok := m.tokens[nodeID]
	return token, ok && token != "", nil
}

// Enqueue implements the agent API backend.
func (m *Memory) Enqueue(work protocol.Work) (queue.Task, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if previous, ok := m.desired[work.NodeID]; ok && work.Revision < previous.Revision {
		return queue.Task{}, false, ErrStaleRevision
	}

	task, merged, err := m.queue.Enqueue(work)
	if err != nil {
		return queue.Task{}, false, err
	}
	m.desired[work.NodeID] = work
	return task, merged, nil
}

// NodeIDs implements the agent API backend.
func (m *Memory) NodeIDs(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ids := make([]string, 0, len(m.tokens))
	for id := range m.tokens {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// Lease implements the agent API backend.
func (m *Memory) Lease(nodeID string, _ time.Duration) (queue.Task, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.queue.Lease(nodeID)
	return task, ok, nil
}

// Complete implements the agent API backend.
func (m *Memory) Complete(_ string, taskID string, ok bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.queue.Complete(taskID, ok), nil
}

// Expire implements the agent API backend.
func (m *Memory) Expire(time.Time) ([]queue.Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.queue.Expire(), nil
}

// Pending implements the agent API backend.
func (m *Memory) Pending(nodeID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.queue.Pending(nodeID), nil
}

// DeadCount implements the agent API backend.
func (m *Memory) DeadCount(nodeID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.queue.Dead(nodeID)), nil
}

// Desired implements the agent API backend.
func (m *Memory) Desired(nodeID string) (protocol.Work, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	work, ok := m.desired[nodeID]
	return work, ok, nil
}

// SaveReport implements the agent API backend.
func (m *Memory) SaveReport(report protocol.Report) (bool, bool, error) {
	if err := report.Validate(); err != nil {
		return false, false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if desired, ok := m.desired[report.NodeID]; ok && report.Revision > desired.Revision {
		return false, true, nil
	}
	if previous, ok := m.reports[report.NodeID]; ok && report.Revision < previous.Revision {
		return false, false, nil
	}
	m.reports[report.NodeID] = report
	return true, false, nil
}

// Report implements the agent API backend.
func (m *Memory) Report(nodeID string) (protocol.Report, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	report, ok := m.reports[nodeID]
	return report, ok, nil
}
