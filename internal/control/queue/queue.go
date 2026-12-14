// Package queue serialises apply work per node with leases, retries and a
// bounded dead-letter list.
//
// One node has at most one running task; a newer desired state replaces the
// pending one (latest wins) while the running task keeps executing.
package queue

import (
	"fmt"
	"sync"
	"time"

	"dn42-autopeer/internal/protocol"
)

// Defaults for retry and lease handling.
const (
	DefaultMaxAttempts = 5
	DefaultLeaseTTL    = 75 * time.Second
	maxDeadPerNode     = 10
)

// Options configures a queue.
type Options struct {
	Now         func() time.Time
	MaxAttempts int
	LeaseTTL    time.Duration
	Backoff     func(attempt int) time.Duration
}

// Task is one queued apply.
type Task struct {
	ID        string        `json:"id"`
	NodeID    string        `json:"node_id"`
	Key       string        `json:"key"`
	Revision  uint64        `json:"revision"`
	Work      protocol.Work `json:"work"`
	Attempts  int           `json:"attempts"`
	NotBefore time.Time     `json:"not_before"`
}

type runningTask struct {
	task    *Task
	expires time.Time
}

// Queue is an in-memory per-node serial work queue.
type Queue struct {
	mu          sync.Mutex
	now         func() time.Time
	maxAttempts int
	leaseTTL    time.Duration
	backoff     func(int) time.Duration
	seq         uint64

	pending map[string]*Task
	running map[string]*runningTask
	owner   map[string]string
	dead    map[string][]Task
}

// New returns a queue with defaults applied.
func New(opts Options) *Queue {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = DefaultMaxAttempts
	}
	if opts.LeaseTTL <= 0 {
		opts.LeaseTTL = DefaultLeaseTTL
	}
	if opts.Backoff == nil {
		opts.Backoff = defaultBackoff
	}
	return &Queue{
		now:         opts.Now,
		maxAttempts: opts.MaxAttempts,
		leaseTTL:    opts.LeaseTTL,
		backoff:     opts.Backoff,
		pending:     make(map[string]*Task),
		running:     make(map[string]*runningTask),
		owner:       make(map[string]string),
		dead:        make(map[string][]Task),
	}
}

func defaultBackoff(attempt int) time.Duration {
	delay := time.Second << (attempt - 1)
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay
}

// Enqueue adds work for a node. When a pending task already exists it is
// replaced (latest wins) and merged is true; a running task is never
// interrupted.
func (q *Queue) Enqueue(work protocol.Work) (Task, bool, error) {
	if err := work.Validate(); err != nil {
		return Task{}, false, fmt.Errorf("queue: %w", err)
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	node := work.NodeID
	q.seq++
	task := &Task{
		ID:       fmt.Sprintf("%s-%d", node, q.seq),
		NodeID:   node,
		Key:      "apply",
		Revision: work.Revision,
		Work:     work,
	}

	merged := false
	if pending, ok := q.pending[node]; ok {
		merged = true
		if pending.Revision == task.Revision {
			task.Attempts = pending.Attempts
		}
	}
	if _, busy := q.running[node]; busy {
		q.pending[node] = task
		return *task, true, nil
	}

	q.pending[node] = task
	return *task, merged, nil
}

// Lease hands the pending task to a worker, unless the node still has a live
// lease or the task's backoff has not elapsed.
func (q *Queue) Lease(nodeID string) (Task, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.now()
	if current, ok := q.running[nodeID]; ok {
		if now.Before(current.expires) {
			return Task{}, false
		}
		q.retireLocked(nodeID, current.task)
		q.dropRunningLocked(nodeID)
	}

	task, ok := q.pending[nodeID]
	if !ok || task.NotBefore.After(now) {
		return Task{}, false
	}

	delete(q.pending, nodeID)
	q.running[nodeID] = &runningTask{task: task, expires: now.Add(q.leaseTTL)}
	q.owner[task.ID] = nodeID
	return *task, true
}

// Complete finishes a leased task. A failed task is retried with backoff until
// MaxAttempts, then moved to the dead-letter list.
func (q *Queue) Complete(taskID string, ok bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	nodeID, exists := q.owner[taskID]
	if !exists {
		return false
	}
	current, exists := q.running[nodeID]
	if !exists || current.task.ID != taskID {
		delete(q.owner, taskID)
		return false
	}

	delete(q.owner, taskID)
	q.dropRunningLocked(nodeID)
	if ok {
		return false
	}

	q.retireLocked(nodeID, current.task)
	return q.pending[nodeID] != nil
}

// Expire reclaims tasks whose lease elapsed, treating the agent as failed.
// The returned tasks are the ones that were reclaimed.
func (q *Queue) Expire() []Task {
	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.now()
	var expired []Task
	for nodeID, current := range q.running {
		if now.Before(current.expires) {
			continue
		}
		expired = append(expired, *current.task)
		delete(q.owner, current.task.ID)
		q.dropRunningLocked(nodeID)
		q.retireLocked(nodeID, current.task)
	}
	return expired
}

// Pending reports how many tasks a node has (running plus queued).
func (q *Queue) Pending(nodeID string) int {
	q.mu.Lock()
	defer q.mu.Unlock()

	count := 0
	if _, ok := q.pending[nodeID]; ok {
		count++
	}
	if _, ok := q.running[nodeID]; ok {
		count++
	}
	return count
}

// Running returns the leased task for a node.
func (q *Queue) Running(nodeID string) (Task, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	current, ok := q.running[nodeID]
	if !ok {
		return Task{}, false
	}
	return *current.task, true
}

// Dead returns a copy of the dead-letter list for a node.
func (q *Queue) Dead(nodeID string) []Task {
	q.mu.Lock()
	defer q.mu.Unlock()

	tasks := q.dead[nodeID]
	out := make([]Task, len(tasks))
	copy(out, tasks)
	return out
}

func (q *Queue) retireLocked(nodeID string, task *Task) {
	task.Attempts++
	if task.Attempts >= q.maxAttempts {
		q.dead[nodeID] = append(q.dead[nodeID], *task)
		if len(q.dead[nodeID]) > maxDeadPerNode {
			q.dead[nodeID] = q.dead[nodeID][len(q.dead[nodeID])-maxDeadPerNode:]
		}
		return
	}

	task.NotBefore = q.now().Add(q.backoff(task.Attempts))
	if pending, ok := q.pending[nodeID]; ok && pending.Revision > task.Revision {
		return
	}
	q.pending[nodeID] = task
}

func (q *Queue) dropRunningLocked(nodeID string) {
	delete(q.running, nodeID)
}
