package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/protocol"
)

// Token returns the bearer token for an enabled node.
func (s *DB) Token(nodeID string) (string, bool, error) {
	var token string
	err := s.db.QueryRow(`SELECT token FROM nodes WHERE id = ? AND enabled = 1`, nodeID).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: token for %s: %w", nodeID, err)
	}
	return token, true, nil
}

// Enqueue stores the desired work for a node and queues it, replacing any
// pending job (latest wins) without touching a running one. Older revisions
// than the stored desired state are rejected.
func (s *DB) Enqueue(work protocol.Work) (queue.Task, bool, error) {
	if err := work.Validate(); err != nil {
		return queue.Task{}, false, err
	}
	encoded, err := json.Marshal(work)
	if err != nil {
		return queue.Task{}, false, fmt.Errorf("store: encode work: %w", err)
	}

	task := queue.Task{
		ID:       newID(),
		NodeID:   work.NodeID,
		Key:      "apply",
		Revision: work.Revision,
		Work:     work,
	}
	merged := false

	err = s.withTx(func(tx *sql.Tx) error {
		now := s.nowMS()

		var current uint64
		err := tx.QueryRow(`SELECT revision FROM node_runtime WHERE node_id = ?`, work.NodeID).Scan(&current)
		switch {
		case err == nil:
			if work.Revision < current {
				return fmt.Errorf("%w: got %d, stored %d", ErrStaleRevision, work.Revision, current)
			}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}

		if _, err := tx.Exec(`INSERT INTO node_runtime (node_id, revision, desired_json, updated_at_ms)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(node_id) DO UPDATE SET
				revision = MAX(revision, excluded.revision),
				desired_json = excluded.desired_json,
				updated_at_ms = excluded.updated_at_ms`,
			work.NodeID, work.Revision, string(encoded), now); err != nil {
			return err
		}

		var pendingID string
		err = tx.QueryRow(`SELECT id FROM jobs WHERE node_id = ? AND state = 'pending'`, work.NodeID).Scan(&pendingID)
		switch {
		case err == nil:
			merged = true
			if _, err := tx.Exec(`DELETE FROM jobs WHERE id = ?`, pendingID); err != nil {
				return err
			}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}

		_, err = tx.Exec(`INSERT INTO jobs
			(id, node_id, revision, work_json, state, attempts, not_before_ms, lease_expires_ms, created_at_ms, updated_at_ms)
			VALUES (?, ?, ?, ?, 'pending', 0, 0, 0, ?, ?)`,
			task.ID, work.NodeID, work.Revision, string(encoded), now, now)
		return err
	})
	if err != nil {
		return queue.Task{}, false, err
	}
	return task, merged, nil
}

// Lease claims the pending job for a node, first reclaiming an expired
// running lease. The UPDATE ... WHERE state='pending' inside a write
// transaction is what makes this safe across control replicas.
func (s *DB) Lease(nodeID string, ttl time.Duration) (queue.Task, bool, error) {
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}

	var task queue.Task
	found := false

	err := s.withTx(func(tx *sql.Tx) error {
		now := s.nowMS()

		var (
			runningID       string
			runningRevision uint64
			runningAttempts int
		)
		err := tx.QueryRow(`SELECT id, revision, attempts FROM jobs
			WHERE node_id = ? AND state = 'running' AND lease_expires_ms <= ?`, nodeID, now).
			Scan(&runningID, &runningRevision, &runningAttempts)
		switch {
		case err == nil:
			if err := s.retireLocked(tx, nodeID, runningID, runningRevision, runningAttempts, now); err != nil {
				return err
			}
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}

		var (
			id       string
			revision uint64
			attempts int
			workJSON string
		)
		err = tx.QueryRow(`SELECT id, revision, attempts, work_json FROM jobs
			WHERE node_id = ? AND state = 'pending' AND not_before_ms <= ?
			ORDER BY revision DESC LIMIT 1`, nodeID, now).
			Scan(&id, &revision, &attempts, &workJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		result, err := tx.Exec(`UPDATE jobs SET state = 'running', lease_expires_ms = ?, updated_at_ms = ?
			WHERE id = ? AND state = 'pending'`, now+ttl.Milliseconds(), now, id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return nil
		}

		var work protocol.Work
		if err := json.Unmarshal([]byte(workJSON), &work); err != nil {
			return fmt.Errorf("store: decode job %s: %w", id, err)
		}
		task = queue.Task{
			ID:       id,
			NodeID:   nodeID,
			Key:      "apply",
			Revision: revision,
			Work:     work,
			Attempts: attempts,
		}
		found = true
		return nil
	})
	return task, found, err
}

// Complete finishes a leased job, retrying failures with backoff.
func (s *DB) Complete(nodeID, taskID string, ok bool) (bool, error) {
	retried := false

	err := s.withTx(func(tx *sql.Tx) error {
		var (
			revision uint64
			attempts int
		)
		err := tx.QueryRow(`SELECT revision, attempts FROM jobs
			WHERE id = ? AND node_id = ? AND state = 'running'`, taskID, nodeID).
			Scan(&revision, &attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}

		if ok {
			_, err := tx.Exec(`DELETE FROM jobs WHERE id = ?`, taskID)
			return err
		}

		if err := s.retireLocked(tx, nodeID, taskID, revision, attempts, s.nowMS()); err != nil {
			return err
		}

		var pending int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM jobs WHERE node_id = ? AND state = 'pending'`, nodeID).Scan(&pending); err != nil {
			return err
		}
		retried = pending > 0
		return nil
	})
	return retried, err
}

// Expire reclaims running jobs whose lease elapsed.
func (s *DB) Expire(now time.Time) ([]queue.Task, error) {
	type expiredJob struct {
		id       string
		nodeID   string
		revision uint64
		attempts int
		task     queue.Task
	}

	var expired []expiredJob
	err := s.withTx(func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id, node_id, revision, attempts, work_json FROM jobs
			WHERE state = 'running' AND lease_expires_ms <= ?`, now.UnixMilli())
		if err != nil {
			return err
		}

		for rows.Next() {
			var (
				job      expiredJob
				workJSON string
			)
			if err := rows.Scan(&job.id, &job.nodeID, &job.revision, &job.attempts, &workJSON); err != nil {
				_ = rows.Close()
				return err
			}
			var work protocol.Work
			if err := json.Unmarshal([]byte(workJSON), &work); err != nil {
				_ = rows.Close()
				return fmt.Errorf("store: decode job %s: %w", job.id, err)
			}
			job.task = queue.Task{
				ID:       job.id,
				NodeID:   job.nodeID,
				Key:      "apply",
				Revision: job.revision,
				Work:     work,
				Attempts: job.attempts,
			}
			expired = append(expired, job)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

		for _, job := range expired {
			if err := s.retireLocked(tx, job.nodeID, job.id, job.revision, job.attempts, now.UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	tasks := make([]queue.Task, 0, len(expired))
	for _, job := range expired {
		tasks = append(tasks, job.task)
	}
	return tasks, nil
}

// Pending counts queued plus running jobs for a node.
func (s *DB) Pending(nodeID string) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE node_id = ? AND state IN ('pending', 'running')`, nodeID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("store: pending for %s: %w", nodeID, err)
	}
	return count, nil
}

// Dead returns dead-lettered jobs for a node.
func (s *DB) Dead(nodeID string) ([]queue.Task, error) {
	rows, err := s.db.Query(`SELECT id, node_id, revision, attempts, work_json FROM jobs
		WHERE node_id = ? AND state = 'dead' ORDER BY updated_at_ms DESC LIMIT 10`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: dead jobs for %s: %w", nodeID, err)
	}
	defer func() { _ = rows.Close() }()

	var tasks []queue.Task
	for rows.Next() {
		var (
			task     queue.Task
			workJSON string
		)
		if err := rows.Scan(&task.ID, &task.NodeID, &task.Revision, &task.Attempts, &workJSON); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(workJSON), &task.Work); err != nil {
			return nil, fmt.Errorf("store: decode dead job %s: %w", task.ID, err)
		}
		task.Key = "apply"
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

// DeadCount counts dead-lettered jobs for a node.
func (s *DB) DeadCount(nodeID string) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE node_id = ? AND state = 'dead'`, nodeID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("store: dead count for %s: %w", nodeID, err)
	}
	return count, nil
}

// Desired returns the last desired work for a node.
func (s *DB) Desired(nodeID string) (protocol.Work, bool, error) {
	var encoded string
	err := s.db.QueryRow(`SELECT desired_json FROM node_runtime WHERE node_id = ?`, nodeID).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.Work{}, false, nil
	}
	if err != nil {
		return protocol.Work{}, false, fmt.Errorf("store: desired for %s: %w", nodeID, err)
	}
	if encoded == "" {
		return protocol.Work{}, false, nil
	}

	var work protocol.Work
	if err := json.Unmarshal([]byte(encoded), &work); err != nil {
		return protocol.Work{}, false, fmt.Errorf("store: decode desired for %s: %w", nodeID, err)
	}
	return work, true, nil
}

// SaveReport records a report unless it is ahead of the desired revision
// (stale=true) or older than the last stored report.
func (s *DB) SaveReport(report protocol.Report) (saved bool, stale bool, err error) {
	if err := report.Validate(); err != nil {
		return false, false, err
	}

	err = s.withTx(func(tx *sql.Tx) error {
		var desiredJSON string
		desiredErr := tx.QueryRow(`SELECT desired_json FROM node_runtime WHERE node_id = ?`, report.NodeID).Scan(&desiredJSON)
		if desiredErr != nil && !errors.Is(desiredErr, sql.ErrNoRows) {
			return desiredErr
		}
		if desiredErr == nil && desiredJSON != "" {
			var desired protocol.Work
			if json.Unmarshal([]byte(desiredJSON), &desired) == nil && report.Revision > desired.Revision {
				stale = true
				return nil
			}
		}

		var previousJSON string
		previousErr := tx.QueryRow(`SELECT last_report_json FROM node_runtime WHERE node_id = ?`, report.NodeID).Scan(&previousJSON)
		if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
			return previousErr
		}
		if previousErr == nil && previousJSON != "" {
			var previous protocol.Report
			if json.Unmarshal([]byte(previousJSON), &previous) == nil && report.Revision < previous.Revision {
				return nil
			}
		}

		encoded, err := json.Marshal(report)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO node_runtime (node_id, last_report_json, updated_at_ms)
			VALUES (?, ?, ?)
			ON CONFLICT(node_id) DO UPDATE SET
				last_report_json = excluded.last_report_json,
				updated_at_ms = excluded.updated_at_ms`,
			report.NodeID, string(encoded), s.nowMS())
		if err != nil {
			return err
		}
		saved = true
		return nil
	})
	return saved, stale, err
}

// Report returns the last stored report for a node.
func (s *DB) Report(nodeID string) (protocol.Report, bool, error) {
	var encoded string
	err := s.db.QueryRow(`SELECT last_report_json FROM node_runtime WHERE node_id = ?`, nodeID).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.Report{}, false, nil
	}
	if err != nil {
		return protocol.Report{}, false, fmt.Errorf("store: report for %s: %w", nodeID, err)
	}
	if encoded == "" {
		return protocol.Report{}, false, nil
	}

	var report protocol.Report
	if err := json.Unmarshal([]byte(encoded), &report); err != nil {
		return protocol.Report{}, false, fmt.Errorf("store: decode report for %s: %w", nodeID, err)
	}
	return report, true, nil
}

// retireLocked retries or dead-letters a failed job. When a newer pending job
// already exists, the older one is dropped instead of retried.
func (s *DB) retireLocked(tx *sql.Tx, nodeID, id string, revision uint64, attempts int, nowMS int64) error {
	attempts++

	if attempts >= s.maxAttempts {
		if _, err := tx.Exec(`UPDATE jobs SET state = 'dead', attempts = ?, lease_expires_ms = 0, updated_at_ms = ?
			WHERE id = ?`, attempts, nowMS, id); err != nil {
			return err
		}
		return s.pruneDeadLocked(tx, nodeID)
	}

	var pendingRevision uint64
	err := tx.QueryRow(`SELECT revision FROM jobs WHERE node_id = ? AND state = 'pending'`, nodeID).Scan(&pendingRevision)
	switch {
	case err == nil && pendingRevision >= revision:
		_, err = tx.Exec(`DELETE FROM jobs WHERE id = ?`, id)
		return err
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}

	notBefore := nowMS + s.backoff(attempts).Milliseconds()
	_, err = tx.Exec(`UPDATE jobs SET state = 'pending', attempts = ?, not_before_ms = ?, lease_expires_ms = 0, updated_at_ms = ?
		WHERE id = ?`, attempts, notBefore, nowMS, id)
	return err
}

func (s *DB) pruneDeadLocked(tx *sql.Tx, nodeID string) error {
	_, err := tx.Exec(`DELETE FROM jobs WHERE node_id = ? AND state = 'dead' AND id NOT IN (
		SELECT id FROM jobs WHERE node_id = ? AND state = 'dead' ORDER BY updated_at_ms DESC LIMIT 10)`,
		nodeID, nodeID)
	return err
}
