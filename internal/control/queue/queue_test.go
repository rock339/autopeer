package queue_test

import (
	"testing"
	"time"

	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/protocol"
)

type clock struct {
	moment time.Time
}

func (c *clock) now() time.Time          { return c.moment }
func (c *clock) advance(d time.Duration) { c.moment = c.moment.Add(d) }

func newClock() *clock {
	return &clock{moment: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func mustEnqueue(t *testing.T, q *queue.Queue, item protocol.Work) queue.Task {
	t.Helper()

	task, _, err := q.Enqueue(item)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	return task
}

func work(revision uint64) protocol.Work {
	return protocol.Work{
		Version:           protocol.Version,
		NodeID:            "sin1",
		Revision:          revision,
		DeadlineUnixMilli: time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}
}

func newQueue(c *clock) *queue.Queue {
	return queue.New(queue.Options{
		Now:     c.now,
		Backoff: func(attempt int) time.Duration { return time.Duration(attempt) * time.Second },
	})
}

func TestEnqueueLeaseComplete(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	task, merged, err := q.Enqueue(work(1))
	if err != nil || merged {
		t.Fatalf("Enqueue: %v merged=%v", err, merged)
	}
	if q.Pending("sin1") != 1 {
		t.Fatalf("pending = %d", q.Pending("sin1"))
	}

	leased, ok := q.Lease("sin1")
	if !ok || leased.ID != task.ID {
		t.Fatalf("Lease = %+v, %v", leased, ok)
	}
	if _, second := q.Lease("sin1"); second {
		t.Fatal("serial lease allowed two concurrent tasks")
	}

	if retried := q.Complete(leased.ID, true); retried {
		t.Fatal("successful task was retried")
	}
	if q.Pending("sin1") != 0 {
		t.Fatalf("pending after success = %d", q.Pending("sin1"))
	}
}

func TestLatestWinsWhileRunning(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	first, _, _ := q.Enqueue(work(1))
	leased, _ := q.Lease("sin1")

	newer, merged, err := q.Enqueue(work(2))
	if err != nil || !merged {
		t.Fatalf("Enqueue newer: %v merged=%v", err, merged)
	}
	if newer.Revision != 2 {
		t.Fatalf("newer revision = %d", newer.Revision)
	}

	q.Complete(leased.ID, true)
	next, ok := q.Lease("sin1")
	if !ok || next.Revision != 2 {
		t.Fatalf("next = %+v, %v (first was %s)", next, ok, first.ID)
	}
}

func TestFailureRetriesWithBackoff(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	task, _, _ := q.Enqueue(work(1))
	leased, _ := q.Lease("sin1")
	if retried := q.Complete(leased.ID, false); !retried {
		t.Fatal("failed task was not queued for retry")
	}
	if _, ok := q.Lease("sin1"); ok {
		t.Fatal("retry ignored the backoff window")
	}

	c.advance(time.Second)
	retry, ok := q.Lease("sin1")
	if !ok || retry.ID != task.ID || retry.Attempts != 1 {
		t.Fatalf("retry = %+v, %v", retry, ok)
	}
}

func TestDeadLetterAfterMaxAttempts(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	mustEnqueue(t, q, work(1))

	for attempt := 0; attempt < queue.DefaultMaxAttempts; attempt++ {
		leased, ok := q.Lease("sin1")
		if !ok {
			t.Fatalf("attempt %d: nothing to lease", attempt)
		}
		q.Complete(leased.ID, false)
		c.advance(30 * time.Second)
	}

	if _, ok := q.Lease("sin1"); ok {
		t.Fatal("task outlived the retry budget")
	}
	if len(q.Dead("sin1")) != 1 {
		t.Fatalf("dead = %+v", q.Dead("sin1"))
	}
}

func TestExpireReclaimsLease(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	mustEnqueue(t, q, work(1))
	leased, _ := q.Lease("sin1")

	c.advance(queue.DefaultLeaseTTL + time.Second)
	expired := q.Expire()
	if len(expired) != 1 || expired[0].ID != leased.ID {
		t.Fatalf("expired = %+v", expired)
	}
	if q.Pending("sin1") != 1 {
		t.Fatalf("pending after expiry = %d", q.Pending("sin1"))
	}
}

func TestEnqueueRejectsInvalidWork(t *testing.T) {
	q := newQueue(newClock())
	invalid := work(1)
	invalid.Files = nil
	if _, _, err := q.Enqueue(invalid); err == nil {
		t.Fatal("expected validation error")
	}
}

func TestExpiredLeaseDoesNotBlockNewerRevision(t *testing.T) {
	c := newClock()
	q := newQueue(c)

	mustEnqueue(t, q, work(1))
	q.Lease("sin1")
	mustEnqueue(t, q, work(2))

	c.advance(queue.DefaultLeaseTTL + time.Second)
	if leased, ok := q.Lease("sin1"); !ok || leased.Revision != 2 {
		t.Fatalf("lease = %+v, %v; want revision 2", leased, ok)
	}
}

func BenchmarkEnqueueLeaseComplete(b *testing.B) {
	q := queue.New(queue.Options{})
	for index := 0; index < b.N; index++ {
		task, _, err := q.Enqueue(protocol.Work{
			Version:           protocol.Version,
			NodeID:            "sin1",
			Revision:          uint64(index + 1),
			DeadlineUnixMilli: time.Now().Add(time.Minute).UnixMilli(),
			Files: []protocol.File{
				{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
			},
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, ok := q.Lease("sin1"); !ok {
			b.Fatalf("iteration %d: lease failed", index)
		}
		q.Complete(task.ID, true)
	}
}
