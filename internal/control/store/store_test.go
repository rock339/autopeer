package store_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"dn42-autopeer/internal/control/store"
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

func openDB(t *testing.T, path string, c *clock) *store.DB {
	t.Helper()

	db, err := store.Open(store.Options{
		Path:        path,
		Now:         c.now,
		MaxAttempts: 3,
		Backoff:     func(attempt int) time.Duration { return time.Duration(attempt) * time.Second },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func nodeFixture() store.Node {
	return store.Node{
		ID:                 "node-1",
		Name:               "sin1",
		ASN:                4242420000,
		RouterID:           netip.MustParseAddr("172.20.0.1"),
		WireGuardPublicKey: "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUT=",
		EndpointHost:       "sin1.example.net",
		LocalAddress:       netip.MustParseAddr("fe80::1"),
		WireGuardDir:       "/etc/wireguard",
		BirdConfigDir:      "/etc/bird/dn42",
		BirdPeersDir:       "/etc/bird/dn42/peers",
		OwnPrefixes4:       []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6:       []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
		Token:              "secret",
		Enabled:            true,
	}
}

func peerFixture() store.Peer {
	return store.Peer{
		ID:              "peer-1",
		NodeID:          "node-1",
		ASN:             4242420090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		MTU:             1420,
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
	}
}

func workFixture(revision uint64) protocol.Work {
	return protocol.Work{
		Version:           protocol.Version,
		NodeID:            "node-1",
		Revision:          revision,
		DeadlineUnixMilli: time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}
}

func TestNodeAndPeerCRUD(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())

	created, err := db.CreateNode(ctx, nodeFixture())
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if created.ID != "node-1" {
		t.Fatalf("node id = %q", created.ID)
	}
	if _, err := db.CreateNode(ctx, nodeFixture()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate node err = %v", err)
	}

	node, ok, err := db.Node(ctx, "node-1")
	if err != nil || !ok || node.ASN != 4242420000 || len(node.OwnPrefixes4) != 1 {
		t.Fatalf("Node = %+v, %v, %v", node, ok, err)
	}
	if token, ok, err := db.Token("node-1"); err != nil || !ok || token != "secret" {
		t.Fatalf("Token = %q, %v, %v", token, ok, err)
	}
	if _, ok, _ := db.Token("missing"); ok {
		t.Fatal("unknown node has a token")
	}

	if _, err := db.CreatePeer(ctx, peerFixture()); err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}
	duplicate := peerFixture()
	duplicate.ID = "peer-2"
	if _, err := db.CreatePeer(ctx, duplicate); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate peer err = %v", err)
	}

	peers, err := db.Peers(ctx, "node-1")
	if err != nil || len(peers) != 1 || peers[0].PeerAddress.String() != "fe80::90" {
		t.Fatalf("Peers = %+v, %v", peers, err)
	}
	if deleted, err := db.DeletePeer(ctx, "peer-1"); err != nil || !deleted {
		t.Fatalf("DeletePeer = %v, %v", deleted, err)
	}
	if deleted, _ := db.DeletePeer(ctx, "peer-1"); deleted {
		t.Fatal("peer deleted twice")
	}
}

func TestNextRevision(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	for want := uint64(1); want <= 3; want++ {
		got, err := db.NextRevision(ctx, "node-1")
		if err != nil || got != want {
			t.Fatalf("NextRevision = %d, %v; want %d", got, err, want)
		}
	}
}

func TestQueueSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	c := newClock()

	first := openDB(t, path, c)
	if _, err := first.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := first.Enqueue(workFixture(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second := openDB(t, path, c)
	task, ok, err := second.Lease("node-1", 75*time.Second)
	if err != nil || !ok {
		t.Fatalf("Lease after reopen = %+v, %v, %v", task, ok, err)
	}
	if task.Revision != 1 {
		t.Fatalf("leased revision = %d", task.Revision)
	}
	if desired, ok, err := second.Desired("node-1"); err != nil || !ok || desired.Revision != 1 {
		t.Fatalf("Desired = %+v, %v, %v", desired, ok, err)
	}
	if retried, err := second.Complete("node-1", task.ID, true); err != nil || retried {
		t.Fatalf("Complete = %v, %v", retried, err)
	}
	if pending, err := second.Pending("node-1"); err != nil || pending != 0 {
		t.Fatalf("Pending = %d, %v", pending, err)
	}
}

func TestRunningLeaseSurvivesReopenAndExpires(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	c := newClock()

	first := openDB(t, path, c)
	if _, err := first.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := first.Enqueue(workFixture(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, ok, err := first.Lease("node-1", 75*time.Second); err != nil || !ok {
		t.Fatalf("Lease = %v, %v", ok, err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second := openDB(t, path, c)
	if _, ok, err := second.Lease("node-1", 75*time.Second); err != nil || ok {
		t.Fatalf("live lease was stolen: %v, %v", ok, err)
	}

	c.advance(2 * time.Minute)
	expired, err := second.Expire(c.now())
	if err != nil || len(expired) != 1 {
		t.Fatalf("Expire = %d, %v", len(expired), err)
	}
	if pending, err := second.Pending("node-1"); err != nil || pending != 1 {
		t.Fatalf("Pending after expiry = %d, %v", pending, err)
	}
}

func TestLatestWins(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	if _, _, err := db.Enqueue(workFixture(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, merged, err := db.Enqueue(workFixture(2)); err != nil || !merged {
		t.Fatalf("Enqueue newer = merged %v, %v", merged, err)
	}
	task, ok, err := db.Lease("node-1", time.Minute)
	if err != nil || !ok || task.Revision != 2 {
		t.Fatalf("Lease = %+v, %v, %v", task, ok, err)
	}
}

func TestStaleRevisionRejected(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	if _, _, err := db.Enqueue(workFixture(2)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, _, err := db.Enqueue(workFixture(1)); err == nil {
		t.Fatal("older revision was accepted")
	}
}

func TestRetryThenDeadLetter(t *testing.T) {
	ctx := context.Background()
	c := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), c)
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := db.Enqueue(workFixture(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	for attempt := 0; attempt < 3; attempt++ {
		task, ok, err := db.Lease("node-1", time.Minute)
		if err != nil || !ok {
			t.Fatalf("attempt %d: Lease = %v, %v", attempt, ok, err)
		}
		if _, err := db.Complete("node-1", task.ID, false); err != nil {
			t.Fatalf("Complete: %v", err)
		}
		c.advance(10 * time.Second)
	}

	if _, ok, _ := db.Lease("node-1", time.Minute); ok {
		t.Fatal("job outlived the retry budget")
	}
	dead, err := db.Dead("node-1")
	if err != nil || len(dead) != 1 {
		t.Fatalf("Dead = %+v, %v", dead, err)
	}
}

func TestReportSaveAndStale(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := db.Enqueue(workFixture(2)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	report := protocol.Report{
		Version:  protocol.Version,
		NodeID:   "node-1",
		WorkID:   "job-1",
		Revision: 3,
		Phase:    "done",
		OK:       true,
	}
	if saved, stale, err := db.SaveReport(report); err != nil || saved || !stale {
		t.Fatalf("stale report = saved %v, stale %v, %v", saved, stale, err)
	}

	report.Revision = 2
	if saved, stale, err := db.SaveReport(report); err != nil || !saved || stale {
		t.Fatalf("valid report = saved %v, stale %v, %v", saved, stale, err)
	}
	stored, ok, err := db.Report("node-1")
	if err != nil || !ok || stored.Revision != 2 {
		t.Fatalf("Report = %+v, %v, %v", stored, ok, err)
	}
}

func TestSessionsAndChallenges(t *testing.T) {
	c := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), c)

	token, err := db.CreateSession(4242420090, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if asn, ok, err := db.Session(token); err != nil || !ok || asn != 4242420090 {
		t.Fatalf("Session = %d, %v, %v", asn, ok, err)
	}

	c.advance(2 * time.Hour)
	if _, ok, _ := db.Session(token); ok {
		t.Fatal("expired session still valid")
	}

	challenge, err := db.CreateChallenge("login", time.Minute)
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}
	if ok, err := db.ConsumeChallenge(challenge, "login"); err != nil || !ok {
		t.Fatalf("ConsumeChallenge = %v, %v", ok, err)
	}
	if ok, _ := db.ConsumeChallenge(challenge, "login"); ok {
		t.Fatal("challenge consumed twice")
	}
	other, _ := db.CreateChallenge("login", time.Minute)
	if ok, _ := db.ConsumeChallenge(other, "other"); ok {
		t.Fatal("challenge purpose ignored")
	}
	expired, _ := db.CreateChallenge("login", time.Minute)
	c.advance(2 * time.Minute)
	if ok, _ := db.ConsumeChallenge(expired, "login"); ok {
		t.Fatal("expired challenge accepted")
	}

	if err := db.DeleteSession(token); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
}

func TestNodeRequestsApproval(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())

	request := store.NodeRequest{
		Name:          "fra1",
		ASN:           4242420090,
		OwnerASN:      4242420090,
		RouterID:      "172.20.1.1",
		EndpointHost:  "fra1.example.net",
		LocalAddress:  "fe80::1",
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		OwnPrefixes4:  []string{"172.20.91.0/24"},
	}
	created, err := db.CreateNodeRequest(ctx, request)
	if err != nil || created.ID == "" {
		t.Fatalf("CreateNodeRequest = %+v, %v", created, err)
	}

	pending, err := db.NodeRequests(ctx, "pending")
	if err != nil || len(pending) != 1 || pending[0].OwnerASN != 4242420090 {
		t.Fatalf("pending = %+v, %v", pending, err)
	}

	node, token, err := db.DecideNodeRequest(ctx, created.ID, true)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if token == "" || node.ID == "" || node.Name != "fra1" || len(node.OwnPrefixes4) != 1 {
		t.Fatalf("node = %+v token = %q", node, token)
	}
	if storedToken, ok, err := db.Token(node.ID); err != nil || !ok || storedToken != token {
		t.Fatalf("Token = %q, %v, %v", storedToken, ok, err)
	}
	if _, _, err := db.DecideNodeRequest(ctx, created.ID, true); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second approve err = %v", err)
	}

	second, _ := db.CreateNodeRequest(ctx, store.NodeRequest{Name: "ams1", ASN: 4242420090, OwnerASN: 4242420090})
	if _, _, err := db.DecideNodeRequest(ctx, second.ID, false); err != nil {
		t.Fatalf("reject: %v", err)
	}
	rejected, _ := db.NodeRequests(ctx, "rejected")
	if len(rejected) != 1 || rejected[0].ID != second.ID {
		t.Fatalf("rejected = %+v", rejected)
	}
}

func TestPeersByASN(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), newClock())
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, err := db.CreatePeer(ctx, peerFixture()); err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}
	peers, err := db.PeersByASN(ctx, 4242420090)
	if err != nil || len(peers) != 1 {
		t.Fatalf("PeersByASN = %+v, %v", peers, err)
	}
}

func BenchmarkSessionLookup(b *testing.B) {
	db, err := store.Open(store.Options{Path: filepath.Join(b.TempDir(), "bench.db")})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	token, err := db.CreateSession(4242420090, time.Hour)
	if err != nil {
		b.Fatalf("CreateSession: %v", err)
	}

	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		if _, ok, err := db.Session(token); err != nil || !ok {
			b.Fatalf("Session: %v, %v", ok, err)
		}
	}
}

func TestPurgeExpiredAndRotateToken(t *testing.T) {
	ctx := context.Background()
	c := newClock()
	db := openDB(t, filepath.Join(t.TempDir(), "control.db"), c)

	if _, err := db.CreateSession(4242420090, time.Minute); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if _, err := db.CreateChallenge("login", time.Minute); err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	if sessions, challenges, err := db.PurgeExpired(ctx); err != nil || sessions != 0 || challenges != 0 {
		t.Fatalf("early purge = %d, %d, %v", sessions, challenges, err)
	}
	c.advance(2 * time.Minute)
	sessions, challenges, err := db.PurgeExpired(ctx)
	if err != nil || sessions != 1 || challenges != 1 {
		t.Fatalf("purge = %d, %d, %v", sessions, challenges, err)
	}

	oldToken := nodeFixture().Token
	newToken, err := db.RotateNodeToken(ctx, "node-1")
	if err != nil || newToken == "" || newToken == oldToken {
		t.Fatalf("RotateNodeToken = %q, %v", newToken, err)
	}
	if token, ok, err := db.Token("node-1"); err != nil || !ok || token != newToken {
		t.Fatalf("Token = %q, %v, %v", token, ok, err)
	}
	if _, err := db.RotateNodeToken(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing rotate err = %v", err)
	}
}

func TestMultiReplicaLease(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	c := newClock()

	first := openDB(t, path, c)
	if _, err := first.CreateNode(ctx, nodeFixture()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := first.Enqueue(workFixture(1)); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	second := openDB(t, path, c)

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		leases int
	)
	for _, db := range []*store.DB{first, second} {
		for index := 0; index < 5; index++ {
			wg.Add(1)
			go func(db *store.DB) {
				defer wg.Done()
				if _, ok, err := db.Lease("node-1", time.Minute); err == nil && ok {
					mu.Lock()
					leases++
					mu.Unlock()
				}
			}(db)
		}
	}
	wg.Wait()

	if leases != 1 {
		t.Fatalf("leases = %d, want exactly 1 (one replica wins)", leases)
	}
}

func BenchmarkSQLiteEnqueueLeaseComplete(b *testing.B) {
	ctx := context.Background()
	db, err := store.Open(store.Options{Path: filepath.Join(b.TempDir(), "bench.db")})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })
	if _, err := db.CreateNode(ctx, nodeFixture()); err != nil {
		b.Fatalf("CreateNode: %v", err)
	}

	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		task, _, err := db.Enqueue(workFixture(uint64(index + 1)))
		if err != nil {
			b.Fatal(err)
		}
		if _, ok, err := db.Lease("node-1", time.Minute); err != nil || !ok {
			b.Fatalf("Lease: %v, %v", ok, err)
		}
		if _, err := db.Complete("node-1", task.ID, true); err != nil {
			b.Fatal(err)
		}
	}
}
