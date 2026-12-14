package portal_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/mail"
	"dn42-autopeer/internal/protocol"
)

type fakeDispatcher struct {
	works []protocol.Work
}

func (f *fakeDispatcher) Enqueue(work protocol.Work) (string, error) {
	f.works = append(f.works, work)
	return fmt.Sprintf("job-%d", len(f.works)), nil
}

func (f *fakeDispatcher) last() protocol.Work {
	if len(f.works) == 0 {
		return protocol.Work{}
	}
	return f.works[len(f.works)-1]
}

type harness struct {
	dir        string
	db         *store.DB
	dispatcher *fakeDispatcher
	service    *portal.Service
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithMailer(t, mail.LogSender{Logf: func(string, ...any) {}})
}

// newHarnessWithMailer builds a harness whose service uses sender for mail.
func newHarnessWithMailer(t *testing.T, sender mail.Sender) *harness {
	t.Helper()

	dir := t.TempDir()
	db, err := store.Open(store.Options{Path: filepath.Join(dir, "control.db")})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dispatcher := &fakeDispatcher{}
	service, err := portal.New(portal.Options{
		Store:      db,
		Dispatcher: dispatcher,
		Meta:       desired.Meta{ROAID: "roa-1", PolicyVersion: "2026.01"},
		Now:        func() time.Time { return time.Date(2026, 8, 9, 10, 11, 12, 0, time.UTC) },
		Mailer:     sender,
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}
	return &harness{dir: dir, db: db, dispatcher: dispatcher, service: service}
}

func (h *harness) node() store.Node {
	return store.Node{
		ID:                 "node-1",
		Name:               "sin1",
		ASN:                4242420000,
		RouterID:           netip.MustParseAddr("172.20.0.1"),
		WireGuardPublicKey: "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUT=",
		EndpointHost:       "sin1.example.net",
		LocalAddress:       netip.MustParseAddr("fe80::1"),
		WireGuardDir:       filepath.Join(h.dir, "wireguard"),
		BirdConfigDir:      filepath.Join(h.dir, "bird"),
		BirdPeersDir:       filepath.Join(h.dir, "bird", "peers"),
		OwnPrefixes4:       []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6:       []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
		Token:              "agent-token",
		Enabled:            true,
	}
}

func (h *harness) peer() store.Peer {
	return store.Peer{
		NodeID:          "node-1",
		ASN:             4242420090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		MTU:             1420,
	}
}

func TestCreatePeerDispatchesDesiredState(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.service.CreateNode(ctx, h.node()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	peer, result, err := h.service.CreatePeer(ctx, h.peer())
	if err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}
	if peer.ID == "" || result.Revision != 1 || result.WorkID == "" {
		t.Fatalf("peer = %+v, result = %+v", peer, result)
	}
	if result.Files != 4 || len(result.Problems) != 0 {
		t.Fatalf("result = %+v", result)
	}

	work := h.dispatcher.last()
	if work.Revision != 1 || work.NodeID != "node-1" || len(work.Files) != 4 {
		t.Fatalf("work = %+v", work)
	}

	listed, err := h.service.Peers(ctx, "node-1")
	if err != nil || len(listed) != 1 {
		t.Fatalf("Peers = %+v, %v", listed, err)
	}
}

func TestDuplicatePeerRejected(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.service.CreateNode(ctx, h.node()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := h.service.CreatePeer(ctx, h.peer()); err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}

	duplicate := h.peer()
	duplicate.PublicKey = "1123456789abcdefghijklmnopqrstuvwxyzABCDEFG="
	if _, _, err := h.service.CreatePeer(ctx, duplicate); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate err = %v", err)
	}
}

func TestDeletePeerDispatchesEmptyNode(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.service.CreateNode(ctx, h.node()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	peer, _, err := h.service.CreatePeer(ctx, h.peer())
	if err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}

	result, err := h.service.DeletePeer(ctx, peer.ID)
	if err != nil {
		t.Fatalf("DeletePeer: %v", err)
	}
	if result.Revision != 2 || result.Files != 2 {
		t.Fatalf("result = %+v", result)
	}
	if peers, _ := h.service.Peers(ctx, "node-1"); len(peers) != 0 {
		t.Fatalf("peers remain: %+v", peers)
	}
}

func TestCreatePeerValidation(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.service.CreateNode(ctx, h.node()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	cases := map[string]func(*store.Peer){
		"no ipv4 next hop": func(p *store.Peer) { p.ExtendedNextHop = false },
		"no family":        func(p *store.Peer) { p.EnableIPv4, p.EnableIPv6 = false, false },
		"bad address":      func(p *store.Peer) { p.PeerAddress = netip.MustParseAddr("2001:db8::1") },
		"bad mtu":          func(p *store.Peer) { p.MTU = 100 },
		"bad key":          func(p *store.Peer) { p.PublicKey = "short" },
		"as-set no facts":  func(p *store.Peer) { p.ASSet = "AS-EXAMPLE" },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			peer := h.peer()
			peer.ASN++
			mutate(&peer)
			if _, _, err := h.service.CreatePeer(ctx, peer); !errors.Is(err, portal.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestCreatePeerOnDisabledNode(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	node := h.node()
	node.Enabled = false
	if _, err := h.service.CreateNode(ctx, node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := h.service.CreatePeer(ctx, h.peer()); !errors.Is(err, portal.ErrNodeDisabled) {
		t.Fatalf("err = %v", err)
	}
}

func BenchmarkCreatePeerDispatch(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(store.Options{Path: filepath.Join(dir, "bench.db")})
	if err != nil {
		b.Fatalf("store.Open: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	dispatcher := &fakeDispatcher{}
	service, err := portal.New(portal.Options{
		Store:      db,
		Dispatcher: dispatcher,
		Meta:       desired.Meta{PolicyVersion: "bench"},
		Now:        time.Now,
	})
	if err != nil {
		b.Fatalf("portal.New: %v", err)
	}

	node := store.Node{
		ID:            "node-1",
		Name:          "sin1",
		ASN:           4242420000,
		RouterID:      netip.MustParseAddr("172.20.0.1"),
		LocalAddress:  netip.MustParseAddr("fe80::1"),
		WireGuardDir:  filepath.Join(dir, "wg"),
		BirdConfigDir: filepath.Join(dir, "bird"),
		BirdPeersDir:  filepath.Join(dir, "bird", "peers"),
		Token:         "token",
		Enabled:       true,
	}
	if _, err := service.CreateNode(ctx, node); err != nil {
		b.Fatalf("CreateNode: %v", err)
	}

	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		peer := store.Peer{
			NodeID:          "node-1",
			ASN:             uint32(4242421000 + index),
			PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
			PeerAddress:     netip.MustParseAddr(fmt.Sprintf("fe80::%x", index+1)),
			EnableIPv4:      true,
			EnableIPv6:      true,
			ExtendedNextHop: true,
			MTU:             1420,
		}
		created, _, err := service.CreatePeer(ctx, peer)
		if err != nil {
			b.Fatalf("CreatePeer: %v", err)
		}
		// Remove the peer again so the work payload stays within the protocol
		// file cap for the whole benchmark.
		if _, err := service.DeletePeer(ctx, created.ID); err != nil {
			b.Fatalf("DeletePeer: %v", err)
		}
	}
}

func TestDispatchedWorkParsesWithBird(t *testing.T) {
	binary := os.Getenv("BIRD")
	if binary == "" {
		found, err := exec.LookPath("bird")
		if err != nil {
			t.Skip("bird binary is not available")
		}
		binary = found
	}

	ctx := context.Background()
	h := newHarness(t)
	if _, err := h.service.CreateNode(ctx, h.node()); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if _, _, err := h.service.CreatePeer(ctx, h.peer()); err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}

	work := h.dispatcher.last()
	for _, file := range work.Files {
		if err := os.MkdirAll(filepath.Dir(file.Path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(file.Path, file.Content, 0o640); err != nil {
			t.Fatalf("write %s: %v", file.Path, err)
		}
	}

	nodeConfig := filepath.Join(h.node().BirdConfigDir, "node.conf")
	output, err := exec.Command(binary, "-p", "-c", nodeConfig).CombinedOutput()
	if err != nil {
		t.Fatalf("bird -p failed: %v\n%s", err, output)
	}
}
