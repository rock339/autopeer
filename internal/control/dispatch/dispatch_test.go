package dispatch_test

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/dispatch"
	"dn42-autopeer/internal/control/pipeline"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/protocol"
)

func TestBuildWork(t *testing.T) {
	deadline := time.Date(2026, 7, 8, 9, 10, 11, 0, time.UTC)
	work, err := dispatch.BuildWork(fixtureState(), pipeline.Options{
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		WireGuardDir:  "/etc/wireguard",
	}, deadline)
	if err != nil {
		t.Fatalf("BuildWork: %v", err)
	}

	if work.NodeID != "sin1" || work.Revision != 4 || work.Version != protocol.Version {
		t.Fatalf("unexpected work: %+v", work)
	}
	if !work.Deadline().Equal(deadline) {
		t.Fatalf("deadline = %s", work.Deadline())
	}
	if len(work.Files) != 4 {
		t.Fatalf("files = %d, want 4 (node, policy, wg, bird peer)", len(work.Files))
	}
	want := []string{
		filepath.Join("/etc/bird/dn42", "node.conf"),
		filepath.Join("/etc/bird/dn42", "peers", "dn42a1b2c3d4e5.conf"),
		filepath.Join("/etc/bird/dn42", "policy.conf"),
		filepath.Join("/etc/wireguard", "dn42a1b2c3d4e5.conf"),
	}
	for index, path := range want {
		if work.Files[index].Path != path {
			t.Fatalf("file[%d] = %q, want %q", index, work.Files[index].Path, path)
		}
	}
}

func TestBuildWorkRejectsMissingNode(t *testing.T) {
	if _, err := dispatch.BuildWork(desired.State{Meta: desired.Meta{Revision: 1}}, pipeline.Options{}, time.Now()); err == nil {
		t.Fatal("expected error for missing node id")
	}
}

func fixtureState() desired.State {
	return desired.State{
		NodeID: "sin1",
		Meta:   desired.Meta{Revision: 4, ROAID: "roa-1"},
		Node: desired.NodeParams{
			NodeID:       "node-1",
			Name:         "sin1",
			ASN:          4242420000,
			RouterID:     netip.MustParseAddr("172.20.0.1"),
			OwnPrefixes4: []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		},
		Peers: []desired.PeerState{{
			ID:              "11111111-2222-3333-4444-555555555555",
			ASN:             4242420090,
			Iface:           "dn42a1b2c3d4e5",
			ListenPort:      20090,
			PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
			LocalAddress:    netip.MustParseAddr("fe80::1"),
			PeerAddress:     netip.MustParseAddr("fe80::90"),
			EnableIPv4:      true,
			EnableIPv6:      true,
			ExtendedNextHop: true,
		}},
	}
}

func BenchmarkBuildWork(b *testing.B) {
	state := fixtureState()
	options := pipeline.Options{
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		WireGuardDir:  "/etc/wireguard",
	}
	deadline := time.Now().Add(time.Minute)

	b.ResetTimer()
	for range b.N {
		if _, err := dispatch.BuildWork(state, options, deadline); err != nil {
			b.Fatal(err)
		}
	}
}
