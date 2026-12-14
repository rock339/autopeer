package wireguard_test

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/render/wireguard"
)

var update = flag.Bool("update", false, "rewrite golden files")

func nodeFixture() desired.NodeParams {
	return desired.NodeParams{
		NodeID:             "node-1",
		Name:               "sin1",
		ASN:                4242420000,
		RouterID:           netip.MustParseAddr("172.20.0.1"),
		WireGuardPublicKey: "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUT=",
		EndpointHost:       "sin1.dn42.example.net",
		OwnPrefixes4:       []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6:       []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
}

func peerFixture() desired.PeerState {
	return desired.PeerState{
		ID:              "11111111-2222-3333-4444-555555555555",
		ASN:             4242420090,
		Iface:           "dn42a1b2c3d4e5",
		ListenPort:      20090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		Endpoint:        "198.51.100.10:51820",
		MTU:             1420,
		LocalAddress:    netip.MustParseAddr("fe80::1"),
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		AllowedOrigins:  []uint32{4242420091, 4242420092},
		Description:     "example peer",
	}
}

func metaFixture() desired.Meta {
	return desired.Meta{
		Revision:      7,
		SnapshotID:    "feedface",
		ROAID:         "roa-2026-01-01",
		PolicyVersion: "2026.01.1",
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()

	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s mismatch:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestRenderPeerGolden(t *testing.T) {
	got, err := wireguard.RenderPeer(peerFixture(), nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	checkGolden(t, "peer.conf.golden", got)
}

func TestRenderPeerWithoutEndpoint(t *testing.T) {
	peer := peerFixture()
	peer.Endpoint = ""
	got, err := wireguard.RenderPeer(peer, nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	if strings.Contains(string(got), "Endpoint =") {
		t.Fatal("config without endpoint must not contain an Endpoint line")
	}
}

func TestRenderPeerExampleGolden(t *testing.T) {
	got, err := wireguard.RenderPeerExample(peerFixture(), nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPeerExample: %v", err)
	}
	checkGolden(t, "example.conf.golden", got)
}

func TestRenderIsDeterministic(t *testing.T) {
	first, err := wireguard.RenderPeer(peerFixture(), nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	second, err := wireguard.RenderPeer(peerFixture(), nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("rendering the same input twice produced different bytes")
	}
}

func TestRenderPeerExampleRequiresNodeKey(t *testing.T) {
	node := nodeFixture()
	node.WireGuardPublicKey = ""
	if _, err := wireguard.RenderPeerExample(peerFixture(), node, metaFixture()); err == nil {
		t.Fatal("expected error for missing node public key")
	}
}

func TestRenderPeerExampleRequiresHost(t *testing.T) {
	node := nodeFixture()
	node.EndpointHost = ""
	if _, err := wireguard.RenderPeerExample(peerFixture(), node, metaFixture()); err == nil {
		t.Fatal("expected error for missing endpoint host")
	}
}

func TestValidKey(t *testing.T) {
	const good = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

	if !wireguard.ValidKey(good) {
		t.Fatalf("ValidKey(%q) = false", good)
	}
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("a", 44),
		strings.TrimSuffix(good, "="),
		good + "=",
		"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm=!",
	} {
		if wireguard.ValidKey(bad) {
			t.Fatalf("ValidKey(%q) = true, want false", bad)
		}
	}
}
