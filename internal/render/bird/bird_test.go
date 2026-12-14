package bird_test

import (
	"flag"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/render/bird"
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
		OwnPrefixes4:       []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24"), netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6:       []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
}

func dualPeerFixture() desired.PeerState {
	return desired.PeerState{
		ID:              "11111111-2222-3333-4444-555555555555",
		ASN:             4242420090,
		Iface:           "dn42a1b2c3d4e5",
		ListenPort:      20090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		MTU:             1420,
		LocalAddress:    netip.MustParseAddr("fe80::1"),
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		AllowedOrigins:  []uint32{4242420092, 4242420091, 4242420092},
		Description:     `example "peer"`,
	}
}

func v6OnlyPeerFixture() desired.PeerState {
	return desired.PeerState{
		ID:           "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ASN:          4242420093,
		Iface:        "dn42f6e5d4c3b2",
		ListenPort:   20093,
		PublicKey:    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		MTU:          1400,
		LocalAddress: netip.MustParseAddr("fd42:90::1"),
		PeerAddress:  netip.MustParseAddr("fd42:90::2"),
		EnableIPv6:   true,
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

func TestRenderPolicyGolden(t *testing.T) {
	got, err := bird.RenderPolicy(nodeFixture(), metaFixture())
	if err != nil {
		t.Fatalf("RenderPolicy: %v", err)
	}
	checkGolden(t, "policy.golden", got)
}

func TestRenderDualPeerGolden(t *testing.T) {
	got, err := bird.RenderPeer(dualPeerFixture(), nodeFixture(), metaFixture(), bird.Options{})
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	checkGolden(t, "peer_dual.golden", got)
}

func TestRenderV6OnlyPeerGolden(t *testing.T) {
	got, err := bird.RenderPeer(v6OnlyPeerFixture(), nodeFixture(), metaFixture(), bird.Options{})
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}
	checkGolden(t, "peer_v6only.golden", got)
}

func TestRenderNodeGolden(t *testing.T) {
	got, err := bird.RenderNode(nodeFixture(), metaFixture(), bird.Options{ConfigDir: "/etc/bird/dn42"})
	if err != nil {
		t.Fatalf("RenderNode: %v", err)
	}
	checkGolden(t, "node.golden", got)
}

func TestRenderIsDeterministic(t *testing.T) {
	first, err := bird.RenderPeer(dualPeerFixture(), nodeFixture(), metaFixture(), bird.Options{})
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}

	shuffled := dualPeerFixture()
	shuffled.AllowedOrigins = []uint32{4242420091, 4242420092}
	second, err := bird.RenderPeer(shuffled, nodeFixture(), metaFixture(), bird.Options{})
	if err != nil {
		t.Fatalf("RenderPeer: %v", err)
	}

	if string(first) != string(second) {
		t.Fatal("origin ordering changed the rendered bytes")
	}
}

func TestRenderNodeRejectsBadRouterID(t *testing.T) {
	node := nodeFixture()
	node.RouterID = netip.MustParseAddr("fd42::1")
	if _, err := bird.RenderNode(node, metaFixture(), bird.Options{}); err == nil {
		t.Fatal("expected error for non-IPv4 router id")
	}
}

func TestRenderPolicyRejectsWrongFamily(t *testing.T) {
	node := nodeFixture()
	node.OwnPrefixes4 = []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")}
	if _, err := bird.RenderPolicy(node, metaFixture()); err == nil {
		t.Fatal("expected error for IPv6 prefix in the IPv4 set")
	}
}

func TestRenderPolicyRejectsUnsafeNodeName(t *testing.T) {
	node := nodeFixture()
	node.Name = "sin1\nprotocol device injected"
	if _, err := bird.RenderPolicy(node, metaFixture()); err == nil {
		t.Fatal("expected error for a node name with a newline")
	}
	if _, err := bird.RenderNode(node, metaFixture(), bird.Options{}); err == nil {
		t.Fatal("expected error for a node name with a newline")
	}
}

func TestOptionsRejectBadImportAction(t *testing.T) {
	if _, err := bird.RenderPeer(dualPeerFixture(), nodeFixture(), metaFixture(), bird.Options{ImportLimitAction: "explode"}); err == nil {
		t.Fatal("expected error for unknown import limit action")
	}
}

// TestRenderedConfigParses runs the real BIRD parser over a complete node
// configuration: policy, two peers, and the top-level file.
func TestRenderedConfigParses(t *testing.T) {
	binary := os.Getenv("BIRD")
	if binary == "" {
		found, err := exec.LookPath("bird")
		if err != nil {
			t.Skip("bird binary is not available")
		}
		binary = found
	}

	dir := t.TempDir()
	options := bird.Options{ConfigDir: dir}
	node := nodeFixture()

	files := map[string][]byte{}
	var err error

	files["policy.conf"], err = bird.RenderPolicy(node, metaFixture())
	if err != nil {
		t.Fatalf("RenderPolicy: %v", err)
	}
	files["peers/"+dualPeerFixture().Iface+".conf"], err = bird.RenderPeer(dualPeerFixture(), node, metaFixture(), options)
	if err != nil {
		t.Fatalf("RenderPeer dual: %v", err)
	}
	files["peers/"+v6OnlyPeerFixture().Iface+".conf"], err = bird.RenderPeer(v6OnlyPeerFixture(), node, metaFixture(), options)
	if err != nil {
		t.Fatalf("RenderPeer v6: %v", err)
	}
	files["node.conf"], err = bird.RenderNode(node, metaFixture(), options)
	if err != nil {
		t.Fatalf("RenderNode: %v", err)
	}

	for name, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, body, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	output, err := exec.Command(binary, "-p", "-c", filepath.Join(dir, "node.conf")).CombinedOutput()
	if err != nil {
		t.Fatalf("bird -p failed: %v\n%s", err, output)
	}
}
