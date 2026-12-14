package desired_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/asset"
)

type fakeFacts struct {
	asns     map[uint32]registry.ASNFacts
	assets   map[string]registry.ASSetFacts
	assetErr map[string]error
	roa      map[string]registry.ROAStatus
}

func (f fakeFacts) ASN(_ context.Context, asn uint32) (registry.ASNFacts, error) {
	facts, ok := f.asns[asn]
	if !ok {
		return registry.ASNFacts{}, registry.ErrNotFound
	}
	return facts, nil
}

func (f fakeFacts) ExpandASSet(_ context.Context, name string) (registry.ASSetFacts, error) {
	if err := f.assetErr[name]; err != nil {
		return registry.ASSetFacts{Name: name}, err
	}
	expansion, ok := f.assets[name]
	if !ok {
		return registry.ASSetFacts{}, registry.ErrNotFound
	}
	return expansion, nil
}

func (f fakeFacts) ROAStatus(prefix netip.Prefix, _ uint32) registry.ROAStatus {
	if status, ok := f.roa[prefix.String()]; ok {
		return status
	}
	return registry.ROAUnknown
}

func buildFacts() fakeFacts {
	return fakeFacts{
		asns: map[uint32]registry.ASNFacts{
			4242420090: {ASN: 4242420090, Source: registry.SourceRegistry},
			4242420091: {ASN: 4242420091, Source: registry.SourceRegistry},
		},
		assets: map[string]registry.ASSetFacts{
			"AS-EXAMPLE": {Name: "AS-EXAMPLE", Expanded: []uint32{4242420091, 4242420092}},
		},
		assetErr: map[string]error{
			"AS-BROKEN": asset.ErrDepth,
		},
		roa: map[string]registry.ROAStatus{
			"172.20.90.0/24": registry.ROAValid,
			"172.20.91.0/24": registry.ROAInvalid,
		},
	}
}

func buildNode() desired.NodeInput {
	return desired.NodeInput{
		NodeID:       "node-1",
		Name:         "sin1",
		ASN:          4242420000,
		RouterID:     netip.MustParseAddr("172.20.0.1"),
		LocalAddress: netip.MustParseAddr("fe80::1"),
		OwnPrefixes4: []netip.Prefix{
			netip.MustParsePrefix("172.20.90.0/24"),
		},
		OwnPrefixes6: []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
}

func buildPeer(id string, asn uint32) desired.PeerInput {
	return desired.PeerInput{
		ID:              id,
		ASN:             asn,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
	}
}

func TestBuildAssignsPortsDeterministically(t *testing.T) {
	peers := []desired.PeerInput{
		buildPeer("peer-b", 4242420090),
		buildPeer("peer-a", 4242420091),
	}

	first, problems, err := desired.Build(context.Background(), buildNode(), peers, buildFacts(), desired.BuildOptions{Revision: 3})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(problems) != 0 {
		t.Fatalf("problems: %+v", problems)
	}
	if len(first.Peers) != 2 {
		t.Fatalf("peers = %d, want 2", len(first.Peers))
	}
	if first.Peers[0].ID != "peer-a" || first.Peers[0].ListenPort != desired.DefaultPortBase {
		t.Fatalf("first peer = %+v", first.Peers[0])
	}
	if first.Peers[1].ListenPort != desired.DefaultPortBase+1 {
		t.Fatalf("second peer = %+v", first.Peers[1])
	}
	if first.Meta.Revision != 3 {
		t.Fatalf("revision not propagated: %+v", first.Meta)
	}

	slices.Reverse(peers)
	second, _, err := desired.Build(context.Background(), buildNode(), peers, buildFacts(), desired.BuildOptions{Revision: 3})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for index := range first.Peers {
		if first.Peers[index].ID != second.Peers[index].ID ||
			first.Peers[index].ListenPort != second.Peers[index].ListenPort ||
			first.Peers[index].Iface != second.Peers[index].Iface {
			t.Fatalf("build depends on input order: %+v vs %+v", first.Peers[index], second.Peers[index])
		}
	}
}

func TestBuildInterfaceNames(t *testing.T) {
	state, _, err := desired.Build(context.Background(), buildNode(),
		[]desired.PeerInput{buildPeer("peer-a", 4242420090), buildPeer("peer-b", 4242420091)},
		buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	seen := map[string]bool{}
	for _, peer := range state.Peers {
		if len(peer.Iface) != 14 || !strings.HasPrefix(peer.Iface, "dn42") {
			t.Fatalf("iface = %q", peer.Iface)
		}
		if seen[peer.Iface] {
			t.Fatalf("duplicate iface %q", peer.Iface)
		}
		seen[peer.Iface] = true
	}
}

func TestBuildExplicitPortCollision(t *testing.T) {
	first := buildPeer("peer-a", 4242420090)
	first.ListenPort = 20000
	second := buildPeer("peer-b", 4242420091)
	second.ListenPort = 20000

	state, problems, err := desired.Build(context.Background(), buildNode(),
		[]desired.PeerInput{first, second}, buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(state.Peers) != 1 {
		t.Fatalf("peers = %d, want 1", len(state.Peers))
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Detail, "port 20000") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestBuildASSetExpansion(t *testing.T) {
	peer := buildPeer("peer-a", 4242420090)
	peer.ASSet = "AS-EXAMPLE"

	state, problems, err := desired.Build(context.Background(), buildNode(),
		[]desired.PeerInput{peer}, buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(problems) != 0 {
		t.Fatalf("problems: %+v", problems)
	}
	want := []uint32{4242420091, 4242420092}
	if !slices.Equal(state.Peers[0].AllowedOrigins, want) {
		t.Fatalf("origins = %v, want %v", state.Peers[0].AllowedOrigins, want)
	}
}

func TestBuildASSetFailureSkipsPeer(t *testing.T) {
	broken := buildPeer("peer-broken", 4242420090)
	broken.ASSet = "AS-BROKEN"
	healthy := buildPeer("peer-ok", 4242420091)

	state, problems, err := desired.Build(context.Background(), buildNode(),
		[]desired.PeerInput{broken, healthy}, buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(state.Peers) != 1 || state.Peers[0].ID != "peer-ok" {
		t.Fatalf("peers = %+v", state.Peers)
	}
	if len(problems) != 1 || problems[0].PeerID != "peer-broken" || !strings.Contains(problems[0].Detail, "as-set") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestBuildUnknownASNSkipsPeer(t *testing.T) {
	unknown := buildPeer("peer-x", 4242420777)

	state, problems, err := desired.Build(context.Background(), buildNode(),
		[]desired.PeerInput{unknown}, buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(state.Peers) != 0 {
		t.Fatalf("peers = %+v", state.Peers)
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Detail, "registry") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestBuildDropsROAInvalidOwnPrefix(t *testing.T) {
	node := buildNode()
	node.OwnPrefixes4 = append(node.OwnPrefixes4, netip.MustParsePrefix("172.20.91.0/24"))

	state, problems, err := desired.Build(context.Background(), node, nil, buildFacts(), desired.BuildOptions{Revision: 1})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(state.Node.OwnPrefixes4) != 1 || state.Node.OwnPrefixes4[0].String() != "172.20.90.0/24" {
		t.Fatalf("own prefixes = %v", state.Node.OwnPrefixes4)
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Detail, "ROA invalid") {
		t.Fatalf("problems = %+v", problems)
	}
}

func TestBuildRejectsBrokenNode(t *testing.T) {
	node := buildNode()
	node.RouterID = netip.MustParseAddr("fd42::1")
	if _, _, err := desired.Build(context.Background(), node, nil, buildFacts(), desired.BuildOptions{}); err == nil {
		t.Fatal("expected error for non-IPv4 router id")
	}
}

func BenchmarkBuild(b *testing.B) {
	peers := make([]desired.PeerInput, 500)
	for index := range peers {
		peers[index] = buildPeer(fmt.Sprintf("peer-%04d", index), uint32(4242420000+index))
	}
	facts := buildFacts()
	for index := range peers {
		facts.asns[uint32(4242420000+index)] = registry.ASNFacts{ASN: uint32(4242420000 + index), Source: registry.SourceRegistry}
	}

	b.ResetTimer()
	for range b.N {
		if _, _, err := desired.Build(context.Background(), buildNode(), peers, facts, desired.BuildOptions{Revision: 1}); err != nil {
			b.Fatal(err)
		}
	}
}
