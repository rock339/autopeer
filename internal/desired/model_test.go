package desired_test

import (
	"net/netip"
	"testing"

	"dn42-autopeer/internal/desired"
)

const testKey = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG="

func validPeer() desired.PeerState {
	return desired.PeerState{
		ID:              "11111111-2222-3333-4444-555555555555",
		ASN:             4242420090,
		Iface:           "dn42a1b2c3d4e5",
		ListenPort:      20090,
		PublicKey:       testKey,
		Endpoint:        "198.51.100.10:51820",
		MTU:             1420,
		LocalAddress:    netip.MustParseAddr("fe80::1"),
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		Description:     "example peer",
	}
}

func TestPeerValidateAcceptsValidPeer(t *testing.T) {
	peer := validPeer()
	if err := peer.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if peer.EffectiveMTU() != 1420 {
		t.Fatalf("mtu = %d", peer.EffectiveMTU())
	}
	if origins := peer.Origins(); len(origins) != 1 || origins[0] != 4242420090 {
		t.Fatalf("origins = %v", origins)
	}
}

func TestPeerValidateDefaults(t *testing.T) {
	peer := validPeer()
	peer.MTU = 0
	if err := peer.Validate(); err != nil {
		t.Fatalf("zero MTU should be allowed: %v", err)
	}
	if peer.EffectiveMTU() != desired.DefaultMTU {
		t.Fatalf("effective mtu = %d", peer.EffectiveMTU())
	}
}

func TestPeerValidateRejects(t *testing.T) {
	cases := map[string]func(*desired.PeerState){
		"empty id":            func(p *desired.PeerState) { p.ID = "" },
		"unsafe iface":        func(p *desired.PeerState) { p.Iface = "dn42/../../x" },
		"long iface":          func(p *desired.PeerState) { p.Iface = "dn42abcdefghijklmn" },
		"zero asn":            func(p *desired.PeerState) { p.ASN = 0 },
		"zero port":           func(p *desired.PeerState) { p.ListenPort = 0 },
		"bad key":             func(p *desired.PeerState) { p.PublicKey = "short" },
		"mtu too small":       func(p *desired.PeerState) { p.MTU = 1000 },
		"mtu too large":       func(p *desired.PeerState) { p.MTU = 9001 },
		"ipv4 local address":  func(p *desired.PeerState) { p.LocalAddress = netip.MustParseAddr("172.20.0.1") },
		"global peer address": func(p *desired.PeerState) { p.PeerAddress = netip.MustParseAddr("2001:db8::1") },
		"no family":           func(p *desired.PeerState) { p.EnableIPv4 = false; p.EnableIPv6 = false },
		"ipv4 without enh":    func(p *desired.PeerState) { p.ExtendedNextHop = false },
		"endpoint injection":  func(p *desired.PeerState) { p.Endpoint = "host:1\nPostUp = bad" },
		"description newline": func(p *desired.PeerState) { p.Description = "a\nb" },
		"zero origin":         func(p *desired.PeerState) { p.AllowedOrigins = []uint32{0} },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			peer := validPeer()
			mutate(&peer)
			if err := peer.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestValidEndpoint(t *testing.T) {
	valid := []string{
		"198.51.100.10:51820",
		"[fd42::1]:51820",
		"peer.example.net:51820",
		"peer-1.example:1",
	}
	for _, value := range valid {
		if err := desired.ValidEndpoint(value); err != nil {
			t.Errorf("ValidEndpoint(%q) = %v", value, err)
		}
	}

	invalid := []string{
		"", "host", "host:", ":1234", "host:0", "host:65536",
		"host:1 2", "host:1 #x", "bad host:1",
		"[fd42::1:51820", "fd42::1:51820",
	}
	for _, value := range invalid {
		if err := desired.ValidEndpoint(value); err == nil {
			t.Errorf("ValidEndpoint(%q) unexpectedly succeeded", value)
		}
	}
}
