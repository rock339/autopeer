package desired

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"dn42-autopeer/internal/registry"
)

// Facts is the read-only registry view the builder needs.
type Facts interface {
	ASN(ctx context.Context, asn uint32) (registry.ASNFacts, error)
	ExpandASSet(ctx context.Context, name string) (registry.ASSetFacts, error)
	ROAStatus(prefix netip.Prefix, origin uint32) registry.ROAStatus
}

// PeerInput is one peer as stored by the control plane.
type PeerInput struct {
	ID              string
	ASN             uint32
	PublicKey       string
	Endpoint        string
	MTU             int
	PeerAddress     netip.Addr
	EnableIPv4      bool
	EnableIPv6      bool
	ExtendedNextHop bool
	ASSet           string
	Description     string
	// ListenPort is 0 when the builder should allocate one from the pool.
	ListenPort uint16
}

// NodeInput is one node as stored by the control plane.
type NodeInput struct {
	NodeID             string
	Name               string
	ASN                uint32
	RouterID           netip.Addr
	WireGuardPublicKey string
	EndpointHost       string
	LocalAddress       netip.Addr
	OwnPrefixes4       []netip.Prefix
	OwnPrefixes6       []netip.Prefix
}

// Problem is a non-fatal issue that excluded one peer or prefix.
type Problem struct {
	PeerID string `json:"peer_id,omitempty"`
	Detail string `json:"detail"`
}

// BuildOptions controls allocation and provenance.
type BuildOptions struct {
	Revision uint64
	Meta     Meta
	PortBase uint16
	PortEnd  uint16
}

// Default port pool for WireGuard listeners.
const (
	DefaultPortBase = 20000
	DefaultPortEnd  = 29999
)

// Build turns control-plane records plus registry facts into a node's desired
// state.
//
// Peers that cannot be validated are reported as problems and left out; the
// remaining peers still produce a usable state. Only a broken node record is
// a hard error.
func Build(ctx context.Context, node NodeInput, peers []PeerInput, facts Facts, opts BuildOptions) (State, []Problem, error) {
	if err := validateNode(node); err != nil {
		return State{}, nil, err
	}

	portBase, portEnd := opts.PortBase, opts.PortEnd
	if portBase == 0 {
		portBase = DefaultPortBase
	}
	if portEnd == 0 {
		portEnd = DefaultPortEnd
	}
	if portEnd < portBase {
		return State{}, nil, fmt.Errorf("desired: port pool %d-%d is inverted", portBase, portEnd)
	}

	meta := opts.Meta
	meta.Revision = opts.Revision

	var problems []Problem

	params := NodeParams{
		NodeID:             node.NodeID,
		Name:               node.Name,
		ASN:                node.ASN,
		RouterID:           node.RouterID,
		WireGuardPublicKey: node.WireGuardPublicKey,
		EndpointHost:       node.EndpointHost,
		OwnPrefixes4:       checkedPrefixes(facts, node.OwnPrefixes4, false, node.ASN, &problems),
		OwnPrefixes6:       checkedPrefixes(facts, node.OwnPrefixes6, true, node.ASN, &problems),
	}

	ordered := make([]PeerInput, len(peers))
	copy(ordered, peers)
	slices.SortFunc(ordered, func(a, b PeerInput) int { return strings.Compare(a.ID, b.ID) })

	ports, portProblems := allocatePorts(ordered, portBase, portEnd)
	problems = append(problems, portProblems...)

	states := make([]PeerState, 0, len(ordered))
	for _, peer := range ordered {
		if ports[peer.ID] == 0 {
			continue
		}

		state, problem := buildPeer(ctx, node, peer, ports[peer.ID], facts)
		if problem != nil {
			problems = append(problems, *problem)
			continue
		}
		states = append(states, state)
	}

	return State{
		NodeID: node.NodeID,
		Meta:   meta,
		Node:   params,
		Peers:  states,
	}, problems, nil
}

func validateNode(node NodeInput) error {
	var problems []error
	if node.Name == "" {
		problems = append(problems, errors.New("node name is required"))
	}
	if node.ASN == 0 {
		problems = append(problems, errors.New("node ASN is required"))
	}
	if !node.RouterID.IsValid() || !node.RouterID.Is4() {
		problems = append(problems, fmt.Errorf("node router id %q must be an IPv4 address", node.RouterID))
	}
	if !ValidTunnelAddress(node.LocalAddress) {
		problems = append(problems, fmt.Errorf("node local address %q must be an IPv6 link-local or ULA", node.LocalAddress))
	}
	return errors.Join(problems...)
}

// checkedPrefixes drops prefixes of the wrong family or with an invalid ROA,
// deduplicating the rest.
func checkedPrefixes(facts Facts, prefixes []netip.Prefix, wantSix bool, asn uint32, problems *[]Problem) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(prefixes))
	result := make([]netip.Prefix, 0, len(prefixes))

	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Is6() != wantSix {
			*problems = append(*problems, Problem{Detail: fmt.Sprintf("prefix %s has the wrong address family", prefix)})
			continue
		}
		prefix = prefix.Masked()
		if seen[prefix] {
			continue
		}
		seen[prefix] = true

		if facts != nil && facts.ROAStatus(prefix, asn) == registry.ROAInvalid {
			*problems = append(*problems, Problem{Detail: fmt.Sprintf("prefix %s is ROA invalid for AS%d", prefix, asn)})
			continue
		}
		result = append(result, prefix)
	}

	slices.SortFunc(result, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return result
}

func buildPeer(ctx context.Context, node NodeInput, peer PeerInput, port uint16, facts Facts) (PeerState, *Problem) {
	if facts != nil {
		if _, err := facts.ASN(ctx, peer.ASN); err != nil {
			return PeerState{}, &Problem{
				PeerID: peer.ID,
				Detail: fmt.Sprintf("AS%d is not usable from the registry: %v", peer.ASN, err),
			}
		}
	}

	origins, problem := originsFor(ctx, peer, facts)
	if problem != nil {
		return PeerState{}, problem
	}

	state := PeerState{
		ID:              peer.ID,
		ASN:             peer.ASN,
		Iface:           ifaceName(peer.ID),
		ListenPort:      port,
		PublicKey:       peer.PublicKey,
		Endpoint:        peer.Endpoint,
		MTU:             peer.MTU,
		LocalAddress:    node.LocalAddress,
		PeerAddress:     peer.PeerAddress,
		EnableIPv4:      peer.EnableIPv4,
		EnableIPv6:      peer.EnableIPv6,
		ExtendedNextHop: peer.ExtendedNextHop,
		AllowedOrigins:  origins,
		Description:     peer.Description,
	}
	if err := state.Validate(); err != nil {
		return PeerState{}, &Problem{PeerID: peer.ID, Detail: err.Error()}
	}
	return state, nil
}

func originsFor(ctx context.Context, peer PeerInput, facts Facts) ([]uint32, *Problem) {
	if strings.TrimSpace(peer.ASSet) == "" {
		return []uint32{peer.ASN}, nil
	}
	if facts == nil {
		return nil, &Problem{PeerID: peer.ID, Detail: "as-set requires registry facts"}
	}

	expansion, err := facts.ExpandASSet(ctx, peer.ASSet)
	if err != nil {
		return nil, &Problem{
			PeerID: peer.ID,
			Detail: fmt.Sprintf("as-set %s could not be expanded: %v", peer.ASSet, err),
		}
	}
	if len(expansion.Expanded) == 0 {
		return nil, &Problem{PeerID: peer.ID, Detail: fmt.Sprintf("as-set %s expands to no ASNs", peer.ASSet)}
	}
	return expansion.Expanded, nil
}

// allocatePorts assigns a listener port to every peer, either the explicit
// one or the first free port in the node's pool. Peers with a conflicting
// explicit port, or when the pool is exhausted, get no entry and a problem.
func allocatePorts(peers []PeerInput, base, end uint16) (map[string]uint16, []Problem) {
	ports := make(map[string]uint16, len(peers))
	taken := make(map[uint16]string, len(peers))
	var problems []Problem

	for _, peer := range peers {
		if peer.ListenPort == 0 {
			continue
		}
		if owner, exists := taken[peer.ListenPort]; exists {
			problems = append(problems, Problem{
				PeerID: peer.ID,
				Detail: fmt.Sprintf("port %d is already used by peer %s", peer.ListenPort, owner),
			})
			continue
		}
		taken[peer.ListenPort] = peer.ID
		ports[peer.ID] = peer.ListenPort
	}

	for _, peer := range peers {
		if peer.ListenPort != 0 {
			continue
		}
		port, ok := nextFreePort(taken, base, end)
		if !ok {
			problems = append(problems, Problem{
				PeerID: peer.ID,
				Detail: fmt.Sprintf("port pool %d-%d is exhausted", base, end),
			})
			continue
		}
		taken[port] = peer.ID
		ports[peer.ID] = port
	}

	return ports, problems
}

func nextFreePort(taken map[uint16]string, base, end uint16) (uint16, bool) {
	for port := base; ; port++ {
		if _, used := taken[port]; !used {
			return port, true
		}
		if port == end {
			return 0, false
		}
	}
}

// ifaceName derives a stable, collision-resistant Linux interface name from
// the peer id: "dn42" plus 10 hex characters (14 bytes, under IFNAMSIZ).
func ifaceName(peerID string) string {
	sum := sha256.Sum256([]byte(peerID))
	return "dn42" + hex.EncodeToString(sum[:])[:10]
}
