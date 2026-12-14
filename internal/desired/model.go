// Package desired defines the declarative per-node state shared by the
// controller, the renderers and (over the wire) the agent.
package desired

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// MinMTU is the smallest accepted WireGuard MTU.
const MinMTU = 1280

// MaxMTU is the largest accepted WireGuard MTU.
const MaxMTU = 9000

// DefaultMTU is used when a peer does not choose one.
const DefaultMTU = 1420

var (
	idPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ifacePattern    = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)
	wgKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	hostnamePattern = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

// Meta records the provenance of a rendered file.
type Meta struct {
	Revision      uint64
	SnapshotID    string
	ROAID         string
	PolicyVersion string
}

// NodeParams describes one point of presence.
type NodeParams struct {
	NodeID             string
	Name               string
	ASN                uint32
	RouterID           netip.Addr
	WireGuardPublicKey string
	EndpointHost       string
	OwnPrefixes4       []netip.Prefix
	OwnPrefixes6       []netip.Prefix
}

// PeerState is one peer exactly as the agent must realise it.
type PeerState struct {
	ID           string
	ASN          uint32
	Iface        string
	ListenPort   uint16
	PublicKey    string
	Endpoint     string
	MTU          int
	LocalAddress netip.Addr
	PeerAddress  netip.Addr
	EnableIPv4   bool
	EnableIPv6   bool
	// ExtendedNextHop is required for IPv4 over an IPv6-only transport
	// (RFC 8950). Disabling it while EnableIPv4 is set is rejected.
	ExtendedNextHop bool
	// AllowedOrigins limits which ASNs may originate routes learned from this
	// peer. Empty means "only the peer ASN itself".
	AllowedOrigins []uint32
	Description    string
}

// State is the complete desired state for one node.
type State struct {
	NodeID string
	Meta   Meta
	Node   NodeParams
	Peers  []PeerState
}

// EffectiveMTU returns the peer MTU, applying the default.
func (p PeerState) EffectiveMTU() int {
	if p.MTU == 0 {
		return DefaultMTU
	}
	return p.MTU
}

// Origins returns the origin allowlist, defaulting to the peer ASN.
func (p PeerState) Origins() []uint32 {
	if len(p.AllowedOrigins) > 0 {
		return p.AllowedOrigins
	}
	return []uint32{p.ASN}
}

// Validate checks everything a renderer needs to trust.
func (p PeerState) Validate() error {
	var problems []error

	if !idPattern.MatchString(p.ID) {
		problems = append(problems, fmt.Errorf("peer id %q is not a safe identifier", p.ID))
	}
	if !ifacePattern.MatchString(p.Iface) {
		problems = append(problems, fmt.Errorf("interface %q must match %s", p.Iface, ifacePattern))
	}
	if p.ASN == 0 {
		problems = append(problems, errors.New("peer ASN is required"))
	}
	if p.ListenPort == 0 {
		problems = append(problems, errors.New("peer listen port is required"))
	}
	if !ValidWireGuardKey(p.PublicKey) {
		problems = append(problems, errors.New("peer public key must be a 44-character base64 WireGuard key"))
	}
	if p.MTU != 0 && (p.MTU < MinMTU || p.MTU > MaxMTU) {
		problems = append(problems, fmt.Errorf("peer MTU %d is outside %d-%d", p.MTU, MinMTU, MaxMTU))
	}
	if !ValidTunnelAddress(p.LocalAddress) {
		problems = append(problems, fmt.Errorf("local address %q must be an IPv6 link-local or ULA", p.LocalAddress))
	}
	if !ValidTunnelAddress(p.PeerAddress) {
		problems = append(problems, fmt.Errorf("peer address %q must be an IPv6 link-local or ULA", p.PeerAddress))
	}
	if !p.EnableIPv4 && !p.EnableIPv6 {
		problems = append(problems, errors.New("at least one address family must be enabled"))
	}
	if p.EnableIPv4 && !p.ExtendedNextHop {
		problems = append(problems, errors.New("IPv4 over an IPv6-only transport requires extended next hop"))
	}
	if p.Endpoint != "" {
		if err := ValidEndpoint(p.Endpoint); err != nil {
			problems = append(problems, err)
		}
	}
	if hasControlCharacters(p.Description) {
		problems = append(problems, errors.New("peer description must be a single line without control characters"))
	}
	for _, origin := range p.AllowedOrigins {
		if origin == 0 {
			problems = append(problems, errors.New("allowed origins must be non-zero ASNs"))
			break
		}
	}

	return errors.Join(problems...)
}

// ValidWireGuardKey reports whether value is a 44-character base64 key.
func ValidWireGuardKey(value string) bool {
	return wgKeyPattern.MatchString(value)
}

// ValidTunnelAddress reports whether addr can carry dn42 BGP inside the
// tunnel: IPv6 link-local or ULA.
func ValidTunnelAddress(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is6() || addr.Is4In6() {
		return false
	}
	return addr.IsLinkLocalUnicast() || addr.IsPrivate()
}

// ValidEndpoint validates a WireGuard "host:port" endpoint.
func ValidEndpoint(value string) error {
	if len(value) > 255 {
		return errors.New("endpoint is too long")
	}
	for _, r := range value {
		if r <= ' ' || r > '~' {
			return errors.New("endpoint must not contain spaces or control characters")
		}
	}

	host, port, ok := splitHostPort(value)
	if !ok {
		return fmt.Errorf("endpoint %q must be host:port", value)
	}
	if port == 0 {
		return fmt.Errorf("endpoint %q has an invalid port", value)
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return fmt.Errorf("endpoint %q has an unterminated IPv6 literal", value)
		}
		inner := host[1 : len(host)-1]
		if _, err := netip.ParseAddr(inner); err != nil || !strings.Contains(inner, ":") {
			return fmt.Errorf("endpoint %q has an invalid IPv6 literal", value)
		}
		return nil
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("endpoint %q must bracket IPv6 literals as [address]:port", value)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if hostnamePattern.MatchString(host) {
		return nil
	}
	return fmt.Errorf("endpoint host %q must be an IP address or hostname", host)
}

func splitHostPort(value string) (host string, port uint16, ok bool) {
	index := strings.LastIndexByte(value, ':')
	if index <= 0 || index == len(value)-1 {
		return "", 0, false
	}
	host = value[:index]
	rawPort := value[index+1:]
	if len(rawPort) > 5 {
		return "", 0, false
	}
	var number uint32
	for _, r := range rawPort {
		if r < '0' || r > '9' {
			return "", 0, false
		}
		number = number*10 + uint32(r-'0')
	}
	if number == 0 || number > 65535 {
		return "", 0, false
	}
	return host, uint16(number), true
}

func hasControlCharacters(value string) bool {
	for _, r := range value {
		if r < ' ' || r == 0x7f {
			return true
		}
	}
	return false
}
