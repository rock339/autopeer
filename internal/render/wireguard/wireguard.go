// Package wireguard renders wg-quick configuration for dn42 peers.
package wireguard

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"

	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/render"
)

const (
	// PrivateKeyPlaceholder is substituted by the agent at apply time; the
	// control plane never sees the private key.
	PrivateKeyPlaceholder = "{{WG_PRIVATE_KEY}}"
	// AllowedIPs is the dn42 address space carried inside the tunnel.
	// WireGuard's cryptokey routing needs the whole space here; BIRD decides
	// what is actually routed and exported.
	AllowedIPs = "10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64"
)

// RenderPeer produces the operator-side wg-quick file for one peer.
func RenderPeer(peer desired.PeerState, node desired.NodeParams, meta desired.Meta) ([]byte, error) {
	if err := peer.Validate(); err != nil {
		return nil, fmt.Errorf("wireguard: peer %s: %w", peer.ID, err)
	}
	if err := validateNodeName(node.Name); err != nil {
		return nil, err
	}

	var builder strings.Builder
	builder.WriteString(render.Header("wireguard", meta, "peer="+peer.ID))
	builder.WriteByte('\n')
	fmt.Fprintf(&builder, "# AS%d on node %s\n", peer.ASN, node.Name)
	builder.WriteByte('\n')

	builder.WriteString("[Interface]\n")
	fmt.Fprintf(&builder, "PrivateKey = %s\n", PrivateKeyPlaceholder)
	fmt.Fprintf(&builder, "ListenPort = %d\n", peer.ListenPort)
	builder.WriteString("Table = off\n")
	fmt.Fprintf(&builder, "MTU = %d\n", peer.EffectiveMTU())
	fmt.Fprintf(&builder, "PostUp = ip addr add %s/64 dev %%i\n", peer.LocalAddress)
	fmt.Fprintf(&builder, "PostDown = ip addr del %s/64 dev %%i\n", peer.LocalAddress)
	builder.WriteByte('\n')

	builder.WriteString("[Peer]\n")
	builder.WriteString("# " + describe(peer) + "\n")
	fmt.Fprintf(&builder, "PublicKey = %s\n", peer.PublicKey)
	if peer.Endpoint != "" {
		fmt.Fprintf(&builder, "Endpoint = %s\n", peer.Endpoint)
	}
	builder.WriteString("PersistentKeepalive = 15\n")
	fmt.Fprintf(&builder, "AllowedIPs = %s\n", AllowedIPs)

	return []byte(builder.String()), nil
}

// RenderPeerExample produces the config the peer can adapt for their side.
//
// It deliberately sets Table = off: the sample carries the whole dn42 space in
// AllowedIPs, so installing kernel routes from it would swallow every dn42
// destination.
func RenderPeerExample(peer desired.PeerState, node desired.NodeParams, meta desired.Meta) ([]byte, error) {
	if err := peer.Validate(); err != nil {
		return nil, fmt.Errorf("wireguard: peer %s: %w", peer.ID, err)
	}
	if !ValidKey(node.WireGuardPublicKey) {
		return nil, fmt.Errorf("wireguard: node %s has no usable WireGuard public key", node.Name)
	}
	if err := validateEndpointHost(node.EndpointHost); err != nil {
		return nil, err
	}

	endpoint := composeEndpoint(node.EndpointHost, peer.ListenPort)

	var builder strings.Builder
	builder.WriteString(render.Header("wireguard-example", meta, "peer="+peer.ID))
	builder.WriteByte('\n')
	fmt.Fprintf(&builder, "# Your side of the peering with AS%d on node %s.\n", node.ASN, node.Name)
	fmt.Fprintf(&builder, "# BGP neighbor on our side: %s (remote AS %d, local AS %d)\n", peer.LocalAddress, peer.ASN, node.ASN)
	builder.WriteByte('\n')

	builder.WriteString("[Interface]\n")
	builder.WriteString("# PrivateKey = <your-private-key>\n")
	fmt.Fprintf(&builder, "# Address = %s/64\n", peer.PeerAddress)
	builder.WriteString("Table = off\n")
	fmt.Fprintf(&builder, "MTU = %d\n", peer.EffectiveMTU())
	builder.WriteByte('\n')

	builder.WriteString("[Peer]\n")
	fmt.Fprintf(&builder, "PublicKey = %s\n", node.WireGuardPublicKey)
	fmt.Fprintf(&builder, "Endpoint = %s\n", endpoint)
	builder.WriteString("PersistentKeepalive = 25\n")
	fmt.Fprintf(&builder, "AllowedIPs = %s\n", AllowedIPs)

	return []byte(builder.String()), nil
}

func describe(peer desired.PeerState) string {
	line := fmt.Sprintf("AS%d", peer.ASN)
	if peer.Description != "" {
		line += " " + peer.Description
	}
	return line
}

func composeEndpoint(host string, port uint16) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func validateNodeName(name string) error {
	if !render.ValidLabel(name) {
		return fmt.Errorf("wireguard: node name %q is not a safe label", name)
	}
	return nil
}

func validateEndpointHost(host string) error {
	if host == "" {
		return fmt.Errorf("wireguard: node endpoint host is required")
	}
	if strings.ContainsAny(host, " \t\r\n\"/") {
		return fmt.Errorf("wireguard: node endpoint host %q contains unsupported characters", host)
	}
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		return fmt.Errorf("wireguard: node endpoint host %q must not be bracketed", host)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return fmt.Errorf("wireguard: node endpoint host %q must be an IP address or hostname", host)
	}
	return nil
}

// Materialize replaces the private-key placeholder with key. It is a no-op for
// files that do not carry the placeholder, so it can be applied to any managed
// file before hashing or writing.
func Materialize(content []byte, key string) []byte {
	placeholder := []byte(PrivateKeyPlaceholder)
	if !bytes.Contains(content, placeholder) {
		return content
	}
	return bytes.ReplaceAll(content, placeholder, []byte(key))
}

// ValidKey reports whether value is a syntactically valid WireGuard key: 43
// base64 characters plus the trailing "=". It accepts both public and private
// keys because they share the same encoding.
func ValidKey(value string) bool {
	if len(value) != 44 || !strings.HasSuffix(value, "=") {
		return false
	}
	for _, r := range value[:43] {
		if !isBase64Rune(r) {
			return false
		}
	}
	return true
}

func isBase64Rune(r rune) bool {
	switch {
	case r >= 'A' && r <= 'Z':
		return true
	case r >= 'a' && r <= 'z':
		return true
	case r >= '0' && r <= '9':
		return true
	case r == '+' || r == '/':
		return true
	default:
		return false
	}
}
