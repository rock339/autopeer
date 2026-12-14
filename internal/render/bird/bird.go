// Package bird renders BIRD 2 policy, node and per-peer configuration.
package bird

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/render"
)

// Defaults for generated policy files.
const (
	DefaultMaxPrefix4 = 1000
	DefaultMaxPrefix6 = 500
	DefaultConfigDir  = "/etc/bird/dn42"
)

// Space4 and Space6 are the dn42 prefix ranges accepted from peers.
var (
	Space4 = []string{"10.0.0.0/8{21,24}", "172.20.0.0/14{21,24}", "172.31.0.0/16{21,24}"}
	Space6 = []string{"fd00::/8{44,64}"}
)

// Options tunes the generated per-peer and node files.
type Options struct {
	MaxPrefix4              int
	MaxPrefix6              int
	ImportLimitAction       string
	DisableExtendedMessages bool
	ConfigDir               string
}

func (o Options) withDefaults() Options {
	if o.MaxPrefix4 <= 0 {
		o.MaxPrefix4 = DefaultMaxPrefix4
	}
	if o.MaxPrefix6 <= 0 {
		o.MaxPrefix6 = DefaultMaxPrefix6
	}
	if o.ImportLimitAction == "" {
		o.ImportLimitAction = "warn"
	}
	if o.ConfigDir == "" {
		o.ConfigDir = DefaultConfigDir
	}
	return o
}

func (o Options) validate() error {
	switch o.ImportLimitAction {
	case "warn", "block":
	default:
		return fmt.Errorf("bird: import limit action %q must be warn or block", o.ImportLimitAction)
	}
	if strings.ContainsAny(o.ConfigDir, "\"\r\n") {
		return fmt.Errorf("bird: config dir %q contains unsupported characters", o.ConfigDir)
	}
	return nil
}

// RenderPolicy renders the shared, data-driven policy file: dn42 space sets,
// our own prefixes, ROA tables and the BGP template every peer inherits.
func RenderPolicy(node desired.NodeParams, meta desired.Meta) ([]byte, error) {
	if node.ASN == 0 {
		return nil, fmt.Errorf("bird: node ASN is required")
	}
	if !render.ValidLabel(node.Name) {
		return nil, fmt.Errorf("bird: node name %q is not a safe label", node.Name)
	}

	own4, err := prefixSet("dn42_own4", node.OwnPrefixes4, false)
	if err != nil {
		return nil, err
	}
	own6, err := prefixSet("dn42_own6", node.OwnPrefixes6, true)
	if err != nil {
		return nil, err
	}

	var builder strings.Builder
	builder.WriteString(render.Header("bird-policy", meta, "node="+node.Name))
	builder.WriteByte('\n')
	fmt.Fprintf(&builder, "# Static dn42 policy for AS%d.\n\n", node.ASN)

	fmt.Fprintf(&builder, "define DN42_ASN = %d;\n", node.ASN)
	fmt.Fprintf(&builder, "define dn42_space4 = [ %s ];\n", strings.Join(Space4, ", "))
	fmt.Fprintf(&builder, "define dn42_space6 = [ %s ];\n", strings.Join(Space6, ", "))
	fmt.Fprintf(&builder, "define %s;\n", own4)
	fmt.Fprintf(&builder, "define %s;\n", own6)
	builder.WriteByte('\n')

	builder.WriteString("roa4 table dn42_roa4;\n")
	builder.WriteString("roa6 table dn42_roa6;\n")
	builder.WriteByte('\n')

	builder.WriteString("template bgp dn42_peer {\n")
	builder.WriteString("  local as DN42_ASN;\n")
	builder.WriteString("  hold time 240;\n")
	builder.WriteString("  keepalive time 80;\n")
	builder.WriteString("}\n")

	return []byte(builder.String()), nil
}

// RenderPeer renders one peer: origin define, import/export filters and the
// protocol stanza.
func RenderPeer(peer desired.PeerState, node desired.NodeParams, meta desired.Meta, opts Options) ([]byte, error) {
	opts = opts.withDefaults()
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if err := peer.Validate(); err != nil {
		return nil, fmt.Errorf("bird: peer %s: %w", peer.ID, err)
	}
	if node.ASN == 0 {
		return nil, fmt.Errorf("bird: node ASN is required")
	}

	origins := sortedOrigins(peer.Origins())
	import4 := "dn42_import4_" + peer.Iface
	export4 := "dn42_export4_" + peer.Iface
	import6 := "dn42_import6_" + peer.Iface
	export6 := "dn42_export6_" + peer.Iface

	var builder strings.Builder
	builder.WriteString(render.Header("bird-peer", meta, "peer="+peer.ID))
	builder.WriteByte('\n')
	fmt.Fprintf(&builder, "# AS%d on node %s\n\n", peer.ASN, node.Name)

	fmt.Fprintf(&builder, "define dn42_origins_%s = [ %s ];\n", peer.Iface, joinASNs(origins))
	builder.WriteByte('\n')

	if peer.EnableIPv4 {
		builder.WriteString(importFilter(import4, "dn42_origins_"+peer.Iface, "dn42_space4", "dn42_roa4", 24))
		builder.WriteByte('\n')
		builder.WriteString(exportFilter(export4, "dn42_own4", "dn42_roa4"))
		builder.WriteByte('\n')
	}
	if peer.EnableIPv6 {
		builder.WriteString(importFilter(import6, "dn42_origins_"+peer.Iface, "dn42_space6", "dn42_roa6", 48))
		builder.WriteByte('\n')
		builder.WriteString(exportFilter(export6, "dn42_own6", "dn42_roa6"))
		builder.WriteByte('\n')
	}

	fmt.Fprintf(&builder, "protocol bgp %s from dn42_peer {\n", peer.Iface)
	fmt.Fprintf(&builder, "  description \"%s\";\n", escapeDescription(peer))
	fmt.Fprintf(&builder, "  neighbor %s as %d;\n", neighbor(peer), peer.ASN)
	fmt.Fprintf(&builder, "  source address %s;\n", sourceAddress(peer))
	if !opts.DisableExtendedMessages {
		builder.WriteString("  enable extended messages on;\n")
	}

	if peer.EnableIPv4 {
		builder.WriteString("  ipv4 {\n")
		if peer.ExtendedNextHop {
			builder.WriteString("    extended next hop on;\n")
		}
		fmt.Fprintf(&builder, "    import filter %s;\n", import4)
		fmt.Fprintf(&builder, "    export filter %s;\n", export4)
		fmt.Fprintf(&builder, "    import limit %d action %s;\n", opts.MaxPrefix4, opts.ImportLimitAction)
		builder.WriteString("  };\n")
	}
	if peer.EnableIPv6 {
		builder.WriteString("  ipv6 {\n")
		fmt.Fprintf(&builder, "    import filter %s;\n", import6)
		fmt.Fprintf(&builder, "    export filter %s;\n", export6)
		fmt.Fprintf(&builder, "    import limit %d action %s;\n", opts.MaxPrefix6, opts.ImportLimitAction)
		builder.WriteString("  };\n")
	}
	builder.WriteString("}\n")

	return []byte(builder.String()), nil
}

// RenderNode renders the top-level BIRD config that includes the policy and
// every per-peer snippet.
func RenderNode(node desired.NodeParams, meta desired.Meta, opts Options) ([]byte, error) {
	opts = opts.withDefaults()
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if !node.RouterID.IsValid() || !node.RouterID.Is4() {
		return nil, fmt.Errorf("bird: node router id %q must be an IPv4 address", node.RouterID)
	}
	if !render.ValidLabel(node.Name) {
		return nil, fmt.Errorf("bird: node name %q is not a safe label", node.Name)
	}

	var builder strings.Builder
	builder.WriteString(render.Header("bird-node", meta, "node="+node.Name))
	builder.WriteByte('\n')
	fmt.Fprintf(&builder, "# Node %s (AS%d).\n\n", node.Name, node.ASN)

	fmt.Fprintf(&builder, "router id %s;\n", node.RouterID)
	builder.WriteString("log syslog all;\n\n")
	fmt.Fprintf(&builder, "include \"%s/policy.conf\";\n", strings.TrimSuffix(opts.ConfigDir, "/"))
	fmt.Fprintf(&builder, "include \"%s/peers/*.conf\";\n\n", strings.TrimSuffix(opts.ConfigDir, "/"))

	builder.WriteString("protocol device dn42_device {\n")
	builder.WriteString("}\n")

	return []byte(builder.String()), nil
}

func importFilter(name, originsName, space, roa string, maxLength int) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "filter %s {\n", name)
	fmt.Fprintf(&builder, "  if net.len > %d then reject \"too specific\";\n", maxLength)
	fmt.Fprintf(&builder, "  if !(net ~ %s) then reject \"outside dn42 space\";\n", space)
	fmt.Fprintf(&builder, "  if roa_check(%s, net, bgp_path.last) = ROA_INVALID then reject \"roa invalid\";\n", roa)
	builder.WriteString("  if bgp_path ~ [DN42_ASN] then reject \"as path loop\";\n")
	fmt.Fprintf(&builder, "  if !(bgp_path.last ~ %s) then reject \"origin not allowed\";\n", originsName)
	builder.WriteString("  bgp_local_pref = 100;\n")
	builder.WriteString("  bgp_large_community.add((DN42_ASN, 1, 1));\n")
	builder.WriteString("  accept;\n")
	builder.WriteString("}\n")
	return builder.String()
}

func exportFilter(name, own, roa string) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "filter %s {\n", name)
	fmt.Fprintf(&builder, "  if !(net ~ %s) then reject \"not our prefix\";\n", own)
	fmt.Fprintf(&builder, "  if roa_check(%s, net, DN42_ASN) = ROA_INVALID then reject \"roa invalid\";\n", roa)
	builder.WriteString("  bgp_large_community.add((DN42_ASN, 2, 1));\n")
	builder.WriteString("  accept;\n")
	builder.WriteString("}\n")
	return builder.String()
}

func neighbor(peer desired.PeerState) string {
	if peer.PeerAddress.IsLinkLocalUnicast() {
		return fmt.Sprintf("%s%%%s", peer.PeerAddress, peer.Iface)
	}
	return peer.PeerAddress.String()
}

// sourceAddress returns our side of the session. BIRD does not accept a
// %interface scope on `source address`; the interface comes from the
// neighbor's scope instead.
func sourceAddress(peer desired.PeerState) string {
	return peer.LocalAddress.String()
}

// escapeDescription keeps the BIRD string on one line and quote-free: BIRD
// does not accept backslash escapes inside ordinary strings, so quotes are
// replaced instead of escaped.
func escapeDescription(peer desired.PeerState) string {
	line := fmt.Sprintf("AS%d", peer.ASN)
	if peer.Description != "" {
		line += " " + peer.Description
	}
	line = strings.ReplaceAll(line, `\`, "/")
	line = strings.ReplaceAll(line, `"`, "'")
	return line
}

func sortedOrigins(origins []uint32) []uint32 {
	unique := make(map[uint32]bool, len(origins))
	for _, origin := range origins {
		unique[origin] = true
	}
	sorted := make([]uint32, 0, len(unique))
	for origin := range unique {
		sorted = append(sorted, origin)
	}
	slices.Sort(sorted)
	return sorted
}

func joinASNs(origins []uint32) string {
	parts := make([]string, len(origins))
	for index, origin := range origins {
		parts[index] = strconv.FormatUint(uint64(origin), 10)
	}
	return strings.Join(parts, ", ")
}

func prefixSet(name string, prefixes []netip.Prefix, wantSix bool) (string, error) {
	seen := make(map[string]bool, len(prefixes))
	rendered := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			return "", fmt.Errorf("bird: %s contains an invalid prefix", name)
		}
		if prefix.Addr().Is6() != wantSix {
			return "", fmt.Errorf("bird: %s contains %s with the wrong address family", name, prefix)
		}
		masked := prefix.Masked().String()
		if seen[masked] {
			continue
		}
		seen[masked] = true
		rendered = append(rendered, masked)
	}
	slices.Sort(rendered)
	return name + " = [ " + strings.Join(rendered, ", ") + " ]", nil
}
