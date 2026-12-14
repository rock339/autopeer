package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrConflict marks unique-constraint violations (duplicate node name or
// duplicate ASN on a node) so callers can map them to HTTP 409.
var ErrConflict = errors.New("store: conflict")

// Node is one router record. Token is never serialised.
type Node struct {
	ID                 string         `json:"id"`
	Name               string         `json:"name"`
	ASN                uint32         `json:"asn"`
	RouterID           netip.Addr     `json:"router_id"`
	WireGuardPublicKey string         `json:"wireguard_public_key,omitempty"`
	EndpointHost       string         `json:"endpoint_host,omitempty"`
	LocalAddress       netip.Addr     `json:"local_address"`
	WireGuardDir       string         `json:"wireguard_dir"`
	BirdConfigDir      string         `json:"bird_config_dir"`
	BirdPeersDir       string         `json:"bird_peers_dir"`
	OwnPrefixes4       []netip.Prefix `json:"own_prefixes4,omitempty"`
	OwnPrefixes6       []netip.Prefix `json:"own_prefixes6,omitempty"`
	Token              string         `json:"-"`
	Enabled            bool           `json:"enabled"`
}

// Peer is one peering record.
type Peer struct {
	ID              string     `json:"id"`
	NodeID          string     `json:"node_id"`
	ASN             uint32     `json:"asn"`
	PublicKey       string     `json:"public_key"`
	Endpoint        string     `json:"endpoint,omitempty"`
	MTU             int        `json:"mtu"`
	PeerAddress     netip.Addr `json:"peer_address"`
	EnableIPv4      bool       `json:"enable_ipv4"`
	EnableIPv6      bool       `json:"enable_ipv6"`
	ExtendedNextHop bool       `json:"extended_next_hop"`
	ASSet           string     `json:"as_set,omitempty"`
	Description     string     `json:"description,omitempty"`
	ListenPort      uint16     `json:"listen_port,omitempty"`
	Status          string     `json:"status"`
}

// CreateNode inserts a node, assigning an id when empty.
func (s *DB) CreateNode(ctx context.Context, node Node) (Node, error) {
	if node.ID == "" {
		node.ID = newID()
	}

	_, err := s.db.ExecContext(ctx, `INSERT INTO nodes (
			id, name, asn, router_id, wireguard_public_key, endpoint_host, local_address,
			wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, token, enabled, created_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		node.ID, node.Name, node.ASN, node.RouterID.String(),
		node.WireGuardPublicKey, node.EndpointHost, node.LocalAddress.String(),
		node.WireGuardDir, node.BirdConfigDir, node.BirdPeersDir,
		encodePrefixes(node.OwnPrefixes4), encodePrefixes(node.OwnPrefixes6),
		node.Token, boolInt(node.Enabled), s.nowMS(),
	)
	if err != nil {
		if isUnique(err) {
			return Node{}, fmt.Errorf("%w: node name %q", ErrConflict, node.Name)
		}
		return Node{}, fmt.Errorf("store: create node: %w", err)
	}
	return node, nil
}

// Node returns a node by id.
func (s *DB) Node(ctx context.Context, id string) (Node, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
			id, name, asn, router_id, wireguard_public_key, endpoint_host, local_address,
			wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, token, enabled
		FROM nodes WHERE id = ?`, id)

	node, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, false, nil
	}
	if err != nil {
		return Node{}, false, err
	}
	return node, true, nil
}

// Nodes lists every node.
func (s *DB) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
			id, name, asn, router_id, wireguard_public_key, endpoint_host, local_address,
			wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, token, enabled
		FROM nodes ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var nodes []Node
	for rows.Next() {
		node, scanErr := scanNode(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		nodes = append(nodes, node)
	}
	return nodes, rows.Err()
}

// NodeIDs lists node ids in name order.
func (s *DB) NodeIDs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM nodes ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list node ids: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// CreatePeer inserts a peer, assigning an id when empty.
func (s *DB) CreatePeer(ctx context.Context, peer Peer) (Peer, error) {
	if peer.ID == "" {
		peer.ID = newID()
	}
	if peer.Status == "" {
		peer.Status = "approved"
	}
	now := s.nowMS()

	_, err := s.db.ExecContext(ctx, `INSERT INTO peers (
			id, node_id, asn, public_key, endpoint, mtu, peer_address,
			enable_ipv4, enable_ipv6, extended_next_hop,
			as_set, description, listen_port, status, created_at_ms, updated_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		peer.ID, peer.NodeID, peer.ASN, peer.PublicKey, peer.Endpoint, peer.MTU,
		peer.PeerAddress.String(), boolInt(peer.EnableIPv4), boolInt(peer.EnableIPv6),
		boolInt(peer.ExtendedNextHop), peer.ASSet, peer.Description, peer.ListenPort,
		peer.Status, now, now,
	)
	if err != nil {
		if isUnique(err) {
			return Peer{}, fmt.Errorf("%w: AS%d already peers on this node", ErrConflict, peer.ASN)
		}
		return Peer{}, fmt.Errorf("store: create peer: %w", err)
	}
	return peer, nil
}

// Peer returns a peer by id.
func (s *DB) Peer(ctx context.Context, id string) (Peer, bool, error) {
	row := s.db.QueryRowContext(ctx, `SELECT
			id, node_id, asn, public_key, endpoint, mtu, peer_address,
			enable_ipv4, enable_ipv6, extended_next_hop,
			as_set, description, listen_port, status
		FROM peers WHERE id = ?`, id)

	peer, err := scanPeer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, false, nil
	}
	if err != nil {
		return Peer{}, false, err
	}
	return peer, true, nil
}

// Peers lists the peers of one node.
func (s *DB) Peers(ctx context.Context, nodeID string) ([]Peer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
			id, node_id, asn, public_key, endpoint, mtu, peer_address,
			enable_ipv4, enable_ipv6, extended_next_hop,
			as_set, description, listen_port, status
		FROM peers WHERE node_id = ? ORDER BY asn`, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: list peers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var peers []Peer
	for rows.Next() {
		peer, scanErr := scanPeer(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		peers = append(peers, peer)
	}
	return peers, rows.Err()
}

// DeletePeer removes a peer and reports whether it existed.
func (s *DB) DeletePeer(ctx context.Context, id string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("store: delete peer: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: delete peer rows: %w", err)
	}
	return affected > 0, nil
}

// NextRevision increments and returns the desired revision for a node.
func (s *DB) NextRevision(ctx context.Context, nodeID string) (uint64, error) {
	var revision uint64
	err := s.db.QueryRowContext(ctx, `INSERT INTO node_runtime (node_id, revision, updated_at_ms)
		VALUES (?, 1, ?)
		ON CONFLICT(node_id) DO UPDATE SET revision = revision + 1, updated_at_ms = excluded.updated_at_ms
		RETURNING revision`, nodeID, s.nowMS()).Scan(&revision)
	if err != nil {
		return 0, fmt.Errorf("store: next revision for %s: %w", nodeID, err)
	}
	return revision, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanNode(row scanner) (Node, error) {
	var (
		node                   Node
		routerID, localAddress string
		prefixes4, prefixes6   string
		enabled                int
	)
	if err := row.Scan(
		&node.ID, &node.Name, &node.ASN, &routerID, &node.WireGuardPublicKey,
		&node.EndpointHost, &localAddress, &node.WireGuardDir, &node.BirdConfigDir,
		&node.BirdPeersDir, &prefixes4, &prefixes6, &node.Token, &enabled,
	); err != nil {
		return Node{}, err
	}

	parsedRouterID, err := netip.ParseAddr(routerID)
	if err != nil {
		return Node{}, fmt.Errorf("store: node %s router id: %w", node.ID, err)
	}
	parsedLocal, err := netip.ParseAddr(localAddress)
	if err != nil {
		return Node{}, fmt.Errorf("store: node %s local address: %w", node.ID, err)
	}
	if node.OwnPrefixes4, err = decodePrefixes(prefixes4); err != nil {
		return Node{}, err
	}
	if node.OwnPrefixes6, err = decodePrefixes(prefixes6); err != nil {
		return Node{}, err
	}

	node.RouterID = parsedRouterID
	node.LocalAddress = parsedLocal
	node.Enabled = enabled != 0
	return node, nil
}

func scanPeer(row scanner) (Peer, error) {
	var (
		peer    Peer
		address string
		ipv4    int
		ipv6    int
		nextHop int
	)
	if err := row.Scan(
		&peer.ID, &peer.NodeID, &peer.ASN, &peer.PublicKey, &peer.Endpoint, &peer.MTU,
		&address, &ipv4, &ipv6, &nextHop, &peer.ASSet, &peer.Description,
		&peer.ListenPort, &peer.Status,
	); err != nil {
		return Peer{}, err
	}

	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return Peer{}, fmt.Errorf("store: peer %s address: %w", peer.ID, err)
	}
	peer.PeerAddress = parsed
	peer.EnableIPv4 = ipv4 != 0
	peer.EnableIPv6 = ipv6 != 0
	peer.ExtendedNextHop = nextHop != 0
	return peer, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func isUnique(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "unique constraint")
}
