package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// CreateSession stores a new session token and returns it.
func (s *DB) CreateSession(asn uint32, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	token := newID()
	now := s.nowMS()

	if _, err := s.db.Exec(`INSERT INTO sessions (token, asn, created_at_ms, expires_at_ms)
		VALUES (?, ?, ?, ?)`, token, asn, now, now+ttl.Milliseconds()); err != nil {
		return "", fmt.Errorf("store: create session: %w", err)
	}
	return token, nil
}

// Session resolves a token to its ASN, respecting expiry.
func (s *DB) Session(token string) (uint32, bool, error) {
	var asn uint32
	err := s.db.QueryRow(`SELECT asn FROM sessions WHERE token = ? AND expires_at_ms > ?`,
		token, s.nowMS()).Scan(&asn)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("store: session: %w", err)
	}
	return asn, true, nil
}

// DeleteSession removes a session token.
func (s *DB) DeleteSession(token string) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE token = ?`, token); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

// CreateChallenge stores a one-time login challenge.
func (s *DB) CreateChallenge(purpose string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	token := newID()
	now := s.nowMS()

	if _, err := s.db.Exec(`INSERT INTO auth_challenges (token, purpose, created_at_ms, expires_at_ms)
		VALUES (?, ?, ?, ?)`, token, purpose, now, now+ttl.Milliseconds()); err != nil {
		return "", fmt.Errorf("store: create challenge: %w", err)
	}
	return token, nil
}

// ConsumeChallenge marks a challenge used and reports whether it was valid.
func (s *DB) ConsumeChallenge(token, purpose string) (bool, error) {
	result, err := s.db.Exec(`UPDATE auth_challenges SET consumed_at_ms = ?
		WHERE token = ? AND purpose = ? AND consumed_at_ms = 0 AND expires_at_ms > ?`,
		s.nowMS(), token, purpose, s.nowMS())
	if err != nil {
		return false, fmt.Errorf("store: consume challenge: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume challenge rows: %w", err)
	}
	return affected == 1, nil
}

// PeersByASN lists every peer owned by an ASN.
func (s *DB) PeersByASN(ctx context.Context, asn uint32) ([]Peer, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT
			id, node_id, asn, public_key, endpoint, mtu, peer_address,
			enable_ipv4, enable_ipv6, extended_next_hop,
			as_set, description, listen_port, status
		FROM peers WHERE asn = ? ORDER BY node_id, id`, asn)
	if err != nil {
		return nil, fmt.Errorf("store: peers for AS%d: %w", asn, err)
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

// NodeRequest is a user-submitted node registration awaiting approval.
type NodeRequest struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	ASN           uint32    `json:"asn"`
	OwnerASN      uint32    `json:"owner_asn"`
	RouterID      string    `json:"router_id"`
	EndpointHost  string    `json:"endpoint_host,omitempty"`
	LocalAddress  string    `json:"local_address"`
	WireGuardDir  string    `json:"wireguard_dir"`
	BirdConfigDir string    `json:"bird_config_dir"`
	BirdPeersDir  string    `json:"bird_peers_dir"`
	OwnPrefixes4  []string  `json:"own_prefixes4,omitempty"`
	OwnPrefixes6  []string  `json:"own_prefixes6,omitempty"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

// CreateNodeRequest stores a pending node request.
func (s *DB) CreateNodeRequest(ctx context.Context, request NodeRequest) (NodeRequest, error) {
	if request.ID == "" {
		request.ID = newID()
	}
	if request.Status == "" {
		request.Status = "pending"
	}
	request.CreatedAt = s.now().UTC()

	_, err := s.db.ExecContext(ctx, `INSERT INTO node_requests (
			id, name, asn, owner_asn, router_id, endpoint_host, local_address,
			wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, status, created_at_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		request.ID, request.Name, request.ASN, request.OwnerASN, request.RouterID,
		request.EndpointHost, request.LocalAddress, request.WireGuardDir,
		request.BirdConfigDir, request.BirdPeersDir,
		encodeStrings(request.OwnPrefixes4), encodeStrings(request.OwnPrefixes6),
		request.Status, s.nowMS(),
	)
	if err != nil {
		return NodeRequest{}, fmt.Errorf("store: create node request: %w", err)
	}
	return request, nil
}

// NodeRequests lists requests, optionally filtered by status.
func (s *DB) NodeRequests(ctx context.Context, status string) ([]NodeRequest, error) {
	query := `SELECT id, name, asn, owner_asn, router_id, endpoint_host, local_address,
			wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, status, created_at_ms
		FROM node_requests`
	args := []any{}
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at_ms DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list node requests: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var requests []NodeRequest
	for rows.Next() {
		request, scanErr := scanNodeRequest(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// DecideNodeRequest approves or rejects a pending request. Approval creates the
// node and returns its agent token exactly once.
func (s *DB) DecideNodeRequest(_ context.Context, id string, approve bool) (Node, string, error) {
	var (
		node  Node
		token string
	)

	err := s.withTx(func(tx *sql.Tx) error {
		request, err := scanNodeRequest(tx.QueryRow(`SELECT id, name, asn, owner_asn, router_id,
			endpoint_host, local_address, wireguard_dir, bird_config_dir, bird_peers_dir,
			own_prefixes4_json, own_prefixes6_json, status, created_at_ms
			FROM node_requests WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: node request %s", ErrNotFound, id)
		}
		if err != nil {
			return err
		}
		if request.Status != "pending" {
			return fmt.Errorf("%w: node request already %s", ErrConflict, request.Status)
		}

		status := "rejected"
		if approve {
			status = "approved"
			token = newID()
			nodeID := newID()
			now := s.nowMS()
			if _, err := tx.Exec(`INSERT INTO nodes (
					id, name, asn, router_id, wireguard_public_key, endpoint_host, local_address,
					wireguard_dir, bird_config_dir, bird_peers_dir,
					own_prefixes4_json, own_prefixes6_json, token, enabled, created_at_ms
				) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				nodeID, request.Name, request.ASN, request.RouterID, "", request.EndpointHost,
				request.LocalAddress, request.WireGuardDir, request.BirdConfigDir,
				request.BirdPeersDir, encodeStrings(request.OwnPrefixes4),
				encodeStrings(request.OwnPrefixes6), token, 1, now,
			); err != nil {
				if isUnique(err) {
					return fmt.Errorf("%w: node name %q", ErrConflict, request.Name)
				}
				return err
			}

			routerID, _ := netip.ParseAddr(request.RouterID)
			localAddress, _ := netip.ParseAddr(request.LocalAddress)
			node = Node{
				ID:                 nodeID,
				Name:               request.Name,
				ASN:                request.ASN,
				RouterID:           routerID,
				LocalAddress:       localAddress,
				WireGuardDir:       request.WireGuardDir,
				BirdConfigDir:      request.BirdConfigDir,
				BirdPeersDir:       request.BirdPeersDir,
				OwnPrefixes4:       parsePrefixStrings(request.OwnPrefixes4),
				OwnPrefixes6:       parsePrefixStrings(request.OwnPrefixes6),
				EndpointHost:       request.EndpointHost,
				Token:              token,
				Enabled:            true,
				WireGuardPublicKey: "",
			}
		}

		if _, err := tx.Exec(`UPDATE node_requests SET status = ?, decided_at_ms = ? WHERE id = ?`,
			status, s.nowMS(), id); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return Node{}, "", err
	}
	return node, token, nil
}

func scanNodeRequest(row scanner) (NodeRequest, error) {
	var (
		request              NodeRequest
		prefixes4, prefixes6 string
		createdMS            int64
	)
	if err := row.Scan(
		&request.ID, &request.Name, &request.ASN, &request.OwnerASN, &request.RouterID,
		&request.EndpointHost, &request.LocalAddress, &request.WireGuardDir,
		&request.BirdConfigDir, &request.BirdPeersDir, &prefixes4, &prefixes6,
		&request.Status, &createdMS,
	); err != nil {
		return NodeRequest{}, err
	}
	request.OwnPrefixes4 = decodeStrings(prefixes4)
	request.OwnPrefixes6 = decodeStrings(prefixes6)
	request.CreatedAt = time.UnixMilli(createdMS).UTC()
	return request, nil
}
