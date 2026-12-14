// Package portal implements peer and node lifecycle use cases on top of the
// store, and hands the resulting desired state to the agent dispatcher.
package portal

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"dn42-autopeer/internal/control/dispatch"
	"dn42-autopeer/internal/control/pipeline"
	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/mail"
	"dn42-autopeer/internal/protocol"
	"dn42-autopeer/internal/render/bird"
)

// Errors callers map to HTTP status codes.
var (
	ErrNotFound     = errors.New("portal: not found")
	ErrNodeDisabled = errors.New("portal: node is disabled")
	ErrInvalid      = errors.New("portal: invalid input")
	ErrUnavailable  = errors.New("portal: registry facts are not ready")
)

// readiness is implemented by feeds that can report whether facts loaded.
type readiness interface {
	Ready() bool
}

func (s *Service) ensureFacts() error {
	if s.opts.Facts == nil {
		return nil
	}
	if feed, ok := s.opts.Facts.(readiness); ok && !feed.Ready() {
		return ErrUnavailable
	}
	return nil
}

// Dispatcher queues desired work for an agent; agentapi.Server implements it.
type Dispatcher interface {
	Enqueue(work protocol.Work) (string, error)
}

// Options configures the service.
type Options struct {
	Store      *store.DB
	Dispatcher Dispatcher
	// Facts is the registry view used to validate peers; nil degrades to
	// "unknown" (no ASN/as-set checks, no ROA verdicts).
	Facts desired.Facts
	// Meta stamps provenance into generated files.
	Meta desired.Meta
	// Deadline is the agent apply deadline; defaults to 45s.
	Deadline time.Duration
	Now      func() time.Time
	Bird     bird.Options
	// Mailer delivers account notifications; defaults to a log sender.
	Mailer mail.Sender
}

// Service owns node/peer lifecycle and dispatch.
type Service struct {
	opts Options
}

// New validates options.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("portal: store is required")
	}
	if opts.Dispatcher == nil {
		return nil, errors.New("portal: dispatcher is required")
	}
	if opts.Deadline <= 0 {
		opts.Deadline = 45 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Mailer == nil {
		opts.Mailer = mail.Default()
	}
	return &Service{opts: opts}, nil
}

// mailer returns the configured notification sender.
func (s *Service) mailer() mail.Sender { return s.opts.Mailer }

// Result summarises one dispatch.
type Result struct {
	Revision uint64            `json:"revision"`
	WorkID   string            `json:"work_id"`
	Files    int               `json:"files"`
	Problems []desired.Problem `json:"problems,omitempty"`
}

// CreateNode stores a node record.
func (s *Service) CreateNode(ctx context.Context, node store.Node) (store.Node, error) {
	if err := ValidateNode(node); err != nil {
		return store.Node{}, fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	return s.opts.Store.CreateNode(ctx, node)
}

// Nodes lists nodes.
func (s *Service) Nodes(ctx context.Context) ([]store.Node, error) {
	return s.opts.Store.Nodes(ctx)
}

// Peers lists peers of a node.
func (s *Service) Peers(ctx context.Context, nodeID string) ([]store.Peer, error) {
	if _, ok, err := s.opts.Store.Node(ctx, nodeID); err != nil {
		return nil, err
	} else if !ok {
		return nil, fmt.Errorf("%w: node %s", ErrNotFound, nodeID)
	}
	return s.opts.Store.Peers(ctx, nodeID)
}

// CreatePeer stores a peer and dispatches the new desired state.
func (s *Service) CreatePeer(ctx context.Context, peer store.Peer) (store.Peer, Result, error) {
	if err := s.ensureFacts(); err != nil {
		return store.Peer{}, Result{}, err
	}

	node, ok, err := s.opts.Store.Node(ctx, peer.NodeID)
	if err != nil {
		return store.Peer{}, Result{}, err
	}
	if !ok {
		return store.Peer{}, Result{}, fmt.Errorf("%w: node %s", ErrNotFound, peer.NodeID)
	}
	if !node.Enabled {
		return store.Peer{}, Result{}, ErrNodeDisabled
	}
	if peer.ASSet != "" && s.opts.Facts == nil {
		return store.Peer{}, Result{}, fmt.Errorf("%w: as-set requires registry facts", ErrInvalid)
	}

	if peer.MTU == 0 {
		peer.MTU = desired.DefaultMTU
	}
	if err := validatePeer(peer); err != nil {
		return store.Peer{}, Result{}, fmt.Errorf("%w: %s", ErrInvalid, err)
	}

	stored, err := s.opts.Store.CreatePeer(ctx, peer)
	if err != nil {
		return store.Peer{}, Result{}, err
	}

	result, err := s.ReconcileNode(ctx, peer.NodeID)
	if err != nil {
		return stored, result, err
	}
	return stored, result, nil
}

// DeletePeer removes a peer and dispatches the new desired state.
func (s *Service) DeletePeer(ctx context.Context, peerID string) (Result, error) {
	if err := s.ensureFacts(); err != nil {
		return Result{}, err
	}

	peer, ok, err := s.opts.Store.Peer(ctx, peerID)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{}, fmt.Errorf("%w: peer %s", ErrNotFound, peerID)
	}
	if _, err := s.opts.Store.DeletePeer(ctx, peerID); err != nil {
		return Result{}, err
	}
	return s.ReconcileNode(ctx, peer.NodeID)
}

// ReconcileNode rebuilds the desired state from stored records and enqueues it.
func (s *Service) ReconcileNode(ctx context.Context, nodeID string) (Result, error) {
	if err := s.ensureFacts(); err != nil {
		return Result{}, err
	}

	node, ok, err := s.opts.Store.Node(ctx, nodeID)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{}, fmt.Errorf("%w: node %s", ErrNotFound, nodeID)
	}

	peers, err := s.opts.Store.Peers(ctx, nodeID)
	if err != nil {
		return Result{}, err
	}

	revision, err := s.opts.Store.NextRevision(ctx, nodeID)
	if err != nil {
		return Result{}, err
	}

	inputs := make([]desired.PeerInput, 0, len(peers))
	for _, peer := range peers {
		inputs = append(inputs, peerInput(peer))
	}

	state, problems, err := desired.Build(ctx, nodeInput(node), inputs, s.opts.Facts, desired.BuildOptions{
		Revision: revision,
		Meta:     s.opts.Meta,
	})
	if err != nil {
		return Result{}, err
	}

	work, err := dispatch.BuildWork(state, pipeline.Options{
		Meta:          s.opts.Meta,
		BirdConfigDir: node.BirdConfigDir,
		BirdPeersDir:  node.BirdPeersDir,
		WireGuardDir:  node.WireGuardDir,
		Bird:          s.opts.Bird,
	}, s.opts.Now().Add(s.opts.Deadline))
	if err != nil {
		return Result{}, err
	}

	workID, err := s.opts.Dispatcher.Enqueue(work)
	if err != nil {
		return Result{}, err
	}

	return Result{
		Revision: revision,
		WorkID:   workID,
		Files:    len(work.Files),
		Problems: problems,
	}, nil
}

// NodeRequests lists node registration requests.
func (s *Service) NodeRequests(ctx context.Context, status string) ([]store.NodeRequest, error) {
	return s.opts.Store.NodeRequests(ctx, status)
}

// DecideNodeRequest approves or rejects a node request.
func (s *Service) DecideNodeRequest(ctx context.Context, id string, approve bool) (store.Node, string, error) {
	return s.opts.Store.DecideNodeRequest(ctx, id, approve)
}

// DeadJobs returns dead-lettered jobs for a node plus its last report.
func (s *Service) DeadJobs(ctx context.Context, nodeID string) ([]queue.Task, protocol.Report, bool, error) {
	if _, ok, err := s.opts.Store.Node(ctx, nodeID); err != nil {
		return nil, protocol.Report{}, false, err
	} else if !ok {
		return nil, protocol.Report{}, false, fmt.Errorf("%w: node %s", ErrNotFound, nodeID)
	}
	tasks, err := s.opts.Store.Dead(nodeID)
	if err != nil {
		return nil, protocol.Report{}, false, err
	}
	report, hasReport, err := s.opts.Store.Report(nodeID)
	if err != nil {
		return nil, protocol.Report{}, false, err
	}
	return tasks, report, hasReport, nil
}

// RotateNodeToken issues a new agent token and invalidates the old one.
func (s *Service) RotateNodeToken(ctx context.Context, nodeID string) (string, error) {
	token, err := s.opts.Store.RotateNodeToken(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: node %s", ErrNotFound, nodeID)
	}
	return token, err
}

func nodeInput(node store.Node) desired.NodeInput {
	return desired.NodeInput{
		NodeID:             node.ID,
		Name:               node.Name,
		ASN:                node.ASN,
		RouterID:           node.RouterID,
		WireGuardPublicKey: node.WireGuardPublicKey,
		EndpointHost:       node.EndpointHost,
		LocalAddress:       node.LocalAddress,
		OwnPrefixes4:       node.OwnPrefixes4,
		OwnPrefixes6:       node.OwnPrefixes6,
	}
}

func peerInput(peer store.Peer) desired.PeerInput {
	return desired.PeerInput{
		ID:              peer.ID,
		ASN:             peer.ASN,
		PublicKey:       peer.PublicKey,
		Endpoint:        peer.Endpoint,
		MTU:             peer.MTU,
		PeerAddress:     peer.PeerAddress,
		EnableIPv4:      peer.EnableIPv4,
		EnableIPv6:      peer.EnableIPv6,
		ExtendedNextHop: peer.ExtendedNextHop,
		ASSet:           peer.ASSet,
		Description:     peer.Description,
		ListenPort:      peer.ListenPort,
	}
}

func validatePeer(peer store.Peer) error {
	if peer.ASN == 0 {
		return errors.New("portal: peer ASN is required")
	}
	if !desired.ValidWireGuardKey(peer.PublicKey) {
		return errors.New("portal: peer public key must be a 44-character base64 key")
	}
	if !desired.ValidTunnelAddress(peer.PeerAddress) {
		return errors.New("portal: peer address must be an IPv6 link-local or ULA")
	}
	if peer.MTU < desired.MinMTU || peer.MTU > desired.MaxMTU {
		return fmt.Errorf("portal: peer MTU must be between %d and %d", desired.MinMTU, desired.MaxMTU)
	}
	if !peer.EnableIPv4 && !peer.EnableIPv6 {
		return errors.New("portal: enable at least one address family")
	}
	if peer.EnableIPv4 && !peer.ExtendedNextHop {
		return errors.New("portal: IPv4 requires extended next hop on an IPv6-only transport")
	}
	if peer.Endpoint != "" {
		if err := desired.ValidEndpoint(peer.Endpoint); err != nil {
			return fmt.Errorf("portal: %w", err)
		}
	}
	return nil
}

// ValidateNode checks the fields a node record needs before it is stored.
func ValidateNode(node store.Node) error {
	var problems []error
	if strings.TrimSpace(node.Name) == "" {
		problems = append(problems, errors.New("node name is required"))
	}
	if node.ASN == 0 {
		problems = append(problems, errors.New("node ASN is required"))
	}
	if !node.RouterID.IsValid() || !node.RouterID.Is4() {
		problems = append(problems, errors.New("node router_id must be an IPv4 address"))
	}
	if !desired.ValidTunnelAddress(node.LocalAddress) {
		problems = append(problems, errors.New("node local_address must be an IPv6 link-local or ULA"))
	}
	if node.WireGuardPublicKey != "" && !desired.ValidWireGuardKey(node.WireGuardPublicKey) {
		problems = append(problems, errors.New("node wireguard_public_key must be a 44-character base64 key"))
	}
	if node.EndpointHost != "" && strings.ContainsAny(node.EndpointHost, " \t\r\n\"/") {
		problems = append(problems, errors.New("node endpoint_host contains unsupported characters"))
	}
	for name, path := range map[string]string{
		"wireguard_dir":   node.WireGuardDir,
		"bird_config_dir": node.BirdConfigDir,
		"bird_peers_dir":  node.BirdPeersDir,
	} {
		if path == "" {
			problems = append(problems, fmt.Errorf("node %s is required", name))
			continue
		}
		if !filepath.IsAbs(path) {
			problems = append(problems, fmt.Errorf("node %s must be absolute", name))
		}
	}
	if strings.TrimSpace(node.Token) == "" {
		problems = append(problems, errors.New("node token is required"))
	}
	for _, prefix := range append(append([]netip.Prefix{}, node.OwnPrefixes4...), node.OwnPrefixes6...) {
		if !prefix.IsValid() {
			problems = append(problems, fmt.Errorf("node has an invalid prefix %q", prefix))
		}
	}
	return errors.Join(problems...)
}
