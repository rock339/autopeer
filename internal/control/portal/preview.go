package portal

import (
	"context"
	"fmt"

	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
)

// Preview is the operator-side view shown before a peer is created.
type Preview struct {
	Node            store.Node
	Peer            store.Peer
	OurASN          uint32
	OurLinkLocal    string
	OurPublicKey    string
	OurEndpointHost string
	MTU             int
	Origins         []uint32
}

// PreviewPeer validates a prospective peer and returns our side of the
// peering without persisting or dispatching anything.
func (s *Service) PreviewPeer(ctx context.Context, peer store.Peer) (Preview, error) {
	if err := s.ensureFacts(); err != nil {
		return Preview{}, err
	}

	node, ok, err := s.opts.Store.Node(ctx, peer.NodeID)
	if err != nil {
		return Preview{}, err
	}
	if !ok {
		return Preview{}, fmt.Errorf("%w: node %s", ErrNotFound, peer.NodeID)
	}
	if !node.Enabled {
		return Preview{}, ErrNodeDisabled
	}
	if peer.MTU == 0 {
		peer.MTU = desired.DefaultMTU
	}
	if err := validatePeer(peer); err != nil {
		return Preview{}, fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	if peer.ASSet != "" && s.opts.Facts == nil {
		return Preview{}, fmt.Errorf("%w: as-set requires registry facts", ErrInvalid)
	}

	origins := []uint32{peer.ASN}
	if peer.ASSet != "" {
		expansion, expandErr := s.opts.Facts.ExpandASSet(ctx, peer.ASSet)
		if expandErr != nil {
			return Preview{}, fmt.Errorf("%w: %s", ErrInvalid, expandErr)
		}
		if len(expansion.Expanded) == 0 {
			return Preview{}, fmt.Errorf("%w: as-set %s expands to no ASNs", ErrInvalid, peer.ASSet)
		}
		origins = expansion.Expanded
	}

	return Preview{
		Node:            node,
		Peer:            peer,
		OurASN:          node.ASN,
		OurLinkLocal:    node.LocalAddress.String(),
		OurPublicKey:    node.WireGuardPublicKey,
		OurEndpointHost: node.EndpointHost,
		MTU:             peer.MTU,
		Origins:         origins,
	}, nil
}
