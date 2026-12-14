// Package pipeline wires desired-state building, rendering, applying and
// reconciliation into the minimal control-to-agent vertical slice.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/render/bird"
	"dn42-autopeer/internal/render/wireguard"
)

// Options describes where rendered files live. The directories must match the
// ones the Applier is allowed to write.
type Options struct {
	// Meta carries provenance into every generated file (ROA id, policy version).
	Meta desired.Meta
	// BirdConfigDir holds node.conf and policy.conf; peers live in BirdPeersDir.
	BirdConfigDir string
	BirdPeersDir  string
	WireGuardDir  string
	// WireGuardPrivateKey materialises the placeholder in rendered WireGuard
	// files. It never leaves the router; the control plane only renders it.
	WireGuardPrivateKey string
	Bird                bird.Options
	PortBase            uint16
	PortEnd             uint16
}

// Pipeline builds, renders, diffs and applies one node's desired state.
type Pipeline struct {
	applier *apply.Applier
	opts    Options
}

// New validates options and returns a pipeline.
func New(applier *apply.Applier, opts Options) (*Pipeline, error) {
	if applier == nil {
		return nil, errors.New("pipeline: applier is required")
	}
	if opts.BirdConfigDir == "" || opts.BirdPeersDir == "" || opts.WireGuardDir == "" {
		return nil, errors.New("pipeline: config directories are required")
	}
	if !wireguard.ValidKey(opts.WireGuardPrivateKey) {
		return nil, errors.New("pipeline: a valid WireGuard private key is required")
	}
	return &Pipeline{applier: applier, opts: opts}, nil
}

// Result summarises one run.
type Result struct {
	Revision  uint64
	Applied   bool
	Unchanged bool
	Reverted  bool
	Problems  []desired.Problem
	Output    string
	Status    apply.Status
}

// Run builds the desired state from control-plane records and facts, renders
// every managed file, applies only what changed, and verifies the result.
//
// Peers that fail validation are reported through Problems and left out; the
// rest of the node is still applied.
func (p *Pipeline) Run(ctx context.Context, node desired.NodeInput, peers []desired.PeerInput, facts desired.Facts, revision uint64) (Result, error) {
	if revision == 0 {
		return Result{}, errors.New("pipeline: revision must be positive")
	}

	state, problems, err := desired.Build(ctx, node, peers, facts, desired.BuildOptions{
		Revision: revision,
		Meta:     p.opts.Meta,
		PortBase: p.opts.PortBase,
		PortEnd:  p.opts.PortEnd,
	})
	if err != nil {
		return Result{}, err
	}

	rendered, err := p.render(state)
	if err != nil {
		return Result{}, err
	}
	for path, content := range rendered {
		rendered[path] = wireguard.Materialize(content, p.opts.WireGuardPrivateKey)
	}

	applied, err := p.applier.Applied()
	if err != nil {
		return Result{}, err
	}

	status, err := p.applier.Observe()
	if err != nil {
		return Result{}, err
	}
	if status.Pending {
		// A journal means the agent died mid-apply; roll it back before
		// deciding what to push.
		if recoverErr := p.applier.Recover(); recoverErr != nil {
			return Result{}, fmt.Errorf("pipeline: recover pending journal: %w", recoverErr)
		}
		status, err = p.applier.Observe()
		if err != nil {
			return Result{}, err
		}
	}

	force := append(append([]string{}, status.Mismatched...), status.Missing...)
	request, needed := apply.RequestFor(revision, rendered, applied, p.layout(), force)

	result := Result{Revision: revision, Problems: problems}
	if !needed {
		result.Unchanged = true
		result.Status = status
		return result, nil
	}

	response := p.applier.Apply(ctx, request)

	post, observeErr := p.applier.Observe()
	if observeErr != nil {
		return result, observeErr
	}
	result.Applied = response.OK
	result.Unchanged = response.Unchanged
	result.Reverted = response.Reverted
	result.Output = response.Output
	result.Status = post

	if !response.OK {
		return result, fmt.Errorf("pipeline: apply failed in phase %s: %s", response.Phase, response.Output)
	}
	if post.Dirty {
		return result, fmt.Errorf("pipeline: node still dirty after apply (pending=%v missing=%v mismatched=%v)",
			post.Pending, post.Missing, post.Mismatched)
	}
	return result, nil
}

// Status reports the agent's view of the node (revision, pending journal and
// drift), which the reconciler compares against the desired revision.
func (p *Pipeline) Status() (apply.Status, error) {
	return p.applier.Observe()
}

func (p *Pipeline) render(state desired.State) (map[string][]byte, error) {
	return Render(state, p.opts)
}

// Render produces every managed file for one node. It is a pure function of
// the desired state and options, and is shared by the local pipeline and the
// control-plane dispatcher that builds agent work.
func Render(state desired.State, opts Options) (map[string][]byte, error) {
	files := make(map[string][]byte, len(state.Peers)*2+2)

	nodeOptions := opts.Bird
	nodeOptions.ConfigDir = opts.BirdConfigDir

	nodeConfig, err := bird.RenderNode(state.Node, state.Meta, nodeOptions)
	if err != nil {
		return nil, err
	}
	files[filepath.Join(opts.BirdConfigDir, "node.conf")] = nodeConfig

	policy, err := bird.RenderPolicy(state.Node, state.Meta)
	if err != nil {
		return nil, err
	}
	files[filepath.Join(opts.BirdConfigDir, "policy.conf")] = policy

	for _, peer := range state.Peers {
		wireGuardConfig, renderErr := wireguard.RenderPeer(peer, state.Node, state.Meta)
		if renderErr != nil {
			return nil, renderErr
		}
		files[filepath.Join(opts.WireGuardDir, peer.Iface+".conf")] = wireGuardConfig

		birdConfig, renderErr := bird.RenderPeer(peer, state.Node, state.Meta, opts.Bird)
		if renderErr != nil {
			return nil, renderErr
		}
		files[filepath.Join(opts.BirdPeersDir, peer.Iface+".conf")] = birdConfig
	}

	return files, nil
}

func (p *Pipeline) layout() apply.Layout {
	return apply.Layout{
		WireGuardDir:  p.opts.WireGuardDir,
		BirdConfigDir: p.opts.BirdConfigDir,
		BirdPeersDir:  p.opts.BirdPeersDir,
	}
}
