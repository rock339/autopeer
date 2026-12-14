// Package dispatch turns a node's desired state into an agent work item.
package dispatch

import (
	"errors"
	"sort"
	"time"

	"dn42-autopeer/internal/control/pipeline"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/protocol"
)

// BuildWork renders state and wraps every file in one protocol message.
//
// Rendering stays on the control plane so the agent only has to substitute the
// local private key and swap files; both sides agree on the bytes through the
// revision in the managed headers.
func BuildWork(state desired.State, opts pipeline.Options, deadline time.Time) (protocol.Work, error) {
	if state.NodeID == "" {
		return protocol.Work{}, errors.New("dispatch: node id is required")
	}
	if state.Meta.Revision == 0 {
		return protocol.Work{}, errors.New("dispatch: revision must be positive")
	}

	rendered, err := pipeline.Render(state, opts)
	if err != nil {
		return protocol.Work{}, err
	}

	paths := make([]string, 0, len(rendered))
	for path := range rendered {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	files := make([]protocol.File, 0, len(paths))
	for _, path := range paths {
		files = append(files, protocol.File{Path: path, Content: rendered[path]})
	}

	work := protocol.Work{
		Version:           protocol.Version,
		NodeID:            state.NodeID,
		Revision:          state.Meta.Revision,
		DeadlineUnixMilli: deadline.UnixMilli(),
		Files:             files,
	}
	if err := work.Validate(); err != nil {
		return protocol.Work{}, err
	}
	return work, nil
}
