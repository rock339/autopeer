// Package protocol defines the JSON messages exchanged between the control
// plane and a node agent.
//
// The transport is HTTP with a bearer token per node: the agent long-polls for
// work and posts a report afterwards. Every work item carries a revision and a
// deadline, and reports echo the work id, so retries and duplicate deliveries
// are safe.
package protocol

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Version is the wire protocol version. Both sides reject anything else.
const Version = 1

// Limits applied to a work item before it is accepted.
const (
	MaxFiles     = 1024
	MaxFileSize  = 256 << 10
	MaxTotalSize = 8 << 20
)

// File is one managed file to write on the agent.
type File struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
}

// Work is one apply request for a node.
type Work struct {
	Version           int    `json:"version"`
	ID                string `json:"id"`
	NodeID            string `json:"node_id"`
	Revision          uint64 `json:"revision"`
	DeadlineUnixMilli int64  `json:"deadline_unix_milli"`
	Files             []File `json:"files"`
}

// Deadline returns the absolute time by which the agent must finish.
func (w Work) Deadline() time.Time {
	return time.UnixMilli(w.DeadlineUnixMilli)
}

// Validate rejects malformed work before it reaches an agent or the queue.
func (w Work) Validate() error {
	var problems []error
	if w.Version != Version {
		problems = append(problems, fmt.Errorf("unsupported protocol version %d", w.Version))
	}
	if strings.TrimSpace(w.NodeID) == "" {
		problems = append(problems, errors.New("node_id is required"))
	}
	if w.Revision == 0 {
		problems = append(problems, errors.New("revision must be positive"))
	}
	if w.DeadlineUnixMilli <= 0 {
		problems = append(problems, errors.New("deadline is required"))
	}
	if len(w.Files) == 0 {
		problems = append(problems, errors.New("work contains no files"))
	}
	if len(w.Files) > MaxFiles {
		problems = append(problems, fmt.Errorf("work contains more than %d files", MaxFiles))
	}
	total := 0
	seen := make(map[string]bool, len(w.Files))
	for _, file := range w.Files {
		if !strings.HasPrefix(file.Path, "/") {
			problems = append(problems, fmt.Errorf("file path %q must be absolute", file.Path))
			continue
		}
		if seen[file.Path] {
			problems = append(problems, fmt.Errorf("file path %q is duplicated", file.Path))
		}
		seen[file.Path] = true
		if len(file.Content) == 0 || len(file.Content) > MaxFileSize {
			problems = append(problems, fmt.Errorf("file %s has an invalid size", file.Path))
		}
		total += len(file.Content)
	}
	if total > MaxTotalSize {
		problems = append(problems, fmt.Errorf("work payload exceeds %d bytes", MaxTotalSize))
	}
	return errors.Join(problems...)
}

// Observed is the agent's self-reported state after applying work.
type Observed struct {
	Revision   uint64   `json:"revision"`
	Pending    bool     `json:"pending"`
	Dirty      bool     `json:"dirty"`
	Missing    []string `json:"missing,omitempty"`
	Mismatched []string `json:"mismatched,omitempty"`
}

// Report is the agent's answer to one work item.
type Report struct {
	Version           int      `json:"version"`
	NodeID            string   `json:"node_id"`
	WorkID            string   `json:"work_id"`
	Revision          uint64   `json:"revision"`
	Phase             string   `json:"phase"`
	OK                bool     `json:"ok"`
	Reverted          bool     `json:"reverted"`
	Unchanged         bool     `json:"unchanged"`
	Output            string   `json:"output,omitempty"`
	Observed          Observed `json:"observed"`
	ReportedUnixMilli int64    `json:"reported_unix_milli"`
}

// Validate rejects malformed reports.
func (r Report) Validate() error {
	var problems []error
	if r.Version != Version {
		problems = append(problems, fmt.Errorf("unsupported protocol version %d", r.Version))
	}
	if strings.TrimSpace(r.NodeID) == "" {
		problems = append(problems, errors.New("node_id is required"))
	}
	if strings.TrimSpace(r.WorkID) == "" {
		problems = append(problems, errors.New("work_id is required"))
	}
	if r.Revision == 0 {
		problems = append(problems, errors.New("revision must be positive"))
	}
	return errors.Join(problems...)
}
