// Package reconcile decides whether a node's agent must apply a new desired
// state, based on the revision and drift it reports.
package reconcile

import (
	"fmt"
	"slices"
)

// Desired is what the control plane wants on a node.
type Desired struct {
	Revision uint64
}

// Observed is what the agent reports about itself.
type Observed struct {
	Revision   uint64
	Pending    bool
	Dirty      bool
	Missing    []string
	Mismatched []string
}

// Decision tells the caller what to do next.
type Decision struct {
	Apply        bool
	RecoverFirst bool
	Reasons      []string
}

// Decide compares desired and observed state.
//
// A pending journal always wins: the agent may have died mid-apply, so it must
// recover before anything new is pushed. Revision equality alone is not
// enough, because a file can drift without the revision changing.
func Decide(desired Desired, observed Observed) Decision {
	var reasons []string

	if observed.Pending {
		return Decision{
			Apply:        true,
			RecoverFirst: true,
			Reasons:      []string{"agent has a pending apply journal"},
		}
	}

	if desired.Revision == 0 {
		return Decision{Reasons: []string{"no desired revision yet"}}
	}

	if observed.Revision != desired.Revision {
		reasons = append(reasons, fmt.Sprintf("revision %d -> %d", observed.Revision, desired.Revision))
	}
	if observed.Dirty {
		reasons = append(reasons, "agent reports drift")
	}
	for _, path := range observed.Missing {
		reasons = append(reasons, "missing "+path)
	}
	for _, path := range observed.Mismatched {
		reasons = append(reasons, "modified "+path)
	}

	slices.Sort(reasons)
	if len(reasons) == 0 {
		return Decision{Reasons: []string{"in sync"}}
	}
	return Decision{Apply: true, Reasons: reasons}
}
