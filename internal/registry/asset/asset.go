// Package asset expands dn42 as-set objects into the set of origin ASNs they
// cover.
package asset

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"dn42-autopeer/internal/registry"
)

// Expansion errors. Depth and member limits also set Result.Truncated so a
// caller can decide between "ask a human" and "accept the partial set".
var (
	ErrUnknownASSet = errors.New("asset: as-set not found")
	ErrUnsupported  = errors.New("asset: unsupported as-set member")
	ErrDepth        = errors.New("asset: as-set nesting too deep")
	ErrMembers      = errors.New("asset: as-set expansion too large")
)

// Default limits keep a hostile or broken as-set from consuming unbounded
// time and memory.
const (
	DefaultMaxDepth   = 16
	DefaultMaxMembers = 4096
)

// MemberSource resolves one as-set name to its raw members.
type MemberSource interface {
	ASSetMembers(name string) ([]string, bool)
}

// Options bounds the expansion.
type Options struct {
	MaxDepth   int
	MaxMembers int
}

func (o Options) withDefaults() Options {
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxMembers <= 0 {
		o.MaxMembers = DefaultMaxMembers
	}
	return o
}

// Result is the expansion of one as-set.
type Result struct {
	Name      string
	Expanded  []uint32
	Truncated bool
}

// Expand walks an as-set depth-first breadth-wise, collecting ASN members.
//
// Cycles are tolerated (a set is visited once). Nested sets beyond MaxDepth or
// more than MaxMembers origins stop the walk and are reported through
// ErrDepth/ErrMembers with Truncated set; unknown or unsupported members are
// hard errors because silently dropping them would make the resulting origin
// allowlist wrong in ways operators cannot see.
func Expand(ctx context.Context, source MemberSource, name string, opts Options) (result Result, err error) {
	opts = opts.withDefaults()
	result = Result{Name: normalize(name)}
	if result.Name == "" {
		return result, fmt.Errorf("%w: empty name", ErrUnknownASSet)
	}

	expanded := make(map[uint32]bool)
	defer func() {
		result.Expanded = sortedASNs(expanded)
	}()

	type level struct {
		name  string
		depth int
	}

	visited := map[string]bool{result.Name: true}
	queue := []level{{name: result.Name}}

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return result, err
		}

		current := queue[0]
		queue = queue[1:]

		members, ok := source.ASSetMembers(current.name)
		if !ok {
			return result, fmt.Errorf("%w: %s", ErrUnknownASSet, current.name)
		}

		for _, raw := range members {
			member := strings.TrimSpace(raw)
			if member == "" {
				continue
			}

			// "AS123:AS-FOO" members express a subset of AS-FOO. Expanding the
			// whole set would over-approximate the allowlist, so refuse it.
			if strings.Contains(member, ":") {
				return result, fmt.Errorf("%w: member %q of %s", ErrUnsupported, member, current.name)
			}

			if asn, err := registry.ParseASN(member); err == nil {
				if expanded[asn] {
					continue
				}
				expanded[asn] = true
				if len(expanded) > opts.MaxMembers {
					result.Truncated = true
					return result, fmt.Errorf("%w: more than %d origins", ErrMembers, opts.MaxMembers)
				}
				continue
			}

			setName := normalize(member)
			if !strings.HasPrefix(setName, "AS-") {
				return result, fmt.Errorf("%w: member %q of %s", ErrUnsupported, member, current.name)
			}
			if visited[setName] {
				continue
			}
			if current.depth+1 > opts.MaxDepth {
				result.Truncated = true
				return result, fmt.Errorf("%w: %s", ErrDepth, setName)
			}
			visited[setName] = true
			queue = append(queue, level{name: setName, depth: current.depth + 1})
		}
	}

	return result, nil
}

func normalize(name string) string {
	return strings.ToUpper(strings.TrimSpace(name))
}

func sortedASNs(set map[uint32]bool) []uint32 {
	asns := make([]uint32, 0, len(set))
	for asn := range set {
		asns = append(asns, asn)
	}
	slices.Sort(asns)
	return asns
}
