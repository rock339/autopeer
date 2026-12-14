// Package facts joins the registry snapshot, the ROA table and the whois
// fallback into the single read-only view used by desired-state computation.
package facts

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/asset"
	"dn42-autopeer/internal/registry/roa"
	"dn42-autopeer/internal/registry/rpsl"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
)

// Options tunes the joined view.
type Options struct {
	// Assets bounds as-set expansion.
	Assets asset.Options
	// Now overrides the clock used for whois FetchedAt stamps.
	Now func() time.Time
}

// Facts is the read-only registry view. All methods are safe for concurrent
// readers.
type Facts struct {
	index  *snapshot.Index
	table  *roa.Table
	cache  *whois.Cache
	assets asset.Options
	now    func() time.Time
}

// New builds a view over an index, an optional ROA table and an optional whois
// cache. A nil table makes every ROA verdict unknown; a nil cache disables the
// whois fallback.
func New(index *snapshot.Index, table *roa.Table, cache *whois.Cache, opts Options) *Facts {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Facts{
		index:  index,
		table:  table,
		cache:  cache,
		assets: opts.Assets,
		now:    opts.Now,
	}
}

// Snapshot returns the metadata of the underlying snapshot.
func (f *Facts) Snapshot() registry.SnapshotInfo {
	if f.index == nil {
		return registry.SnapshotInfo{}
	}
	return f.index.Info()
}

// ROAStatus validates a prefix/origin pair against the ROA table.
func (f *Facts) ROAStatus(prefix netip.Prefix, origin uint32) registry.ROAStatus {
	return f.table.Check(prefix, origin)
}

// ASN returns aut-num facts, falling back to whois when the snapshot has no
// object for asn.
func (f *Facts) ASN(ctx context.Context, asn uint32) (registry.ASNFacts, error) {
	if f.index != nil {
		if found, ok := f.index.ASN(asn); ok {
			return found, nil
		}
	}
	if f.cache == nil {
		return registry.ASNFacts{}, fmt.Errorf("%w: AS%d", registry.ErrNotFound, asn)
	}

	body, err := f.cache.Lookup(ctx, fmt.Sprintf("AS%d", asn))
	if err != nil {
		return registry.ASNFacts{}, fmt.Errorf("facts: whois AS%d: %w", asn, err)
	}

	objects, _ := rpsl.Parse([]byte(body))
	for _, object := range objects {
		if object.Type != "aut-num" {
			continue
		}
		found, parseErr := registry.ParseASN(object.First("aut-num"))
		if parseErr != nil || found != asn {
			continue
		}
		return registry.ASNFacts{
			ASN:       asn,
			ASName:    strings.TrimSpace(object.First("as-name")),
			MntBy:     cleanList(object.Values("mnt-by")),
			Source:    registry.SourceWhois,
			FetchedAt: f.now().UTC(),
		}, nil
	}

	return registry.ASNFacts{}, fmt.Errorf("%w: AS%d", registry.ErrNotFound, asn)
}

// Prefixes returns the routes originated by asn with ROA verdicts filled in.
func (f *Facts) Prefixes(asn uint32) []registry.PrefixFact {
	if f.index == nil {
		return nil
	}

	routes := f.index.Prefixes(asn)
	result := make([]registry.PrefixFact, len(routes))
	for position, route := range routes {
		route.ROA = f.table.Check(route.Prefix, route.Origin)
		result[position] = route
	}
	return result
}

// ExpandASSet expands name and returns both the raw members and the origin
// ASNs. On depth/member limits the partial expansion is returned together with
// the error and Truncated set.
func (f *Facts) ExpandASSet(ctx context.Context, name string) (registry.ASSetFacts, error) {
	if f.index == nil {
		return registry.ASSetFacts{}, fmt.Errorf("%w: %s", registry.ErrNotFound, name)
	}

	expansion, err := asset.Expand(ctx, f.index, name, f.assets)
	result := registry.ASSetFacts{
		Name:       expansion.Name,
		Expanded:   expansion.Expanded,
		Truncated:  expansion.Truncated,
		SnapshotID: f.index.Commit(),
	}
	if raw, ok := f.index.ASSetMembers(name); ok {
		result.Members = toMembers(raw)
	}
	return result, err
}

func toMembers(raw []string) []registry.ASSetMember {
	members := make([]registry.ASSetMember, 0, len(raw))
	for _, token := range raw {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if asn, err := registry.ParseASN(token); err == nil {
			members = append(members, registry.ASSetMember{Name: token, ASN: asn})
			continue
		}
		members = append(members, registry.ASSetMember{Name: token})
	}
	return members
}

func cleanList(values []string) []string {
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			cleaned = append(cleaned, value)
		}
	}
	return cleaned
}
