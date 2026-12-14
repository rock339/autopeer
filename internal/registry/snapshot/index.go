// Package snapshot turns a registry git tree into an immutable, indexed fact
// set.
package snapshot

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/rpsl"
)

// Blob is one regular file taken from a snapshot tree.
type Blob struct {
	Path string
	Data []byte
}

// Index is an immutable, indexed view of one registry commit. All methods are
// safe for concurrent readers.
type Index struct {
	info   registry.SnapshotInfo
	asns   map[uint32]registry.ASNFacts
	routes map[uint32][]registry.PrefixFact
	assets map[string][]string
}

// Build indexes the given blobs under one commit.
//
// Duplicate aut-num objects keep the last one seen (blobs are sorted by path,
// so the result is deterministic) and count as a conflict. Objects that look
// relevant but fail to parse are counted as skipped rather than aborting the
// snapshot.
func Build(commit string, blobs []Blob, parsedAt time.Time) (*Index, error) {
	if commit == "" {
		return nil, fmt.Errorf("snapshot: empty commit")
	}

	ordered := make([]Blob, len(blobs))
	copy(ordered, blobs)
	sort.Slice(ordered, func(a, b int) bool { return ordered[a].Path < ordered[b].Path })

	index := &Index{
		asns:   make(map[uint32]registry.ASNFacts),
		routes: make(map[uint32][]registry.PrefixFact),
		assets: make(map[string][]string),
	}
	stats := registry.Stats{}
	seenRoutes := make(map[string]bool)

	for _, blob := range ordered {
		if bytes.IndexByte(blob.Data, 0) >= 0 {
			continue
		}
		stats.Files++

		objects, warnings := rpsl.Parse(blob.Data)
		stats.Warnings += len(warnings)

		for _, object := range objects {
			stats.Objects++
			switch object.Type {
			case "aut-num":
				index.addASN(object, commit, parsedAt, &stats)
			case "route", "route6":
				index.addRoute(object, commit, seenRoutes, &stats)
			case "as-set":
				index.addASSet(object, &stats)
			}
		}
	}

	for asn := range index.routes {
		sortPrefixes(index.routes[asn])
	}

	stats.ASNs = len(index.asns)
	stats.Routes = len(seenRoutes)
	stats.ASSets = len(index.assets)

	index.info = registry.SnapshotInfo{
		ID:       commit,
		Commit:   commit,
		ParsedAt: parsedAt.UTC(),
		Stats:    stats,
	}
	return index, nil
}

func (i *Index) addASN(object rpsl.Object, commit string, parsedAt time.Time, stats *registry.Stats) {
	asn, err := registry.ParseASN(object.First("aut-num"))
	if err != nil {
		stats.Skipped++
		return
	}
	if _, exists := i.asns[asn]; exists {
		stats.Conflicts++
	}
	i.asns[asn] = registry.ASNFacts{
		ASN:        asn,
		ASName:     strings.TrimSpace(object.First("as-name")),
		MntBy:      cleanList(object.Values("mnt-by")),
		Source:     registry.SourceRegistry,
		SnapshotID: commit,
		FetchedAt:  parsedAt.UTC(),
	}
}

func (i *Index) addRoute(object rpsl.Object, commit string, seen map[string]bool, stats *registry.Stats) {
	rawPrefix := object.First(object.Type)
	prefix, err := netip.ParsePrefix(rawPrefix)
	if err != nil {
		stats.Skipped++
		return
	}
	origin, err := registry.ParseASN(object.First("origin"))
	if err != nil {
		stats.Skipped++
		return
	}
	prefix = prefix.Masked()

	key := prefix.String() + "|" + fmt.Sprint(origin)
	if seen[key] {
		return
	}
	seen[key] = true

	i.routes[origin] = append(i.routes[origin], registry.PrefixFact{
		Prefix:     prefix,
		Origin:     origin,
		MntBy:      cleanList(object.Values("mnt-by")),
		ROA:        registry.ROAUnknown,
		Source:     registry.SourceRegistry,
		SnapshotID: commit,
	})
}

func (i *Index) addASSet(object rpsl.Object, stats *registry.Stats) {
	name := normalizeASSet(object.First("as-set"))
	if name == "" {
		stats.Skipped++
		return
	}
	members := splitMembers(object.Values("members"))
	if _, exists := i.assets[name]; exists {
		stats.Conflicts++
	}
	i.assets[name] = members
}

// Info returns the snapshot metadata.
func (i *Index) Info() registry.SnapshotInfo {
	return i.info
}

// Commit returns the snapshot commit.
func (i *Index) Commit() string {
	return i.info.Commit
}

// Stats returns the parse statistics.
func (i *Index) Stats() registry.Stats {
	return i.info.Stats
}

// ASN returns the aut-num facts for asn.
func (i *Index) ASN(asn uint32) (registry.ASNFacts, bool) {
	facts, ok := i.asns[asn]
	return facts, ok
}

// Prefixes returns the route/route6 facts originated by asn, sorted by prefix.
// The returned slice must not be mutated.
func (i *Index) Prefixes(asn uint32) []registry.PrefixFact {
	return i.routes[asn]
}

// ASSetMembers returns the raw members of an as-set, or false when the object
// is absent.
func (i *Index) ASSetMembers(name string) ([]string, bool) {
	members, ok := i.assets[normalizeASSet(name)]
	return members, ok
}

func normalizeASSet(name string) string {
	return strings.ToUpper(strings.TrimSpace(name))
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

// splitMembers flattens the comma/whitespace separated members attribute.
func splitMembers(values []string) []string {
	var members []string
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			members = append(members, strings.Fields(part)...)
		}
	}
	return members
}

func sortPrefixes(facts []registry.PrefixFact) {
	sort.Slice(facts, func(a, b int) bool {
		return facts[a].Prefix.String() < facts[b].Prefix.String()
	})
}
