package snapshot_test

import (
	"testing"
	"time"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/snapshot"
)

const autNum = `aut-num:            AS4242420090
as-name:            EXAMPLE-AS
descr:              Example network
mnt-by:             EXAMPLE-MNT
source:             DN42
`

const route4 = `route:              172.20.90.0/24
origin:             AS4242420090
mnt-by:             EXAMPLE-MNT
source:             DN42
`

const route6 = `route6:             fd42:90::/48
origin:             AS4242420090
mnt-by:             EXAMPLE-MNT
source:             DN42
`

const asSet = `as-set:             AS-EXAMPLE
members:            AS4242420091, AS4242420092
mnt-by:             EXAMPLE-MNT
source:             DN42
`

func TestBuildIndexesObjects(t *testing.T) {
	parsedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	index, err := snapshot.Build("deadbeef", []snapshot.Blob{
		{Path: "data/as-set/AS-EXAMPLE", Data: []byte(asSet)},
		{Path: "data/aut-num/AS4242420090", Data: []byte(autNum)},
		{Path: "data/route/172.20.90.0_24", Data: []byte(route4)},
		{Path: "data/route6/fd42:90::_48", Data: []byte(route6)},
	}, parsedAt)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	info := index.Info()
	if info.ID != "deadbeef" || !info.ParsedAt.Equal(parsedAt) {
		t.Fatalf("unexpected info: %+v", info)
	}
	if info.Stats.Files != 4 || info.Stats.ASNs != 1 || info.Stats.Routes != 2 || info.Stats.ASSets != 1 {
		t.Fatalf("unexpected stats: %+v", info.Stats)
	}
	if info.Stats.Skipped != 0 || info.Stats.Conflicts != 0 {
		t.Fatalf("unexpected skip/conflict counts: %+v", info.Stats)
	}

	facts, ok := index.ASN(4242420090)
	if !ok {
		t.Fatal("ASN not indexed")
	}
	if facts.ASName != "EXAMPLE-AS" || len(facts.MntBy) != 1 || facts.Source != registry.SourceRegistry {
		t.Fatalf("unexpected ASN facts: %+v", facts)
	}

	prefixes := index.Prefixes(4242420090)
	if len(prefixes) != 2 {
		t.Fatalf("prefixes = %v", prefixes)
	}
	if prefixes[0].Prefix.String() != "172.20.90.0/24" || prefixes[1].Prefix.String() != "fd42:90::/48" {
		t.Fatalf("prefixes not sorted: %v", prefixes)
	}
	if prefixes[0].ROA != registry.ROAUnknown {
		t.Fatalf("route ROA = %q, want unknown", prefixes[0].ROA)
	}

	members, ok := index.ASSetMembers("as-example")
	if !ok || len(members) != 2 || members[1] != "AS4242420092" {
		t.Fatalf("members = %v, ok = %v", members, ok)
	}
}

func TestBuildCountsSkippedAndConflicts(t *testing.T) {
	badRoute := `route:              500.1.2.0/24
origin:             AS4242420090
`
	badOrigin := `route:              172.20.91.0/24
origin:             AS-NOT-NUMERIC
`
	duplicate := `aut-num:            AS4242420090
as-name:            OTHER-AS
`

	index, err := snapshot.Build("cafe", []snapshot.Blob{
		{Path: "a", Data: []byte(autNum)},
		{Path: "b", Data: []byte(duplicate)},
		{Path: "c", Data: []byte(badRoute)},
		{Path: "d", Data: []byte(badOrigin)},
		{Path: "e", Data: []byte("not rpsl at all\n")},
	}, time.Now())
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	stats := index.Stats()
	if stats.Skipped != 2 {
		t.Fatalf("skipped = %d, want 2", stats.Skipped)
	}
	if stats.Conflicts != 1 {
		t.Fatalf("conflicts = %d, want 1", stats.Conflicts)
	}
	if stats.Warnings != 1 {
		t.Fatalf("warnings = %d, want 1", stats.Warnings)
	}

	facts, _ := index.ASN(4242420090)
	if facts.ASName != "OTHER-AS" {
		t.Fatalf("duplicate aut-num did not win by path order: %+v", facts)
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	parsedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	blobs := []snapshot.Blob{
		{Path: "data/route/172.20.90.0_24", Data: []byte(route4)},
		{Path: "data/aut-num/AS4242420090", Data: []byte(autNum)},
	}

	first, err := snapshot.Build("abc", blobs, parsedAt)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	second, err := snapshot.Build("abc", []snapshot.Blob{blobs[1], blobs[0]}, parsedAt)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if first.Info() != second.Info() {
		t.Fatalf("info differs: %+v vs %+v", first.Info(), second.Info())
	}
	if got, want := first.Prefixes(4242420090)[0].Prefix, second.Prefixes(4242420090)[0].Prefix; got != want {
		t.Fatalf("prefix differs: %s vs %s", got, want)
	}
}
