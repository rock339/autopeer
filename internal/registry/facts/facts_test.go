package facts_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/facts"
	"dn42-autopeer/internal/registry/roa"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/registry/whois"
)

const (
	autNum = `aut-num:            AS4242420090
as-name:            EXAMPLE-AS
mnt-by:             EXAMPLE-MNT
source:             DN42
`
	routeValid = `route:              172.20.90.0/24
origin:             AS4242420090
`
	routeInvalid = `route:              172.20.91.0/24
origin:             AS4242420090
`
	routeUnknown = `route:              172.20.92.0/24
origin:             AS4242420090
`
	asSet = `as-set:             AS-EXAMPLE
members:            AS4242420091, AS-EXAMPLE-LEAF
`
	asSetLeaf = `as-set:             AS-EXAMPLE-LEAF
members:            AS4242420092
`
)

func buildIndex(t *testing.T) *snapshot.Index {
	t.Helper()

	index, err := snapshot.Build("feedface", []snapshot.Blob{
		{Path: "data/aut-num/AS4242420090", Data: []byte(autNum)},
		{Path: "data/route/172.20.90.0_24", Data: []byte(routeValid)},
		{Path: "data/route/172.20.91.0_24", Data: []byte(routeInvalid)},
		{Path: "data/route/172.20.92.0_24", Data: []byte(routeUnknown)},
		{Path: "data/as-set/AS-EXAMPLE", Data: []byte(asSet)},
		{Path: "data/as-set/AS-EXAMPLE-LEAF", Data: []byte(asSetLeaf)},
	}, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return index
}

func buildTable(t *testing.T) *roa.Table {
	t.Helper()

	table, err := roa.ParseJSON(strings.NewReader(`[
		{"prefix": "172.20.90.0/24", "maxLength": 24, "asn": 4242420090},
		{"prefix": "172.20.91.0/24", "maxLength": 24, "asn": 4242420999}
	]`))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	return table
}

func TestASNUsesSnapshotFirst(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})

	got, err := view.ASN(context.Background(), 4242420090)
	if err != nil {
		t.Fatalf("ASN: %v", err)
	}
	if got.Source != registry.SourceRegistry || got.ASName != "EXAMPLE-AS" {
		t.Fatalf("unexpected facts: %+v", got)
	}
}

func TestASNFallsBackToWhois(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		buffer := make([]byte, 256)
		_, _ = conn.Read(buffer)
		_, _ = conn.Write([]byte("aut-num: AS4242420999\nas-name: WHOIS-AS\nmnt-by: WHOIS-MNT\n"))
		_ = conn.Close()
	}()

	client := &whois.Client{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, listener.Addr().String())
		},
		Timeout: 2 * time.Second,
	}
	fixed := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	view := facts.New(buildIndex(t), nil, whois.NewCache(client, time.Hour), facts.Options{
		Now: func() time.Time { return fixed },
	})

	got, err := view.ASN(context.Background(), 4242420999)
	if err != nil {
		t.Fatalf("ASN: %v", err)
	}
	if got.Source != registry.SourceWhois || got.ASName != "WHOIS-AS" {
		t.Fatalf("unexpected whois facts: %+v", got)
	}
	if !got.FetchedAt.Equal(fixed) {
		t.Fatalf("fetched at = %s, want %s", got.FetchedAt, fixed)
	}
}

func TestASNMissingWithoutWhois(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})

	_, err := view.ASN(context.Background(), 4242420777)
	if !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestPrefixesFillROAStatus(t *testing.T) {
	view := facts.New(buildIndex(t), buildTable(t), nil, facts.Options{})

	prefixes := view.Prefixes(4242420090)
	if len(prefixes) != 3 {
		t.Fatalf("prefixes = %v", prefixes)
	}

	statuses := map[string]registry.ROAStatus{}
	for _, prefix := range prefixes {
		statuses[prefix.Prefix.String()] = prefix.ROA
	}

	want := map[string]registry.ROAStatus{
		"172.20.90.0/24": registry.ROAValid,
		"172.20.91.0/24": registry.ROAInvalid,
		"172.20.92.0/24": registry.ROAUnknown,
	}
	for prefix, status := range want {
		if statuses[prefix] != status {
			t.Errorf("%s = %q, want %q", prefix, statuses[prefix], status)
		}
	}
}

func TestPrefixesWithoutTableAreUnknown(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})
	for _, prefix := range view.Prefixes(4242420090) {
		if prefix.ROA != registry.ROAUnknown {
			t.Fatalf("%s = %q, want unknown", prefix.Prefix, prefix.ROA)
		}
	}
}

func TestExpandASSet(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})

	got, err := view.ExpandASSet(context.Background(), "as-example")
	if err != nil {
		t.Fatalf("ExpandASSet: %v", err)
	}
	if got.Name != "AS-EXAMPLE" {
		t.Fatalf("name = %q", got.Name)
	}
	want := []uint32{4242420091, 4242420092}
	if len(got.Expanded) != len(want) || got.Expanded[0] != want[0] || got.Expanded[1] != want[1] {
		t.Fatalf("expanded = %v, want %v", got.Expanded, want)
	}
	if len(got.Members) != 2 || got.Members[0].ASN != 4242420091 || got.Members[1].Name != "AS-EXAMPLE-LEAF" {
		t.Fatalf("members = %+v", got.Members)
	}
	if got.SnapshotID != "feedface" {
		t.Fatalf("snapshot = %q", got.SnapshotID)
	}
}

func TestExpandASSetMissing(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})

	_, err := view.ExpandASSet(context.Background(), "AS-MISSING")
	if err == nil {
		t.Fatal("expected error for missing as-set")
	}
}

func TestSnapshotInfo(t *testing.T) {
	view := facts.New(buildIndex(t), nil, nil, facts.Options{})
	info := view.Snapshot()
	if info.Commit != "feedface" || info.Stats.ASNs != 1 || info.Stats.ASSets != 2 {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestROAStatusDirect(t *testing.T) {
	view := facts.New(buildIndex(t), buildTable(t), nil, facts.Options{})
	if got := view.ROAStatus(netip.MustParsePrefix("172.20.90.0/24"), 4242420090); got != registry.ROAValid {
		t.Fatalf("ROAStatus = %q", got)
	}
}
