package roa_test

import (
	"net/netip"
	"strings"
	"testing"

	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/roa"
)

func mustTable(t *testing.T, body string) *roa.Table {
	t.Helper()
	table, err := roa.ParseJSON(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	return table
}

func TestParseArrayWithNumericFields(t *testing.T) {
	table := mustTable(t, `[
		{"prefix": "172.20.0.0/24", "maxLength": 24, "asn": 4242420001},
		{"prefix": "fd42:1::/48", "max_length": 56, "asnID": "AS4242420002"},
		{"prefix": "not-a-prefix", "maxLength": 24, "asn": 4242420003},
		{"prefix": "172.20.1.0/24", "maxLength": 99, "asn": 4242420003}
	]`)

	if table.Len() != 2 {
		t.Fatalf("entries = %d, want 2", table.Len())
	}
}

func TestParseWrapperObject(t *testing.T) {
	table := mustTable(t, `{"roas": [{"cidr": "172.20.0.0/24", "maxLength": 24, "origin": "4242420001"}]}`)
	if table.Len() != 1 {
		t.Fatalf("entries = %d, want 1", table.Len())
	}
}

func TestParseRejectsEmpty(t *testing.T) {
	if _, err := roa.ParseJSON(strings.NewReader(`[]`)); err == nil {
		t.Fatal("expected error for empty dump")
	}
	if _, err := roa.ParseJSON(strings.NewReader(`{"nope": 1}`)); err == nil {
		t.Fatal("expected error for object without roas array")
	}
}

func TestCheck(t *testing.T) {
	table := mustTable(t, `[
		{"prefix": "172.20.0.0/24", "maxLength": 24, "asn": 4242420001},
		{"prefix": "172.20.0.0/16", "maxLength": 20, "asn": 4242420002},
		{"prefix": "fd42::/32", "maxLength": 48, "asn": 4242420002}
	]`)

	cases := []struct {
		name   string
		prefix string
		origin uint32
		want   registry.ROAStatus
	}{
		{"exact match", "172.20.0.0/24", 4242420001, registry.ROAValid},
		{"wrong origin", "172.20.0.0/24", 4242420009, registry.ROAInvalid},
		{"more specific than max length", "172.20.0.0/25", 4242420001, registry.ROAInvalid},
		{"covered by less specific roa", "172.20.128.0/20", 4242420002, registry.ROAValid},
		{"v6 valid", "fd42:0:1::/48", 4242420002, registry.ROAValid},
		{"v6 too specific", "fd42:0:1::/56", 4242420002, registry.ROAInvalid},
		{"uncovered", "172.21.0.0/24", 4242420001, registry.ROAUnknown},
		{"different family", "2001:db8::/32", 4242420001, registry.ROAUnknown},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(tc.prefix)
			if got := table.Check(prefix, tc.origin); got != tc.want {
				t.Fatalf("Check(%s, %d) = %q, want %q", tc.prefix, tc.origin, got, tc.want)
			}
		})
	}
}

func TestCheckNilTableIsUnknown(t *testing.T) {
	var table *roa.Table
	if got := table.Check(netip.MustParsePrefix("172.20.0.0/24"), 4242420001); got != registry.ROAUnknown {
		t.Fatalf("nil table = %q, want unknown", got)
	}
}
