// Package registry defines the read-only fact model shared by every registry
// data source (git snapshot, whois, ROA, as-set expansion).
package registry

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// SourceKind records where a fact came from.
type SourceKind string

// Fact sources, ordered by trust: the git snapshot is canonical, whois only
// fills gaps.
const (
	SourceRegistry SourceKind = "registry"
	SourceWhois    SourceKind = "whois"
)

// ROAStatus is the result of an RPKI origin validation for one prefix/origin
// pair.
type ROAStatus string

// RPKI validation states. Unknown covers both "no ROA covers it" and "the ROA
// table is unavailable"; callers must not treat it as invalid.
const (
	ROAValid   ROAStatus = "valid"
	ROAInvalid ROAStatus = "invalid"
	ROAUnknown ROAStatus = "unknown"
)

// ErrNotFound is returned when an object is absent from both the snapshot and
// the whois fallback.
var ErrNotFound = errors.New("registry: object not found")

// ASNFacts describes one aut-num object.
type ASNFacts struct {
	ASN        uint32     `json:"asn"`
	ASName     string     `json:"as_name,omitempty"`
	MntBy      []string   `json:"mnt_by,omitempty"`
	Source     SourceKind `json:"source"`
	SnapshotID string     `json:"snapshot_id,omitempty"`
	FetchedAt  time.Time  `json:"fetched_at"`
}

// PrefixFact is one route/route6 object joined with its ROA verdict.
type PrefixFact struct {
	Prefix     netip.Prefix `json:"prefix"`
	Origin     uint32       `json:"origin"`
	MntBy      []string     `json:"mnt_by,omitempty"`
	ROA        ROAStatus    `json:"roa"`
	Source     SourceKind   `json:"source"`
	SnapshotID string       `json:"snapshot_id,omitempty"`
}

// ASSetMember is one raw member of an as-set: either an ASN (ASN != 0) or a
// nested as-set name.
type ASSetMember struct {
	Name string `json:"name,omitempty"`
	ASN  uint32 `json:"asn,omitempty"`
}

// ASSetFacts is an as-set together with its expansion.
type ASSetFacts struct {
	Name       string        `json:"name"`
	Members    []ASSetMember `json:"members,omitempty"`
	Expanded   []uint32      `json:"expanded,omitempty"`
	Truncated  bool          `json:"truncated"`
	SnapshotID string        `json:"snapshot_id,omitempty"`
}

// Stats describes what a snapshot parse produced.
type Stats struct {
	Files     int `json:"files"`
	Objects   int `json:"objects"`
	ASNs      int `json:"asns"`
	Routes    int `json:"routes"`
	ASSets    int `json:"as_sets"`
	Skipped   int `json:"skipped"`
	Conflicts int `json:"conflicts"`
	Warnings  int `json:"warnings"`
}

// SnapshotInfo identifies one immutable registry view.
type SnapshotInfo struct {
	ID       string    `json:"id"`
	Commit   string    `json:"commit"`
	ParsedAt time.Time `json:"parsed_at"`
	Stats    Stats     `json:"stats"`
}

// ParseASN accepts "4242420090", "AS4242420090" or "as4242420090" and returns
// the bare number.
func ParseASN(value string) (uint32, error) {
	trimmed := strings.TrimSpace(value)
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "AS"), "as")
	if trimmed == "" {
		return 0, errors.New("registry: empty ASN")
	}
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("registry: invalid ASN %q", value)
		}
	}
	number, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("registry: invalid ASN %q: %w", value, err)
	}
	if number == 0 {
		return 0, fmt.Errorf("registry: invalid ASN %q: zero", value)
	}
	return uint32(number), nil
}
