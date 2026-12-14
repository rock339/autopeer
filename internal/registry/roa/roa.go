// Package roa loads dn42 ROA (RPKI) data and answers origin-validation
// queries.
package roa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"dn42-autopeer/internal/registry"
)

// maxDumpSize bounds how much of a ROA dump is read into memory.
const maxDumpSize = 64 << 20

// Entry is one ROA: a prefix, the longest prefix length it authorises, and the
// only ASN allowed to originate it.
type Entry struct {
	Prefix netip.Prefix `json:"prefix"`
	MaxLen int          `json:"max_len"`
	ASN    uint32       `json:"asn"`
}

func (e Entry) effectiveMaxLen() int {
	if e.MaxLen < e.Prefix.Bits() {
		return e.Prefix.Bits()
	}
	return e.MaxLen
}

// Table is an immutable ROA table.
//
// Entries are indexed by their masked prefix so validation walks at most one
// candidate per prefix length (129 for IPv6) instead of scanning the table.
type Table struct {
	entries  []Entry
	byPrefix map[netip.Prefix][]Entry
	loadedAt time.Time
	source   string
}

// Len returns the number of usable entries.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.entries)
}

// Entries returns a copy of the table contents.
func (t *Table) Entries() []Entry {
	if t == nil {
		return nil
	}
	out := make([]Entry, len(t.entries))
	copy(out, t.entries)
	return out
}

// LoadedAt reports when the table was built.
func (t *Table) LoadedAt() time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.loadedAt
}

// Source reports where the table came from (URL or file path).
func (t *Table) Source() string {
	if t == nil {
		return ""
	}
	return t.source
}

// Check validates prefix/origin against the most specific covering ROA.
//
// It returns unknown when nothing covers the prefix (including when the table
// is empty), valid when the covering ROA authorises this origin and length,
// and invalid otherwise.
func (t *Table) Check(prefix netip.Prefix, origin uint32) registry.ROAStatus {
	if t == nil || len(t.entries) == 0 || !prefix.IsValid() {
		return registry.ROAUnknown
	}

	target := prefix.Masked()
	for bits := target.Bits(); bits >= 0; bits-- {
		candidate := netip.PrefixFrom(target.Addr(), bits).Masked()
		matches := t.byPrefix[candidate]
		if len(matches) == 0 {
			continue
		}

		for _, entry := range matches {
			if entry.ASN == origin && target.Bits() <= entry.effectiveMaxLen() {
				return registry.ROAValid
			}
		}
		return registry.ROAInvalid
	}

	return registry.ROAUnknown
}

// ParseJSON decodes a ROA dump.
//
// It accepts a top-level array, or an object wrapping the array under
// "roas"/"entries"/"data", and tolerates the field-name variants used by
// common dn42 ROA exporters.
func ParseJSON(reader io.Reader) (*Table, error) {
	decoder := json.NewDecoder(io.LimitReader(reader, maxDumpSize))
	decoder.UseNumber()

	var raw any
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("roa: decode: %w", err)
	}

	items, err := extractItems(raw)
	if err != nil {
		return nil, err
	}

	table := &Table{loadedAt: time.Now().UTC()}
	for _, item := range items {
		entry, ok := parseEntry(item)
		if !ok {
			continue
		}
		table.entries = append(table.entries, entry)
	}
	if len(table.entries) == 0 {
		return nil, errors.New("roa: dump contains no usable entries")
	}

	sort.Slice(table.entries, func(a, b int) bool {
		if table.entries[a].Prefix != table.entries[b].Prefix {
			return table.entries[a].Prefix.String() < table.entries[b].Prefix.String()
		}
		return table.entries[a].ASN < table.entries[b].ASN
	})

	table.byPrefix = make(map[netip.Prefix][]Entry, len(table.entries))
	for _, entry := range table.entries {
		table.byPrefix[entry.Prefix] = append(table.byPrefix[entry.Prefix], entry)
	}
	return table, nil
}

// LoadFile parses a ROA dump from disk.
func LoadFile(path string) (*Table, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("roa: read %s: %w", path, err)
	}
	table, err := ParseJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w (file %s)", err, path)
	}
	table.source = path
	return table, nil
}

// Fetch downloads and parses a ROA dump.
func Fetch(ctx context.Context, client *http.Client, url string) (*Table, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("roa: build request: %w", err)
	}
	request.Header.Set("Accept", "application/json")

	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("roa: fetch %s: %w", url, err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("roa: fetch %s: unexpected status %s", url, response.Status)
	}

	table, err := ParseJSON(response.Body)
	if err != nil {
		return nil, fmt.Errorf("%w (url %s)", err, url)
	}
	table.source = url
	return table, nil
}

func extractItems(raw any) ([]any, error) {
	switch value := raw.(type) {
	case []any:
		return value, nil
	case map[string]any:
		for _, key := range []string{"roas", "entries", "data"} {
			if nested, ok := value[key]; ok {
				return extractItems(nested)
			}
		}
		return nil, errors.New("roa: object has no roas/entries/data array")
	default:
		return nil, errors.New("roa: dump must be an array or wrapper object")
	}
}

func parseEntry(raw any) (Entry, bool) {
	item, ok := raw.(map[string]any)
	if !ok {
		return Entry{}, false
	}

	prefix, err := netip.ParsePrefix(stringValue(item, "prefix", "cidr", "route"))
	if err != nil {
		return Entry{}, false
	}

	asn, err := registry.ParseASN(stringValue(item, "asn", "asnID", "asn_id", "origin"))
	if err != nil {
		return Entry{}, false
	}

	maxLen := prefix.Bits()
	if rawMaxLen, ok := firstValue(item, "maxLength", "max_length", "maxlen", "max_len"); ok {
		parsed, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(rawMaxLen)))
		if err != nil || parsed < 0 || parsed > prefix.Addr().BitLen() {
			return Entry{}, false
		}
		maxLen = parsed
	}

	return Entry{Prefix: prefix.Masked(), MaxLen: maxLen, ASN: asn}, true
}

func firstValue(item map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := item[key]; ok && value != nil {
			return value, true
		}
	}
	return nil, false
}

func stringValue(item map[string]any, keys ...string) string {
	value, ok := firstValue(item, keys...)
	if !ok {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}
