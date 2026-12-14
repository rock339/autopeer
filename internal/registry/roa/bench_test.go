package roa

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
)

func syntheticDump(count int) []byte {
	type entry struct {
		Prefix string `json:"prefix"`
		MaxLen int    `json:"maxLength"`
		ASN    uint32 `json:"asn"`
	}

	entries := make([]entry, 0, count)
	for index := 0; index < count; index++ {
		address := netip.AddrFrom4([4]byte{
			10,
			byte(index >> 16),
			byte(index >> 8),
			byte(index),
		})
		entries = append(entries, entry{
			Prefix: netip.PrefixFrom(address, 24).String(),
			MaxLen: 24,
			ASN:    uint32(4242420000 + index%1000),
		})
	}

	data, err := json.Marshal(entries)
	if err != nil {
		panic(err)
	}
	return data
}

func BenchmarkParseJSON(b *testing.B) {
	data := syntheticDump(50000)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()

	for range b.N {
		if _, err := ParseJSON(bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheck(b *testing.B) {
	table, err := ParseJSON(bytes.NewReader(syntheticDump(50000)))
	if err != nil {
		b.Fatal(err)
	}

	targets := []netip.Prefix{
		netip.MustParsePrefix("10.1.2.0/24"),
		netip.MustParsePrefix("10.200.100.0/24"),
		netip.MustParsePrefix("172.20.90.0/24"),
	}

	b.ResetTimer()
	for index := 0; index < b.N; index++ {
		_ = table.Check(targets[index%len(targets)], 4242420001)
	}
}
