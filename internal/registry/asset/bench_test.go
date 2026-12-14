package asset

import (
	"context"
	"fmt"
	"testing"
)

type benchSource []string

func (s benchSource) ASSetMembers(string) ([]string, bool) {
	return s, true
}

func BenchmarkExpand(b *testing.B) {
	members := make([]string, 0, 1000)
	for index := 0; index < 1000; index++ {
		members = append(members, fmt.Sprintf("AS424242%04d", index))
	}

	b.ResetTimer()
	for range b.N {
		if _, err := Expand(context.Background(), benchSource(members), "AS-BENCH", Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
