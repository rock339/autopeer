package asset_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"dn42-autopeer/internal/registry/asset"
)

type fakeSource map[string][]string

func (f fakeSource) ASSetMembers(name string) ([]string, bool) {
	normalized := name
	for key, members := range f {
		if equalFold(key, normalized) {
			return members, true
		}
	}
	return nil, false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca, cb := a[i], b[i]
		if 'a' <= ca && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		if 'a' <= cb && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func TestExpandNestedAndCyclic(t *testing.T) {
	source := fakeSource{
		"AS-A": {"AS4242420001", "AS-B", "as4242420001"},
		"AS-B": {"AS4242420002", "AS-A", "AS-C"},
		"AS-C": {"AS4242420003", "AS-B"},
	}

	result, err := asset.Expand(context.Background(), source, "as-a", asset.Options{})
	if err != nil {
		t.Fatalf("Expand: %v", err)
	}
	want := []uint32{4242420001, 4242420002, 4242420003}
	if !slices.Equal(result.Expanded, want) {
		t.Fatalf("expanded = %v, want %v", result.Expanded, want)
	}
	if result.Truncated {
		t.Fatal("unexpected truncation")
	}
}

func TestExpandDepthLimit(t *testing.T) {
	source := fakeSource{
		"AS-A": {"AS-B"},
		"AS-B": {"AS-C"},
		"AS-C": {"AS4242420001"},
	}

	result, err := asset.Expand(context.Background(), source, "AS-A", asset.Options{MaxDepth: 1})
	if !errors.Is(err, asset.ErrDepth) {
		t.Fatalf("err = %v, want ErrDepth", err)
	}
	if !result.Truncated {
		t.Fatal("result should be marked truncated")
	}
}

func TestExpandMemberLimit(t *testing.T) {
	source := fakeSource{
		"AS-A": {"AS4242420001", "AS4242420002", "AS4242420003"},
	}

	result, err := asset.Expand(context.Background(), source, "AS-A", asset.Options{MaxMembers: 2})
	if !errors.Is(err, asset.ErrMembers) {
		t.Fatalf("err = %v, want ErrMembers", err)
	}
	if !result.Truncated || len(result.Expanded) != 3 {
		t.Fatalf("unexpected partial result: %+v", result)
	}
}

func TestExpandRejectsUnsupportedMembers(t *testing.T) {
	cases := map[string][]string{
		"qualified": {"AS4242420001:AS-SUBSET"},
		"garbage":   {"NOT-AN-ASN"},
	}
	for name, members := range cases {
		t.Run(name, func(t *testing.T) {
			source := fakeSource{"AS-A": members}
			if _, err := asset.Expand(context.Background(), source, "AS-A", asset.Options{}); !errors.Is(err, asset.ErrUnsupported) {
				t.Fatalf("err = %v, want ErrUnsupported", err)
			}
		})
	}
}

func TestExpandUnknownSet(t *testing.T) {
	if _, err := asset.Expand(context.Background(), fakeSource{}, "AS-MISSING", asset.Options{}); !errors.Is(err, asset.ErrUnknownASSet) {
		t.Fatalf("err = %v, want ErrUnknownASSet", err)
	}
}

func TestExpandContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	source := fakeSource{"AS-A": {"AS4242420001"}}
	if _, err := asset.Expand(ctx, source, "AS-A", asset.Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
