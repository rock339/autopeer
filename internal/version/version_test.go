package version

import (
	"strings"
	"testing"
)

func TestStringCarriesEveryField(t *testing.T) {
	got := String()
	for _, field := range []string{Version, Commit, Date} {
		if field == "" {
			t.Fatal("build metadata fields must never be empty")
		}
		if !strings.Contains(got, field) {
			t.Fatalf("String() = %q, missing %q", got, field)
		}
	}
	if want := " (commit "; !strings.Contains(got, want) {
		t.Fatalf("String() = %q, want the %q separator", got, want)
	}
}

func TestDefaultsAreReportedVerbatim(t *testing.T) {
	// A plain `go build` (no -ldflags) must be recognisable as a local build.
	if Version != "dev" {
		t.Skipf("Version overridden at link time: %q", Version)
	}
	if got, want := String(), "dev (commit unknown, built unknown)"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
