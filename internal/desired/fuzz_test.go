package desired_test

import (
	"testing"

	"dn42-autopeer/internal/desired"
)

// FuzzValidEndpoint asserts that anything accepted as an endpoint is a single
// printable token: no whitespace, no control characters, no newlines.
func FuzzValidEndpoint(f *testing.F) {
	f.Add("198.51.100.10:51820")
	f.Add("[fd42::1]:51820")
	f.Add("peer.example.net:51820")
	f.Add("host:1\nPostUp = bad")
	f.Add("fd42::1:51820")

	f.Fuzz(func(t *testing.T, value string) {
		if err := desired.ValidEndpoint(value); err != nil {
			return
		}
		for _, r := range value {
			if r <= ' ' || r > '~' {
				t.Fatalf("accepted endpoint %q contains %q", value, r)
			}
		}
	})
}
