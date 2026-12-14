// Package render holds helpers shared by the configuration generators.
package render

import (
	"fmt"
	"strings"

	"dn42-autopeer/internal/desired"
)

// Header builds the managed-file header line.
//
// Every generated file starts with this line so the agent can tell managed
// files from operator-written ones, and so a support engineer can map a file
// back to the desired-state revision that produced it.
func Header(kind string, meta desired.Meta, attrs ...string) string {
	parts := make([]string, 0, len(attrs)+4)
	parts = append(parts, "# Managed by dn42-control", "kind="+kind)
	parts = append(parts, attrs...)
	parts = append(parts, fmt.Sprintf("revision=%d", meta.Revision))
	if meta.ROAID != "" {
		parts = append(parts, "roa="+meta.ROAID)
	}
	if meta.PolicyVersion != "" {
		parts = append(parts, "policy="+meta.PolicyVersion)
	}
	return strings.Join(parts, "; ")
}

// ValidLabel reports whether value is safe to embed in a comment or header:
// non-empty, at most 128 bytes, and free of control characters, quotes and
// semicolons.
func ValidLabel(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if r < ' ' || r == 0x7f || r == '"' || r == ';' {
			return false
		}
	}
	return true
}
