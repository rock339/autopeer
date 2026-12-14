// Package rpsl parses the subset of RPSL used by the dn42 registry and by
// whois responses.
//
// The parser is deliberately tolerant: unknown attributes are preserved, and
// malformed lines are reported as warnings instead of aborting a whole
// snapshot.
package rpsl

import (
	"strconv"
	"strings"
)

// Object is one RPSL object: a type plus its attributes.
type Object struct {
	Type  string
	Attrs map[string][]string
}

// Values returns every value of an attribute, in file order.
func (o Object) Values(key string) []string {
	return o.Attrs[strings.ToLower(key)]
}

// First returns the first value of an attribute, or "".
func (o Object) First(key string) string {
	values := o.Values(key)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// primaryKeys start a new object when seen twice in the same block.
var primaryKeys = map[string]bool{
	"aut-num":      true,
	"as-set":       true,
	"route":        true,
	"route6":       true,
	"inetnum":      true,
	"inet6num":     true,
	"mntner":       true,
	"person":       true,
	"role":         true,
	"organisation": true,
	"domain":       true,
	"key-cert":     true,
}

// Parse splits an RPSL document into objects.
//
// Rules implemented: CRLF normalisation, '#' and '%' comments, continuation
// lines (leading space/tab or '+'), and implicit object boundaries when a
// primary key repeats. Malformed continuation lines are reported as warnings.
func Parse(data []byte) ([]Object, []string) {
	var (
		objects  []Object
		warnings []string
		current  *Object
		lastKey  string
	)

	flush := func() {
		if current != nil && len(current.Attrs) > 0 {
			objects = append(objects, *current)
		}
		current = nil
		lastKey = ""
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for number, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if commentLine(line) {
			continue
		}
		line = stripInlineComment(line)
		if strings.TrimSpace(line) == "" {
			continue
		}

		if line[0] == ' ' || line[0] == '\t' || line[0] == '+' {
			if current == nil || lastKey == "" {
				warnings = append(warnings, "line "+itoa(number+1)+": continuation without an attribute")
				continue
			}
			attrs := current.Attrs[lastKey]
			attrs[len(attrs)-1] += " " + strings.TrimSpace(strings.TrimPrefix(line, "+"))
			continue
		}

		key, value, ok := strings.Cut(line, ":")
		if !ok {
			warnings = append(warnings, "line "+itoa(number+1)+": missing ':'")
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if key == "" {
			warnings = append(warnings, "line "+itoa(number+1)+": empty attribute name")
			continue
		}

		if current != nil && primaryKeys[key] && len(current.Attrs[key]) > 0 {
			flush()
		}
		if current == nil {
			current = &Object{Type: key, Attrs: map[string][]string{}}
		}
		current.Attrs[key] = append(current.Attrs[key], value)
		lastKey = key
	}
	flush()

	return objects, warnings
}

func commentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "%")
}

// stripInlineComment drops a '#' comment that starts the line or follows
// whitespace, so values containing '#' mid-token survive untouched.
func stripInlineComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
			return line[:i]
		}
	}
	return line
}

func itoa(value int) string {
	return strconv.Itoa(value)
}
