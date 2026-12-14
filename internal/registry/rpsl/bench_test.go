package rpsl

import (
	"strings"
	"testing"
)

var objectCountSink int

func benchmarkDocument(objects int) []byte {
	var builder strings.Builder
	for index := 0; index < objects; index++ {
		builder.WriteString("aut-num: AS4242420090\n")
		builder.WriteString("as-name: EXAMPLE-AS\n")
		builder.WriteString("descr: Example network number ")
		builder.WriteString(strings.Repeat("x", 40))
		builder.WriteString("\nmnt-by: EXAMPLE-MNT\nsource: DN42\n\n")
	}
	return []byte(builder.String())
}

func BenchmarkParse(b *testing.B) {
	document := benchmarkDocument(20)
	b.SetBytes(int64(len(document)))
	b.ResetTimer()

	for range b.N {
		objects, _ := Parse(document)
		objectCountSink = len(objects)
	}
}
