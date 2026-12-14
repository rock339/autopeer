package rpsl_test

import (
	"testing"

	"dn42-autopeer/internal/registry/rpsl"
)

func TestParseSingleObject(t *testing.T) {
	doc := []byte(`aut-num:            AS4242420090
as-name:            EXAMPLE-AS
descr:              Example network
mnt-by:             EXAMPLE-MNT
mnt-by:             SECOND-MNT
source:             DN42
`)

	objects, warnings := rpsl.Parse(doc)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(objects) != 1 {
		t.Fatalf("objects = %d, want 1", len(objects))
	}
	obj := objects[0]
	if obj.Type != "aut-num" {
		t.Errorf("type = %q, want aut-num", obj.Type)
	}
	if got := obj.First("aut-num"); got != "AS4242420090" {
		t.Errorf("aut-num = %q", got)
	}
	if got := obj.Values("mnt-by"); len(got) != 2 || got[1] != "SECOND-MNT" {
		t.Errorf("mnt-by = %v", got)
	}
}

func TestParseMultipleObjectsWithoutBlankLine(t *testing.T) {
	doc := []byte(`aut-num: AS4242420001
as-name: ONE
aut-num: AS4242420002
as-name: TWO
`)

	objects, _ := rpsl.Parse(doc)
	if len(objects) != 2 {
		t.Fatalf("objects = %d, want 2", len(objects))
	}
	if objects[1].First("as-name") != "TWO" {
		t.Errorf("second object = %+v", objects[1])
	}
}

func TestParseContinuation(t *testing.T) {
	doc := []byte(`as-set: AS-EXAMPLE
members: AS4242420001,
+        AS4242420002,
	 AS4242420003
`)

	objects, warnings := rpsl.Parse(doc)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(objects) != 1 {
		t.Fatalf("objects = %d, want 1", len(objects))
	}
	got := objects[0].First("members")
	want := "AS4242420001, AS4242420002, AS4242420003"
	if got != want {
		t.Fatalf("members = %q, want %q", got, want)
	}
}

func TestParseCommentsAndCRLF(t *testing.T) {
	doc := []byte("% whois header\r\n# a comment\r\naut-num: AS4242420001  # trailing\r\nas-name: ONE#NOT-A-COMMENT\r\n")

	objects, warnings := rpsl.Parse(doc)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(objects) != 1 {
		t.Fatalf("objects = %d, want 1", len(objects))
	}
	if got := objects[0].First("aut-num"); got != "AS4242420001" {
		t.Errorf("aut-num = %q", got)
	}
	if got := objects[0].First("as-name"); got != "ONE#NOT-A-COMMENT" {
		t.Errorf("as-name = %q", got)
	}
}

func TestParseWarnsOnMalformedLines(t *testing.T) {
	doc := []byte(" continuation first\nnot an attribute\n")

	objects, warnings := rpsl.Parse(doc)
	if len(objects) != 0 {
		t.Fatalf("objects = %d, want 0", len(objects))
	}
	if len(warnings) != 2 {
		t.Fatalf("warnings = %v, want 2", warnings)
	}
}
