package main

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

var commitPattern = regexp.MustCompile(`[0-9a-f]{40}`)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()

	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=fixture",
		"GIT_AUTHOR_EMAIL=fixture@example.invalid",
		"GIT_COMMITTER_NAME=fixture",
		"GIT_COMMITTER_EMAIL=fixture@example.invalid",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	)

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRegistryRepo(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	dir := t.TempDir()
	gitRun(t, "", "init", "-q", "-b", "master", dir)

	files := map[string]string{
		"data/aut-num/AS4242420090": `aut-num:            AS4242420090
as-name:            EXAMPLE-AS
mnt-by:             EXAMPLE-MNT
source:             DN42
`,
		"data/route/172.20.90.0_24": `route:              172.20.90.0/24
origin:             AS4242420090
mnt-by:             EXAMPLE-MNT
source:             DN42
`,
		"data/route6/fd42:90::_48": `route6:             fd42:90::/48
origin:             AS4242420090
mnt-by:             EXAMPLE-MNT
source:             DN42
`,
		"data/as-set/AS-EXAMPLE": `as-set:             AS-EXAMPLE
members:            AS4242420091, AS-EXAMPLE-LEAF
mnt-by:             EXAMPLE-MNT
source:             DN42
`,
		"data/as-set/AS-EXAMPLE-LEAF": `as-set:             AS-EXAMPLE-LEAF
members:            AS4242420092
mnt-by:             EXAMPLE-MNT
source:             DN42
`,
	}

	for path, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
	}

	gitRun(t, dir, "add", ".")
	gitRun(t, dir, "commit", "-q", "-m", "fixture")
	return dir
}

func TestFactsDumpGolden(t *testing.T) {
	remote := newRegistryRepo(t)

	fixed := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	previous := timeNow
	timeNow = func() time.Time { return fixed }
	t.Cleanup(func() { timeNow = previous })

	var stdout, stderr bytes.Buffer
	code := runFacts([]string{
		"dump",
		"--repo", filepath.Join(t.TempDir(), "registry.git"),
		"--remote", remote,
		"--refresh",
		"--asn", "AS4242420090",
		"--as-set", "AS-EXAMPLE",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}

	got := commitPattern.ReplaceAllString(stdout.String(), "<commit>")
	golden := filepath.Join("testdata", "facts_dump.golden")

	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}

	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if got != string(want) {
		t.Fatalf("golden mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestFactsDumpMissingMirror(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runFacts([]string{"dump", "--repo", filepath.Join(t.TempDir(), "missing.git")}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "dn42ctl:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestFactsDumpUnknownASN(t *testing.T) {
	remote := newRegistryRepo(t)

	var stdout, stderr bytes.Buffer
	code := runFacts([]string{
		"dump",
		"--repo", filepath.Join(t.TempDir(), "registry.git"),
		"--remote", remote,
		"--refresh",
		"--asn", "AS4242420777",
	}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "not found") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}
