package snapshot_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/registry/snapshot"
)

func runGit(t *testing.T, dir string, args ...string) string {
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

// newRemote builds a local registry-shaped git repository for tests.
func newRemote(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	dir := t.TempDir()
	runGit(t, "", "init", "-q", "-b", "master", dir)

	files := map[string]string{
		"data/aut-num/AS4242420090": autNum,
		"data/route/172.20.90.0_24": route4,
		"data/route6/fd42:90::_48":  route6,
		"data/as-set/AS-EXAMPLE":    asSet,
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

	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-q", "-m", "fixture")
	return dir
}

func TestStoreFetchAndLoad(t *testing.T) {
	remote := newRemote(t)
	root := t.TempDir()
	parsedAt := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)

	store, err := snapshot.New(snapshot.Options{
		RepoDir: filepath.Join(root, "registry.git"),
		Remote:  remote,
		Now:     func() time.Time { return parsedAt },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	commit, err := store.Fetch(ctx)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(commit) != 40 {
		t.Fatalf("commit = %q, want a full sha1", commit)
	}

	index, err := store.LoadAt(ctx, commit)
	if err != nil {
		t.Fatalf("LoadAt: %v", err)
	}
	if index.Commit() != commit {
		t.Fatalf("index commit = %q, want %q", index.Commit(), commit)
	}
	if !index.Info().ParsedAt.Equal(parsedAt) {
		t.Fatalf("parsed at = %s, want %s", index.Info().ParsedAt, parsedAt)
	}
	if _, ok := index.ASN(4242420090); !ok {
		t.Fatal("ASN missing from parsed snapshot")
	}

	again, err := store.Fetch(ctx)
	if err != nil {
		t.Fatalf("second Fetch: %v", err)
	}
	if again != commit {
		t.Fatalf("commit moved on a no-op fetch: %s -> %s", commit, again)
	}

	short, err := store.LoadAt(ctx, commit[:7])
	if err != nil {
		t.Fatalf("LoadAt short rev: %v", err)
	}
	if short.Commit() != commit {
		t.Fatalf("short rev resolved to %q", short.Commit())
	}
}

func TestStoreLoadMissingRev(t *testing.T) {
	remote := newRemote(t)
	store, err := snapshot.New(snapshot.Options{
		RepoDir: filepath.Join(t.TempDir(), "registry.git"),
		Remote:  remote,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := store.Fetch(ctx); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := store.LoadAt(ctx, "0000000000000000000000000000000000000000"); err == nil {
		t.Fatal("expected error for unknown commit")
	}
}

func TestNewRequiresRepoDir(t *testing.T) {
	if _, err := snapshot.New(snapshot.Options{}); err == nil {
		t.Fatal("expected error for empty RepoDir")
	}
}

func TestResolveRejectsOptionLikeRevision(t *testing.T) {
	store, err := snapshot.New(snapshot.Options{RepoDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, revision := range []string{"-h", "--help", "HEAD\nmalicious", strings.Repeat("a", 129)} {
		if _, err := store.Resolve(context.Background(), revision); err == nil {
			t.Fatalf("Resolve(%q) unexpectedly succeeded", revision)
		}
	}
}
