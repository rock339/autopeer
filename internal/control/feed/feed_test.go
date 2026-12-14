package feed_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/control/feed"
	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/protocol"
	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/snapshot"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()

	command := exec.Command("git", args...)
	if dir != "" {
		command.Dir = dir
	}
	command.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=fixture",
		"GIT_AUTHOR_EMAIL=fixture@example.invalid",
		"GIT_COMMITTER_NAME=fixture",
		"GIT_COMMITTER_EMAIL=fixture@example.invalid",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

func writeRepoFile(t *testing.T, repo, path, body string) {
	t.Helper()

	full := filepath.Join(repo, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func newRepo(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	repo := t.TempDir()
	runGit(t, "", "init", "-q", "-b", "master", repo)
	writeRepoFile(t, repo, "data/aut-num/AS4242420090",
		"aut-num: AS4242420090\nas-name: EXAMPLE-AS\nmnt-by: EXAMPLE-MNT\nsource: DN42\n")
	writeRepoFile(t, repo, "data/as-set/AS-EXAMPLE",
		"as-set: AS-EXAMPLE\nmembers: AS4242420091\nmnt-by: EXAMPLE-MNT\nsource: DN42\n")
	writeRepoFile(t, repo, "data/route/172.20.90.0_24",
		"route: 172.20.90.0/24\norigin: AS4242420000\nsource: DN42\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-q", "-m", "fixture")
	return repo
}

func addSecondCommit(t *testing.T, repo string) {
	t.Helper()

	writeRepoFile(t, repo, "data/aut-num/AS4242420777",
		"aut-num: AS4242420777\nas-name: LATE-AS\nsource: DN42\n")
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-q", "-m", "second")
}

func writeROA(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "roa.json")
	body := `[
		{"prefix": "172.20.90.0/24", "maxLength": 24, "asn": 4242420000},
		{"prefix": "172.20.92.0/24", "maxLength": 24, "asn": 4242420999}
	]`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write roa: %v", err)
	}
	return path
}

func fixedNow() time.Time {
	return time.Date(2026, 9, 10, 11, 12, 13, 0, time.UTC)
}

func newFeed(t *testing.T, repo, roaPath string, metrics *obs.Metrics) *feed.Feed {
	t.Helper()

	snapshots, err := snapshot.New(snapshot.Options{
		RepoDir: filepath.Join(t.TempDir(), "mirror.git"),
		Remote:  repo,
		Now:     fixedNow,
	})
	if err != nil {
		t.Fatalf("snapshot.New: %v", err)
	}

	registryFeed, err := feed.New(feed.Options{
		Store:   snapshots,
		ROAFile: roaPath,
		Metrics: metrics,
		Now:     fixedNow,
	})
	if err != nil {
		t.Fatalf("feed.New: %v", err)
	}
	return registryFeed
}

func refresh(t *testing.T, registryFeed *feed.Feed) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := registryFeed.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
}

func TestRefreshLoadsFacts(t *testing.T) {
	metrics := obs.New()
	registryFeed := newFeed(t, newRepo(t), writeROA(t), metrics)
	refresh(t, registryFeed)

	if !registryFeed.Ready() {
		t.Fatal("feed not ready after refresh")
	}
	facts, err := registryFeed.ASN(context.Background(), 4242420090)
	if err != nil || facts.ASName != "EXAMPLE-AS" {
		t.Fatalf("ASN = %+v, %v", facts, err)
	}
	expansion, err := registryFeed.ExpandASSet(context.Background(), "AS-EXAMPLE")
	if err != nil || len(expansion.Expanded) != 1 || expansion.Expanded[0] != 4242420091 {
		t.Fatalf("ExpandASSet = %+v, %v", expansion, err)
	}
	if got := registryFeed.ROAStatus(netip.MustParsePrefix("172.20.90.0/24"), 4242420000); got != registry.ROAValid {
		t.Fatalf("ROAStatus = %q", got)
	}
	if info := registryFeed.Snapshot(); info.Commit == "" || info.Stats.ASNs != 1 {
		t.Fatalf("snapshot = %+v", info)
	}
	if registryFeed.ROAID() == "" {
		t.Fatal("missing ROA id")
	}
	if got := metrics.Value("dn42_registry_refresh_total", "result", "success", "stage", "load"); got != 1 {
		t.Fatalf("refresh metric = %v", got)
	}
	if scrape := metrics.Scrape(); !strings.Contains(scrape, "dn42_registry_ready 1") {
		t.Fatalf("ready gauge missing:\n%s", scrape)
	}
}

func TestRefreshPicksUpNewCommit(t *testing.T) {
	repo := newRepo(t)
	registryFeed := newFeed(t, repo, writeROA(t), nil)
	refresh(t, registryFeed)

	if _, err := registryFeed.ASN(context.Background(), 4242420777); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("unexpected ASN before second commit: %v", err)
	}

	addSecondCommit(t, repo)
	refresh(t, registryFeed)

	if _, err := registryFeed.ASN(context.Background(), 4242420777); err != nil {
		t.Fatalf("new ASN not visible: %v", err)
	}
}

func TestROAFailureKeepsPreviousFacts(t *testing.T) {
	metrics := obs.New()
	roaPath := writeROA(t)
	registryFeed := newFeed(t, newRepo(t), roaPath, metrics)
	refresh(t, registryFeed)

	if err := os.Remove(roaPath); err != nil {
		t.Fatalf("remove roa: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := registryFeed.Refresh(ctx); err == nil {
		t.Fatal("expected ROA failure")
	}

	if !registryFeed.Ready() {
		t.Fatal("previous facts were dropped")
	}
	if got := registryFeed.ROAStatus(netip.MustParsePrefix("172.20.90.0/24"), 4242420000); got != registry.ROAValid {
		t.Fatalf("previous ROA verdict lost: %q", got)
	}
	if got := metrics.Value("dn42_registry_refresh_total", "result", "failure", "stage", "roa"); got != 1 {
		t.Fatalf("failure metric = %v", got)
	}
}

type fakeDispatcher struct {
	works []protocol.Work
}

func (f *fakeDispatcher) Enqueue(work protocol.Work) (string, error) {
	f.works = append(f.works, work)
	return "job-1", nil
}

func (f *fakeDispatcher) last() protocol.Work {
	if len(f.works) == 0 {
		return protocol.Work{}
	}
	return f.works[len(f.works)-1]
}

func portalHarness(t *testing.T, facts desired.Facts) (*portal.Service, *fakeDispatcher, string) {
	t.Helper()

	dir := t.TempDir()
	db, err := store.Open(store.Options{Path: filepath.Join(dir, "control.db")})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dispatcher := &fakeDispatcher{}
	service, err := portal.New(portal.Options{
		Store:      db,
		Dispatcher: dispatcher,
		Facts:      facts,
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}

	node := store.Node{
		ID:            "node-1",
		Name:          "sin1",
		ASN:           4242420000,
		RouterID:      netip.MustParseAddr("172.20.0.1"),
		LocalAddress:  netip.MustParseAddr("fe80::1"),
		WireGuardDir:  filepath.Join(dir, "wg"),
		BirdConfigDir: filepath.Join(dir, "bird"),
		BirdPeersDir:  filepath.Join(dir, "bird", "peers"),
		OwnPrefixes4: []netip.Prefix{
			netip.MustParsePrefix("172.20.90.0/24"),
			netip.MustParsePrefix("172.20.92.0/24"),
		},
		Token:   "token",
		Enabled: true,
	}
	if _, err := service.CreateNode(context.Background(), node); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	return service, dispatcher, dir
}

func TestPortalUsesFacts(t *testing.T) {
	registryFeed := newFeed(t, newRepo(t), writeROA(t), nil)
	refresh(t, registryFeed)

	service, dispatcher, dir := portalHarness(t, registryFeed)
	peer := store.Peer{
		NodeID:          "node-1",
		ASN:             4242420090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		MTU:             1420,
		ASSet:           "AS-EXAMPLE",
	}
	created, result, err := service.CreatePeer(context.Background(), peer)
	if err != nil {
		t.Fatalf("CreatePeer: %v", err)
	}
	if created.ID == "" {
		t.Fatal("peer not stored")
	}
	if !hasProblem(result.Problems, "ROA invalid") {
		t.Fatalf("invalid own prefix not reported: %+v", result.Problems)
	}

	work := dispatcher.last()
	var rendered strings.Builder
	for _, file := range work.Files {
		if strings.HasSuffix(file.Path, ".conf") && strings.Contains(file.Path, "peers") {
			rendered.Write(file.Content)
		}
	}
	if !strings.Contains(rendered.String(), "4242420091") {
		t.Fatalf("as-set origins missing from BIRD snippet:\n%s", rendered.String())
	}

	checkBird(t, work, filepath.Join(dir, "bird"))
}

// checkBird writes the dispatched files and runs `bird -p` when a BIRD binary
// is available; otherwise the syntax check is skipped.
func checkBird(t *testing.T, work protocol.Work, birdConfigDir string) {
	t.Helper()

	binary := os.Getenv("BIRD")
	if binary == "" {
		found, err := exec.LookPath("bird")
		if err != nil {
			return
		}
		binary = found
	}

	for _, file := range work.Files {
		if err := os.MkdirAll(filepath.Dir(file.Path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(file.Path, file.Content, 0o640); err != nil {
			t.Fatalf("write %s: %v", file.Path, err)
		}
	}

	output, err := exec.Command(binary, "-p", "-c", filepath.Join(birdConfigDir, "node.conf")).CombinedOutput()
	if err != nil {
		t.Fatalf("bird -p failed: %v\n%s", err, output)
	}
}

func TestPortalRejectsWhenFeedNotReady(t *testing.T) {
	registryFeed := newFeed(t, newRepo(t), writeROA(t), nil)
	service, _, _ := portalHarness(t, registryFeed)

	peer := store.Peer{
		NodeID:          "node-1",
		ASN:             4242420090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
		MTU:             1420,
	}
	if _, _, err := service.CreatePeer(context.Background(), peer); !errors.Is(err, portal.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func hasProblem(problems []desired.Problem, substring string) bool {
	for _, problem := range problems {
		if strings.Contains(problem.Detail, substring) {
			return true
		}
	}
	return false
}
