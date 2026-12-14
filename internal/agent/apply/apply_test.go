package apply_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/render/wireguard"
)

const wgBodyTemplate = `# Managed by dn42-control; kind=wireguard; peer=11111111-2222-3333-4444-555555555555; revision=%d
# AS4242420090 on node sin1

[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
ListenPort = 20090
Table = off
MTU = 1420
PostUp = ip addr add fe80::1/64 dev %i

[Peer]
PublicKey = 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=
AllowedIPs = 10.0.0.0/8, fd00::/8
`

const birdBody = `# Managed by dn42-control; kind=bird-peer; peer=11111111-2222-3333-4444-555555555555; revision=1
define dn42_origins_dn42abc = [ 4242420091 ];

filter dn42_import4_dn42abc {
  if net.len > 24 then reject "too specific";
  accept;
}

protocol bgp dn42abc from dn42_peer {
  neighbor fe80::90%dn42abc as 4242420090;
  source address fe80::1;
}
`

type fakeRunner struct {
	mu      sync.Mutex
	calls   []string
	failOn  string
	outputs map[string]string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := strings.Join(append([]string{name}, args...), " ")

	f.mu.Lock()
	f.calls = append(f.calls, key)
	f.mu.Unlock()

	if f.failOn != "" && strings.Contains(key, f.failOn) {
		return "boom", errors.New("boom")
	}
	if output, ok := f.outputs[key]; ok {
		return output, nil
	}
	return "ok", nil
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeRunner) called(substring string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls {
		if strings.Contains(call, substring) {
			return true
		}
	}
	return false
}

type harness struct {
	dir     string
	wgDir   string
	birdDir string
	backup  string
	state   string
	runner  *fakeRunner
	applier *apply.Applier
}

func newHarness(t *testing.T, tweak func(*apply.Options)) *harness {
	t.Helper()

	dir := t.TempDir()
	h := &harness{
		dir:     dir,
		wgDir:   filepath.Join(dir, "wireguard"),
		birdDir: filepath.Join(dir, "bird", "peers"),
		backup:  filepath.Join(dir, "backup"),
		state:   filepath.Join(dir, "state.json"),
		runner:  &fakeRunner{outputs: map[string]string{}},
	}

	options := apply.Options{
		WireGuardDir:   h.wgDir,
		BirdDir:        h.birdDir,
		BackupDir:      h.backup,
		StatePath:      h.state,
		ReloadCommand:  []string{"birdc", "configure"},
		CommandTimeout: 2 * time.Second,
		Now: func() time.Time {
			return time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
		},
	}
	if tweak != nil {
		tweak(&options)
	}

	applier, err := apply.New(options, h.runner)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.applier = applier
	return h
}

func (h *harness) wgPath() string   { return filepath.Join(h.wgDir, "dn42abc.conf") }
func (h *harness) birdPath() string { return filepath.Join(h.birdDir, "dn42abc.conf") }

func (h *harness) request(revision uint64) apply.Request {
	return apply.Request{
		Revision: revision,
		Files: []apply.File{
			{Path: h.wgPath(), Content: []byte(strings.ReplaceAll(wgBodyTemplate, "%d", "1"))},
			{Path: h.birdPath(), Content: []byte(birdBody)},
		},
		WireGuard: []apply.WireGuardInterface{{Name: "dn42abc", ConfigPath: h.wgPath()}},
		Reload:    true,
	}
}

func (h *harness) writeOld(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write old file: %v", err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func readState(t *testing.T, path string) apply.State {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var state apply.State
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatalf("parse state: %v", err)
	}
	return state
}

func TestApplyWritesFilesAndState(t *testing.T) {
	h := newHarness(t, nil)

	result := h.applier.Apply(context.Background(), h.request(1))
	if !result.OK || result.Phase != apply.PhaseDone {
		t.Fatalf("apply failed: %+v", result)
	}
	if result.Unchanged || result.Reverted {
		t.Fatalf("unexpected flags: %+v", result)
	}

	info, err := os.Stat(h.wgPath())
	if err != nil {
		t.Fatalf("stat wg file: %v", err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, want 640", info.Mode().Perm())
	}
	if !strings.Contains(readFile(t, h.birdPath()), "protocol bgp dn42abc") {
		t.Fatal("bird snippet missing protocol stanza")
	}

	state := readState(t, h.state)
	if state.Revision != 1 || state.Pending != nil || len(state.Files) != 2 {
		t.Fatalf("unexpected state: %+v", state)
	}

	for _, expected := range []string{"wg-quick down", "wg-quick up", "wg show dn42abc", "birdc show protocols dn42abc", "birdc configure"} {
		if !h.runner.called(expected) {
			t.Fatalf("runner did not run %q; calls: %v", expected, h.runner.calls)
		}
	}
}

func TestApplyRejectsUnmaterialisedPrivateKey(t *testing.T) {
	h := newHarness(t, nil)
	request := h.request(1)
	request.Files[0].Content = []byte(strings.ReplaceAll(
		string(request.Files[0].Content),
		"PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
		"PrivateKey = "+wireguard.PrivateKeyPlaceholder,
	))

	result := h.applier.Apply(context.Background(), request)
	if result.OK || result.Phase != apply.PhasePrecheck {
		t.Fatalf("apply = %+v, want a precheck failure", result)
	}
	if _, err := os.Stat(h.wgPath()); err == nil {
		t.Fatal("precheck failure still wrote the WireGuard config")
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	h := newHarness(t, nil)

	if result := h.applier.Apply(context.Background(), h.request(1)); !result.OK {
		t.Fatalf("first apply: %+v", result)
	}
	before := h.runner.count()

	result := h.applier.Apply(context.Background(), h.request(1))
	if !result.OK || !result.Unchanged {
		t.Fatalf("second apply should be unchanged: %+v", result)
	}
	if h.runner.count() != before {
		t.Fatalf("unchanged apply ran %d extra commands", h.runner.count()-before)
	}
}

func TestApplyPrecheckRejectsOutsidePaths(t *testing.T) {
	h := newHarness(t, nil)

	request := h.request(1)
	request.Files = append(request.Files, apply.File{
		Path:    filepath.Join(t.TempDir(), "evil.conf"),
		Content: []byte("# Managed by dn42-control; kind=x\n"),
	})

	result := h.applier.Apply(context.Background(), request)
	if result.OK || result.Phase != apply.PhasePrecheck {
		t.Fatalf("expected precheck failure: %+v", result)
	}
	if _, err := os.Stat(h.wgPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("precheck failure must not write production files")
	}
	if h.runner.count() != 0 {
		t.Fatalf("precheck failure ran commands: %v", h.runner.calls)
	}
}

func TestApplyCheckerFailureChangesNothing(t *testing.T) {
	h := newHarness(t, func(options *apply.Options) {
		options.Checker = func(context.Context, map[string][]byte) error {
			return errors.New("bird -p rejected the staged tree")
		}
	})
	h.writeOld(t, h.wgPath(), "old wireguard")

	result := h.applier.Apply(context.Background(), h.request(1))
	if result.OK || result.Phase != apply.PhasePrecheck {
		t.Fatalf("expected checker failure: %+v", result)
	}
	if got := readFile(t, h.wgPath()); got != "old wireguard" {
		t.Fatalf("production file changed: %q", got)
	}
	if _, err := os.Stat(h.state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state must not be written when precheck fails")
	}
	if h.runner.count() != 0 {
		t.Fatalf("checker failure ran commands: %v", h.runner.calls)
	}
}

func TestActivateFailureRollsBack(t *testing.T) {
	h := newHarness(t, nil)
	h.writeOld(t, h.wgPath(), "old wireguard")
	h.writeOld(t, h.birdPath(), "old bird")
	h.runner.failOn = "wg-quick up"

	result := h.applier.Apply(context.Background(), h.request(1))
	if result.OK {
		t.Fatalf("expected activation failure: %+v", result)
	}
	if !result.Reverted {
		t.Fatalf("expected rollback, result: %+v", result)
	}
	if result.Phase != apply.PhaseActivate {
		t.Fatalf("phase = %q, want activate", result.Phase)
	}
	if got := readFile(t, h.wgPath()); got != "old wireguard" {
		t.Fatalf("wireguard file not restored: %q", got)
	}
	if got := readFile(t, h.birdPath()); got != "old bird" {
		t.Fatalf("bird file not restored: %q", got)
	}

	state := readState(t, h.state)
	if state.Revision != 0 || state.Pending != nil {
		t.Fatalf("state advanced after failed apply: %+v", state)
	}
}

func TestVerifyFailureRollsBack(t *testing.T) {
	h := newHarness(t, nil)
	h.writeOld(t, h.wgPath(), "old wireguard")
	h.runner.failOn = "wg show"

	result := h.applier.Apply(context.Background(), h.request(1))
	if result.OK || result.Phase != apply.PhaseVerify {
		t.Fatalf("expected verify failure: %+v", result)
	}
	if !result.Reverted {
		t.Fatalf("expected rollback: %+v", result)
	}
	if got := readFile(t, h.wgPath()); got != "old wireguard" {
		t.Fatalf("file not restored: %q", got)
	}
}

func TestObserveDetectsDrift(t *testing.T) {
	h := newHarness(t, nil)
	if result := h.applier.Apply(context.Background(), h.request(1)); !result.OK {
		t.Fatalf("apply: %+v", result)
	}

	status, err := h.applier.Observe()
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if status.Dirty || status.Revision != 1 {
		t.Fatalf("unexpected clean status: %+v", status)
	}

	if err := os.WriteFile(h.wgPath(), []byte("tampered"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	status, err = h.applier.Observe()
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if !status.Dirty || len(status.Mismatched) != 1 || status.Mismatched[0] != h.wgPath() {
		t.Fatalf("drift not detected: %+v", status)
	}
}

func TestRecoverRollsBackPendingJournal(t *testing.T) {
	h := newHarness(t, nil)
	if result := h.applier.Apply(context.Background(), h.request(1)); !result.OK {
		t.Fatalf("apply: %+v", result)
	}

	// Simulate a crash after commit: the file holds the new revision while the
	// journal and its backups still exist.
	backupName := func(path string) string {
		sum := sha256.Sum256([]byte(path))
		return hex.EncodeToString(sum[:])[:16]
	}
	backupDir := filepath.Join(h.backup, "2")
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		t.Fatalf("mkdir backup: %v", err)
	}
	previous := readFile(t, h.wgPath())
	if err := os.WriteFile(filepath.Join(backupDir, backupName(h.wgPath())), []byte(previous), 0o640); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	state := readState(t, h.state)
	state.Pending = &apply.Pending{Revision: 2, StartedAt: time.Now(), Paths: []string{h.wgPath()}}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(h.state, data, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := os.WriteFile(h.wgPath(), []byte("half applied"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	status, err := h.applier.Observe()
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	if !status.Pending || !status.Dirty {
		t.Fatalf("pending journal not reported: %+v", status)
	}

	if err := h.applier.Recover(); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if got := readFile(t, h.wgPath()); got != previous {
		t.Fatalf("recover did not restore backup: %q", got)
	}
	status, err = h.applier.Observe()
	if err != nil {
		t.Fatalf("Observe after recover: %v", err)
	}
	if status.Pending {
		t.Fatalf("pending journal survived recovery: %+v", status)
	}
}

func TestRemoveStopsInterfaceBeforeDeleting(t *testing.T) {
	h := newHarness(t, nil)
	h.writeOld(t, h.wgPath(), strings.ReplaceAll(wgBodyTemplate, "%d", "1"))

	result := h.applier.Apply(context.Background(), apply.Request{
		Revision: 1,
		Remove:   []string{h.wgPath()},
		Stop:     []apply.WireGuardInterface{{Name: "dn42abc", ConfigPath: h.wgPath()}},
	})
	if !result.OK {
		t.Fatalf("remove: %+v", result)
	}
	if !h.runner.called("wg-quick down " + h.wgPath()) {
		t.Fatalf("interface was not stopped before removal: %v", h.runner.calls)
	}
	if _, err := os.Stat(h.wgPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("config was not removed")
	}
}

func TestRollbackRestartsStoppedInterface(t *testing.T) {
	h := newHarness(t, nil)
	stoppedPath := filepath.Join(h.wgDir, "dn42old.conf")
	h.writeOld(t, stoppedPath, "old tunnel")
	h.runner.failOn = "wg-quick up " + h.wgPath()

	request := h.request(1)
	request.Remove = []string{stoppedPath}
	request.Stop = []apply.WireGuardInterface{{Name: "dn42old", ConfigPath: stoppedPath}}

	result := h.applier.Apply(context.Background(), request)
	if result.OK || !result.Reverted {
		t.Fatalf("expected rollback: %+v", result)
	}
	if !h.runner.called("wg-quick up " + stoppedPath) {
		t.Fatalf("stopped interface was not restarted on rollback: %v", h.runner.calls)
	}
	if got := readFile(t, stoppedPath); got != "old tunnel" {
		t.Fatalf("stopped config not restored: %q", got)
	}
}

func TestRemoveManagedFile(t *testing.T) {
	h := newHarness(t, nil)
	h.writeOld(t, h.birdPath(), birdBody)

	result := h.applier.Apply(context.Background(), apply.Request{
		Revision: 1,
		Remove:   []string{h.birdPath()},
		Reload:   true,
	})
	if !result.OK {
		t.Fatalf("remove: %+v", result)
	}
	if _, err := os.Stat(h.birdPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file was not removed")
	}
	state := readState(t, h.state)
	if _, tracked := state.Files[h.birdPath()]; tracked {
		t.Fatal("removed file is still tracked")
	}
}

func TestRevisionRequired(t *testing.T) {
	h := newHarness(t, nil)
	result := h.applier.Apply(context.Background(), h.request(0))
	if result.OK || !strings.Contains(result.Output, "revision") {
		t.Fatalf("expected revision error: %+v", result)
	}
}

func TestBirdRedeliveryUsesProtocolName(t *testing.T) {
	h := newHarness(t, nil)
	if result := h.applier.Apply(context.Background(), h.request(1)); !result.OK {
		t.Fatalf("apply: %+v", result)
	}
	if !h.runner.called("birdc show protocols dn42abc") {
		t.Fatalf("verify did not query the BIRD protocol: %v", h.runner.calls)
	}
}
