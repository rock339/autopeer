package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/control/pipeline"
	"dn42-autopeer/internal/control/reconcile"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/registry"
)

type fakeRunner struct {
	mu     sync.Mutex
	calls  []string
	failOn string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := strings.Join(append([]string{name}, args...), " ")

	f.mu.Lock()
	f.calls = append(f.calls, key)
	f.mu.Unlock()

	if f.failOn != "" && strings.Contains(key, f.failOn) {
		return "boom", errors.New("boom")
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

type fakeFacts struct {
	assetErr map[string]error
}

func (f fakeFacts) ASN(_ context.Context, asn uint32) (registry.ASNFacts, error) {
	return registry.ASNFacts{ASN: asn, Source: registry.SourceRegistry}, nil
}

func (f fakeFacts) ExpandASSet(_ context.Context, name string) (registry.ASSetFacts, error) {
	if err := f.assetErr[name]; err != nil {
		return registry.ASSetFacts{Name: name}, err
	}
	return registry.ASSetFacts{Name: name, Expanded: []uint32{4242420091}}, nil
}

func (f fakeFacts) ROAStatus(netip.Prefix, uint32) registry.ROAStatus {
	return registry.ROAUnknown
}

type harness struct {
	dir       string
	wgDir     string
	birdDir   string
	peersDir  string
	statePath string
	runner    *fakeRunner
	pipeline  *pipeline.Pipeline
}

func newHarness(t *testing.T, tweak func(*fakeRunner)) *harness {
	t.Helper()

	dir := t.TempDir()
	h := &harness{
		dir:       dir,
		wgDir:     filepath.Join(dir, "wireguard"),
		birdDir:   filepath.Join(dir, "bird"),
		peersDir:  filepath.Join(dir, "bird", "peers"),
		statePath: filepath.Join(dir, "state.json"),
		runner:    &fakeRunner{},
	}
	if tweak != nil {
		tweak(h.runner)
	}

	applier, err := apply.New(apply.Options{
		WireGuardDir:   h.wgDir,
		BirdDir:        h.birdDir,
		BackupDir:      filepath.Join(dir, "backup"),
		StatePath:      h.statePath,
		ReloadCommand:  []string{"birdc", "configure"},
		CommandTimeout: 2 * time.Second,
		Now: func() time.Time {
			return time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
		},
	}, h.runner)
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}

	p, err := pipeline.New(applier, pipeline.Options{
		Meta:                desired.Meta{ROAID: "roa-1", PolicyVersion: "2026.01"},
		BirdConfigDir:       h.birdDir,
		BirdPeersDir:        h.peersDir,
		WireGuardDir:        h.wgDir,
		WireGuardPrivateKey: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}
	h.pipeline = p
	return h
}

func (h *harness) node() desired.NodeInput {
	return desired.NodeInput{
		NodeID:             "node-1",
		Name:               "sin1",
		ASN:                4242420000,
		RouterID:           netip.MustParseAddr("172.20.0.1"),
		WireGuardPublicKey: "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUT=",
		EndpointHost:       "sin1.example.net",
		LocalAddress:       netip.MustParseAddr("fe80::1"),
		OwnPrefixes4:       []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6:       []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
}

func (h *harness) peer() desired.PeerInput {
	return desired.PeerInput{
		ID:              "11111111-2222-3333-4444-555555555555",
		ASN:             4242420090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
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

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read dir %s: %v", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestRunAppliesAndIsIdempotent(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{}

	result, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Applied || result.Unchanged || len(result.Problems) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if got := listDir(t, h.wgDir); len(got) != 1 {
		t.Fatalf("wireguard dir = %v", got)
	}
	if got := listDir(t, h.peersDir); len(got) != 1 {
		t.Fatalf("bird peer dir = %v", got)
	}
	for _, name := range []string{"node.conf", "policy.conf"} {
		if _, statErr := os.Stat(filepath.Join(h.birdDir, name)); statErr != nil {
			t.Fatalf("missing %s: %v", name, statErr)
		}
	}
	if !h.runner.called("wg-quick up") || !h.runner.called("birdc configure") {
		t.Fatalf("activation commands missing: %v", h.runner.calls)
	}

	calls := h.runner.count()
	again, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if !again.Unchanged || again.Applied {
		t.Fatalf("second run should be a no-op: %+v", again)
	}
	if h.runner.count() != calls {
		t.Fatalf("no-op run executed %d commands", h.runner.count()-calls)
	}
}

func TestRunRepairsDrift(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{}

	if _, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1); err != nil {
		t.Fatalf("Run: %v", err)
	}

	names := listDir(t, h.wgDir)
	if len(names) != 1 {
		t.Fatalf("wireguard dir = %v", names)
	}
	path := filepath.Join(h.wgDir, names[0])
	before := readFile(t, path)
	if err := os.WriteFile(path, []byte("tampered"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	result, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1)
	if err != nil {
		t.Fatalf("repair Run: %v", err)
	}
	if !result.Applied {
		t.Fatalf("repair was not applied: %+v", result)
	}
	if got := readFile(t, path); got != before {
		t.Fatalf("file was not restored:\n%s", got)
	}
	if result.Status.Dirty {
		t.Fatalf("status still dirty: %+v", result.Status)
	}
}

func TestRunRemovesDeletedPeer(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{}

	if _, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1); err != nil {
		t.Fatalf("Run: %v", err)
	}
	wgNames := listDir(t, h.wgDir)
	birdNames := listDir(t, h.peersDir)
	if len(wgNames) != 1 || len(birdNames) != 1 {
		t.Fatalf("unexpected files: wg=%v bird=%v", wgNames, birdNames)
	}
	removedPath := filepath.Join(h.wgDir, wgNames[0])

	result, err := h.pipeline.Run(context.Background(), h.node(), nil, facts, 2)
	if err != nil {
		t.Fatalf("remove Run: %v", err)
	}
	if !result.Applied || len(result.Problems) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if !h.runner.called("wg-quick down " + removedPath) {
		t.Fatalf("removed interface was not stopped: %v", h.runner.calls)
	}
	if names := listDir(t, h.wgDir); len(names) != 0 {
		t.Fatalf("wireguard files remain: %v", names)
	}
	if names := listDir(t, h.peersDir); len(names) != 0 {
		t.Fatalf("bird peer files remain: %v", names)
	}
}

func TestRunRollsBackOnActivateFailure(t *testing.T) {
	h := newHarness(t, func(runner *fakeRunner) { runner.failOn = "wg-quick up" })

	result, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, fakeFacts{}, 1)
	if err == nil {
		t.Fatal("expected apply failure")
	}
	if !result.Reverted {
		t.Fatalf("expected rollback: %+v", result)
	}
	if names := listDir(t, h.wgDir); len(names) != 0 {
		t.Fatalf("failed apply left files behind: %v", names)
	}
}

func TestRunKeepsNodeWhenPeerIsInvalid(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{assetErr: map[string]error{"AS-BROKEN": errors.New("as-set too deep")}}

	broken := h.peer()
	broken.ID = "22222222-3333-4444-5555-666666666666"
	broken.ASN = 4242420091
	broken.ASSet = "AS-BROKEN"

	result, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{broken, h.peer()}, facts, 1)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Applied || len(result.Problems) != 1 || result.Problems[0].PeerID != broken.ID {
		t.Fatalf("unexpected result: %+v", result)
	}
	if names := listDir(t, h.peersDir); len(names) != 1 {
		t.Fatalf("bird peer files = %v, want only the healthy peer", names)
	}
}

func TestRunRejectsZeroRevision(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.pipeline.Run(context.Background(), h.node(), nil, fakeFacts{}, 0); err == nil {
		t.Fatal("expected error for revision 0")
	}
}

func TestRunRecoversPendingJournal(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{}

	if _, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 1); err != nil {
		t.Fatalf("first Run: %v", err)
	}

	names := listDir(t, h.wgDir)
	if len(names) != 1 {
		t.Fatalf("wireguard dir = %v", names)
	}
	path := filepath.Join(h.wgDir, names[0])

	state := readState(t, h.statePath)
	state.Pending = &apply.Pending{Revision: 2, StartedAt: time.Now(), Paths: []string{path}}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(h.statePath, data, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := os.WriteFile(path, []byte("half applied"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	result, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 2)
	if err != nil {
		t.Fatalf("Run with pending journal: %v", err)
	}
	if !result.Applied || result.Status.Pending || result.Status.Dirty {
		t.Fatalf("journal was not recovered: %+v", result)
	}
	if got := readFile(t, path); !strings.Contains(got, "[Interface]") {
		t.Fatalf("file was not rebuilt:\n%s", got)
	}
}

func TestRunFeedsReconcile(t *testing.T) {
	h := newHarness(t, nil)
	facts := fakeFacts{}

	if _, err := h.pipeline.Run(context.Background(), h.node(), []desired.PeerInput{h.peer()}, facts, 7); err != nil {
		t.Fatalf("Run: %v", err)
	}

	status, err := h.pipeline.Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	decision := reconcile.Decide(reconcile.Desired{Revision: 7}, reconcile.Observed{
		Revision:   status.Revision,
		Pending:    status.Pending,
		Dirty:      status.Dirty,
		Missing:    status.Missing,
		Mismatched: status.Mismatched,
	})
	if decision.Apply {
		t.Fatalf("in-sync node should not apply: %+v", decision)
	}
}
