package worker_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/agent/worker"
	"dn42-autopeer/internal/protocol"
	"dn42-autopeer/internal/render/wireguard"
)

// testPrivateKey is a syntactically valid WireGuard key (never used outside
// the tests).
const testPrivateKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

type fakeRunner struct {
	mu     sync.Mutex
	calls  []string
	failOn string
	block  bool
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	key := strings.Join(append([]string{name}, args...), " ")

	f.mu.Lock()
	f.calls = append(f.calls, key)
	block := f.block
	failOn := f.failOn
	f.mu.Unlock()

	if block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if failOn != "" && strings.Contains(key, failOn) {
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

type fakeTransport struct {
	mu        sync.Mutex
	works     []*protocol.Work
	reports   []protocol.Report
	nextErr   error
	reportErr error
}

func (f *fakeTransport) Next(context.Context) (*protocol.Work, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.nextErr != nil {
		return nil, f.nextErr
	}
	if len(f.works) == 0 {
		return nil, nil
	}
	work := f.works[0]
	f.works = f.works[1:]
	return work, nil
}

func (f *fakeTransport) Report(_ context.Context, report protocol.Report) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reports = append(f.reports, report)
	return f.reportErr
}

func (f *fakeTransport) lastReport() (protocol.Report, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.reports) == 0 {
		return protocol.Report{}, false
	}
	return f.reports[len(f.reports)-1], true
}

type harness struct {
	dir     string
	wgDir   string
	birdDir string
	peers   string
	runner  *fakeRunner
	applier *apply.Applier
	worker  *worker.Worker
	tr      *fakeTransport
}

func newHarness(t *testing.T, tweak func(*fakeRunner)) *harness {
	t.Helper()

	dir := t.TempDir()
	h := &harness{
		dir:     dir,
		wgDir:   filepath.Join(dir, "wireguard"),
		birdDir: filepath.Join(dir, "bird"),
		peers:   filepath.Join(dir, "bird", "peers"),
		runner:  &fakeRunner{},
		tr:      &fakeTransport{},
	}
	if tweak != nil {
		tweak(h.runner)
	}

	applier, err := apply.New(apply.Options{
		WireGuardDir:   h.wgDir,
		BirdDir:        h.birdDir,
		BackupDir:      filepath.Join(dir, "backup"),
		StatePath:      filepath.Join(dir, "state.json"),
		ReloadCommand:  []string{"birdc", "configure"},
		CommandTimeout: 2 * time.Second,
	}, h.runner)
	if err != nil {
		t.Fatalf("apply.New: %v", err)
	}
	h.applier = applier

	h.worker, err = worker.New(worker.Options{
		Transport:  h.tr,
		Applier:    applier,
		PrivateKey: testPrivateKey,
		Layout: apply.Layout{
			WireGuardDir:  h.wgDir,
			BirdConfigDir: h.birdDir,
			BirdPeersDir:  h.peers,
		},
	})
	if err != nil {
		t.Fatalf("worker.New: %v", err)
	}
	return h
}

func (h *harness) wgPath() string   { return filepath.Join(h.wgDir, "dn42test.conf") }
func (h *harness) birdPath() string { return filepath.Join(h.peers, "dn42test.conf") }

func (h *harness) work(id string, revision uint64, deadline time.Time) *protocol.Work {
	return &protocol.Work{
		Version:           protocol.Version,
		ID:                id,
		NodeID:            "sin1",
		Revision:          revision,
		DeadlineUnixMilli: deadline.UnixMilli(),
		Files: []protocol.File{
			{Path: h.wgPath(), Content: []byte("# Managed by dn42-control; kind=wireguard\n[Interface]\nPrivateKey = {{WG_PRIVATE_KEY}}\n")},
			{Path: h.birdPath(), Content: []byte("# Managed by dn42-control; kind=bird-peer\nprotocol bgp dn42test {\n}\n")},
		},
	}
}

func TestRunOnceAppliesAndReports(t *testing.T) {
	h := newHarness(t, nil)
	h.tr.works = append(h.tr.works, h.work("sin1-1", 1, time.Now().Add(time.Minute)))

	worked, err := h.worker.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !worked {
		t.Fatal("work was not processed")
	}

	for _, path := range []string{h.wgPath(), h.birdPath()} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing %s: %v", path, err)
		}
	}
	written, err := os.ReadFile(h.wgPath())
	if err != nil {
		t.Fatalf("read %s: %v", h.wgPath(), err)
	}
	if !bytes.Contains(written, []byte(testPrivateKey)) {
		t.Fatalf("%s does not contain the materialised private key:\n%s", h.wgPath(), written)
	}
	if bytes.Contains(written, []byte(wireguard.PrivateKeyPlaceholder)) {
		t.Fatalf("%s still contains the private key placeholder", h.wgPath())
	}
	if !h.runner.called("wg-quick up") || !h.runner.called("birdc configure") {
		t.Fatalf("activation missing: %v", h.runner.calls)
	}

	report, ok := h.tr.lastReport()
	if !ok || !report.OK || report.Revision != 1 || report.Observed.Revision != 1 {
		t.Fatalf("report = %+v, %v", report, ok)
	}

	again, err := h.worker.RunOnce(context.Background())
	if err != nil || again {
		t.Fatalf("second RunOnce = %v, %v", again, err)
	}
}

func TestRunOnceRepairsDrift(t *testing.T) {
	h := newHarness(t, nil)
	h.tr.works = append(h.tr.works, h.work("sin1-1", 1, time.Now().Add(time.Minute)))
	if _, err := h.worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("first RunOnce: %v", err)
	}

	before, err := os.ReadFile(h.wgPath())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := os.WriteFile(h.wgPath(), []byte("tampered"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	calls := h.runner.count()

	h.tr.works = append(h.tr.works, h.work("sin1-2", 1, time.Now().Add(time.Minute)))
	if _, err := h.worker.RunOnce(context.Background()); err != nil {
		t.Fatalf("repair RunOnce: %v", err)
	}

	after, err := os.ReadFile(h.wgPath())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("file not repaired:\n%s", after)
	}
	if h.runner.count() == calls {
		t.Fatal("repair did not restart the tunnel")
	}
}

func TestRunOnceReportsApplyFailure(t *testing.T) {
	h := newHarness(t, func(runner *fakeRunner) { runner.failOn = "wg-quick up" })
	h.tr.works = append(h.tr.works, h.work("sin1-1", 1, time.Now().Add(time.Minute)))

	worked, err := h.worker.RunOnce(context.Background())
	if !worked || err == nil {
		t.Fatalf("RunOnce = %v, %v", worked, err)
	}

	report, ok := h.tr.lastReport()
	if !ok || report.OK || !report.Reverted {
		t.Fatalf("report = %+v", report)
	}
	if report.Phase != string(apply.PhaseActivate) {
		t.Fatalf("phase = %q", report.Phase)
	}
}

func TestRunOnceReportFailureIsReturned(t *testing.T) {
	h := newHarness(t, nil)
	h.tr.reportErr = errors.New("control down")
	h.tr.works = append(h.tr.works, h.work("sin1-1", 1, time.Now().Add(time.Minute)))

	worked, err := h.worker.RunOnce(context.Background())
	if !worked || err == nil || !strings.Contains(err.Error(), "report") {
		t.Fatalf("RunOnce = %v, %v", worked, err)
	}
	if _, statErr := os.Stat(h.wgPath()); statErr != nil {
		t.Fatalf("work was not applied before the report failed: %v", statErr)
	}
}

func TestRunOnceHonoursDeadline(t *testing.T) {
	h := newHarness(t, func(runner *fakeRunner) { runner.block = true })
	h.tr.works = append(h.tr.works, h.work("sin1-1", 1, time.Now().Add(-time.Second)))

	worked, err := h.worker.RunOnce(context.Background())
	if !worked || err == nil {
		t.Fatalf("RunOnce = %v, %v", worked, err)
	}
	report, ok := h.tr.lastReport()
	if !ok || report.OK {
		t.Fatalf("deadline should surface as a failed report: %+v", report)
	}
}

func TestRunOnceRejectsInvalidWork(t *testing.T) {
	h := newHarness(t, nil)
	invalid := h.work("sin1-1", 0, time.Now().Add(time.Minute))
	h.tr.works = append(h.tr.works, invalid)

	if _, err := h.worker.RunOnce(context.Background()); err == nil {
		t.Fatal("invalid work was accepted")
	}
	if _, ok := h.tr.lastReport(); ok {
		t.Fatal("invalid work must not produce a report")
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	h := newHarness(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.worker.Run(ctx) }()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
}
