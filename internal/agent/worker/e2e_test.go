package worker_test

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/agent/apply"
	"dn42-autopeer/internal/agent/transport"
	"dn42-autopeer/internal/agent/worker"
	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/dispatch"
	"dn42-autopeer/internal/control/pipeline"
	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
)

func e2eState(revision uint64) desired.State {
	return desired.State{
		NodeID: "sin1",
		Meta:   desired.Meta{Revision: revision, ROAID: "roa-1", PolicyVersion: "2026.01"},
		Node: desired.NodeParams{
			NodeID:       "node-1",
			Name:         "sin1",
			ASN:          4242420000,
			RouterID:     netip.MustParseAddr("172.20.0.1"),
			OwnPrefixes4: []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		},
		Peers: []desired.PeerState{{
			ID:              "11111111-2222-3333-4444-555555555555",
			ASN:             4242420090,
			Iface:           "dn42a1b2c3d4e5",
			ListenPort:      20090,
			PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
			LocalAddress:    netip.MustParseAddr("fe80::1"),
			PeerAddress:     netip.MustParseAddr("fe80::90"),
			EnableIPv4:      true,
			EnableIPv6:      true,
			ExtendedNextHop: true,
		}},
	}
}

func TestEndToEndControlToAgent(t *testing.T) {
	h := newHarness(t, nil)

	control, err := agentapi.New(agentapi.Options{
		Backend:      store.NewMemory(map[string]string{"sin1": "secret"}, queue.Options{}),
		Wait:         50 * time.Millisecond,
		WorkDeadline: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("agentapi.New: %v", err)
	}
	httpServer := httptest.NewServer(control.Handler())
	t.Cleanup(httpServer.Close)

	client, err := transport.New(httpServer.URL, "sin1", "secret", time.Second)
	if err != nil {
		t.Fatalf("transport.New: %v", err)
	}
	agent, err := worker.New(worker.Options{
		Transport:  client,
		Applier:    h.applier,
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

	renderOptions := pipeline.Options{
		Meta:          desired.Meta{ROAID: "roa-1", PolicyVersion: "2026.01"},
		BirdConfigDir: h.birdDir,
		BirdPeersDir:  h.peers,
		WireGuardDir:  h.wgDir,
	}
	deadline := time.Now().Add(time.Minute)

	first, err := dispatch.BuildWork(e2eState(1), renderOptions, deadline)
	if err != nil {
		t.Fatalf("BuildWork: %v", err)
	}
	if _, err := control.Enqueue(first); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	if worked, err := agent.RunOnce(context.Background()); !worked || err != nil {
		t.Fatalf("RunOnce = %v, %v", worked, err)
	}

	report, ok := control.Report("sin1")
	if !ok || !report.OK || report.Revision != 1 {
		t.Fatalf("report = %+v, %v", report, ok)
	}
	if control.QueueLen("sin1") != 0 {
		t.Fatalf("queue len = %d", control.QueueLen("sin1"))
	}

	wgPath := filepath.Join(h.wgDir, "dn42a1b2c3d4e5.conf")
	if _, statErr := os.Stat(wgPath); statErr != nil {
		t.Fatalf("wireguard file missing: %v", statErr)
	}

	// Drift on the node is repaired by the next work item without the control
	// plane changing its revision.
	if err := os.WriteFile(wgPath, []byte("tampered"), 0o640); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	second, err := dispatch.BuildWork(e2eState(2), renderOptions, deadline)
	if err != nil {
		t.Fatalf("BuildWork: %v", err)
	}
	if _, err := control.Enqueue(second); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if worked, err := agent.RunOnce(context.Background()); !worked || err != nil {
		t.Fatalf("second RunOnce = %v, %v", worked, err)
	}

	content, err := os.ReadFile(wgPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(content), "revision=2") {
		t.Fatalf("file was not rebuilt at revision 2:\n%s", content)
	}
	if report, ok := control.Report("sin1"); !ok || report.Revision != 2 || !report.OK {
		t.Fatalf("second report = %+v", report)
	}
}
