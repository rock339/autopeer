// Package perf_test pins coarse performance budgets for the hot paths.
//
// The budgets are deliberately generous (roughly 20-30x the measured values on
// a development machine) so they catch algorithmic regressions such as an
// accidental linear scan, not ordinary CI noise.
package perf_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/kioubit"
	"dn42-autopeer/internal/control/agentapi"
	"dn42-autopeer/internal/control/queue"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
	"dn42-autopeer/internal/obs"
	"dn42-autopeer/internal/protocol"
	"dn42-autopeer/internal/registry"
	"dn42-autopeer/internal/registry/asset"
	"dn42-autopeer/internal/registry/roa"
	"dn42-autopeer/internal/registry/rpsl"
	"dn42-autopeer/internal/registry/snapshot"
	"dn42-autopeer/internal/render/bird"
	"dn42-autopeer/internal/render/wireguard"
)

var sink any

type factsStub struct{}

func (factsStub) ASN(_ context.Context, asn uint32) (registry.ASNFacts, error) {
	return registry.ASNFacts{ASN: asn, Source: registry.SourceRegistry}, nil
}

func (factsStub) ExpandASSet(_ context.Context, name string) (registry.ASSetFacts, error) {
	return registry.ASSetFacts{Name: name, Expanded: []uint32{4242420091}}, nil
}

func (factsStub) ROAStatus(netip.Prefix, uint32) registry.ROAStatus {
	return registry.ROAUnknown
}

func fixtureNode() desired.NodeInput {
	return desired.NodeInput{
		NodeID:       "node-1",
		Name:         "sin1",
		ASN:          4242420000,
		RouterID:     netip.MustParseAddr("172.20.0.1"),
		LocalAddress: netip.MustParseAddr("fe80::1"),
		OwnPrefixes4: []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6: []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
}

func fixturePeer(index int) desired.PeerInput {
	return desired.PeerInput{
		ID:              fmt.Sprintf("11111111-2222-3333-4444-%012d", index),
		ASN:             uint32(4242420100 + index),
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
	}
}

func buildTable(t testing.TB, count int) *roa.Table {
	t.Helper()

	var builder strings.Builder
	builder.WriteString("[")
	for index := 0; index < count; index++ {
		if index > 0 {
			builder.WriteString(",")
		}
		fmt.Fprintf(&builder, `{"prefix":"10.%d.%d.0/24","maxLength":24,"asn":%d}`,
			byte(index>>8), byte(index), 4242420000+index%100)
	}
	builder.WriteString("]")

	table, err := roa.ParseJSON(strings.NewReader(builder.String()))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	return table
}

type assetSource []string

func (s assetSource) ASSetMembers(string) ([]string, bool) {
	return s, true
}

func fixtureBlobs(count int) []snapshot.Blob {
	blobs := make([]snapshot.Blob, 0, count)
	for index := 0; index < count; index++ {
		blobs = append(blobs, snapshot.Blob{
			Path: fmt.Sprintf("data/aut-num/AS%d", 4242420000+index),
			Data: []byte(fmt.Sprintf("aut-num: AS%d\nas-name: AS-%d\nsource: DN42\n", 4242420000+index, index)),
		})
	}
	return blobs
}

func fixtureASSet(count int) assetSource {
	members := make([]string, 0, count)
	for index := 0; index < count; index++ {
		members = append(members, fmt.Sprintf("AS424242%04d", index))
	}
	return members
}

func average(iterations int, run func()) time.Duration {
	start := time.Now()
	for index := 0; index < iterations; index++ {
		run()
	}
	return time.Since(start) / time.Duration(iterations)
}

func TestPerformanceBudgets(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test skipped in -short mode")
	}

	document := []byte("aut-num: AS4242420090\nas-name: EXAMPLE-AS\nmnt-by: EXAMPLE-MNT\nsource: DN42\n")
	table := buildTable(t, 1000)
	target := netip.MustParsePrefix("10.1.2.0/24")

	peerState := desired.PeerState{
		ID:              "11111111-2222-3333-4444-555555555555",
		ASN:             4242420090,
		Iface:           "dn42a1b2c3d4e5",
		ListenPort:      20090,
		PublicKey:       "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		MTU:             desired.DefaultMTU,
		LocalAddress:    netip.MustParseAddr("fe80::1"),
		PeerAddress:     netip.MustParseAddr("fe80::90"),
		EnableIPv4:      true,
		EnableIPv6:      true,
		ExtendedNextHop: true,
	}
	nodeState := desired.NodeParams{
		NodeID:       "node-1",
		Name:         "sin1",
		ASN:          4242420000,
		RouterID:     netip.MustParseAddr("172.20.0.1"),
		OwnPrefixes4: []netip.Prefix{netip.MustParsePrefix("172.20.90.0/24")},
		OwnPrefixes6: []netip.Prefix{netip.MustParsePrefix("fd42:90::/48")},
	}
	meta := desired.Meta{Revision: 1}

	const buildPeers = 100
	peers := make([]desired.PeerInput, buildPeers)
	for index := range peers {
		peers[index] = fixturePeer(index)
	}

	const snapshotObjects = 10000
	blobs := fixtureBlobs(snapshotObjects)
	asSet := fixtureASSet(1000)

	queueOps := queue.New(queue.Options{})
	deadlineMillis := time.Now().Add(time.Minute).UnixMilli()
	workItem := protocol.Work{
		Version:           protocol.Version,
		NodeID:            "sin1",
		Revision:          1,
		DeadlineUnixMilli: deadlineMillis,
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}

	agentServer, err := agentapi.New(agentapi.Options{
		Backend: store.NewMemory(map[string]string{"sin1": "token"}, queue.Options{}),
		Wait:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("agentapi.New: %v", err)
	}
	agentHandler := agentServer.Handler()

	metrics := obs.New()

	database, err := store.Open(store.Options{Path: filepath.Join(t.TempDir(), "budget.db")})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, err := database.CreateNode(context.Background(), store.Node{
		ID:            "sin1",
		Name:          "sin1",
		ASN:           4242420000,
		RouterID:      netip.MustParseAddr("172.20.0.1"),
		LocalAddress:  netip.MustParseAddr("fe80::1"),
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		Token:         "token",
		Enabled:       true,
	}); err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	sessionToken, err := database.CreateSession(4242420090, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	verifyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"asn":    "AS4242420090",
		"domain": "perf.example.test",
		"time":   float64(time.Now().Unix()),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	verifyParams := base64.StdEncoding.EncodeToString(payloadBytes)
	verifyDigest := sha512.Sum512([]byte(verifyParams))
	verifySignature, err := ecdsa.SignASN1(rand.Reader, verifyKey, verifyDigest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	verifier, err := kioubit.New(&verifyKey.PublicKey, "perf.example.test", time.Minute, time.Now)
	if err != nil {
		t.Fatalf("kioubit.New: %v", err)
	}

	cases := []struct {
		name       string
		iterations int
		divisor    int
		budget     time.Duration
		run        func()
	}{
		{
			name:       "rpsl parse per object",
			iterations: 5000,
			budget:     20 * time.Microsecond,
			run: func() {
				objects, _ := rpsl.Parse(document)
				sink = objects
			},
		},
		{
			name:       "roa check (1k entries)",
			iterations: 20000,
			budget:     20 * time.Microsecond,
			run: func() {
				sink = table.Check(target, 4242420001)
			},
		},
		{
			name:       "wireguard render peer",
			iterations: 2000,
			budget:     500 * time.Microsecond,
			run: func() {
				output, err := wireguard.RenderPeer(peerState, nodeState, meta)
				if err != nil {
					t.Fatal(err)
				}
				sink = output
			},
		},
		{
			name:       "bird render peer",
			iterations: 2000,
			budget:     500 * time.Microsecond,
			run: func() {
				output, err := bird.RenderPeer(peerState, nodeState, meta, bird.Options{})
				if err != nil {
					t.Fatal(err)
				}
				sink = output
			},
		},
		{
			name:       "desired build per peer",
			iterations: 20,
			divisor:    buildPeers,
			budget:     500 * time.Microsecond,
			run: func() {
				state, _, err := desired.Build(context.Background(), fixtureNode(), peers, factsStub{}, desired.BuildOptions{Revision: 1})
				if err != nil {
					t.Fatal(err)
				}
				sink = state
			},
		},
		{
			name:       "snapshot build per object",
			iterations: 3,
			divisor:    snapshotObjects,
			budget:     50 * time.Microsecond,
			run: func() {
				index, err := snapshot.Build("bench", blobs, time.Unix(0, 0))
				if err != nil {
					t.Fatal(err)
				}
				sink = index
			},
		},
		{
			name:       "as-set expansion (1k members)",
			iterations: 50,
			budget:     5 * time.Millisecond,
			run: func() {
				result, err := asset.Expand(context.Background(), asSet, "AS-BENCH", asset.Options{})
				if err != nil {
					t.Fatal(err)
				}
				sink = result
			},
		},
		{
			name:       "queue enqueue+lease+complete",
			iterations: 2000,
			budget:     100 * time.Microsecond,
			run: func() {
				task, _, err := queueOps.Enqueue(workItem)
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := queueOps.Lease("sin1"); !ok {
					t.Fatal("lease failed")
				}
				queueOps.Complete(task.ID, true)
			},
		},
		{
			name:       "sqlite enqueue+lease+complete",
			iterations: 100,
			budget:     20 * time.Millisecond,
			run: func() {
				sink = nil
				work := workItem
				work.Revision = uint64(time.Now().UnixNano())
				task, _, err := database.Enqueue(work)
				if err != nil {
					t.Fatal(err)
				}
				if _, ok, err := database.Lease("sin1", time.Minute); err != nil || !ok {
					t.Fatalf("Lease: %v, %v", ok, err)
				}
				if _, err := database.Complete("sin1", task.ID, true); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "metrics inc",
			iterations: 100000,
			budget:     2 * time.Microsecond,
			run: func() {
				metrics.Inc("dn42_bench_total", "node", "sin1", "phase", "verify")
			},
		},
		{
			name:       "kioubit verify",
			iterations: 2000,
			budget:     2 * time.Millisecond,
			run: func() {
				if _, err := verifier.Verify(verifyParams, base64.StdEncoding.EncodeToString(verifySignature)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:       "session lookup (sqlite)",
			iterations: 2000,
			budget:     10 * time.Millisecond,
			run: func() {
				if _, ok, err := database.Session(sessionToken); err != nil || !ok {
					t.Fatalf("Session: %v, %v", ok, err)
				}
			},
		},
		{
			name:       "control agent next+report",
			iterations: 500,
			budget:     3 * time.Millisecond,
			run: func() {
				if _, err := agentServer.Enqueue(workItem); err != nil {
					t.Fatal(err)
				}

				next := httptest.NewRequest(http.MethodGet, "/api/agent/v1/nodes/sin1/next", nil)
				next.Header.Set("Authorization", "Bearer token")
				nextRecorder := httptest.NewRecorder()
				agentHandler.ServeHTTP(nextRecorder, next)
				if nextRecorder.Code != http.StatusOK {
					t.Fatalf("next status = %d", nextRecorder.Code)
				}

				var leased protocol.Work
				if err := json.Unmarshal(nextRecorder.Body.Bytes(), &leased); err != nil {
					t.Fatal(err)
				}

				report := protocol.Report{
					Version:  protocol.Version,
					NodeID:   "sin1",
					WorkID:   leased.ID,
					Revision: leased.Revision,
					Phase:    "done",
					OK:       true,
					Observed: protocol.Observed{Revision: leased.Revision},
				}
				body, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}

				reportRequest := httptest.NewRequest(http.MethodPost, "/api/agent/v1/nodes/sin1/report", bytes.NewReader(body))
				reportRequest.Header.Set("Authorization", "Bearer token")
				reportRecorder := httptest.NewRecorder()
				agentHandler.ServeHTTP(reportRecorder, reportRequest)
				if reportRecorder.Code != http.StatusOK {
					t.Fatalf("report status = %d", reportRecorder.Code)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			divisor := tc.divisor
			if divisor == 0 {
				divisor = 1
			}
			average(10, tc.run) // warm up
			measured := average(tc.iterations, tc.run) / time.Duration(divisor)
			if measured > tc.budget {
				t.Fatalf("%s: %s/op exceeds budget %s/op", tc.name, measured, tc.budget)
			}
			t.Logf("%s: %s/op (budget %s/op)", tc.name, measured, tc.budget)
		})
	}
}
