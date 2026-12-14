package portal_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/protocol"
)

type response struct {
	status int
	body   []byte
}

func call(t *testing.T, method, url, token string, body any) response {
	t.Helper()

	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		reader = bytes.NewReader(data)
	}

	request, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	httpResponse, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = httpResponse.Body.Close() }()

	data, err := io.ReadAll(httpResponse.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return response{status: httpResponse.StatusCode, body: data}
}

func TestAPIRequiresToken(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	for _, token := range []string{"", "wrong"} {
		got := call(t, http.MethodGet, server.URL+"/api/v1/nodes", token, nil)
		if got.status != http.StatusUnauthorized {
			t.Fatalf("token %q: status = %d", token, got.status)
		}
	}
}

func TestAPIPortalFlow(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	nodeBody := h.nodeJSON()
	created := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", nodeBody)
	if created.status != http.StatusCreated {
		t.Fatalf("create node status = %d: %s", created.status, created.body)
	}
	duplicate := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", nodeBody)
	if duplicate.status != http.StatusConflict {
		t.Fatalf("duplicate node status = %d", duplicate.status)
	}

	list := call(t, http.MethodGet, server.URL+"/api/v1/nodes", "admin", nil)
	if list.status != http.StatusOK || !bytes.Contains(list.body, []byte(`"sin1"`)) {
		t.Fatalf("nodes = %d %s", list.status, list.body)
	}

	peerBody := h.peerJSON()
	peerResponse := call(t, http.MethodPost, server.URL+"/api/v1/peers", "admin", peerBody)
	if peerResponse.status != http.StatusCreated {
		t.Fatalf("create peer status = %d: %s", peerResponse.status, peerResponse.body)
	}
	if !bytes.Contains(peerResponse.body, []byte(`"revision":1`)) {
		t.Fatalf("dispatch missing: %s", peerResponse.body)
	}

	var createdPeer struct {
		Peer struct {
			ID string `json:"id"`
		} `json:"peer"`
	}
	if err := json.Unmarshal(peerResponse.body, &createdPeer); err != nil {
		t.Fatalf("decode peer: %v", err)
	}
	if createdPeer.Peer.ID == "" {
		t.Fatal("peer id missing")
	}

	peers := call(t, http.MethodGet, server.URL+"/api/v1/nodes/node-1/peers", "admin", nil)
	if peers.status != http.StatusOK || !bytes.Contains(peers.body, []byte(`"peer_address"`)) {
		t.Fatalf("peers = %d %s", peers.status, peers.body)
	}

	deleted := call(t, http.MethodDelete, server.URL+"/api/v1/peers/"+createdPeer.Peer.ID, "admin", nil)
	if deleted.status != http.StatusOK || !bytes.Contains(deleted.body, []byte(`"revision":2`)) {
		t.Fatalf("delete = %d %s", deleted.status, deleted.body)
	}
}

func TestAPIRejectsInvalidInput(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	if got := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", h.nodeJSON()); got.status != http.StatusCreated {
		t.Fatalf("create node: %d %s", got.status, got.body)
	}

	nodeWithUnknown := h.nodeJSON()
	nodeWithUnknown["extra"] = true
	if got := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", nodeWithUnknown); got.status != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d", got.status)
	}

	peerBody := h.peerJSON()
	peerBody["public_key"] = "short"
	if got := call(t, http.MethodPost, server.URL+"/api/v1/peers", "admin", peerBody); got.status != http.StatusBadRequest {
		t.Fatalf("bad peer status = %d: %s", got.status, got.body)
	}

	if got := call(t, http.MethodGet, server.URL+"/api/v1/nodes/missing/peers", "admin", nil); got.status != http.StatusNotFound {
		t.Fatalf("missing node status = %d", got.status)
	}
	if got := call(t, http.MethodDelete, server.URL+"/api/v1/peers/missing", "admin", nil); got.status != http.StatusNotFound {
		t.Fatalf("missing peer status = %d", got.status)
	}
}

func TestAPIReconcile(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	if got := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", h.nodeJSON()); got.status != http.StatusCreated {
		t.Fatalf("create node: %d", got.status)
	}
	got := call(t, http.MethodPost, server.URL+"/api/v1/nodes/node-1/reconcile", "admin", nil)
	if got.status != http.StatusOK || !bytes.Contains(got.body, []byte(`"revision":1`)) {
		t.Fatalf("reconcile = %d %s", got.status, got.body)
	}
}

func newAPI(h *harness) (*portal.API, error) {
	return portal.NewAPI(h.service, "admin")
}

func TestAPINodeRequests(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	request, err := h.db.CreateNodeRequest(t.Context(), store.NodeRequest{
		Name:          "fra1",
		ASN:           4242420090,
		OwnerASN:      4242420090,
		RouterID:      "172.20.1.1",
		EndpointHost:  "fra1.example.net",
		LocalAddress:  "fe80::1",
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
	})
	if err != nil {
		t.Fatalf("CreateNodeRequest: %v", err)
	}

	list := call(t, http.MethodGet, server.URL+"/api/v1/node-requests?status=pending", "admin", nil)
	if list.status != http.StatusOK || !bytes.Contains(list.body, []byte(request.ID)) {
		t.Fatalf("list = %d %s", list.status, list.body)
	}

	approved := call(t, http.MethodPost, server.URL+"/api/v1/node-requests/"+request.ID+"/approve", "admin", nil)
	if approved.status != http.StatusOK || !bytes.Contains(approved.body, []byte(`"token"`)) {
		t.Fatalf("approve = %d %s", approved.status, approved.body)
	}
	if duplicate := call(t, http.MethodPost, server.URL+"/api/v1/node-requests/"+request.ID+"/approve", "admin", nil); duplicate.status != http.StatusConflict {
		t.Fatalf("duplicate approve = %d", duplicate.status)
	}

	second, err := h.db.CreateNodeRequest(t.Context(), store.NodeRequest{
		Name:          "ams1",
		ASN:           4242420090,
		OwnerASN:      4242420090,
		RouterID:      "172.20.2.1",
		LocalAddress:  "fe80::1",
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
	})
	if err != nil {
		t.Fatalf("CreateNodeRequest: %v", err)
	}
	if rejected := call(t, http.MethodPost, server.URL+"/api/v1/node-requests/"+second.ID+"/reject", "admin", nil); rejected.status != http.StatusOK {
		t.Fatalf("reject = %d %s", rejected.status, rejected.body)
	}
}

func TestAPIRotateToken(t *testing.T) {
	h := newHarness(t)
	api, err := newAPI(h)
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	if got := call(t, http.MethodPost, server.URL+"/api/v1/nodes", "admin", h.nodeJSON()); got.status != http.StatusCreated {
		t.Fatalf("create node: %d %s", got.status, got.body)
	}

	rotated := call(t, http.MethodPost, server.URL+"/api/v1/nodes/node-1/rotate-token", "admin", nil)
	if rotated.status != http.StatusOK || !bytes.Contains(rotated.body, []byte(`"token"`)) {
		t.Fatalf("rotate = %d %s", rotated.status, rotated.body)
	}
	var payload struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rotated.body, &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload.Token == "" || payload.Token == "agent-token" {
		t.Fatalf("token = %q", payload.Token)
	}
	if token, ok, err := h.db.Token("node-1"); err != nil || !ok || token != payload.Token {
		t.Fatalf("stored token = %q, %v, %v", token, ok, err)
	}

	if missing := call(t, http.MethodPost, server.URL+"/api/v1/nodes/missing/rotate-token", "admin", nil); missing.status != http.StatusNotFound {
		t.Fatalf("missing rotate = %d", missing.status)
	}
}

func TestAPIDeadJobs(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(store.Options{Path: filepath.Join(dir, "control.db"), MaxAttempts: 1})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	service, err := portal.New(portal.Options{Store: db, Dispatcher: &fakeDispatcher{}})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}
	api, err := portal.NewAPI(service, "admin")
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}
	server := httptest.NewServer(api.Handler())
	t.Cleanup(server.Close)

	ctx := t.Context()
	if _, err := db.CreateNode(ctx, store.Node{
		ID:            "node-1",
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

	work := protocol.Work{
		Version:           protocol.Version,
		NodeID:            "node-1",
		Revision:          1,
		DeadlineUnixMilli: time.Now().Add(time.Minute).UnixMilli(),
		Files: []protocol.File{
			{Path: "/etc/wireguard/x.conf", Content: []byte("# Managed by dn42-control;\n")},
		},
	}
	task, _, err := db.Enqueue(work)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if _, ok, err := db.Lease("node-1", time.Minute); err != nil || !ok {
		t.Fatalf("Lease: %v, %v", ok, err)
	}
	if _, err := db.Complete("node-1", task.ID, false); err != nil {
		t.Fatalf("Complete: %v", err)
	}

	dead := call(t, http.MethodGet, server.URL+"/api/v1/nodes/node-1/dead", "admin", nil)
	if dead.status != http.StatusOK || !bytes.Contains(dead.body, []byte(task.ID)) {
		t.Fatalf("dead = %d %s", dead.status, dead.body)
	}
	if missing := call(t, http.MethodGet, server.URL+"/api/v1/nodes/missing/dead", "admin", nil); missing.status != http.StatusNotFound {
		t.Fatalf("missing node status = %d", missing.status)
	}
}

func (h *harness) nodeJSON() map[string]any {
	node := h.node()
	return map[string]any{
		"id":                   node.ID,
		"name":                 node.Name,
		"asn":                  node.ASN,
		"router_id":            node.RouterID.String(),
		"wireguard_public_key": node.WireGuardPublicKey,
		"endpoint_host":        node.EndpointHost,
		"local_address":        node.LocalAddress.String(),
		"wireguard_dir":        node.WireGuardDir,
		"bird_config_dir":      node.BirdConfigDir,
		"bird_peers_dir":       node.BirdPeersDir,
		"own_prefixes4":        []string{"172.20.90.0/24"},
		"own_prefixes6":        []string{"fd42:90::/48"},
		"token":                node.Token,
	}
}

func (h *harness) peerJSON() map[string]any {
	return map[string]any{
		"node_id":           "node-1",
		"asn":               uint32(4242420090),
		"public_key":        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		"peer_address":      "fe80::90",
		"enable_ipv4":       true,
		"enable_ipv6":       true,
		"extended_next_hop": true,
		"mtu":               1420,
	}
}
