package portal_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
)

type adminResponse struct {
	status int
	body   string
}

func newAdminServer(t *testing.T) (*harness, *httptest.Server) {
	t.Helper()

	h := newHarness(t)
	admin, err := portal.NewAdmin(h.service, "admin-token")
	if err != nil {
		t.Fatalf("NewAdmin: %v", err)
	}
	server := httptest.NewServer(admin.Handler())
	t.Cleanup(server.Close)
	return h, server
}

func adminCall(t *testing.T, method, rawURL, password string, form url.Values) adminResponse {
	t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if password != "" {
		request.SetBasicAuth("admin", password)
	}

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return adminResponse{status: response.StatusCode, body: string(data)}
}

func TestAdminPageRequiresBasicAuth(t *testing.T) {
	_, server := newAdminServer(t)

	anonymous := adminCall(t, http.MethodGet, server.URL+"/admin", "", nil)
	if anonymous.status != http.StatusUnauthorized {
		t.Fatalf("anonymous = %d", anonymous.status)
	}
	wrong := adminCall(t, http.MethodGet, server.URL+"/admin", "wrong", nil)
	if wrong.status != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", wrong.status)
	}
}

func TestAdminApprovesAndRotates(t *testing.T) {
	h, server := newAdminServer(t)
	ctx := context.Background()

	request, err := h.db.CreateNodeRequest(ctx, store.NodeRequest{
		Name:          "fra1",
		ASN:           4242420090,
		OwnerASN:      4242420090,
		RouterID:      "172.20.1.1",
		EndpointHost:  "fra1.example.net",
		LocalAddress:  "fe80::1",
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		OwnPrefixes4:  []string{"172.20.91.0/24"},
	})
	if err != nil {
		t.Fatalf("CreateNodeRequest: %v", err)
	}

	page := adminCall(t, http.MethodGet, server.URL+"/admin", "admin-token", nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, "fra1") {
		t.Fatalf("admin page = %d %s", page.status, page.body)
	}

	approved := adminCall(t, http.MethodPost, server.URL+"/admin/node-requests/"+request.ID+"/approve", "admin-token", nil)
	if approved.status != http.StatusOK || !strings.Contains(approved.body, "新 token") {
		t.Fatalf("approve = %d %s", approved.status, approved.body)
	}

	nodes, err := h.db.Nodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].Name != "fra1" {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	oldToken, _, _ := h.db.Token(nodes[0].ID)
	if oldToken == "" {
		t.Fatal("approved node has no token")
	}

	rotated := adminCall(t, http.MethodPost, server.URL+"/admin/nodes/"+nodes[0].ID+"/rotate-token", "admin-token", nil)
	if rotated.status != http.StatusOK || !strings.Contains(rotated.body, "轮换") {
		t.Fatalf("rotate = %d %s", rotated.status, rotated.body)
	}
	newToken, _, _ := h.db.Token(nodes[0].ID)
	if newToken == "" || newToken == oldToken {
		t.Fatalf("token not rotated: %q -> %q", oldToken, newToken)
	}

	second := adminCall(t, http.MethodPost, server.URL+"/admin/node-requests/"+request.ID+"/approve", "admin-token", nil)
	if second.status != http.StatusConflict {
		t.Fatalf("double approve = %d", second.status)
	}
}

func TestAdminRejects(t *testing.T) {
	h, server := newAdminServer(t)

	request, err := h.db.CreateNodeRequest(context.Background(), store.NodeRequest{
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

	rejected := adminCall(t, http.MethodPost, server.URL+"/admin/node-requests/"+request.ID+"/reject", "admin-token", nil)
	if rejected.status != http.StatusOK || !strings.Contains(rejected.body, "已拒绝") {
		t.Fatalf("reject = %d %s", rejected.status, rejected.body)
	}
	requests, _ := h.db.NodeRequests(context.Background(), "rejected")
	if len(requests) != 1 {
		t.Fatalf("rejected requests = %+v", requests)
	}
}
