package portal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"dn42-autopeer/internal/control/store"
)

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	RequestID string `json:"request_id"`
}

func apiDo(t *testing.T, base, method, path, token string, payload any, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()

	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, base+path, body)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return response.StatusCode, response.Header, data
}

func decodeAPIError(t *testing.T, body []byte) apiErrorEnvelope {
	t.Helper()
	var envelope apiErrorEnvelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode error envelope: %v (%s)", err, body)
	}
	if envelope.RequestID == "" {
		t.Fatalf("error envelope missing request_id: %s", body)
	}
	return envelope
}

func loginAPI(t *testing.T, base, username, password string) string {
	t.Helper()
	status, _, body := apiDo(t, base, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username": username,
		"password": password,
	}, nil)
	if status != http.StatusOK {
		t.Fatalf("login %s = %d %s", username, status, body)
	}
	var payload struct {
		Session struct {
			Token string `json:"token"`
		} `json:"session"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Session.Token == "" {
		t.Fatalf("login payload = %s (%v)", body, err)
	}
	return payload.Session.Token
}

func TestAPIErrorContractAndPermissions(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	alice, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "alice",
		Password: "alicesecret1",
		ASN:      4242420091,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	status, _, body := apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", "", nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("anonymous /me = %d", status)
	}
	if envelope := decodeAPIError(t, body); envelope.Error.Code != "unauthorized" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	token := loginAPI(t, w.server.URL, "alice", "alicesecret1")

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/users", token, nil, nil)
	if status != http.StatusForbidden {
		t.Fatalf("user -> admin endpoint = %d", status)
	}
	if envelope := decodeAPIError(t, body); envelope.Error.Code != "forbidden" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/nodes?limit=0", token, nil, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("bad limit = %d", status)
	}
	if envelope := decodeAPIError(t, body); envelope.Error.Code != "invalid_argument" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/nodes/missing/peers", token, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("missing node = %d", status)
	}
	if envelope := decodeAPIError(t, body); envelope.Error.Code != "not_found" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	foreignPeer := map[string]any{
		"node_id":           "node-1",
		"asn":               4242420000,
		"public_key":        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG=",
		"peer_address":      "fe80::90",
		"enable_ipv4":       true,
		"enable_ipv6":       true,
		"extended_next_hop": true,
		"mtu":               1420,
	}
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/peers", token, foreignPeer, nil)
	if status != http.StatusForbidden {
		t.Fatalf("foreign ASN peer = %d %s", status, body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/meta", "", nil, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"registration_open":true`)) {
		t.Fatalf("meta = %d %s", status, body)
	}

	// The admin token can list the freshly created account.
	adminToken := "admin-token"
	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/users?q=alice", adminToken, nil, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(alice.ID)) {
		t.Fatalf("admin users = %d %s", status, body)
	}
}

func TestAPIIdempotency(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	if _, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "alice",
		Password: "alicesecret1",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := loginAPI(t, w.server.URL, "alice", "alicesecret1")

	headers := map[string]string{"Idempotency-Key": "create-token-1"}
	status, responseHeaders, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/tokens", token,
		map[string]any{"name": "ci"}, headers)
	if status != http.StatusCreated {
		t.Fatalf("first create = %d %s", status, body)
	}
	var first struct {
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(body, &first); err != nil || first.Plaintext == "" {
		t.Fatalf("first payload = %s", body)
	}
	if responseHeaders.Get("Idempotency-Replayed") != "" {
		t.Fatal("first response marked as replayed")
	}

	status, responseHeaders, replayBody := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/tokens", token,
		map[string]any{"name": "ci"}, headers)
	if status != http.StatusCreated {
		t.Fatalf("replay = %d %s", status, replayBody)
	}
	if responseHeaders.Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay header missing")
	}
	if string(replayBody) != string(body) {
		t.Fatalf("replay body differs:\n%s\n%s", body, replayBody)
	}

	status, _, conflict := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/tokens", token,
		map[string]any{"name": "other"}, headers)
	if status != http.StatusConflict {
		t.Fatalf("key reuse = %d %s", status, conflict)
	}
	if envelope := decodeAPIError(t, conflict); envelope.Error.Code != "idempotency_conflict" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/tokens", token,
		map[string]any{"name": "ci"}, map[string]string{"Idempotency-Key": "create-token-2"})
	if status != http.StatusCreated {
		t.Fatalf("second key = %d %s", status, body)
	}
	var second struct {
		Plaintext string `json:"plaintext"`
	}
	if err := json.Unmarshal(body, &second); err != nil || second.Plaintext == first.Plaintext {
		t.Fatalf("second token = %s", body)
	}
}

func TestAPIAdminUserAndSettingsLifecycle(t *testing.T) {
	w := newWebHarness(t)
	root := w.seedAdmin(t)
	adminToken := "admin-token"

	status, _, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/admin/users", adminToken,
		map[string]any{
			"username": "bob",
			"email":    "bob@example.net",
			"password": "bobsecret12",
			"asn":      4242420092,
			"role":     "user",
		}, nil)
	if status != http.StatusCreated {
		t.Fatalf("create user = %d %s", status, body)
	}
	var created struct {
		User store.User `json:"user"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.User.ID == "" {
		t.Fatalf("create payload = %s", body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/users?limit=1", adminToken, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("list users = %d", status)
	}
	var list struct {
		Users []store.User `json:"users"`
		Meta  struct {
			Total   int  `json:"total"`
			HasMore bool `json:"has_more"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Users) != 1 || list.Meta.Total != 2 || !list.Meta.HasMore {
		t.Fatalf("list = %s (%v)", body, err)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPatch, "/api/v1/admin/users/"+created.User.ID, adminToken,
		map[string]any{"role": "admin"}, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"role":"admin"`)) {
		t.Fatalf("promote = %d %s", status, body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPost,
		"/api/v1/admin/users/"+created.User.ID+"/password", adminToken,
		map[string]any{"password": "bobsecret99"}, nil)
	if status != http.StatusOK {
		t.Fatalf("reset password = %d %s", status, body)
	}
	bobToken := loginAPI(t, w.server.URL, "bob", "bobsecret99")

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/users/"+created.User.ID+"/sessions", adminToken, nil, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"sessions"`)) {
		t.Fatalf("user sessions = %d %s", status, body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/audit?action=user.created", adminToken, nil, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"total":1`)) {
		t.Fatalf("audit = %d %s", status, body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPut, "/api/v1/admin/settings", adminToken,
		map[string]any{
			"site_name":         "沐白 Peering",
			"public_domain":     "peer.example.net",
			"registration_open": false,
			"session_ttl_hours": 24,
			"announcement":      "维护窗口",
		}, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte("沐白 Peering")) {
		t.Fatalf("put settings = %d %s", status, body)
	}

	// Deleting bob leaves root as the only administrator, so disabling root
	// must be refused by the last-admin guard.
	if status, _, body = apiDo(t, w.server.URL, http.MethodDelete, "/api/v1/admin/users/"+created.User.ID, adminToken, nil, nil); status != http.StatusOK {
		t.Fatalf("delete bob = %d %s", status, body)
	}
	status, _, _ = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/admin/users/"+created.User.ID, adminToken, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("deleted user = %d", status)
	}
	status, _, body = apiDo(t, w.server.URL, http.MethodPatch, "/api/v1/admin/users/"+root.ID, adminToken,
		map[string]any{"status": "disabled"}, nil)
	if status != http.StatusConflict {
		t.Fatalf("disable last admin = %d %s", status, body)
	}
	if envelope := decodeAPIError(t, body); envelope.Error.Code != "last_admin" {
		t.Fatalf("code = %q", envelope.Error.Code)
	}

	// bob's session must have been revoked by the delete.
	status, _, _ = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", bobToken, nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("deleted user session = %d", status)
	}
}

func TestAPISessionBearerLifecycle(t *testing.T) {
	w := newWebHarness(t)
	if _, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "alice",
		Password: "alicesecret1",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := loginAPI(t, w.server.URL, "alice", "alicesecret1")

	status, _, body := apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", token, nil, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"username":"alice"`)) {
		t.Fatalf("me = %d %s", status, body)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me/sessions", token, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("my sessions = %d", status)
	}
	var sessions struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(body, &sessions); err != nil || len(sessions.Sessions) != 1 || !sessions.Sessions[0].Current {
		t.Fatalf("sessions = %s (%v)", body, err)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodDelete,
		"/api/v1/me/sessions/"+sessions.Sessions[0].ID, token, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke session = %d %s", status, body)
	}
	status, _, _ = apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", token, nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked bearer still works: %d", status)
	}

	// Static tokens cannot own account-scoped resources.
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/tokens", "admin-token",
		map[string]any{"name": "nope"}, nil)
	if status != http.StatusForbidden || !strings.Contains(string(body), "account-bound") {
		t.Fatalf("static token create = %d %s", status, body)
	}
}
