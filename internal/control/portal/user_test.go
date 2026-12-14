package portal_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/kioubit"
	"dn42-autopeer/internal/control/portal"
	"dn42-autopeer/internal/control/store"
)

const userDomain = "peer.example.test"

type userHarness struct {
	db         *store.DB
	service    *portal.Service
	dispatcher *fakeDispatcher
	key        *ecdsa.PrivateKey
	server     *httptest.Server
	client     *http.Client
}

type userResponse struct {
	status  int
	body    string
	cookies []*http.Cookie
}

func newUserHarness(t *testing.T, withVerifier bool, demoASN uint32) *userHarness {
	t.Helper()

	dir := t.TempDir()
	db, err := store.Open(store.Options{Path: filepath.Join(dir, "control.db")})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dispatcher := &fakeDispatcher{}
	service, err := portal.New(portal.Options{Store: db, Dispatcher: dispatcher})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	var verifier *kioubit.Verifier
	if withVerifier {
		verifier, err = kioubit.New(&key.PublicKey, userDomain, time.Minute, time.Now)
		if err != nil {
			t.Fatalf("kioubit.New: %v", err)
		}
	}

	user, err := portal.NewUser(portal.UserOptions{
		Service:      service,
		Store:        db,
		Verifier:     verifier,
		DemoASN:      demoASN,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatalf("NewUser: %v", err)
	}

	server := httptest.NewServer(user.Handler())
	t.Cleanup(server.Close)

	return &userHarness{
		db:         db,
		service:    service,
		dispatcher: dispatcher,
		key:        key,
		server:     server,
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (h *userHarness) seedNode(t *testing.T) {
	t.Helper()

	_, err := h.service.CreateNode(context.Background(), store.Node{
		ID:            "node-1",
		Name:          "sin1",
		ASN:           4242420000,
		RouterID:      netip.MustParseAddr("172.20.0.1"),
		LocalAddress:  netip.MustParseAddr("fe80::1"),
		WireGuardDir:  "/etc/wireguard",
		BirdConfigDir: "/etc/bird/dn42",
		BirdPeersDir:  "/etc/bird/dn42/peers",
		Token:         "agent-token",
		Enabled:       true,
	})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
}

func (h *userHarness) sign(t *testing.T, asn uint32) (string, string) {
	t.Helper()

	payload := map[string]any{
		"asn":      asn,
		"domain":   userDomain,
		"time":     float64(time.Now().Unix()),
		"mnt":      []string{"EXAMPLE-MNT"},
		"allowed4": []string{"172.20.90.0/24"},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	params := base64.StdEncoding.EncodeToString(data)
	digest := sha512.Sum512([]byte(params))
	signature, err := ecdsa.SignASN1(rand.Reader, h.key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return params, base64.StdEncoding.EncodeToString(signature)
}

func (h *userHarness) do(t *testing.T, method, path string, form url.Values, cookie *http.Cookie) userResponse {
	t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequest(method, h.server.URL+path, body)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}

	response, err := h.client.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return userResponse{
		status:  response.StatusCode,
		body:    string(data),
		cookies: response.Cookies(),
	}
}

func peerForm() url.Values {
	return url.Values{
		"node_id":           {"node-1"},
		"public_key":        {"0123456789abcdefghijklmnopqrstuvwxyzABCDEFG="},
		"peer_address":      {"fe80::90"},
		"endpoint":          {""},
		"mtu":               {"1420"},
		"as_set":            {""},
		"description":       {"portal test"},
		"enable_ipv4":       {"1"},
		"enable_ipv6":       {"1"},
		"extended_next_hop": {"1"},
	}
}

func TestUserPortalKioubitFlow(t *testing.T) {
	h := newUserHarness(t, true, 0)
	h.seedNode(t)

	loginPage := h.do(t, http.MethodGet, "/login", nil, nil)
	if loginPage.status != http.StatusOK || !strings.Contains(loginPage.body, "Kioubit") {
		t.Fatalf("login page = %d %s", loginPage.status, loginPage.body)
	}

	state, err := h.db.CreateChallenge("login", time.Minute)
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}
	params, signature := h.sign(t, 4242420090)

	callback := h.do(t, http.MethodPost, "/auth/kioubit/callback", url.Values{
		"state":     {state},
		"params":    {params},
		"signature": {signature},
	}, nil)
	if callback.status != http.StatusSeeOther {
		t.Fatalf("callback = %d %s", callback.status, callback.body)
	}
	if len(callback.cookies) != 1 || callback.cookies[0].Name != "dn42_session" || !callback.cookies[0].HttpOnly {
		t.Fatalf("cookies = %+v", callback.cookies)
	}
	cookie := callback.cookies[0]

	dashboard := h.do(t, http.MethodGet, "/portal", nil, cookie)
	if dashboard.status != http.StatusOK || !strings.Contains(dashboard.body, "申请对端") {
		t.Fatalf("dashboard = %d %s", dashboard.status, dashboard.body)
	}

	preview := h.do(t, http.MethodPost, "/portal/preview", peerForm(), cookie)
	if preview.status != http.StatusOK || !strings.Contains(preview.body, "确认对端") {
		t.Fatalf("preview = %d %s", preview.status, preview.body)
	}
	if !strings.Contains(preview.body, "fe80::1") {
		t.Fatalf("preview missing our link-local:\n%s", preview.body)
	}

	created := h.do(t, http.MethodPost, "/portal/peers", peerForm(), cookie)
	if created.status != http.StatusSeeOther {
		t.Fatalf("create = %d %s", created.status, created.body)
	}
	if len(h.dispatcher.works) == 0 {
		t.Fatal("peer creation did not dispatch work")
	}

	peers, err := h.db.PeersByASN(context.Background(), 4242420090)
	if err != nil || len(peers) != 1 {
		t.Fatalf("PeersByASN = %+v, %v", peers, err)
	}

	deleted := h.do(t, http.MethodPost, "/portal/peers/"+peers[0].ID+"/delete", nil, cookie)
	if deleted.status != http.StatusSeeOther {
		t.Fatalf("delete = %d", deleted.status)
	}
	if remaining, _ := h.db.PeersByASN(context.Background(), 4242420090); len(remaining) != 0 {
		t.Fatalf("peer not deleted: %+v", remaining)
	}
}

func TestUserPortalDemoLoginAndNodeRequest(t *testing.T) {
	h := newUserHarness(t, false, 4242420090)
	h.seedNode(t)

	login := h.do(t, http.MethodPost, "/demo/login", nil, nil)
	if login.status != http.StatusSeeOther || len(login.cookies) != 1 {
		t.Fatalf("demo login = %d %s", login.status, login.body)
	}
	cookie := login.cookies[0]

	form := url.Values{
		"name":            {"fra1"},
		"router_id":       {"172.20.1.1"},
		"endpoint_host":   {"fra1.example.net"},
		"local_address":   {"fe80::1"},
		"wireguard_dir":   {"/etc/wireguard"},
		"bird_config_dir": {"/etc/bird/dn42"},
		"own_prefixes4":   {"172.20.91.0/24"},
	}
	request := h.do(t, http.MethodPost, "/portal/nodes/request", form, cookie)
	if request.status != http.StatusSeeOther {
		t.Fatalf("node request = %d %s", request.status, request.body)
	}

	requests, err := h.db.NodeRequests(context.Background(), "pending")
	if err != nil || len(requests) != 1 || requests[0].OwnerASN != 4242420090 {
		t.Fatalf("requests = %+v, %v", requests, err)
	}
}

func TestUserPortalLoginDisabled(t *testing.T) {
	h := newUserHarness(t, false, 0)

	page := h.do(t, http.MethodGet, "/login", nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, "未配置") {
		t.Fatalf("login page = %d %s", page.status, page.body)
	}

	callback := h.do(t, http.MethodPost, "/auth/kioubit/callback", url.Values{
		"state": {"x"}, "params": {"x"}, "signature": {"x"},
	}, nil)
	if callback.status != http.StatusBadRequest {
		t.Fatalf("callback = %d", callback.status)
	}
}

func TestUserPortalRejectsBadSignature(t *testing.T) {
	h := newUserHarness(t, true, 0)

	state, _ := h.db.CreateChallenge("login", time.Minute)
	params, _ := h.sign(t, 4242420090)

	response := h.do(t, http.MethodPost, "/auth/kioubit/callback", url.Values{
		"state":     {state},
		"params":    {params},
		"signature": {"AAAA"},
	}, nil)
	if response.status != http.StatusBadRequest || !strings.Contains(response.body, "signature") {
		t.Fatalf("bad signature = %d %s", response.status, response.body)
	}
}
