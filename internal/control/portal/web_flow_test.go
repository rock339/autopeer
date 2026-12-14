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

type webHarness struct {
	h      *harness
	server *httptest.Server
	client *http.Client
}

type webResponse struct {
	status   int
	body     string
	cookies  []*http.Cookie
	location string
}

func newWebHarness(t *testing.T) *webHarness {
	t.Helper()
	return newWebHarnessWith(t, newHarness(t))
}

func newWebHarnessWith(t *testing.T, h *harness) *webHarness {
	t.Helper()

	user, err := portal.NewUser(portal.UserOptions{
		Service:      h.service,
		Store:        h.db,
		CookieSecure: false,
	})
	if err != nil {
		t.Fatalf("NewUser: %v", err)
	}
	admin, err := portal.NewAdmin(h.service, "admin-token")
	if err != nil {
		t.Fatalf("NewAdmin: %v", err)
	}
	api, err := portal.NewAPI(h.service, "admin-token")
	if err != nil {
		t.Fatalf("NewAPI: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/v1/", api.Handler())
	mux.Handle("/api/auth/", api.Handler())
	mux.Handle("/admin", admin.Handler())
	mux.Handle("/admin/", admin.Handler())
	mux.Handle("/", user.Handler())

	server := httptest.NewServer(portal.SetupGate(h.db, mux))
	t.Cleanup(server.Close)

	return &webHarness{
		h:      h,
		server: server,
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (w *webHarness) do(t *testing.T, method, path string, form url.Values, cookie *http.Cookie) webResponse {
	t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequest(method, w.server.URL+path, body)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}

	response, err := w.client.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer func() { _ = response.Body.Close() }()

	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return webResponse{
		status:   response.StatusCode,
		body:     string(data),
		cookies:  response.Cookies(),
		location: response.Header.Get("Location"),
	}
}

// seedAdmin creates the first administrator directly in the store.
func (w *webHarness) seedAdmin(t *testing.T) store.User {
	t.Helper()
	user, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "root",
		Email:    "root@example.net",
		Password: "adminsecret1",
		Role:     store.RoleAdmin,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}

func (w *webHarness) login(t *testing.T, username, password string) *http.Cookie {
	t.Helper()
	response := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {username},
		"password": {password},
	}, nil)
	if response.status != http.StatusSeeOther {
		t.Fatalf("login(%s) = %d %s", username, response.status, response.body)
	}
	if len(response.cookies) != 1 {
		t.Fatalf("login cookies = %+v", response.cookies)
	}
	return response.cookies[0]
}

func TestSetupWizardAndBootstrapAudit(t *testing.T) {
	w := newWebHarness(t)

	home := w.do(t, http.MethodGet, "/", nil, nil)
	if home.status != http.StatusSeeOther || home.location != "/setup" {
		t.Fatalf("fresh install home = %d %q", home.status, home.location)
	}

	setup := w.do(t, http.MethodGet, "/setup", nil, nil)
	if setup.status != http.StatusOK || !strings.Contains(setup.body, "初始化管理员") {
		t.Fatalf("setup page = %d", setup.status)
	}

	created := w.do(t, http.MethodPost, "/setup", url.Values{
		"username":         {"root"},
		"email":            {"root@example.net"},
		"password":         {"adminsecret1"},
		"confirm_password": {"adminsecret1"},
	}, nil)
	if created.status != http.StatusSeeOther || created.location != "/admin" {
		t.Fatalf("setup submit = %d %q %s", created.status, created.location, created.body)
	}
	if len(created.cookies) != 1 {
		t.Fatalf("setup cookies = %+v", created.cookies)
	}
	cookie := created.cookies[0]
	if !cookie.HttpOnly || cookie.Name != "dn42_session" {
		t.Fatalf("cookie = %+v", cookie)
	}

	dashboard := w.do(t, http.MethodGet, "/admin", nil, cookie)
	if dashboard.status != http.StatusOK || !strings.Contains(dashboard.body, "管理概览") {
		t.Fatalf("admin dashboard = %d", dashboard.status)
	}

	again := w.do(t, http.MethodPost, "/setup", url.Values{
		"username":         {"other"},
		"password":         {"othersecret1"},
		"confirm_password": {"othersecret1"},
	}, nil)
	if again.status != http.StatusSeeOther || again.location != "/login" {
		t.Fatalf("second setup = %d %q", again.status, again.location)
	}

	if count, err := w.h.db.CountUsers(context.Background()); err != nil || count != 1 {
		t.Fatalf("users = %d, %v", count, err)
	}
	entries, total, err := w.h.db.AuditLog(context.Background(), store.AuditFilter{Action: store.AuditBootstrap})
	if err != nil || total != 1 || entries[0].ActorLabel != "root" {
		t.Fatalf("bootstrap audit = %+v, %d, %v", entries, total, err)
	}

	mismatch := w.do(t, http.MethodPost, "/register", url.Values{
		"username":         {"someone"},
		"password":         {"someonesec1"},
		"confirm_password": {"different12"},
	}, nil)
	if mismatch.status != http.StatusBadRequest || !strings.Contains(mismatch.body, "不一致") {
		t.Fatalf("password mismatch = %d", mismatch.status)
	}
}

func TestPasswordChangeAndSessionRevocation(t *testing.T) {
	w := newWebHarness(t)
	admin := w.seedAdmin(t)
	cookie := w.login(t, "root", "adminsecret1")

	account := w.do(t, http.MethodGet, "/account", nil, cookie)
	if account.status != http.StatusOK || !strings.Contains(account.body, "登录会话") {
		t.Fatalf("account page = %d", account.status)
	}

	wrong := w.do(t, http.MethodPost, "/account/password", url.Values{
		"current_password": {"nope"},
		"new_password":     {"newsecret123"},
		"confirm_password": {"newsecret123"},
	}, cookie)
	if wrong.status != http.StatusBadRequest || !strings.Contains(wrong.body, "当前密码不正确") {
		t.Fatalf("wrong current password = %d", wrong.status)
	}

	changed := w.do(t, http.MethodPost, "/account/password", url.Values{
		"current_password": {"adminsecret1"},
		"new_password":     {"newsecret123"},
		"confirm_password": {"newsecret123"},
	}, cookie)
	if changed.status != http.StatusSeeOther || changed.location != "/account?changed=1" {
		t.Fatalf("change password = %d %q", changed.status, changed.location)
	}

	oldLogin := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"root"}, "password": {"adminsecret1"},
	}, nil)
	if oldLogin.status != http.StatusUnauthorized {
		t.Fatalf("old password login = %d", oldLogin.status)
	}

	sessions, err := w.h.db.SessionsByUser(context.Background(), admin.ID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions after change = %d, %v", len(sessions), err)
	}

	revoked := w.do(t, http.MethodPost, "/account/sessions/"+sessions[0].ID+"/revoke", nil, cookie)
	if revoked.status != http.StatusSeeOther || revoked.location != "/login" {
		t.Fatalf("revoke current session = %d %q", revoked.status, revoked.location)
	}
	after := w.do(t, http.MethodGet, "/portal", nil, cookie)
	if after.status != http.StatusSeeOther || !strings.HasPrefix(after.location, "/login") {
		t.Fatalf("revoked session still usable: %d %q", after.status, after.location)
	}
	if fresh := w.login(t, "root", "newsecret123"); fresh == nil {
		t.Fatal("new password cannot sign in")
	}
}

func TestAdminUserManagementAndPermissionBoundary(t *testing.T) {
	w := newWebHarness(t)
	admin := w.seedAdmin(t)
	adminCookie := w.login(t, "root", "adminsecret1")

	create := w.do(t, http.MethodPost, "/admin/users", url.Values{
		"username": {"bob"},
		"email":    {"bob@example.net"},
		"password": {"bobsecret12"},
		"asn":      {"4242420091"},
		"role":     {"user"},
	}, adminCookie)
	if create.status != http.StatusSeeOther {
		t.Fatalf("create user = %d %s", create.status, create.body)
	}
	bob, ok, err := w.h.db.UserByUsername(context.Background(), "bob")
	if err != nil || !ok {
		t.Fatalf("bob missing: %v, %v", ok, err)
	}

	bobCookie := w.login(t, "bob", "bobsecret12")
	forbidden := w.do(t, http.MethodGet, "/admin", nil, bobCookie)
	if forbidden.status != http.StatusForbidden {
		t.Fatalf("non-admin /admin = %d", forbidden.status)
	}

	disable := w.do(t, http.MethodPost, "/admin/users/"+bob.ID, url.Values{"op": {"disable"}}, adminCookie)
	if disable.status != http.StatusSeeOther || !strings.Contains(disable.location, "notice=") {
		t.Fatalf("disable = %d %q", disable.status, disable.location)
	}
	if blocked := w.do(t, http.MethodGet, "/portal", nil, bobCookie); blocked.status != http.StatusSeeOther {
		t.Fatalf("disabled user session still works: %d", blocked.status)
	}
	if login := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"bob"}, "password": {"bobsecret12"},
	}, nil); login.status != http.StatusUnauthorized {
		t.Fatalf("disabled user login = %d", login.status)
	}

	enable := w.do(t, http.MethodPost, "/admin/users/"+bob.ID, url.Values{"op": {"enable"}}, adminCookie)
	if enable.status != http.StatusSeeOther {
		t.Fatalf("enable = %d", enable.status)
	}
	w.login(t, "bob", "bobsecret12")

	promote := w.do(t, http.MethodPost, "/admin/users/"+bob.ID, url.Values{"op": {"promote"}}, adminCookie)
	if promote.status != http.StatusSeeOther {
		t.Fatalf("promote = %d", promote.status)
	}
	if updated, _, _ := w.h.db.User(context.Background(), bob.ID); updated.Role != store.RoleAdmin {
		t.Fatalf("bob role = %q", updated.Role)
	}

	selfDelete := w.do(t, http.MethodPost, "/admin/users/"+admin.ID, url.Values{"op": {"delete"}}, adminCookie)
	if selfDelete.status != http.StatusSeeOther || !strings.Contains(selfDelete.location, "error=") {
		t.Fatalf("self delete = %d %q", selfDelete.status, selfDelete.location)
	}
	if _, ok, _ := w.h.db.User(context.Background(), admin.ID); !ok {
		t.Fatal("self delete removed the account")
	}

	demote := w.do(t, http.MethodPost, "/admin/users/"+bob.ID, url.Values{"op": {"demote"}}, adminCookie)
	if demote.status != http.StatusSeeOther {
		t.Fatalf("demote = %d", demote.status)
	}
	deleted := w.do(t, http.MethodPost, "/admin/users/"+bob.ID, url.Values{"op": {"delete"}}, adminCookie)
	if deleted.status != http.StatusSeeOther {
		t.Fatalf("delete = %d", deleted.status)
	}
	if _, ok, _ := w.h.db.User(context.Background(), bob.ID); ok {
		t.Fatal("deleted user still present")
	}
	if login := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"bob"}, "password": {"bobsecret12"},
	}, nil); login.status != http.StatusUnauthorized {
		t.Fatalf("deleted user login = %d", login.status)
	}
}

func TestRegistrationClosed(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)

	settings, err := w.h.db.Settings(context.Background())
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	settings.RegistrationOpen = false
	if err := w.h.db.SaveSettings(context.Background(), settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	page := w.do(t, http.MethodGet, "/register", nil, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, "未开放注册") {
		t.Fatalf("register page = %d", page.status)
	}
	submit := w.do(t, http.MethodPost, "/register", url.Values{
		"username":         {"newbie"},
		"password":         {"newbiesec1"},
		"confirm_password": {"newbiesec1"},
	}, nil)
	if submit.status != http.StatusForbidden {
		t.Fatalf("closed registration = %d", submit.status)
	}
	if count, _ := w.h.db.CountUsers(context.Background()); count != 1 {
		t.Fatalf("users = %d", count)
	}
}

func TestPeeringJourneyAcrossPortalAndAdmin(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	adminCookie := w.login(t, "root", "adminsecret1")

	registered := w.do(t, http.MethodPost, "/register", url.Values{
		"username":         {"bob"},
		"email":            {"bob@example.net"},
		"asn":              {"4242420091"},
		"password":         {"bobsecret12"},
		"confirm_password": {"bobsecret12"},
	}, nil)
	if registered.status != http.StatusSeeOther || registered.location != "/portal?registered=1" {
		t.Fatalf("register = %d %q %s", registered.status, registered.location, registered.body)
	}
	bobCookie := registered.cookies[0]

	request := w.do(t, http.MethodPost, "/portal/nodes/request", url.Values{
		"name":            {"bob1"},
		"router_id":       {"172.20.1.1"},
		"local_address":   {"fe80::1"},
		"endpoint_host":   {"bob1.example.net"},
		"wireguard_dir":   {"/etc/wireguard"},
		"bird_config_dir": {"/etc/bird/dn42"},
		"own_prefixes4":   {"172.20.91.0/24"},
	}, bobCookie)
	if request.status != http.StatusSeeOther || request.location != "/portal?requested=1" {
		t.Fatalf("node request = %d %q %s", request.status, request.location, request.body)
	}
	requests, err := w.h.db.NodeRequests(context.Background(), "pending")
	if err != nil || len(requests) != 1 || requests[0].OwnerASN != 4242420091 {
		t.Fatalf("pending requests = %+v, %v", requests, err)
	}

	approved := w.do(t, http.MethodPost, "/admin/node-requests/"+requests[0].ID+"/approve", nil, adminCookie)
	if approved.status != http.StatusOK || !strings.Contains(approved.body, "新 token") {
		t.Fatalf("approve = %d", approved.status)
	}
	nodes, err := w.h.db.Nodes(context.Background())
	if err != nil || len(nodes) != 1 || nodes[0].Name != "bob1" {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	node := nodes[0]

	dashboard := w.do(t, http.MethodGet, "/portal", nil, bobCookie)
	if dashboard.status != http.StatusOK || !strings.Contains(dashboard.body, "bob1") {
		t.Fatalf("portal does not list the approved node: %d", dashboard.status)
	}

	peerForm := url.Values{
		"node_id":           {node.ID},
		"public_key":        {"0123456789abcdefghijklmnopqrstuvwxyzABCDEFG="},
		"peer_address":      {"fe80::91"},
		"mtu":               {"1420"},
		"enable_ipv4":       {"1"},
		"enable_ipv6":       {"1"},
		"extended_next_hop": {"1"},
		"description":       {"journey"},
	}
	preview := w.do(t, http.MethodPost, "/portal/preview", peerForm, bobCookie)
	if preview.status != http.StatusOK || !strings.Contains(preview.body, "确认对端") {
		t.Fatalf("preview = %d %s", preview.status, preview.body)
	}
	created := w.do(t, http.MethodPost, "/portal/peers", peerForm, bobCookie)
	if created.status != http.StatusSeeOther {
		t.Fatalf("create peer = %d", created.status)
	}
	peers, err := w.h.db.PeersByASN(context.Background(), 4242420091)
	if err != nil || len(peers) != 1 {
		t.Fatalf("peers = %+v, %v", peers, err)
	}
	if len(w.h.dispatcher.works) == 0 {
		t.Fatal("peer creation did not dispatch work")
	}

	audit := w.do(t, http.MethodGet, "/admin/audit", nil, adminCookie)
	if audit.status != http.StatusOK ||
		!strings.Contains(audit.body, "node.approved") ||
		!strings.Contains(audit.body, "peer.created") {
		t.Fatalf("audit page missing operations: %d", audit.status)
	}

	saved := w.do(t, http.MethodPost, "/admin/settings", url.Values{
		"site_name":         {"沐白 Peering"},
		"public_domain":     {"peer.example.net"},
		"session_ttl_hours": {"24"},
		"registration_open": {"1"},
		"announcement":      {"周日维护"},
	}, adminCookie)
	if saved.status != http.StatusSeeOther {
		t.Fatalf("save settings = %d", saved.status)
	}
	loginPage := w.do(t, http.MethodGet, "/login", nil, nil)
	if loginPage.status != http.StatusOK || !strings.Contains(loginPage.body, "沐白 Peering") ||
		!strings.Contains(loginPage.body, "周日维护") {
		t.Fatalf("settings not reflected on login page: %d", loginPage.status)
	}
}
