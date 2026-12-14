package portal_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/totp"
	"dn42-autopeer/internal/control/store"
)

// serviceClock mirrors the fixed clock used by the test harness, which the
// API uses for TOTP validation.
var serviceClock = time.Date(2026, 8, 9, 10, 11, 12, 0, time.UTC)

func TestAPIVerifyEmailAndAlias(t *testing.T) {
	sink := &mailSink{}
	w := newWebHarnessWith(t, newHarnessWithMailer(t, sink))

	status, _, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username": "alice",
		"email":    "alice@example.net",
		"password": "alicesecret1",
	}, nil)
	if status != http.StatusCreated || !bytesContains(body, `"email_verification_sent":true`) {
		t.Fatalf("register = %d %s", status, body)
	}
	token := extractVerificationToken(t, sink.last(t).Text)

	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/verify-email", "",
		map[string]any{"token": token}, nil)
	if status != http.StatusOK || !bytesContains(body, `"email_verified":true`) {
		t.Fatalf("verify = %d %s", status, body)
	}
	alice, ok, _ := w.h.db.UserByUsername(context.Background(), "alice")
	if !ok || !alice.EmailVerified() {
		t.Fatal("alice not verified")
	}

	// The short alias documented for clients without a version segment.
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username": "bob",
		"email":    "bob@example.net",
		"password": "bobsecret12",
	}, nil)
	if status != http.StatusCreated {
		t.Fatalf("register bob = %d %s", status, body)
	}
	bobToken := extractVerificationToken(t, sink.last(t).Text)
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/auth/verify-email", "",
		map[string]any{"token": bobToken}, nil)
	if status != http.StatusOK {
		t.Fatalf("alias verify = %d %s", status, body)
	}

	// Public resend never reveals whether an address exists.
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/resend-verification", "",
		map[string]any{"email": "nobody@example.net"}, nil)
	if status != http.StatusAccepted || !bytesContains(body, `"accepted"`) {
		t.Fatalf("resend unknown = %d %s", status, body)
	}
}

func TestAPITOTPLoginFlow(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	if _, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "alice",
		Password: "alicesecret1",
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token := loginAPI(t, w.server.URL, "alice", "alicesecret1")

	status, _, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/totp/start", token, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("totp start = %d %s", status, body)
	}
	var setup struct {
		Secret string `json:"secret"`
		URI    string `json:"otpauth_uri"`
		QRText string `json:"qr_text"`
		QRPNG  string `json:"qr_png"`
	}
	if err := json.Unmarshal(body, &setup); err != nil || setup.Secret == "" {
		t.Fatalf("start payload = %s (%v)", body, err)
	}
	if setup.URI == "" || setup.QRText == "" || setup.QRPNG == "" {
		t.Fatalf("incomplete setup payload: %s", body)
	}

	code, _, err := totp.Code(setup.Secret, serviceClock)
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/totp/enable", token,
		map[string]any{"code": code}, nil)
	if status != http.StatusOK {
		t.Fatalf("enable = %d %s", status, body)
	}
	var enabled struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(body, &enabled); err != nil || len(enabled.RecoveryCodes) != totp.RecoveryCodeCount {
		t.Fatalf("enable payload = %s (%v)", body, err)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login", "",
		map[string]any{"username": "alice", "password": "alicesecret1"}, nil)
	if status != http.StatusOK || !bytesContains(body, `"totp_required":true`) {
		t.Fatalf("password step = %d %s", status, body)
	}
	var challenge struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(body, &challenge); err != nil || challenge.Challenge == "" {
		t.Fatalf("challenge payload = %s", body)
	}

	nextCode, _, err := totp.Code(setup.Secret, serviceClock.Add(totp.Period))
	if err != nil {
		t.Fatalf("next Code: %v", err)
	}
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login/totp", "",
		map[string]any{"challenge": challenge.Challenge, "code": nextCode}, nil)
	if status != http.StatusOK || !bytesContains(body, `"session"`) {
		t.Fatalf("totp login = %d %s", status, body)
	}
	var session struct {
		Session struct {
			Token string `json:"token"`
		} `json:"session"`
	}
	if err := json.Unmarshal(body, &session); err != nil || session.Session.Token == "" {
		t.Fatalf("session payload = %s", body)
	}
	if status, _, _ := apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", session.Session.Token, nil, nil); status != http.StatusOK {
		t.Fatalf("session token rejected: %d", status)
	}

	// The same step cannot be replayed through a fresh challenge.
	fresh := loginChallenge(t, w, "alice", "alicesecret1")
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login/totp", "",
		map[string]any{"challenge": fresh, "code": nextCode}, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("replayed step = %d %s", status, body)
	}

	// A recovery code works once.
	recoveryChallenge := loginChallenge(t, w, "alice", "alicesecret1")
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login/totp", "",
		map[string]any{"challenge": recoveryChallenge, "code": enabled.RecoveryCodes[0]}, nil)
	if status != http.StatusOK {
		t.Fatalf("recovery login = %d %s", status, body)
	}
	replayChallenge := loginChallenge(t, w, "alice", "alicesecret1")
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login/totp", "",
		map[string]any{"challenge": replayChallenge, "code": enabled.RecoveryCodes[0]}, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("recovery replay = %d %s", status, body)
	}
}

func TestAPIAdminResetTOTPAndSelfDelete(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	adminToken := "admin-token"

	status, _, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/admin/users", adminToken,
		map[string]any{
			"username": "dave",
			"email":    "dave@example.net",
			"password": "davesecret12",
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

	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	if err := w.h.db.SetTOTPSecret(context.Background(), created.User.ID, secret); err != nil {
		t.Fatalf("SetTOTPSecret: %v", err)
	}
	if err := w.h.db.EnableTOTP(context.Background(), created.User.ID); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPost,
		"/api/v1/admin/users/"+created.User.ID+"/2fa/reset", adminToken, nil, nil)
	if status != http.StatusOK || !bytesContains(body, `"totp_enabled":false`) {
		t.Fatalf("reset 2fa = %d %s", status, body)
	}
	afterReset, _, _ := w.h.db.User(context.Background(), created.User.ID)
	if afterReset.TOTPEnabled() {
		t.Fatal("TOTP still enabled")
	}

	status, _, body = apiDo(t, w.server.URL, http.MethodPost,
		"/api/v1/admin/users/"+created.User.ID+"/email/verify", adminToken, nil, nil)
	if status != http.StatusOK || !bytesContains(body, `"email_verified_at"`) {
		t.Fatalf("mark email = %d %s", status, body)
	}

	userToken := loginAPI(t, w.server.URL, "dave", "davesecret12")
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/delete", userToken,
		map[string]any{"password": "wrong-password"}, nil)
	if status != http.StatusForbidden {
		t.Fatalf("wrong password delete = %d %s", status, body)
	}
	status, _, body = apiDo(t, w.server.URL, http.MethodPost, "/api/v1/me/delete", userToken,
		map[string]any{"password": "davesecret12"}, nil)
	if status != http.StatusOK || !bytesContains(body, `"deleted":true`) {
		t.Fatalf("self delete = %d %s", status, body)
	}
	if status, _, _ := apiDo(t, w.server.URL, http.MethodGet, "/api/v1/me", userToken, nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("deleted account token = %d", status)
	}
	entries, total, _ := w.h.db.AuditLog(context.Background(), store.AuditFilter{Action: store.AuditAccountDeleted})
	if total != 1 || entries[0].ActorLabel != "dave" {
		t.Fatalf("delete audit = %+v, %d", entries, total)
	}
}

func extractVerificationToken(t *testing.T, text string) string {
	t.Helper()
	match := verifyTokenPattern.FindStringSubmatch(text)
	if len(match) != 2 {
		t.Fatalf("no verification token in mail: %s", text)
	}
	return match[1]
}

func loginChallenge(t *testing.T, w *webHarness, username, password string) string {
	t.Helper()
	status, _, body := apiDo(t, w.server.URL, http.MethodPost, "/api/v1/auth/login", "",
		map[string]any{"username": username, "password": password}, nil)
	if status != http.StatusOK {
		t.Fatalf("login %s = %d %s", username, status, body)
	}
	var payload struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Challenge == "" {
		t.Fatalf("challenge payload = %s", body)
	}
	return payload.Challenge
}

func bytesContains(data []byte, needle string) bool {
	return bytes.Contains(data, []byte(needle))
}
