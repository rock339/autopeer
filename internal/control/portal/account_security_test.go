package portal_test

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"dn42-autopeer/internal/auth/totp"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/mail"
)

// mailSink captures outbound messages for assertions.
type mailSink struct {
	mu       sync.Mutex
	messages []mail.Message
}

func (m *mailSink) Send(_ context.Context, message mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, message)
	return nil
}

func (m *mailSink) last(t *testing.T) mail.Message {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.messages) == 0 {
		t.Fatal("no mail was sent")
	}
	return m.messages[len(m.messages)-1]
}

var (
	verifyTokenPattern = regexp.MustCompile(`verify-email\?token=([A-Za-z0-9_-]+)`)
	secretPattern      = regexp.MustCompile(`密钥：([A-Z2-7]+)`)
	challengePattern   = regexp.MustCompile(`name="challenge" value="([A-Za-z0-9_-]+)"`)
	recoverySpan       = regexp.MustCompile(`(?s)恢复码只能使用一次：.*?<span class="mono">([^<]+)</span>`)
)

// extractRecoveryCodes reads the one-time block rendered after enrolment.
func extractRecoveryCodes(t *testing.T, body string) []string {
	t.Helper()
	match := recoverySpan.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatal("recovery code block not found")
	}
	parts := strings.Split(match[1], " · ")
	codes := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			codes = append(codes, trimmed)
		}
	}
	return codes
}

func TestEmailVerificationFlowAndNodeRequestGate(t *testing.T) {
	sink := &mailSink{}
	w := newWebHarnessWith(t, newHarnessWithMailer(t, sink))
	w.seedAdmin(t)

	settings, err := w.h.db.Settings(context.Background())
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	settings.RequireVerifiedEmail = true
	if err := w.h.db.SaveSettings(context.Background(), settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	registered := w.do(t, http.MethodPost, "/register", url.Values{
		"username":         {"erin"},
		"email":            {"erin@example.net"},
		"asn":              {"4242420093"},
		"password":         {"erinsecret12"},
		"confirm_password": {"erinsecret12"},
	}, nil)
	if registered.status != http.StatusSeeOther || registered.location != "/portal?registered=1" {
		t.Fatalf("register = %d %q", registered.status, registered.location)
	}
	cookie := registered.cookies[0]

	message := sink.last(t)
	if message.To != "erin@example.net" || !strings.Contains(message.Text, "verify-email?token=") {
		t.Fatalf("verification mail = %+v", message)
	}
	match := verifyTokenPattern.FindStringSubmatch(message.Text)
	if len(match) != 2 {
		t.Fatalf("no token in mail: %s", message.Text)
	}
	token := match[1]

	blocked := w.do(t, http.MethodPost, "/portal/nodes/request", url.Values{
		"name":            {"erin1"},
		"router_id":       {"172.20.3.1"},
		"local_address":   {"fe80::1"},
		"wireguard_dir":   {"/etc/wireguard"},
		"bird_config_dir": {"/etc/bird/dn42"},
	}, cookie)
	if blocked.status != http.StatusForbidden || !strings.Contains(blocked.body, "验证邮箱") {
		t.Fatalf("unverified node request = %d", blocked.status)
	}

	verified := w.do(t, http.MethodGet, "/verify-email?token="+url.QueryEscape(token), nil, nil)
	if verified.status != http.StatusOK || !strings.Contains(verified.body, "邮箱已验证") {
		t.Fatalf("verify page = %d %s", verified.status, verified.body)
	}
	user, ok, err := w.h.db.UserByUsername(context.Background(), "erin")
	if err != nil || !ok || !user.EmailVerified() {
		t.Fatalf("user not verified: %+v, %v, %v", user, ok, err)
	}

	reused := w.do(t, http.MethodGet, "/verify-email?token="+url.QueryEscape(token), nil, nil)
	if reused.status != http.StatusBadRequest {
		t.Fatalf("reused token = %d", reused.status)
	}

	allowed := w.do(t, http.MethodPost, "/portal/nodes/request", url.Values{
		"name":            {"erin1"},
		"router_id":       {"172.20.3.1"},
		"local_address":   {"fe80::1"},
		"wireguard_dir":   {"/etc/wireguard"},
		"bird_config_dir": {"/etc/bird/dn42"},
	}, cookie)
	if allowed.status != http.StatusSeeOther {
		t.Fatalf("verified node request = %d %s", allowed.status, allowed.body)
	}
}

func TestTOTPEnrolmentAndLoginChallenge(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	cookie := w.login(t, "root", "adminsecret1")

	start := w.do(t, http.MethodPost, "/account/totp/start", nil, cookie)
	if start.status != http.StatusOK {
		t.Fatalf("start = %d %s", start.status, start.body)
	}
	match := secretPattern.FindStringSubmatch(start.body)
	if len(match) != 2 {
		t.Fatalf("no secret in setup page")
	}
	secret := match[1]
	if !strings.Contains(start.body, "otpauth://totp/") {
		t.Fatal("setup page missing otpauth URI")
	}

	code, _, err := totp.Code(secret, time.Now())
	if err != nil {
		t.Fatalf("Code: %v", err)
	}
	enabled := w.do(t, http.MethodPost, "/account/totp/enable", url.Values{"code": {code}}, cookie)
	if enabled.status != http.StatusOK || !strings.Contains(enabled.body, "恢复码") {
		t.Fatalf("enable = %d", enabled.status)
	}
	codes := extractRecoveryCodes(t, enabled.body)
	if len(codes) != totp.RecoveryCodeCount {
		t.Fatalf("recovery codes = %d", len(codes))
	}
	stored, _, _ := w.h.db.UserByUsername(context.Background(), "root")
	if !stored.TOTPEnabled() {
		t.Fatal("TOTP not enabled in the database")
	}

	// Password step must not issue a session, only a challenge.
	passwordStep := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"root"},
		"password": {"adminsecret1"},
	}, nil)
	if passwordStep.status != http.StatusOK || !strings.Contains(passwordStep.body, "两步验证") {
		t.Fatalf("password step = %d", passwordStep.status)
	}
	if len(passwordStep.cookies) != 0 {
		t.Fatal("password step issued a session cookie")
	}
	challenge := challengePattern.FindStringSubmatch(passwordStep.body)
	if len(challenge) != 2 {
		t.Fatal("no challenge in the second-factor page")
	}

	bad := w.do(t, http.MethodPost, "/login/totp", url.Values{
		"challenge": {challenge[1]},
		"code":      {"000000"},
	}, nil)
	if bad.status != http.StatusUnauthorized {
		t.Fatalf("wrong TOTP = %d", bad.status)
	}

	// A burned challenge cannot be retried.
	retry := w.do(t, http.MethodPost, "/login/totp", url.Values{
		"challenge": {challenge[1]},
		"code":      {code},
	}, nil)
	if retry.status != http.StatusUnauthorized {
		t.Fatalf("replayed challenge = %d", retry.status)
	}

	fresh := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"root"},
		"password": {"adminsecret1"},
	}, nil)
	freshChallenge := challengePattern.FindStringSubmatch(fresh.body)
	if len(freshChallenge) != 2 {
		t.Fatal("no challenge on second attempt")
	}
	// The enrolment step was consumed, so use the next window's code.
	nextCode, _, err := totp.Code(secret, time.Now().Add(totp.Period))
	if err != nil {
		t.Fatalf("next Code: %v", err)
	}
	success := w.do(t, http.MethodPost, "/login/totp", url.Values{
		"challenge": {freshChallenge[1]},
		"code":      {nextCode},
	}, nil)
	if success.status != http.StatusSeeOther || len(success.cookies) != 1 {
		t.Fatalf("TOTP login = %d", success.status)
	}

	// Recovery codes are accepted once.
	recoveryLogin := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"root"},
		"password": {"adminsecret1"},
	}, nil)
	recoveryChallenge := challengePattern.FindStringSubmatch(recoveryLogin.body)
	if len(recoveryChallenge) != 2 {
		t.Fatal("no challenge for recovery login")
	}
	recovery := w.do(t, http.MethodPost, "/login/totp", url.Values{
		"challenge": {recoveryChallenge[1]},
		"code":      {codes[0]},
	}, nil)
	if recovery.status != http.StatusSeeOther {
		t.Fatalf("recovery login = %d code=%q", recovery.status, codes[0])
	}
	again := w.do(t, http.MethodPost, "/login", url.Values{
		"username": {"root"},
		"password": {"adminsecret1"},
	}, nil)
	againChallenge := challengePattern.FindStringSubmatch(again.body)
	replay := w.do(t, http.MethodPost, "/login/totp", url.Values{
		"challenge": {againChallenge[1]},
		"code":      {codes[0]},
	}, nil)
	if replay.status != http.StatusUnauthorized {
		t.Fatalf("recovery code replay = %d", replay.status)
	}
}

func TestSelfDeleteAccount(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	user, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "dave",
		Email:    "dave@example.net",
		Password: "davesecret12",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, _, err := w.h.db.CreateAPIToken(context.Background(), user.ID, "ci", 0); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	cookie := w.login(t, "dave", "davesecret12")

	wrong := w.do(t, http.MethodPost, "/account/delete", url.Values{"password": {"nope"}}, cookie)
	if wrong.status != http.StatusBadRequest {
		t.Fatalf("wrong password delete = %d", wrong.status)
	}

	deleted := w.do(t, http.MethodPost, "/account/delete", url.Values{"password": {"davesecret12"}}, cookie)
	if deleted.status != http.StatusSeeOther || !strings.HasPrefix(deleted.location, "/login") {
		t.Fatalf("delete = %d %q", deleted.status, deleted.location)
	}
	if _, ok, _ := w.h.db.User(context.Background(), user.ID); ok {
		t.Fatal("account still exists")
	}
	if sessions, _ := w.h.db.SessionsByUser(context.Background(), user.ID); len(sessions) != 0 {
		t.Fatalf("sessions remain: %+v", sessions)
	}
	if tokens, _ := w.h.db.APITokens(context.Background(), user.ID); len(tokens) != 0 {
		t.Fatalf("tokens remain: %+v", tokens)
	}
	entries, total, _ := w.h.db.AuditLog(context.Background(), store.AuditFilter{Action: store.AuditAccountDeleted})
	if total != 1 || entries[0].ActorLabel != "dave" {
		t.Fatalf("delete audit = %+v, %d", entries, total)
	}

	// The last administrator cannot delete itself.
	rootCookie := w.login(t, "root", "adminsecret1")
	lastAdmin := w.do(t, http.MethodPost, "/account/delete", url.Values{"password": {"adminsecret1"}}, rootCookie)
	if lastAdmin.status != http.StatusConflict {
		t.Fatalf("last admin delete = %d", lastAdmin.status)
	}
}

func TestAdminResetsTOTPAndVerifiesEmail(t *testing.T) {
	w := newWebHarness(t)
	w.seedAdmin(t)
	adminCookie := w.login(t, "root", "adminsecret1")

	user, err := w.h.db.CreateUser(context.Background(), store.NewUser{
		Username: "frank",
		Email:    "frank@example.net",
		Password: "franksecret1",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	if err := w.h.db.SetTOTPSecret(context.Background(), user.ID, secret); err != nil {
		t.Fatalf("SetTOTPSecret: %v", err)
	}
	if err := w.h.db.EnableTOTP(context.Background(), user.ID); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}

	reset := w.do(t, http.MethodPost, "/admin/users/"+user.ID, url.Values{"op": {"reset2fa"}}, adminCookie)
	if reset.status != http.StatusSeeOther {
		t.Fatalf("reset 2fa = %d", reset.status)
	}
	afterReset, _, _ := w.h.db.User(context.Background(), user.ID)
	if afterReset.TOTPEnabled() {
		t.Fatal("TOTP still enabled after admin reset")
	}

	verify := w.do(t, http.MethodPost, "/admin/users/"+user.ID, url.Values{"op": {"verify-email"}}, adminCookie)
	if verify.status != http.StatusSeeOther {
		t.Fatalf("mark email = %d", verify.status)
	}
	afterVerify, _, _ := w.h.db.User(context.Background(), user.ID)
	if !afterVerify.EmailVerified() {
		t.Fatal("email not marked verified")
	}

	entries, total, _ := w.h.db.AuditLog(context.Background(), store.AuditFilter{Action: store.AuditTOTPReset})
	if total != 1 || entries[0].TargetID != user.ID {
		t.Fatalf("reset audit = %+v, %d", entries, total)
	}
}
