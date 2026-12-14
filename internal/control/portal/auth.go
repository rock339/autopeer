package portal

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"dn42-autopeer/internal/auth/password"
	"dn42-autopeer/internal/control/store"
)

const sessionCookieName = "dn42_session"

// principal is the authenticated identity behind a request.
type principal struct {
	User    store.User
	Session store.Session
	Legacy  bool
}

// IsAdmin reports whether the principal may use the admin surface.
func (p principal) IsAdmin() bool { return p.User.Role == store.RoleAdmin }

// current resolves the session cookie, if any.
func (u *UserPortal) current(r *http.Request) (principal, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return principal{}, false
	}
	session, user, ok, err := u.opts.Store.AuthenticateSession(r.Context(), cookie.Value)
	if err != nil || !ok {
		return principal{}, false
	}
	return principal{User: user, Session: session}, true
}

// withSameOrigin rejects cross-site form posts. Browsers always send Origin
// for cross-site POSTs; clients that send neither header (curl, tests) are
// allowed so scripted use keeps working.
func withSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if origin := r.Header.Get("Origin"); origin != "" && !sameHost(origin, r.Host) {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
			if referer := r.Header.Get("Referer"); referer != "" && !sameHost(referer, r.Host) {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func sameHost(raw, host string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Host, host)
}

func (u *UserPortal) setupPage(w http.ResponseWriter, r *http.Request) {
	count, err := u.opts.Store.CountUsers(r.Context())
	if err != nil {
		http.Error(w, "setup unavailable", http.StatusInternalServerError)
		return
	}
	if count > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := u.baseData(r, "初始化管理员")
	data.Nav = "setup"
	u.render(w, http.StatusOK, "setup", data)
}

func (u *UserPortal) setupSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.renderError(w, r, "setup", http.StatusBadRequest, "表单无法解析")
		return
	}
	count, err := u.opts.Store.CountUsers(r.Context())
	if err != nil {
		http.Error(w, "setup unavailable", http.StatusInternalServerError)
		return
	}
	if count > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	username := r.PostFormValue("username")
	mismatch := r.PostFormValue("password") != r.PostFormValue("confirm_password")
	if mismatch {
		u.renderError(w, r, "setup", http.StatusBadRequest, "两次输入的密码不一致")
		return
	}

	user, err := u.opts.Store.CreateUser(r.Context(), store.NewUser{
		Username: username,
		Email:    r.PostFormValue("email"),
		Password: r.PostFormValue("password"),
		Role:     store.RoleAdmin,
	})
	if err != nil {
		u.renderError(w, r, "setup", http.StatusBadRequest, humanUserError(err))
		return
	}
	u.issueSession(w, r, user, "setup", "/admin")
}

func (u *UserPortal) registerPage(w http.ResponseWriter, r *http.Request) {
	data := u.baseData(r, "注册")
	data.Nav = "register"
	if !data.RegistrationOpen {
		data.Error = "本实例当前未开放注册，请联系管理员开通账户。"
	}
	u.render(w, http.StatusOK, "register", data)
}

func (u *UserPortal) registerSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.renderError(w, r, "register", http.StatusBadRequest, "表单无法解析")
		return
	}
	settings := u.settings(r)
	if !settings.RegistrationOpen {
		u.renderError(w, r, "register", http.StatusForbidden, "本实例当前未开放注册")
		return
	}
	if settings.RequireVerifiedEmail && strings.TrimSpace(r.PostFormValue("email")) == "" {
		u.renderError(w, r, "register", http.StatusBadRequest, "本实例要求验证邮箱，请填写邮箱地址")
		return
	}
	if r.PostFormValue("password") != r.PostFormValue("confirm_password") {
		u.renderError(w, r, "register", http.StatusBadRequest, "两次输入的密码不一致")
		return
	}

	var asn uint32
	if raw := strings.TrimSpace(r.PostFormValue("asn")); raw != "" {
		parsed, err := parseASNInput(raw)
		if err != nil {
			u.renderError(w, r, "register", http.StatusBadRequest, "ASN 必须是 4242420000 – 4242429999 之间的整数")
			return
		}
		asn = parsed
	}

	user, err := u.opts.Store.CreateUser(r.Context(), store.NewUser{
		Username: r.PostFormValue("username"),
		Email:    r.PostFormValue("email"),
		Password: r.PostFormValue("password"),
		Role:     store.RoleUser,
		ASN:      asn,
	})
	if err != nil {
		u.renderError(w, r, "register", http.StatusBadRequest, humanUserError(err))
		return
	}
	next := "/portal"
	if user.Email != "" {
		if _, err := u.sendVerificationEmail(r, user); err == nil {
			next = "/portal?registered=1"
		}
	}
	u.issueSession(w, r, user, "register", next)
}

func (u *UserPortal) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.renderError(w, r, "login", http.StatusBadRequest, "表单无法解析")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	user, err := u.opts.Store.Authenticate(r.Context(), username, r.PostFormValue("password"))
	if err != nil {
		u.audit(r, principal{}, store.AuditLoginFailed, "user", "", "username="+username)
		data := u.baseData(r, "登录")
		data.Nav = "login"
		data.Error = "用户名或密码不正确"
		data.Next = safeNext(r.PostFormValue("next"))
		data.Form.Username = username
		u.render(w, http.StatusUnauthorized, "login", data)
		return
	}
	if user.TOTPEnabled() {
		challenge, challengeErr := u.opts.Store.CreateLoginChallenge(r.Context(), user.ID, "totp", loginChallengeTTL)
		if challengeErr != nil {
			http.Error(w, "login unavailable", http.StatusInternalServerError)
			return
		}
		data := u.baseData(r, "两步验证")
		data.Nav = "login"
		data.Challenge = challenge
		data.Form.Username = user.Username
		data.Next = safeNext(r.PostFormValue("next"))
		u.render(w, http.StatusOK, "login_totp", data)
		return
	}
	u.issueSession(w, r, user, "login", safeNext(r.PostFormValue("next")))
}

func (u *UserPortal) logout(w http.ResponseWriter, r *http.Request) {
	if p, ok := u.current(r); ok {
		_ = u.opts.Store.DeleteSession(cookieValue(r))
		u.audit(r, p, store.AuditLogout, "session", p.Session.ID, "")
	}
	u.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UserPortal) accountPage(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login?next=%2Faccount", http.StatusSeeOther)
		return
	}
	data := u.baseData(r, "账户")
	data.Nav = "account"
	if r.URL.Query().Get("changed") == "1" {
		data.Notice = "密码已更新，其他会话已吊销。"
	}
	if r.URL.Query().Get("revoked") == "1" {
		data.Notice = "会话已吊销。"
	}
	if r.URL.Query().Get("token") == "1" {
		data.Notice = "API 令牌已删除。"
	}
	if r.URL.Query().Get("totp") == "disabled" {
		data.Notice = "二次验证已关闭，恢复码已作废。"
	}
	switch r.URL.Query().Get("verify") {
	case "sent":
		data.Notice = "验证邮件已发送，请查收（默认配置下会写入服务日志）。"
	case "cooldown":
		data.Error = "发送过于频繁，请 1 分钟后再试。"
	case "email":
		data.Error = "账户没有可验证的邮箱，请先在资料里补充邮箱。"
	case "failed":
		data.Error = "验证邮件发送失败，请稍后再试或联系管理员。"
	case "already":
		data.Notice = "邮箱已经验证过了。"
	}
	u.renderAccount(w, r, p, http.StatusOK, data)
}

// renderAccount loads sessions and tokens then renders the account page.
func (u *UserPortal) renderAccount(w http.ResponseWriter, r *http.Request, p principal, status int, data pageData) {
	sessions, err := u.opts.Store.SessionsByUser(r.Context(), p.User.ID)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	for _, session := range sessions {
		data.Sessions = append(data.Sessions, sessionRow{Session: session, Current: session.ID == p.Session.ID})
	}
	tokens, err := u.opts.Store.APITokens(r.Context(), p.User.ID)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	data.Tokens = tokens
	if p.User.TOTPEnabled() {
		remaining, total, err := u.opts.Store.RecoveryCodeCounts(r.Context(), p.User.ID)
		if err == nil {
			data.RecoveryRemain, data.RecoveryTotal = remaining, total
		}
	}
	u.render(w, status, "account", data)
}

func (u *UserPortal) changePassword(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if p.User.HasPassword() {
		if _, err := u.opts.Store.Authenticate(r.Context(), p.User.Username,
			r.PostFormValue("current_password")); err != nil {
			u.accountError(w, r, http.StatusBadRequest, "当前密码不正确")
			return
		}
	}
	if err := password.Validate(r.PostFormValue("new_password")); err != nil {
		u.accountError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if r.PostFormValue("new_password") != r.PostFormValue("confirm_password") {
		u.accountError(w, r, http.StatusBadRequest, "两次输入的新密码不一致")
		return
	}
	if err := u.opts.Store.SetPassword(r.Context(), p.User.ID, r.PostFormValue("new_password")); err != nil {
		u.accountError(w, r, http.StatusBadRequest, humanUserError(err))
		return
	}
	_, _ = u.opts.Store.RevokeOtherSessions(r.Context(), p.User.ID, p.Session.ID)
	u.audit(r, p, store.AuditPasswordChanged, "user", p.User.ID, "")
	http.Redirect(w, r, "/account?changed=1", http.StatusSeeOther)
}

func (u *UserPortal) revokeSession(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	sessionID := r.PathValue("sessionID")
	revoked, err := u.opts.Store.RevokeSession(r.Context(), p.User.ID, sessionID)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if !revoked {
		http.NotFound(w, r)
		return
	}
	u.audit(r, p, store.AuditSessionRevoked, "session", sessionID, "")
	if sessionID == p.Session.ID {
		u.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account?revoked=1", http.StatusSeeOther)
}

func (u *UserPortal) revokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	_, _ = u.opts.Store.RevokeOtherSessions(r.Context(), p.User.ID, p.Session.ID)
	u.audit(r, p, store.AuditSessionRevoked, "user", p.User.ID, "all other sessions")
	http.Redirect(w, r, "/account?revoked=1", http.StatusSeeOther)
}

// issueSession starts a browser session and redirects.
func (u *UserPortal) issueSession(w http.ResponseWriter, r *http.Request, user store.User, action, next string) {
	settings := u.settings(r)
	ttl := time.Duration(settings.SessionTTLHours) * time.Hour
	token, session, err := u.opts.Store.CreateUserSession(r.Context(), user.ID, store.SessionOptions{
		TTL:       ttl,
		IP:        clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	u.setSessionCookie(w, token, ttl)
	p := principal{User: user, Session: session}
	switch action {
	case "setup":
		u.audit(r, p, store.AuditBootstrap, "user", user.ID, "session issued")
	case "register":
		u.audit(r, p, store.AuditRegistered, "user", user.ID, asnDetail(user.ASN))
	default:
		u.audit(r, p, store.AuditLoginSucceeded, "user", user.ID, "")
	}
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

func (u *UserPortal) accountError(w http.ResponseWriter, r *http.Request, status int, message string) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := u.baseData(r, "账户")
	data.Nav = "account"
	data.Error = message
	u.renderAccount(w, r, p, status, data)
}
func (u *UserPortal) createToken(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	token, plain, err := u.opts.Store.CreateAPIToken(r.Context(), p.User.ID,
		r.PostFormValue("name"), 0)
	if err != nil {
		u.accountError(w, r, http.StatusBadRequest, humanUserError(err))
		return
	}
	u.audit(r, p, store.AuditAPITokenCreated, "api_token", token.ID, token.Name)
	data := u.baseData(r, "账户")
	data.Nav = "account"
	data.NewToken = plain
	data.Notice = "令牌已创建，请立即保存。"
	u.renderAccount(w, r, p, http.StatusOK, data)
}

func (u *UserPortal) deleteToken(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	deleted, err := u.opts.Store.DeleteAPIToken(r.Context(), p.User.ID, r.PathValue("tokenID"))
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.NotFound(w, r)
		return
	}
	u.audit(r, p, store.AuditAPITokenDeleted, "api_token", r.PathValue("tokenID"), "")
	http.Redirect(w, r, "/account?token=1", http.StatusSeeOther)
}

func (u *UserPortal) renderError(w http.ResponseWriter, r *http.Request, page string, status int, message string) {
	data := u.baseData(r, pageTitle(page))
	data.Nav = page
	data.Error = message
	data.Next = safeNext(r.PostFormValue("next"))
	data.Form.Username = r.PostFormValue("username")
	data.Form.Email = r.PostFormValue("email")
	data.Form.ASN = r.PostFormValue("asn")
	u.render(w, status, page, data)
}

func pageTitle(page string) string {
	switch page {
	case "setup":
		return "初始化管理员"
	case "register":
		return "注册"
	case "account":
		return "账户"
	default:
		return "登录"
	}
}

func (u *UserPortal) setSessionCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   u.opts.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl / time.Second),
	})
}

func (u *UserPortal) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   u.opts.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (u *UserPortal) audit(r *http.Request, p principal, action, targetType, targetID, detail string) {
	label := p.User.Username
	if label == "" {
		label = "anonymous"
	}
	_ = u.opts.Store.AppendAudit(r.Context(), store.AuditEntry{
		ActorID:    p.User.ID,
		ActorLabel: label,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
		IP:         clientIP(r),
	})
}

func cookieValue(r *http.Request) string {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		return cookie.Value
	}
	return ""
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func parseASNInput(raw string) (uint32, error) {
	trimmed := strings.ToUpper(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(raw)), "AS"))
	value, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil {
		return 0, err
	}
	asn := uint32(value)
	if asn < 4242420000 || asn > 4242429999 {
		return 0, errors.New("ASN outside the dn42 private range")
	}
	return asn, nil
}

func asnDetail(asn uint32) string {
	if asn == 0 {
		return "no ASN"
	}
	return "AS" + strconv.FormatUint(uint64(asn), 10)
}

// humanUserError maps store validation errors to operator-facing text.
func humanUserError(err error) string {
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		return "不能停用或删除最后一个可用的管理员账户"
	case errors.Is(err, store.ErrConflict):
		return strings.TrimPrefix(err.Error(), "store: conflict: ")
	case errors.Is(err, store.ErrInvalidUserInput):
		return strings.TrimPrefix(err.Error(), "store: invalid user input: ")
	default:
		return "操作失败，请稍后重试"
	}
}
