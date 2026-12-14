package portal

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"dn42-autopeer/internal/auth/totp"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/mail"
)

const (
	loginChallengeTTL    = 5 * time.Minute
	resendCooldown       = 60 * time.Second
	emailVerificationTTL = 24 * time.Hour
)

// Errors specific to the account-security flows.
var (
	// ErrForbidden marks a permission failure inside a business rule.
	ErrForbidden = errors.New("portal: forbidden")
	// errResendTooSoon throttles verification mail.
	errResendTooSoon = errors.New("portal: verification email was sent recently")
	// errNoSecondFactor blocks destructive actions on unprotected accounts.
	errNoSecondFactor = errors.New("portal: set a password or enable two-factor authentication first")
)

// totpSetupView carries everything needed to enrol an authenticator app.
type totpSetupView struct {
	Secret  string
	URI     string
	QRText  string
	QRImage template.URL
}

// verifyEmailToken redeems a link and marks the address verified.
func verifyEmailToken(ctx context.Context, database *store.DB, token string) (store.User, error) {
	userID, email, ok, err := database.ConsumeEmailVerification(ctx, token)
	if err != nil {
		return store.User{}, err
	}
	if !ok {
		return store.User{}, fmt.Errorf("%w: verification link is invalid or expired", ErrInvalid)
	}
	marked, err := database.MarkEmailVerified(ctx, userID, email)
	if err != nil {
		return store.User{}, err
	}
	if !marked {
		return store.User{}, fmt.Errorf("%w: the email address changed, request a new link", ErrInvalid)
	}
	user, found, err := database.User(ctx, userID)
	if err != nil {
		return store.User{}, err
	}
	if !found {
		return store.User{}, ErrNotFound
	}
	return user, nil
}

// emailBaseURL prefers the configured public domain and falls back to the
// request host, which keeps links usable on a local install.
func emailBaseURL(r *http.Request, settings store.Settings) string {
	if domain := strings.TrimSpace(settings.PublicDomain); domain != "" {
		return "https://" + domain
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// sendVerificationEmail issues a token and hands it to the mail sender. It is
// shared by the HTML portal and the JSON API.
func sendVerificationEmail(ctx context.Context, database *store.DB, sender mail.Sender, settings store.Settings,
	user store.User, linkBase string) (bool, error) {
	if strings.TrimSpace(user.Email) == "" {
		return false, fmt.Errorf("%w: account has no email address", ErrInvalid)
	}
	allowed, err := database.CanSendEmailVerification(ctx, user.ID, resendCooldown)
	if err != nil {
		return false, err
	}
	if !allowed {
		return false, errResendTooSoon
	}

	token, err := database.IssueEmailVerification(ctx, user.ID, user.Email, emailVerificationTTL)
	if err != nil {
		return false, err
	}
	link := linkBase + "/verify-email?token=" + url.QueryEscape(token)
	message := mail.Message{
		To:      user.Email,
		Subject: fmt.Sprintf("[%s] 请验证你的邮箱", settings.SiteName),
		Text: fmt.Sprintf(`你好 %s，

请在 24 小时内打开下面的链接完成邮箱验证：

%s

如果这不是你的操作，请忽略本邮件。
`, user.Username, link),
	}
	if err := sender.Send(ctx, message); err != nil {
		return false, err
	}
	return true, nil
}

// sendVerificationEmail is the portal wrapper that also audits the send.
func (u *UserPortal) sendVerificationEmail(r *http.Request, user store.User) (bool, error) {
	settings := u.settings(r)
	sent, err := sendVerificationEmail(r.Context(), u.opts.Store, u.opts.Service.mailer(), settings,
		user, emailBaseURL(r, settings))
	if err != nil {
		return false, err
	}
	u.audit(r, principal{User: user}, store.AuditEmailVerificationSent, "user", user.ID, user.Email)
	return sent, nil
}

func (u *UserPortal) verifyEmailPage(w http.ResponseWriter, r *http.Request) {
	data := u.baseData(r, "邮箱验证")
	data.Nav = "verify"
	user, err := verifyEmailToken(r.Context(), u.opts.Store, r.URL.Query().Get("token"))
	if err != nil {
		data.Error = "验证链接无效或已过期，请在账户页重新发送。"
		u.render(w, http.StatusBadRequest, "verify_email", data)
		return
	}
	u.audit(r, principal{User: user}, store.AuditEmailVerified, "user", user.ID, user.Email)
	data.Notice = "邮箱已验证，现在可以正常使用账户。"
	data.EmailVerified = true
	u.render(w, http.StatusOK, "verify_email", data)
}

func (u *UserPortal) resendVerification(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if p.User.EmailVerified() {
		http.Redirect(w, r, "/account?verify=already", http.StatusSeeOther)
		return
	}
	if _, err := u.sendVerificationEmail(r, p.User); err != nil {
		switch {
		case errors.Is(err, errResendTooSoon):
			http.Redirect(w, r, "/account?verify=cooldown", http.StatusSeeOther)
		case errors.Is(err, ErrInvalid):
			http.Redirect(w, r, "/account?verify=email", http.StatusSeeOther)
		default:
			http.Redirect(w, r, "/account?verify=failed", http.StatusSeeOther)
		}
		return
	}
	http.Redirect(w, r, "/account?verify=sent", http.StatusSeeOther)
}

func (u *UserPortal) loginTOTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.renderError(w, r, "login", http.StatusBadRequest, "表单无法解析")
		return
	}
	next := safeNext(r.PostFormValue("next"))

	userID, ok, err := u.opts.Store.ConsumeLoginChallenge(r.Context(), r.PostFormValue("challenge"), "totp")
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	if !ok {
		u.renderError(w, r, "login", http.StatusUnauthorized, "验证已过期，请重新登录")
		return
	}
	user, found, err := u.opts.Store.User(r.Context(), userID)
	if err != nil || !found || user.Status != store.StatusActive {
		u.renderError(w, r, "login", http.StatusUnauthorized, "账户不可用")
		return
	}

	valid, err := u.verifySecondFactor(r.Context(), user, r.PostFormValue("code"))
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	if !valid {
		u.audit(r, principal{User: user}, store.AuditLoginFailed, "user", user.ID, "totp rejected")
		u.renderError(w, r, "login", http.StatusUnauthorized, "动态验证码或恢复码不正确，请重新登录")
		return
	}
	u.issueSession(w, r, user, "login", next)
}

// verifySecondFactor accepts either a TOTP code or a recovery code.
func verifySecondFactor(ctx context.Context, database *store.DB, now func() time.Time,
	user store.User, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if code == "" || !user.TOTPEnabled() {
		return false, nil
	}
	if len(code) == totp.Digits {
		step, ok, err := totp.Validate(user.TOTPSecret, code, now(), totp.DefaultWindow)
		if err != nil {
			return false, err
		}
		if ok {
			return database.ConsumeTOTPStep(ctx, user.ID, step)
		}
	}
	return database.ConsumeRecoveryCode(ctx, user.ID, code)
}

// verifySecondFactor is the portal wrapper.
func (u *UserPortal) verifySecondFactor(ctx context.Context, user store.User, code string) (bool, error) {
	return verifySecondFactor(ctx, u.opts.Store, u.opts.Now, user, code)
}

// confirmAnyFactor accepts a password or a second factor, whichever the
// account has and the user supplied.
func confirmAnyFactor(ctx context.Context, database *store.DB, now func() time.Time,
	user store.User, password, code string) (bool, error) {
	if password != "" && user.HasPassword() {
		if _, err := database.Authenticate(ctx, user.Username, password); err == nil {
			return true, nil
		}
	}
	if code != "" && user.TOTPEnabled() {
		return verifySecondFactor(ctx, database, now, user, code)
	}
	return false, nil
}

// confirmAnyFactor is the portal wrapper.
func (u *UserPortal) confirmAnyFactor(ctx context.Context, p principal, password, code string) (bool, error) {
	return confirmAnyFactor(ctx, u.opts.Store, u.opts.Now, p.User, password, code)
}

// confirmDestructive requires every factor the account has.
func confirmDestructive(ctx context.Context, database *store.DB, now func() time.Time,
	user store.User, password, code string) error {
	if !user.HasPassword() && !user.TOTPEnabled() {
		return errNoSecondFactor
	}
	if user.HasPassword() {
		if _, err := database.Authenticate(ctx, user.Username, password); err != nil {
			return fmt.Errorf("%w: 密码不正确", ErrForbidden)
		}
	}
	if user.TOTPEnabled() {
		valid, err := verifySecondFactor(ctx, database, now, user, code)
		if err != nil {
			return err
		}
		if !valid {
			return fmt.Errorf("%w: 动态验证码不正确", ErrForbidden)
		}
	}
	return nil
}

// confirmDestructive is the portal wrapper.
func (u *UserPortal) confirmDestructive(ctx context.Context, p principal, password, code string) error {
	return confirmDestructive(ctx, u.opts.Store, u.opts.Now, p.User, password, code)
}

func (u *UserPortal) startTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if p.User.TOTPEnabled() {
		u.accountError(w, r, http.StatusBadRequest, "已启用二次验证，请先关闭后再重新绑定")
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if err := u.opts.Store.SetTOTPSecret(r.Context(), p.User.ID, secret); err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	settings := u.settings(r)
	uri := totp.URI(settings.SiteName, p.User.Username, secret)
	qrText, qrImage, err := qrAssets(uri)
	if err != nil {
		qrText = uri
	}

	refreshed, _, err := u.opts.Store.User(r.Context(), p.User.ID)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	data := u.baseData(r, "账户")
	data.Nav = "account"
	data.User.Username = refreshed.Username
	data.TOTPPending = true
	data.TOTPSetup = &totpSetupView{Secret: secret, URI: uri, QRText: qrText, QRImage: qrImage}
	data.Notice = "用认证器扫描二维码或手工输入密钥，然后填写当前的 6 位验证码完成启用。"
	u.renderAccount(w, r, principal{User: refreshed, Session: p.Session}, http.StatusOK, data)
}

func (u *UserPortal) enableTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if p.User.TOTPSecret == "" {
		u.accountError(w, r, http.StatusBadRequest, "请先点击“绑定认证器”获取密钥")
		return
	}
	if p.User.TOTPEnabled() {
		u.accountError(w, r, http.StatusBadRequest, "二次验证已经启用")
		return
	}
	step, valid, err := totp.Validate(p.User.TOTPSecret, r.PostFormValue("code"), u.opts.Now(), totp.DefaultWindow)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if !valid {
		u.accountError(w, r, http.StatusBadRequest, "验证码不正确，请确认设备时间后重试")
		return
	}
	if err := u.opts.Store.EnableTOTP(r.Context(), p.User.ID); err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	_, _ = u.opts.Store.ConsumeTOTPStep(r.Context(), p.User.ID, step)

	codes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if err := u.opts.Store.ReplaceRecoveryCodes(r.Context(), p.User.ID, codes); err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	u.audit(r, p, store.AuditTOTPEnabled, "user", p.User.ID, "")
	u.audit(r, p, store.AuditRecoveryCodes, "user", p.User.ID, "")
	u.accountWithCodes(w, r, "二次验证已启用。下面的恢复码只显示一次，请离线保存。", codes)
}

func (u *UserPortal) disableTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	confirmed, err := u.confirmAnyFactor(r.Context(), p, r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if !confirmed {
		u.accountError(w, r, http.StatusBadRequest, "请输入当前密码或有效的动态验证码")
		return
	}
	if err := u.opts.Store.DisableTOTP(r.Context(), p.User.ID); err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	u.audit(r, p, store.AuditTOTPDisabled, "user", p.User.ID, "")
	http.Redirect(w, r, "/account?totp=disabled", http.StatusSeeOther)
}

func (u *UserPortal) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !p.User.TOTPEnabled() {
		u.accountError(w, r, http.StatusBadRequest, "二次验证未启用")
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	confirmed, err := u.confirmAnyFactor(r.Context(), p, r.PostFormValue("password"), r.PostFormValue("code"))
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if !confirmed {
		u.accountError(w, r, http.StatusBadRequest, "请输入当前密码或有效的动态验证码")
		return
	}
	codes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	if err := u.opts.Store.ReplaceRecoveryCodes(r.Context(), p.User.ID, codes); err != nil {
		http.Error(w, "account unavailable", http.StatusInternalServerError)
		return
	}
	u.audit(r, p, store.AuditRecoveryCodes, "user", p.User.ID, "regenerated")
	u.accountWithCodes(w, r, "新的恢复码已生成，旧恢复码立即失效。", codes)
}

func (u *UserPortal) deleteAccount(w http.ResponseWriter, r *http.Request) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if err := u.confirmDestructive(r.Context(), p, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
		message := "需要密码或二次验证确认"
		if errors.Is(err, errNoSecondFactor) {
			message = "账户还没有密码或二次验证，请先在账户页设置后再删除"
		} else if errors.Is(err, ErrForbidden) {
			message = strings.TrimPrefix(err.Error(), "portal: forbidden: ")
		}
		u.accountError(w, r, http.StatusBadRequest, message)
		return
	}

	u.audit(r, p, store.AuditAccountDeleted, "user", p.User.ID, "self-service")
	if err := u.opts.Store.DeleteUser(r.Context(), p.User.ID); err != nil {
		u.accountError(w, r, http.StatusConflict, humanUserError(err))
		return
	}
	u.clearSessionCookie(w)
	http.Redirect(w, r, "/login?deleted=1", http.StatusSeeOther)
}

// accountWithCodes re-renders the account page with freshly issued recovery
// codes, which are never retrievable again.
func (u *UserPortal) accountWithCodes(w http.ResponseWriter, r *http.Request, notice string, codes []string) {
	p, ok := u.current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := u.baseData(r, "账户")
	data.Nav = "account"
	data.Notice = notice
	data.RecoveryCodes = codes
	u.renderAccount(w, r, p, http.StatusOK, data)
}

// qrAssets renders the provisioning URI as an ASCII block and a PNG data URI.
func qrAssets(uri string) (string, template.URL, error) {
	code, err := qrcode.New(uri, qrcode.Medium)
	if err != nil {
		return "", "", err
	}
	text := code.ToSmallString(false)
	png, err := code.PNG(240)
	if err != nil {
		return text, "", err
	}
	return text, template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), nil
}
