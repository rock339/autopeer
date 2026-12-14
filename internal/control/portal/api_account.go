package portal

import (
	"net/http"
	"strings"
	"time"

	"dn42-autopeer/internal/auth/totp"
	"dn42-autopeer/internal/control/store"
)

type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	ASN      uint32 `json:"asn"`
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type sessionPayload struct {
	Token     string    `json:"token"`
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type tokenCreateRequest struct {
	Name          string `json:"name"`
	ExpiresInDays int    `json:"expires_in_days"`
}

type verifyEmailRequest struct {
	Token string `json:"token"`
}

type resendVerificationRequest struct {
	Email string `json:"email"`
}

type codeRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (a *API) register(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !settings.RegistrationOpen {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden, "registration is closed")
		return
	}
	var request registerRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if settings.RequireVerifiedEmail && strings.TrimSpace(request.Email) == "" {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"this instance requires a verified email address")
		return
	}
	user, err := a.store.CreateUser(r.Context(), store.NewUser{
		Username: request.Username,
		Email:    request.Email,
		Password: request.Password,
		Role:     store.RoleUser,
		ASN:      request.ASN,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, principal{User: user}, store.AuditRegistered, "user", user.ID, asnDetail(user.ASN))
	sent, sendErr := a.sendVerification(r, user)
	respond(w, r, http.StatusCreated, map[string]any{
		"user":                    user,
		"email_verification_sent": sent && sendErr == nil,
	})
}

// sendVerification issues a verification mail for an account.
func (a *API) sendVerification(r *http.Request, user store.User) (bool, error) {
	settings, err := a.store.Settings(r.Context())
	if err != nil {
		return false, err
	}
	sent, err := sendVerificationEmail(r.Context(), a.store, a.service.mailer(), settings, user,
		emailBaseURL(r, settings))
	if err != nil {
		return false, err
	}
	a.audit(r, principal{User: user}, store.AuditEmailVerificationSent, "user", user.ID, user.Email)
	return sent, nil
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	user, err := a.store.Authenticate(r.Context(), request.Username, request.Password)
	if err != nil {
		a.audit(r, principal{}, store.AuditLoginFailed, "user", "", "username="+strings.TrimSpace(request.Username))
		a.fail(w, r, err)
		return
	}
	if user.TOTPEnabled() {
		challenge, err := a.store.CreateLoginChallenge(r.Context(), user.ID, "totp", loginChallengeTTL)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		respond(w, r, http.StatusOK, map[string]any{
			"totp_required":      true,
			"challenge":          challenge,
			"expires_in_seconds": int(loginChallengeTTL / time.Second),
		})
		return
	}
	a.respondWithSession(w, r, user)
}

type loginTOTPRequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

func (a *API) loginTOTP(w http.ResponseWriter, r *http.Request) {
	var request loginTOTPRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	userID, ok, err := a.store.ConsumeLoginChallenge(r.Context(), request.Challenge, "totp")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !ok {
		writeAPIError(w, r, http.StatusUnauthorized, codeInvalidCredentials,
			"the two-factor challenge is invalid or expired")
		return
	}
	user, found, err := a.store.User(r.Context(), userID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !found || user.Status != store.StatusActive {
		writeAPIError(w, r, http.StatusUnauthorized, codeInvalidCredentials, "account is not usable")
		return
	}
	valid, err := verifySecondFactor(r.Context(), a.store, a.service.opts.Now, user, request.Code)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !valid {
		a.audit(r, principal{User: user}, store.AuditLoginFailed, "user", user.ID, "totp rejected")
		writeAPIError(w, r, http.StatusUnauthorized, codeInvalidCredentials,
			"invalid two-factor code")
		return
	}
	a.respondWithSession(w, r, user)
}

// respondWithSession creates a browser/API session and returns it.
func (a *API) respondWithSession(w http.ResponseWriter, r *http.Request, user store.User) {
	settings, _ := a.store.Settings(r.Context())
	token, session, err := a.store.CreateUserSession(r.Context(), user.ID, store.SessionOptions{
		TTL:       time.Duration(settings.SessionTTLHours) * time.Hour,
		IP:        clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		Expires:  session.ExpiresAt,
	})
	a.audit(r, principal{User: user, Session: session}, store.AuditLoginSucceeded, "user", user.ID, "")
	respond(w, r, http.StatusOK, map[string]any{
		"user": user,
		"session": sessionPayload{
			Token:     token,
			ID:        session.ID,
			ExpiresAt: session.ExpiresAt,
		},
	})
}

func (a *API) logout(w http.ResponseWriter, r *http.Request, p principal) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		_ = a.store.DeleteSession(cookie.Value)
	}
	if p.Session.ID != "" {
		a.audit(r, p, store.AuditLogout, "session", p.Session.ID, "")
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	respond(w, r, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) me(w http.ResponseWriter, r *http.Request, p principal) {
	respond(w, r, http.StatusOK, map[string]any{"user": p.User})
}

func (a *API) changeMyPassword(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"password changes require an account-bound credential")
		return
	}
	var request passwordChangeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if p.User.HasPassword() {
		if _, err := a.store.Authenticate(r.Context(), p.User.Username, request.CurrentPassword); err != nil {
			writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, "current password is incorrect")
			return
		}
	}
	if err := a.store.SetPassword(r.Context(), p.User.ID, request.NewPassword); err != nil {
		a.fail(w, r, err)
		return
	}
	if p.Session.ID != "" {
		_, _ = a.store.RevokeOtherSessions(r.Context(), p.User.ID, p.Session.ID)
	} else {
		_, _ = a.store.RevokeAllSessions(r.Context(), p.User.ID)
	}
	a.audit(r, p, store.AuditPasswordChanged, "user", p.User.ID, "")
	respond(w, r, http.StatusOK, map[string]any{"ok": true})
}

type sessionView struct {
	store.Session
	Current bool `json:"current"`
}

func (a *API) mySessions(w http.ResponseWriter, r *http.Request, p principal) {
	sessions, err := a.store.SessionsByUser(r.Context(), p.User.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	views := make([]sessionView, 0, len(sessions))
	for _, session := range sessions {
		views = append(views, sessionView{Session: session, Current: session.ID == p.Session.ID})
	}
	respond(w, r, http.StatusOK, map[string]any{"sessions": views})
}

func (a *API) revokeMySession(w http.ResponseWriter, r *http.Request, p principal) {
	revoked, err := a.store.RevokeSession(r.Context(), p.User.ID, r.PathValue("sessionID"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !revoked {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "session not found")
		return
	}
	a.audit(r, p, store.AuditSessionRevoked, "session", r.PathValue("sessionID"), "")
	respond(w, r, http.StatusOK, map[string]any{"revoked": true})
}

func (a *API) myTokens(w http.ResponseWriter, r *http.Request, p principal) {
	tokens, err := a.store.APITokens(r.Context(), p.User.ID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"tokens": tokens})
}

func (a *API) createMyToken(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"API tokens must be created by an account-bound credential")
		return
	}
	var request tokenCreateRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	var ttl time.Duration
	if request.ExpiresInDays < 0 || request.ExpiresInDays > 3650 {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"expires_in_days must be between 0 (never) and 3650")
		return
	}
	if request.ExpiresInDays > 0 {
		ttl = time.Duration(request.ExpiresInDays) * 24 * time.Hour
	}
	token, plaintext, err := a.store.CreateAPIToken(r.Context(), p.User.ID, request.Name, ttl)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditAPITokenCreated, "api_token", token.ID, token.Name)
	respond(w, r, http.StatusCreated, map[string]any{"token": token, "plaintext": plaintext})
}

func (a *API) deleteMyToken(w http.ResponseWriter, r *http.Request, p principal) {
	tokenID := r.PathValue("tokenID")
	deleted, err := a.store.DeleteAPIToken(r.Context(), p.User.ID, tokenID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !deleted {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "token not found")
		return
	}
	a.audit(r, p, store.AuditAPITokenDeleted, "api_token", tokenID, "")
	respond(w, r, http.StatusOK, map[string]any{"deleted": true})
}

// verifyEmail redeems a verification token.
func (a *API) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var request verifyEmailRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	user, err := verifyEmailToken(r.Context(), a.store, request.Token)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, principal{User: user}, store.AuditEmailVerified, "user", user.ID, user.Email)
	respond(w, r, http.StatusOK, map[string]any{"user": user, "email_verified": true})
}

// resendVerification is intentionally generic so it cannot be used to probe
// which addresses have accounts.
func (a *API) resendVerification(w http.ResponseWriter, r *http.Request) {
	var request resendVerificationRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if user, ok, err := a.store.UserByEmail(r.Context(), request.Email); err == nil && ok && !user.EmailVerified() {
		_, _ = a.sendVerification(r, user)
	}
	respond(w, r, http.StatusAccepted, map[string]any{"status": "accepted"})
}

// myResendVerification sends a fresh link for the signed-in account.
func (a *API) myResendVerification(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"email verification requires an account-bound credential")
		return
	}
	if p.User.EmailVerified() {
		respond(w, r, http.StatusOK, map[string]any{"status": "already_verified"})
		return
	}
	sent, err := a.sendVerification(r, p.User)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusAccepted, map[string]any{"status": "sent", "sent": sent})
}

func (a *API) startMyTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"two-factor enrolment requires an account-bound credential")
		return
	}
	if p.User.TOTPEnabled() {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "two-factor authentication is already enabled")
		return
	}
	secret, err := totp.GenerateSecret()
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.store.SetTOTPSecret(r.Context(), p.User.ID, secret); err != nil {
		a.fail(w, r, err)
		return
	}
	settings, _ := a.store.Settings(r.Context())
	uri := totp.URI(settings.SiteName, p.User.Username, secret)
	qrText, qrImage, err := qrAssets(uri)
	if err != nil {
		qrText = uri
	}
	respond(w, r, http.StatusOK, map[string]any{
		"secret":        secret,
		"otpauth_uri":   uri,
		"qr_text":       qrText,
		"qr_png":        string(qrImage),
		"recovery_hint": "调用 /api/v1/me/totp/enable 并提交动态验证码后，会返回一次性恢复码。",
	})
}

func (a *API) enableMyTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"two-factor enrolment requires an account-bound credential")
		return
	}
	var request codeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if p.User.TOTPEnabled() {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "two-factor authentication is already enabled")
		return
	}
	if p.User.TOTPSecret == "" {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"call /api/v1/me/totp/start first")
		return
	}
	step, valid, err := totp.Validate(p.User.TOTPSecret, request.Code, a.service.opts.Now(), totp.DefaultWindow)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !valid {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, "invalid authenticator code")
		return
	}
	if err := a.store.EnableTOTP(r.Context(), p.User.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	_, _ = a.store.ConsumeTOTPStep(r.Context(), p.User.ID, step)
	codes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.store.ReplaceRecoveryCodes(r.Context(), p.User.ID, codes); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditTOTPEnabled, "user", p.User.ID, "")
	a.audit(r, p, store.AuditRecoveryCodes, "user", p.User.ID, "")
	respond(w, r, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": codes,
	})
}

func (a *API) disableMyTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"two-factor management requires an account-bound credential")
		return
	}
	var request codeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if !p.User.TOTPEnabled() {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "two-factor authentication is not enabled")
		return
	}
	confirmed, err := confirmAnyFactor(r.Context(), a.store, a.service.opts.Now, p.User,
		request.Password, request.Code)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !confirmed {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"provide the current password or a valid authenticator code")
		return
	}
	if err := a.store.DisableTOTP(r.Context(), p.User.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditTOTPDisabled, "user", p.User.ID, "")
	respond(w, r, http.StatusOK, map[string]any{"enabled": false})
}

func (a *API) regenerateMyRecoveryCodes(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"two-factor management requires an account-bound credential")
		return
	}
	var request codeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if !p.User.TOTPEnabled() {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "two-factor authentication is not enabled")
		return
	}
	confirmed, err := confirmAnyFactor(r.Context(), a.store, a.service.opts.Now, p.User,
		request.Password, request.Code)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !confirmed {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"provide the current password or a valid authenticator code")
		return
	}
	codes, err := totp.GenerateRecoveryCodes(totp.RecoveryCodeCount)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if err := a.store.ReplaceRecoveryCodes(r.Context(), p.User.ID, codes); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditRecoveryCodes, "user", p.User.ID, "regenerated")
	respond(w, r, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (a *API) deleteMyAccount(w http.ResponseWriter, r *http.Request, p principal) {
	if p.User.ID == "" {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden,
			"self-service deletion requires an account-bound credential")
		return
	}
	var request codeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if err := confirmDestructive(r.Context(), a.store, a.service.opts.Now, p.User,
		request.Password, request.Code); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditAccountDeleted, "user", p.User.ID, "self-service")
	if err := a.store.DeleteUser(r.Context(), p.User.ID); err != nil {
		a.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	respond(w, r, http.StatusOK, map[string]any{"deleted": true})
}
