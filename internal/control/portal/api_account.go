package portal

import (
	"net/http"
	"strings"
	"time"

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
	respond(w, r, http.StatusCreated, map[string]any{"user": user})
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
