package portal

import (
	"net/http"

	"dn42-autopeer/internal/control/store"
)

type createUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
	ASN      uint32 `json:"asn"`
}

type userPatchRequest struct {
	Role   *string `json:"role"`
	Status *string `json:"status"`
	Email  *string `json:"email"`
	ASN    *uint32 `json:"asn"`
}

type resetPasswordRequest struct {
	Password string `json:"password"`
}

func (a *API) adminStats(w http.ResponseWriter, r *http.Request, _ principal) {
	stats, err := a.store.Stats(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"stats": stats})
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request, _ principal) {
	limit, offset, err := parsePagination(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	query := r.URL.Query()
	users, total, err := a.store.ListUsers(r.Context(), store.UserFilter{
		Query:  query.Get("q"),
		Role:   query.Get("role"),
		Status: query.Get("status"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{
		"users": users,
		"meta":  buildMeta(limit, offset, total, len(users)),
	})
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request, p principal) {
	var request createUserRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	role := request.Role
	if role == "" {
		role = store.RoleUser
	}
	user, err := a.store.CreateUser(r.Context(), store.NewUser{
		Username: request.Username,
		Email:    request.Email,
		Password: request.Password,
		Role:     role,
		ASN:      request.ASN,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditUserCreated, "user", user.ID, "role="+user.Role)
	respond(w, r, http.StatusCreated, map[string]any{"user": user})
}

func (a *API) getUser(w http.ResponseWriter, r *http.Request, _ principal) {
	user, ok, err := a.store.User(r.Context(), r.PathValue("userID"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !ok {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "user not found")
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"user": user})
}

func (a *API) patchUser(w http.ResponseWriter, r *http.Request, p principal) {
	userID := r.PathValue("userID")
	var request userPatchRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if userID == p.User.ID && request.Status != nil && *request.Status != store.StatusActive {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "cannot disable the account you are using")
		return
	}
	if userID == p.User.ID && request.Role != nil && *request.Role != store.RoleAdmin {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "cannot demote the account you are using")
		return
	}
	updated, err := a.store.UpdateUser(r.Context(), userID, store.UserPatch{
		Role:   request.Role,
		Status: request.Status,
		Email:  request.Email,
		ASN:    request.ASN,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditUserUpdated, "user", userID, "patched")
	respond(w, r, http.StatusOK, map[string]any{"user": updated})
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request, p principal) {
	userID := r.PathValue("userID")
	if userID == p.User.ID {
		writeAPIError(w, r, http.StatusConflict, codeConflict, "cannot delete the account you are using")
		return
	}
	if err := a.store.DeleteUser(r.Context(), userID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditUserDeleted, "user", userID, "")
	respond(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (a *API) userSessions(w http.ResponseWriter, r *http.Request, _ principal) {
	userID := r.PathValue("userID")
	if _, ok, err := a.store.User(r.Context(), userID); err != nil {
		a.fail(w, r, err)
		return
	} else if !ok {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "user not found")
		return
	}
	sessions, err := a.store.SessionsByUser(r.Context(), userID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"sessions": sessions})
}

func (a *API) resetUserPassword(w http.ResponseWriter, r *http.Request, p principal) {
	userID := r.PathValue("userID")
	var request resetPasswordRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if err := a.store.SetPassword(r.Context(), userID, request.Password); err != nil {
		a.fail(w, r, err)
		return
	}
	_, _ = a.store.RevokeAllSessions(r.Context(), userID)
	a.audit(r, p, store.AuditPasswordReset, "user", userID, "")
	respond(w, r, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) resetUserTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	userID := r.PathValue("userID")
	if err := a.store.DisableTOTP(r.Context(), userID); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditTOTPReset, "user", userID, "reset by administrator")
	respond(w, r, http.StatusOK, map[string]any{"totp_enabled": false})
}

func (a *API) markUserEmailVerified(w http.ResponseWriter, r *http.Request, p principal) {
	userID := r.PathValue("userID")
	user, ok, err := a.store.User(r.Context(), userID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !ok {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "user not found")
		return
	}
	if user.Email == "" {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, "account has no email address")
		return
	}
	if _, err := a.store.MarkEmailVerified(r.Context(), userID, user.Email); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditEmailVerified, "user", userID, "marked by administrator")
	updated, _, err := a.store.User(r.Context(), userID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"user": updated})
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request, _ principal) {
	settings, err := a.store.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"settings": settings})
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request, p principal) {
	var settings store.Settings
	if err := decodeJSON(r, &settings); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	if err := a.store.SaveSettings(r.Context(), settings); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditSettingsUpdated, "settings", "", "updated via api")
	saved, err := a.store.Settings(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{"settings": saved})
}

func (a *API) auditLog(w http.ResponseWriter, r *http.Request, _ principal) {
	limit, offset, err := parsePagination(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	query := r.URL.Query()
	entries, total, err := a.store.AuditLog(r.Context(), store.AuditFilter{
		Action: query.Get("action"),
		Actor:  query.Get("actor"),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{
		"entries": entries,
		"meta":    buildMeta(limit, offset, total, len(entries)),
	})
}
