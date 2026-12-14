package portal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"dn42-autopeer/internal/auth/password"
	"dn42-autopeer/internal/control/store"
)

// API error codes. Clients should branch on these, not on messages.
const (
	codeUnauthorized        = "unauthorized"
	codeForbidden           = "forbidden"
	codeNotFound            = "not_found"
	codeConflict            = "conflict"
	codeInvalidArgument     = "invalid_argument"
	codeInvalidCredentials  = "invalid_credentials"
	codeLastAdmin           = "last_admin"
	codeUnavailable         = "unavailable"
	codeInternal            = "internal"
	codeIdempotencyConflict = "idempotency_conflict"
	codePayloadTooLarge     = "payload_too_large"
	codeUnsupportedMedia    = "unsupported_media_type"
	codeRateLimited         = "rate_limited"
)

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

type apiErrorEnvelope struct {
	Error     apiErrorBody `json:"error"`
	RequestID string       `json:"request_id,omitempty"`
}

type requestIDKey struct{}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := sanitiseRequestID(r.Header.Get("X-Request-Id"))
		if id == "" {
			id = randomRequestID()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

func requestID(r *http.Request) string {
	if id, ok := r.Context().Value(requestIDKey{}).(string); ok {
		return id
	}
	return ""
}

func sanitiseRequestID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return ""
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z',
			char >= '0' && char <= '9', char == '-', char == '_', char == '.':
		default:
			return ""
		}
	}
	return value
}

func randomRequestID() string {
	var buffer [8]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(buffer[:])
}

func writeAPIError(w http.ResponseWriter, r *http.Request, status int, code, message string, details ...any) {
	body := apiErrorEnvelope{
		Error: apiErrorBody{
			Code:    code,
			Message: message,
		},
		RequestID: requestID(r),
	}
	if len(details) > 0 && details[0] != nil {
		body.Error.Details = details[0]
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func respond(w http.ResponseWriter, _ *http.Request, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

// fail maps domain errors onto the API error envelope.
func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, err.Error())
	case errors.Is(err, ErrInvalid), errors.Is(err, store.ErrInvalidUserInput):
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, err.Error())
	case errors.Is(err, password.ErrWeak):
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, err.Error())
	case errors.Is(err, store.ErrInvalidCredentials):
		writeAPIError(w, r, http.StatusUnauthorized, codeInvalidCredentials, "invalid username or password")
	case errors.Is(err, store.ErrLastAdmin):
		writeAPIError(w, r, http.StatusConflict, codeLastAdmin, err.Error())
	case errors.Is(err, ErrNodeDisabled), errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrStaleRevision):
		writeAPIError(w, r, http.StatusConflict, codeConflict, err.Error())
	case errors.Is(err, ErrUnavailable):
		writeAPIError(w, r, http.StatusServiceUnavailable, codeUnavailable, err.Error())
	case errors.Is(err, ErrForbidden):
		writeAPIError(w, r, http.StatusForbidden, codeForbidden, err.Error())
	case errors.Is(err, errNoSecondFactor):
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, err.Error())
	case errors.Is(err, errResendTooSoon):
		writeAPIError(w, r, http.StatusTooManyRequests, codeRateLimited,
			"verification email was sent recently, try again later")
	default:
		writeAPIError(w, r, http.StatusInternalServerError, codeInternal, "internal error")
	}
}
