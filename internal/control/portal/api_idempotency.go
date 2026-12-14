package portal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"dn42-autopeer/internal/control/store"
)

const idempotencyTTL = 24 * time.Hour

var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func isIdempotentMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// idempotent replays the stored response for a repeated Idempotency-Key and
// rejects key reuse with a different payload.
func (a *API) idempotent(w http.ResponseWriter, r *http.Request, p principal, next func(http.ResponseWriter, *http.Request, principal)) {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if !idempotencyKeyPattern.MatchString(key) {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument,
			"Idempotency-Key must be 1-128 characters of A-Z a-z 0-9 . _ : -")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeAPIError(w, r, http.StatusRequestEntityTooLarge, codePayloadTooLarge,
				"request body exceeds the size limit")
			return
		}
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, "unreadable request body")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	sum := sha256.Sum256(body)
	requestHash := hex.EncodeToString(sum[:])
	scope := p.User.ID
	if scope == "" {
		scope = "static"
	}
	storageKey := scope + ":" + key

	existing, found, err := a.store.LookupIdempotency(r.Context(), storageKey)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if found {
		if existing.Method != r.Method || existing.Path != r.URL.RequestURI() || existing.RequestHash != requestHash {
			writeAPIError(w, r, http.StatusConflict, codeIdempotencyConflict,
				"the same Idempotency-Key was already used for a different request")
			return
		}
		w.Header().Set("Idempotency-Replayed", "true")
		w.Header().Set("Content-Type", existing.ContentType)
		w.WriteHeader(existing.Status)
		_, _ = w.Write(existing.Body)
		return
	}

	recorder := &apiRecorder{ResponseWriter: w, status: http.StatusOK}
	next(recorder, r, p)
	if recorder.status >= http.StatusInternalServerError {
		return
	}
	contentType := recorder.Header().Get("Content-Type")
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	_ = a.store.SaveIdempotency(r.Context(), store.IdempotencyRecord{
		Key:         storageKey,
		Method:      r.Method,
		Path:        r.URL.RequestURI(),
		RequestHash: requestHash,
		Status:      recorder.status,
		ContentType: contentType,
		Body:        recorder.body.Bytes(),
	}, idempotencyTTL)
}

// apiRecorder buffers a response while it streams to the client.
type apiRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (r *apiRecorder) WriteHeader(status int) {
	if r.wroteHeader {
		return
	}
	r.status = status
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(status)
}

func (r *apiRecorder) Write(payload []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	_, _ = r.body.Write(payload)
	return r.ResponseWriter.Write(payload)
}
