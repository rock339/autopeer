// Package httpapi wires the control plane's HTTP surface.
//
// At this stage it only exposes liveness; portal, API and node transport
// handlers are added by later phases.
package httpapi

import (
	"encoding/json"
	"net/http"
)

// New returns the control plane HTTP handler.
func New() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealth)
	return mux
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
