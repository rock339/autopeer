package portal

import (
	"net/http"
	"strings"

	"dn42-autopeer/internal/control/store"
)

// SetupGate redirects browser requests to /setup until the first
// administrator exists. Health, metrics, the agent transport, the machine API
// and demo sign-in stay reachable: they carry their own credentials and are
// used by scripts and routers, not by the wizard.
func SetupGate(database *store.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/setup" || path == "/demo/login" || path == "/healthz" || path == "/metrics" ||
			strings.HasPrefix(path, "/api/agent/") || strings.HasPrefix(path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		count, err := database.CountUsers(r.Context())
		if err == nil && count == 0 {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}
