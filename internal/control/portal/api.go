package portal

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"dn42-autopeer/internal/control/store"
)

const (
	maxRequestBytes = 1 << 20
	defaultLimit    = 50
	maxLimit        = 200
)

// API is the JSON surface for nodes, peers, accounts and administration.
type API struct {
	service *Service
	store   *store.DB
	token   string
}

// NewAPI returns an API. An empty static token disables legacy bearer access;
// session cookies and per-user API tokens still work.
func NewAPI(service *Service, token string) (*API, error) {
	if service == nil {
		return nil, errors.New("portal: service is required")
	}
	return &API{
		service: service,
		store:   service.opts.Store,
		token:   strings.TrimSpace(token),
	}, nil
}

// Handler returns the HTTP routes.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/meta", a.meta)
	mux.HandleFunc("POST /api/v1/auth/register", a.register)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.HandleFunc("POST /api/v1/auth/login/totp", a.loginTOTP)
	mux.HandleFunc("POST /api/v1/auth/verify-email", a.verifyEmail)
	mux.HandleFunc("POST /api/v1/auth/resend-verification", a.resendVerification)
	// Short aliases documented for clients that omit the version segment.
	mux.HandleFunc("POST /api/auth/verify-email", a.verifyEmail)
	mux.HandleFunc("POST /api/auth/resend-verification", a.resendVerification)

	mux.HandleFunc("POST /api/v1/auth/logout", a.authed(false, a.logout))
	mux.HandleFunc("GET /api/v1/me", a.authed(false, a.me))
	mux.HandleFunc("POST /api/v1/me/password", a.authed(false, a.changeMyPassword))
	mux.HandleFunc("GET /api/v1/me/sessions", a.authed(false, a.mySessions))
	mux.HandleFunc("DELETE /api/v1/me/sessions/{sessionID}", a.authed(false, a.revokeMySession))
	mux.HandleFunc("GET /api/v1/me/tokens", a.authed(false, a.myTokens))
	mux.HandleFunc("POST /api/v1/me/tokens", a.authed(false, a.createMyToken))
	mux.HandleFunc("DELETE /api/v1/me/tokens/{tokenID}", a.authed(false, a.deleteMyToken))
	mux.HandleFunc("POST /api/v1/me/email/verification", a.authed(false, a.myResendVerification))
	mux.HandleFunc("POST /api/v1/me/totp/start", a.authed(false, a.startMyTOTP))
	mux.HandleFunc("POST /api/v1/me/totp/enable", a.authed(false, a.enableMyTOTP))
	mux.HandleFunc("POST /api/v1/me/totp/disable", a.authed(false, a.disableMyTOTP))
	mux.HandleFunc("POST /api/v1/me/totp/recovery-codes", a.authed(false, a.regenerateMyRecoveryCodes))
	mux.HandleFunc("POST /api/v1/me/delete", a.authed(false, a.deleteMyAccount))

	mux.HandleFunc("GET /api/v1/nodes", a.authed(false, a.listNodes))
	mux.HandleFunc("POST /api/v1/nodes", a.authed(true, a.createNode))
	mux.HandleFunc("GET /api/v1/nodes/{nodeID}/peers", a.authed(false, a.listPeers))
	mux.HandleFunc("POST /api/v1/nodes/{nodeID}/reconcile", a.authed(true, a.reconcileNode))
	mux.HandleFunc("POST /api/v1/nodes/{nodeID}/rotate-token", a.authed(true, a.rotateNodeToken))
	mux.HandleFunc("GET /api/v1/nodes/{nodeID}/dead", a.authed(true, a.deadJobs))
	mux.HandleFunc("POST /api/v1/peers", a.authed(false, a.createPeer))
	mux.HandleFunc("DELETE /api/v1/peers/{peerID}", a.authed(false, a.deletePeer))
	mux.HandleFunc("GET /api/v1/node-requests", a.authed(true, a.listNodeRequests))
	mux.HandleFunc("POST /api/v1/node-requests/{requestID}/approve", a.authed(true, a.approveNodeRequest))
	mux.HandleFunc("POST /api/v1/node-requests/{requestID}/reject", a.authed(true, a.rejectNodeRequest))

	mux.HandleFunc("GET /api/v1/admin/stats", a.authed(true, a.adminStats))
	mux.HandleFunc("GET /api/v1/admin/users", a.authed(true, a.listUsers))
	mux.HandleFunc("POST /api/v1/admin/users", a.authed(true, a.createUser))
	mux.HandleFunc("GET /api/v1/admin/users/{userID}", a.authed(true, a.getUser))
	mux.HandleFunc("PATCH /api/v1/admin/users/{userID}", a.authed(true, a.patchUser))
	mux.HandleFunc("DELETE /api/v1/admin/users/{userID}", a.authed(true, a.deleteUser))
	mux.HandleFunc("GET /api/v1/admin/users/{userID}/sessions", a.authed(true, a.userSessions))
	mux.HandleFunc("POST /api/v1/admin/users/{userID}/password", a.authed(true, a.resetUserPassword))
	mux.HandleFunc("POST /api/v1/admin/users/{userID}/2fa/reset", a.authed(true, a.resetUserTOTP))
	mux.HandleFunc("POST /api/v1/admin/users/{userID}/email/verify", a.authed(true, a.markUserEmailVerified))
	mux.HandleFunc("GET /api/v1/admin/settings", a.authed(true, a.getSettings))
	mux.HandleFunc("PUT /api/v1/admin/settings", a.authed(true, a.putSettings))
	mux.HandleFunc("GET /api/v1/admin/audit", a.authed(true, a.auditLog))

	return withRequestID(recoverAPI(mux))
}

func recoverAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				writeAPIError(w, r, http.StatusInternalServerError, codeInternal, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// authed resolves the caller, enforces the admin requirement and applies
// idempotency when the client sends a key.
func (a *API) authed(adminOnly bool, next func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := a.authenticate(r)
		if !ok {
			writeAPIError(w, r, http.StatusUnauthorized, codeUnauthorized, "authentication required")
			return
		}
		if adminOnly && !p.IsAdmin() {
			writeAPIError(w, r, http.StatusForbidden, codeForbidden, "administrator role required")
			return
		}
		if isIdempotentMethod(r.Method) && r.Header.Get("Idempotency-Key") != "" {
			a.idempotent(w, r, p, next)
			return
		}
		next(w, r, p)
	}
}

func (a *API) authenticate(r *http.Request) (principal, bool) {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if strings.HasPrefix(header, prefix) {
		token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
		if a.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.token)) == 1 {
			return principal{
				Legacy: true,
				User: store.User{
					Username: "api-token",
					Role:     store.RoleAdmin,
					Status:   store.StatusActive,
				},
			}, true
		}
		user, ok, err := a.store.AuthenticateAPIToken(r.Context(), token)
		if err != nil {
			return principal{}, false
		}
		if ok {
			return principal{User: user}, true
		}
		// A session token issued by /auth/login also works as a bearer
		// credential, which keeps CLI clients simple.
		if !strings.HasPrefix(token, "dn42_") {
			if session, sessionUser, valid, sessionErr := a.store.AuthenticateSession(r.Context(), token); sessionErr == nil && valid {
				return principal{User: sessionUser, Session: session}, true
			}
		}
		return principal{}, false
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		session, user, ok, authErr := a.store.AuthenticateSession(r.Context(), cookie.Value)
		if authErr == nil && ok {
			return principal{User: user, Session: session}, true
		}
	}
	return principal{}, false
}

func (a *API) meta(w http.ResponseWriter, r *http.Request) {
	settings, err := a.store.Settings(r.Context())
	if err != nil {
		settings = store.DefaultSettings()
	}
	respond(w, r, http.StatusOK, map[string]any{
		"site_name":         settings.SiteName,
		"public_domain":     settings.PublicDomain,
		"registration_open": settings.RegistrationOpen,
		"session_ttl_hours": settings.SessionTTLHours,
		"auth":              []string{"session_cookie", "bearer_api_token", "bearer_static_token"},
		"pagination":        map[string]any{"default_limit": defaultLimit, "max_limit": maxLimit},
	})
}

type listMeta struct {
	Limit   int  `json:"limit"`
	Offset  int  `json:"offset"`
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

func buildMeta(limit, offset, total, returned int) listMeta {
	return listMeta{
		Limit:   limit,
		Offset:  offset,
		Total:   total,
		HasMore: offset+returned < total,
	}
}

func parsePagination(r *http.Request) (int, int, error) {
	limit := defaultLimit
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxLimit {
			return 0, 0, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalid, maxLimit)
		}
		limit = parsed
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return 0, 0, fmt.Errorf("%w: offset must be zero or positive", ErrInvalid)
		}
		offset = parsed
	}
	return limit, offset, nil
}

func slicePage[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

func decodeJSON(r *http.Request, destination any) error {
	if contentType := r.Header.Get("Content-Type"); contentType != "" &&
		!strings.HasPrefix(strings.ToLower(contentType), "application/json") {
		return errUnsupportedMedia
	}
	body := http.MaxBytesReader(nil, r.Body, maxRequestBytes)
	defer func() { _ = body.Close() }()

	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

var errUnsupportedMedia = errors.New("content type must be application/json")

// --- nodes and peers -------------------------------------------------------

type nodeRequest struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	ASN                uint32   `json:"asn"`
	RouterID           string   `json:"router_id"`
	WireGuardPublicKey string   `json:"wireguard_public_key"`
	EndpointHost       string   `json:"endpoint_host"`
	LocalAddress       string   `json:"local_address"`
	WireGuardDir       string   `json:"wireguard_dir"`
	BirdConfigDir      string   `json:"bird_config_dir"`
	BirdPeersDir       string   `json:"bird_peers_dir"`
	OwnPrefixes4       []string `json:"own_prefixes4"`
	OwnPrefixes6       []string `json:"own_prefixes6"`
	Token              string   `json:"token"`
	Enabled            *bool    `json:"enabled"`
}

type peerRequest struct {
	NodeID          string `json:"node_id"`
	ASN             uint32 `json:"asn"`
	PublicKey       string `json:"public_key"`
	Endpoint        string `json:"endpoint"`
	MTU             int    `json:"mtu"`
	PeerAddress     string `json:"peer_address"`
	EnableIPv4      bool   `json:"enable_ipv4"`
	EnableIPv6      bool   `json:"enable_ipv6"`
	ExtendedNextHop bool   `json:"extended_next_hop"`
	ASSet           string `json:"as_set"`
	Description     string `json:"description"`
	ListenPort      uint16 `json:"listen_port"`
}

func (a *API) listNodes(w http.ResponseWriter, r *http.Request, _ principal) {
	limit, offset, err := parsePagination(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	nodes, err := a.service.Nodes(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	page := slicePage(nodes, limit, offset)
	respond(w, r, http.StatusOK, map[string]any{
		"nodes": page,
		"meta":  buildMeta(limit, offset, len(nodes), len(page)),
	})
}

func (a *API) createNode(w http.ResponseWriter, r *http.Request, p principal) {
	var request nodeRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	node, err := parseNode(request)
	if err != nil {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, err.Error())
		return
	}
	created, err := a.service.CreateNode(r.Context(), node)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditNodeCreated, "node", created.ID, "node created via api")
	respond(w, r, http.StatusCreated, map[string]any{"node": created})
}

func (a *API) listPeers(w http.ResponseWriter, r *http.Request, p principal) {
	limit, offset, err := parsePagination(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	peers, err := a.service.Peers(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !p.IsAdmin() {
		own := make([]store.Peer, 0, len(peers))
		for _, peer := range peers {
			if peer.ASN == p.User.ASN {
				own = append(own, peer)
			}
		}
		peers = own
	}
	page := slicePage(peers, limit, offset)
	respond(w, r, http.StatusOK, map[string]any{
		"peers": page,
		"meta":  buildMeta(limit, offset, len(peers), len(page)),
	})
}

func (a *API) createPeer(w http.ResponseWriter, r *http.Request, p principal) {
	var request peerRequest
	if err := decodeJSON(r, &request); err != nil {
		a.writeDecodeError(w, r, err)
		return
	}
	peer, err := parsePeer(request)
	if err != nil {
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, err.Error())
		return
	}
	if !p.IsAdmin() {
		if p.User.ASN == 0 || peer.ASN != p.User.ASN {
			writeAPIError(w, r, http.StatusForbidden, codeForbidden, "peers can only be created for your own ASN")
			return
		}
	}
	created, result, err := a.service.CreatePeer(r.Context(), peer)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditPeerCreated, "peer", created.ID, asnDetail(created.ASN))
	respond(w, r, http.StatusCreated, map[string]any{"peer": created, "dispatch": result})
}

func (a *API) deletePeer(w http.ResponseWriter, r *http.Request, p principal) {
	peerID := r.PathValue("peerID")
	peer, found, err := a.store.Peer(r.Context(), peerID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if !found {
		writeAPIError(w, r, http.StatusNotFound, codeNotFound, "peer not found")
		return
	}
	if !p.IsAdmin() && peer.ASN != p.User.ASN {
		writeAPIError(w, r, http.StatusForbidden, codeForbidden, "peer belongs to another ASN")
		return
	}
	result, err := a.service.DeletePeer(r.Context(), peerID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditPeerDeleted, "peer", peerID, asnDetail(peer.ASN))
	respond(w, r, http.StatusOK, map[string]any{"dispatch": result})
}

func (a *API) reconcileNode(w http.ResponseWriter, r *http.Request, p principal) {
	nodeID := r.PathValue("nodeID")
	result, err := a.service.ReconcileNode(r.Context(), nodeID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditNodeReconciled, "node", nodeID, "")
	respond(w, r, http.StatusOK, map[string]any{"dispatch": result})
}

func (a *API) listNodeRequests(w http.ResponseWriter, r *http.Request, _ principal) {
	limit, offset, err := parsePagination(r)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	requests, err := a.service.NodeRequests(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	page := slicePage(requests, limit, offset)
	respond(w, r, http.StatusOK, map[string]any{
		"requests": page,
		"meta":     buildMeta(limit, offset, len(requests), len(page)),
	})
}

func (a *API) approveNodeRequest(w http.ResponseWriter, r *http.Request, p principal) {
	node, token, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), true)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditNodeApproved, "node", node.ID, node.Name)
	respond(w, r, http.StatusOK, map[string]any{"node": node, "token": token})
}

func (a *API) rejectNodeRequest(w http.ResponseWriter, r *http.Request, p principal) {
	requestID := r.PathValue("requestID")
	if _, _, err := a.service.DecideNodeRequest(r.Context(), requestID, false); err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditNodeRejected, "node_request", requestID, "")
	respond(w, r, http.StatusOK, map[string]any{"rejected": true})
}

func (a *API) deadJobs(w http.ResponseWriter, r *http.Request, _ principal) {
	jobs, report, hasReport, err := a.service.DeadJobs(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	respond(w, r, http.StatusOK, map[string]any{
		"jobs":       jobs,
		"report":     report,
		"has_report": hasReport,
	})
}

func (a *API) rotateNodeToken(w http.ResponseWriter, r *http.Request, p principal) {
	nodeID := r.PathValue("nodeID")
	token, err := a.service.RotateNodeToken(r.Context(), nodeID)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.audit(r, p, store.AuditNodeTokenRotated, "node", nodeID, "")
	respond(w, r, http.StatusOK, map[string]any{"token": token})
}

func (a *API) writeDecodeError(w http.ResponseWriter, r *http.Request, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, errUnsupportedMedia):
		writeAPIError(w, r, http.StatusUnsupportedMediaType, codeUnsupportedMedia, err.Error())
	case errors.As(err, &tooLarge):
		writeAPIError(w, r, http.StatusRequestEntityTooLarge, codePayloadTooLarge,
			fmt.Sprintf("request body exceeds %d bytes", maxRequestBytes))
	default:
		writeAPIError(w, r, http.StatusBadRequest, codeInvalidArgument, "invalid JSON body: "+err.Error())
	}
}

func (a *API) audit(r *http.Request, p principal, action, targetType, targetID, detail string) {
	label := p.User.Username
	if label == "" {
		label = "api"
	}
	_ = a.store.AppendAudit(r.Context(), store.AuditEntry{
		ActorID:    p.User.ID,
		ActorLabel: label,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
		IP:         clientIP(r),
	})
}

func parseNode(request nodeRequest) (store.Node, error) {
	routerID, err := netip.ParseAddr(request.RouterID)
	if err != nil || !routerID.Is4() {
		return store.Node{}, errors.New("router_id must be an IPv4 address")
	}
	localAddress, err := netip.ParseAddr(request.LocalAddress)
	if err != nil {
		return store.Node{}, errors.New("local_address must be an IPv6 link-local or ULA")
	}
	prefixes4, err := parsePrefixes(request.OwnPrefixes4)
	if err != nil {
		return store.Node{}, err
	}
	prefixes6, err := parsePrefixes(request.OwnPrefixes6)
	if err != nil {
		return store.Node{}, err
	}

	enabled := true
	if request.Enabled != nil {
		enabled = *request.Enabled
	}

	node := store.Node{
		ID:                 request.ID,
		Name:               request.Name,
		ASN:                request.ASN,
		RouterID:           routerID,
		WireGuardPublicKey: request.WireGuardPublicKey,
		EndpointHost:       request.EndpointHost,
		LocalAddress:       localAddress,
		WireGuardDir:       request.WireGuardDir,
		BirdConfigDir:      request.BirdConfigDir,
		BirdPeersDir:       request.BirdPeersDir,
		OwnPrefixes4:       prefixes4,
		OwnPrefixes6:       prefixes6,
		Token:              request.Token,
		Enabled:            enabled,
	}
	if err := ValidateNode(node); err != nil {
		return store.Node{}, err
	}
	return node, nil
}

func parsePeer(request peerRequest) (store.Peer, error) {
	address, err := netip.ParseAddr(request.PeerAddress)
	if err != nil {
		return store.Peer{}, errors.New("peer_address must be an IPv6 link-local or ULA")
	}
	return store.Peer{
		NodeID:          request.NodeID,
		ASN:             request.ASN,
		PublicKey:       request.PublicKey,
		Endpoint:        request.Endpoint,
		MTU:             request.MTU,
		PeerAddress:     address,
		EnableIPv4:      request.EnableIPv4,
		EnableIPv6:      request.EnableIPv6,
		ExtendedNextHop: request.ExtendedNextHop,
		ASSet:           request.ASSet,
		Description:     request.Description,
		ListenPort:      request.ListenPort,
	}, nil
}

func parsePrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q", value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}
