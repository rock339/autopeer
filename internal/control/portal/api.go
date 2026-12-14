package portal

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"dn42-autopeer/internal/control/store"
)

const maxRequestBytes = 1 << 20

// API is the authenticated JSON surface for nodes and peers.
type API struct {
	service *Service
	token   string
}

// NewAPI returns an API guarded by token.
func NewAPI(service *Service, token string) (*API, error) {
	if service == nil {
		return nil, errors.New("portal: service is required")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("portal: API token is required")
	}
	return &API{service: service, token: token}, nil
}

// Handler returns the HTTP routes.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/nodes", a.handleNodes)
	mux.HandleFunc("POST /api/v1/nodes", a.handleCreateNode)
	mux.HandleFunc("GET /api/v1/nodes/{nodeID}/peers", a.handlePeers)
	mux.HandleFunc("POST /api/v1/nodes/{nodeID}/reconcile", a.handleReconcile)
	mux.HandleFunc("POST /api/v1/peers", a.handleCreatePeer)
	mux.HandleFunc("DELETE /api/v1/peers/{peerID}", a.handleDeletePeer)
	mux.HandleFunc("GET /api/v1/node-requests", a.handleNodeRequests)
	mux.HandleFunc("POST /api/v1/node-requests/{requestID}/approve", a.handleApproveNode)
	mux.HandleFunc("POST /api/v1/node-requests/{requestID}/reject", a.handleRejectNode)
	mux.HandleFunc("GET /api/v1/nodes/{nodeID}/dead", a.handleDeadJobs)
	mux.HandleFunc("POST /api/v1/nodes/{nodeID}/rotate-token", a.handleRotateToken)
	return a.authorize(mux)
}

func (a *API) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(header, prefix) ||
			subtle.ConstantTimeCompare([]byte(header[len(prefix):]), []byte(a.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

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

func (a *API) handleNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := a.service.Nodes(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func (a *API) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var request nodeRequest
	if err := decode(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	node, err := parseNode(request)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := a.service.CreateNode(r.Context(), node)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"node": created})
}

func (a *API) handlePeers(w http.ResponseWriter, r *http.Request) {
	peers, err := a.service.Peers(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"peers": peers})
}

func (a *API) handleCreatePeer(w http.ResponseWriter, r *http.Request) {
	var request peerRequest
	if err := decode(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	peer, err := parsePeer(request)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, result, err := a.service.CreatePeer(r.Context(), peer)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"peer": created, "dispatch": result})
}

func (a *API) handleDeletePeer(w http.ResponseWriter, r *http.Request) {
	result, err := a.service.DeletePeer(r.Context(), r.PathValue("peerID"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dispatch": result})
}

func (a *API) handleReconcile(w http.ResponseWriter, r *http.Request) {
	result, err := a.service.ReconcileNode(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dispatch": result})
}

func (a *API) handleNodeRequests(w http.ResponseWriter, r *http.Request) {
	requests, err := a.service.NodeRequests(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": requests})
}

func (a *API) handleApproveNode(w http.ResponseWriter, r *http.Request) {
	node, token, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), true)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"node": node, "token": token})
}

func (a *API) handleRejectNode(w http.ResponseWriter, r *http.Request) {
	if _, _, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), false); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rejected": true})
}

func (a *API) handleDeadJobs(w http.ResponseWriter, r *http.Request) {
	jobs, report, hasReport, err := a.service.DeadJobs(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":       jobs,
		"report":     report,
		"has_report": hasReport,
	})
}

func (a *API) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	token, err := a.service.RotateNodeToken(r.Context(), r.PathValue("nodeID"))
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
}

func (a *API) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrNodeDisabled):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrStaleRevision):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func parseNode(request nodeRequest) (store.Node, error) {
	routerID, err := netip.ParseAddr(request.RouterID)
	if err != nil {
		return store.Node{}, fmt.Errorf("router_id must be an IPv4 address")
	}
	localAddress, err := netip.ParseAddr(request.LocalAddress)
	if err != nil {
		return store.Node{}, fmt.Errorf("local_address must be an IPv6 link-local or ULA")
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
		return store.Peer{}, fmt.Errorf("peer_address must be an IPv6 link-local or ULA")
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

func decode(r *http.Request, destination any) error {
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

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
