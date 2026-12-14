package portal

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dn42-autopeer/internal/auth/kioubit"
	"dn42-autopeer/internal/control/store"
	"dn42-autopeer/internal/desired"
)

const (
	sessionCookieName = "dn42_session"
	defaultSessionTTL = 12 * time.Hour
	defaultChallenge  = 10 * time.Minute
)

// UserOptions configures the end-user portal.
type UserOptions struct {
	Service         *Service
	Store           *store.DB
	Verifier        *kioubit.Verifier
	DemoASN         uint32
	SessionTTL      time.Duration
	ChallengeTTL    time.Duration
	CookieSecure    bool
	KioubitLoginURL string
	Now             func() time.Time
}

// UserPortal serves the login and self-service peering pages.
type UserPortal struct {
	opts  UserOptions
	pages map[string]*template.Template
}

// NewUser builds the user-facing portal.
func NewUser(opts UserOptions) (*UserPortal, error) {
	if opts.Service == nil || opts.Store == nil {
		return nil, errors.New("portal: user portal requires service and store")
	}
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = defaultSessionTTL
	}
	if opts.ChallengeTTL <= 0 {
		opts.ChallengeTTL = defaultChallenge
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	pages, err := compilePages()
	if err != nil {
		return nil, fmt.Errorf("portal: compile pages: %w", err)
	}
	return &UserPortal{opts: opts, pages: pages}, nil
}

// Handler returns the user-facing routes.
func (u *UserPortal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", u.home)
	mux.HandleFunc("GET /login", u.loginPage)
	mux.HandleFunc("GET /auth/kioubit/callback", u.kioubitCallback)
	mux.HandleFunc("POST /auth/kioubit/callback", u.kioubitCallback)
	mux.HandleFunc("POST /demo/login", u.demoLogin)
	mux.HandleFunc("POST /auth/logout", u.logout)
	mux.HandleFunc("GET /portal", u.dashboard)
	mux.HandleFunc("POST /portal/preview", u.previewPeer)
	mux.HandleFunc("POST /portal/peers", u.createPeer)
	mux.HandleFunc("POST /portal/peers/{peerID}/delete", u.deletePeer)
	mux.HandleFunc("POST /portal/nodes/request", u.requestNode)
	return mux
}

func (u *UserPortal) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if _, ok := u.session(r); ok {
		http.Redirect(w, r, "/portal", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UserPortal) loginPage(w http.ResponseWriter, r *http.Request) {
	u.renderLogin(w, r, http.StatusOK, "")
}

func (u *UserPortal) renderLogin(w http.ResponseWriter, _ *http.Request, status int, message string) {
	state, err := u.opts.Store.CreateChallenge("login", u.opts.ChallengeTTL)
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}

	u.render(w, status, "login", pageData{
		Title:           "登录",
		State:           state,
		Error:           message,
		Demo:            u.opts.DemoASN != 0,
		ASN:             u.opts.DemoASN,
		LoginConfigured: u.opts.Verifier != nil,
		KioubitLoginURL: u.opts.KioubitLoginURL,
	})
}

func (u *UserPortal) kioubitCallback(w http.ResponseWriter, r *http.Request) {
	if u.opts.Verifier == nil {
		u.renderLogin(w, r, http.StatusBadRequest, "本部署未配置 Kioubit 公钥")
		return
	}
	if err := r.ParseForm(); err != nil {
		u.renderLogin(w, r, http.StatusBadRequest, "表单无法解析")
		return
	}

	claims, err := u.opts.Verifier.Verify(r.FormValue("params"), r.FormValue("signature"))
	if err != nil {
		u.renderLogin(w, r, http.StatusBadRequest, err.Error())
		return
	}

	challenge := strings.TrimSpace(r.FormValue("state"))
	if challenge == "" {
		challenge = claims.UserToken
	}
	consumed, err := u.opts.Store.ConsumeChallenge(challenge, "login")
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	if !consumed {
		u.renderLogin(w, r, http.StatusBadRequest, "登录状态无效或已过期，请重试")
		return
	}

	token, err := u.opts.Store.CreateSession(claims.ASN, u.opts.SessionTTL)
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	u.setSessionCookie(w, token)
	http.Redirect(w, r, "/portal", http.StatusSeeOther)
}

func (u *UserPortal) demoLogin(w http.ResponseWriter, r *http.Request) {
	if u.opts.DemoASN == 0 {
		http.NotFound(w, r)
		return
	}
	token, err := u.opts.Store.CreateSession(u.opts.DemoASN, u.opts.SessionTTL)
	if err != nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	u.setSessionCookie(w, token)
	http.Redirect(w, r, "/portal", http.StatusSeeOther)
}

func (u *UserPortal) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		_ = u.opts.Store.DeleteSession(cookie.Value)
	}
	u.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UserPortal) dashboard(w http.ResponseWriter, r *http.Request) {
	asn, ok := u.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data, err := u.portalData(r.Context(), asn)
	if err != nil {
		http.Error(w, "portal unavailable", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("created") == "1" {
		data.Notice = "对端已创建并进入下发队列。"
	}
	if r.URL.Query().Get("requested") == "1" {
		data.Notice = "节点申请已提交，等待管理员审批。"
	}
	u.render(w, http.StatusOK, "portal", data)
}

func (u *UserPortal) portalData(ctx context.Context, asn uint32) (pageData, error) {
	peers, err := u.opts.Store.PeersByASN(ctx, asn)
	if err != nil {
		return pageData{}, err
	}
	nodes, err := u.opts.Store.Nodes(ctx)
	if err != nil {
		return pageData{}, err
	}
	requests, err := u.opts.Store.NodeRequests(ctx, "")
	if err != nil {
		return pageData{}, err
	}

	nodeNames := make(map[string]string, len(nodes))
	for _, node := range nodes {
		nodeNames[node.ID] = node.Name
	}

	rows := make([]peerRow, 0, len(peers))
	for _, peer := range peers {
		rows = append(rows, peerRow{Peer: peer, NodeName: nodeNames[peer.NodeID]})
	}

	own := make([]store.NodeRequest, 0, len(requests))
	for _, request := range requests {
		if request.OwnerASN == asn {
			own = append(own, request)
		}
	}

	return pageData{
		Title:    "我的对端",
		ASN:      asn,
		LoggedIn: true,
		Nodes:    nodes,
		Peers:    rows,
		Requests: own,
		Form: formValues{
			MTU:             strconv.Itoa(desired.DefaultMTU),
			EnableIPv4:      true,
			EnableIPv6:      true,
			ExtendedNextHop: true,
		},
	}, nil
}

func (u *UserPortal) previewPeer(w http.ResponseWriter, r *http.Request) {
	asn, ok := u.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	peer, err := peerFromForm(r, asn)
	if err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	preview, err := u.opts.Service.PreviewPeer(r.Context(), peer)
	if err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}

	u.render(w, http.StatusOK, "preview", pageData{
		Title:    "确认对端",
		ASN:      asn,
		LoggedIn: true,
		Preview:  &preview,
	})
}

func (u *UserPortal) createPeer(w http.ResponseWriter, r *http.Request) {
	asn, ok := u.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	peer, err := peerFromForm(r, asn)
	if err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	if _, _, err := u.opts.Service.CreatePeer(r.Context(), peer); err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	http.Redirect(w, r, "/portal?created=1", http.StatusSeeOther)
}

func (u *UserPortal) deletePeer(w http.ResponseWriter, r *http.Request) {
	asn, ok := u.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	peer, found, err := u.opts.Store.Peer(r.Context(), r.PathValue("peerID"))
	if err != nil {
		http.Error(w, "portal unavailable", http.StatusInternalServerError)
		return
	}
	if !found || peer.ASN != asn {
		http.NotFound(w, r)
		return
	}
	if _, err := u.opts.Service.DeletePeer(r.Context(), peer.ID); err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	http.Redirect(w, r, "/portal", http.StatusSeeOther)
}

func (u *UserPortal) requestNode(w http.ResponseWriter, r *http.Request) {
	asn, ok := u.session(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	request := store.NodeRequest{
		Name:          strings.TrimSpace(r.PostFormValue("name")),
		ASN:           asn,
		OwnerASN:      asn,
		RouterID:      strings.TrimSpace(r.PostFormValue("router_id")),
		EndpointHost:  strings.TrimSpace(r.PostFormValue("endpoint_host")),
		LocalAddress:  strings.TrimSpace(r.PostFormValue("local_address")),
		WireGuardDir:  strings.TrimSpace(r.PostFormValue("wireguard_dir")),
		BirdConfigDir: strings.TrimSpace(r.PostFormValue("bird_config_dir")),
		OwnPrefixes4:  splitPrefixes(r.PostFormValue("own_prefixes4")),
		OwnPrefixes6:  splitPrefixes(r.PostFormValue("own_prefixes6")),
	}
	request.BirdPeersDir = request.BirdConfigDir + "/peers"

	if err := validateNodeRequest(request); err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	if _, err := u.opts.Store.CreateNodeRequest(r.Context(), request); err != nil {
		u.renderPortalError(w, r, asn, err)
		return
	}
	http.Redirect(w, r, "/portal?requested=1", http.StatusSeeOther)
}

func (u *UserPortal) renderPortalError(w http.ResponseWriter, r *http.Request, asn uint32, cause error) {
	data, err := u.portalData(r.Context(), asn)
	if err != nil {
		http.Error(w, "portal unavailable", http.StatusInternalServerError)
		return
	}
	data.Error = cause.Error()
	status := http.StatusBadRequest
	if errors.Is(cause, ErrUnavailable) {
		status = http.StatusServiceUnavailable
	}
	u.render(w, status, "portal", data)
}

func (u *UserPortal) session(r *http.Request) (uint32, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return 0, false
	}
	asn, ok, err := u.opts.Store.Session(cookie.Value)
	if err != nil || !ok {
		return 0, false
	}
	return asn, true
}

func (u *UserPortal) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   u.opts.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(u.opts.SessionTTL / time.Second),
	})
}

func (u *UserPortal) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   u.opts.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func peerFromForm(r *http.Request, asn uint32) (store.Peer, error) {
	if err := r.ParseForm(); err != nil {
		return store.Peer{}, fmt.Errorf("%w: invalid form", ErrInvalid)
	}

	nodeID := strings.TrimSpace(r.PostFormValue("node_id"))
	if nodeID == "" {
		return store.Peer{}, fmt.Errorf("%w: node_id is required", ErrInvalid)
	}
	address, err := netip.ParseAddr(strings.TrimSpace(r.PostFormValue("peer_address")))
	if err != nil {
		return store.Peer{}, fmt.Errorf("%w: peer_address must be an IPv6 link-local or ULA", ErrInvalid)
	}

	mtu := desired.DefaultMTU
	if raw := strings.TrimSpace(r.PostFormValue("mtu")); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil {
			return store.Peer{}, fmt.Errorf("%w: mtu must be an integer", ErrInvalid)
		}
		mtu = parsed
	}

	return store.Peer{
		NodeID:          nodeID,
		ASN:             asn,
		PublicKey:       strings.TrimSpace(r.PostFormValue("public_key")),
		Endpoint:        strings.TrimSpace(r.PostFormValue("endpoint")),
		MTU:             mtu,
		PeerAddress:     address,
		EnableIPv4:      boolValue(r.PostFormValue("enable_ipv4")),
		EnableIPv6:      boolValue(r.PostFormValue("enable_ipv6")),
		ExtendedNextHop: boolValue(r.PostFormValue("extended_next_hop")),
		ASSet:           strings.TrimSpace(r.PostFormValue("as_set")),
		Description:     strings.TrimSpace(r.PostFormValue("description")),
	}, nil
}

func boolValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "on", "true", "yes":
		return true
	default:
		return false
	}
}

func splitPrefixes(value string) []string {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t'
	})
	prefixes := make([]string, 0, len(fields))
	for _, field := range fields {
		if normalized := strings.TrimSpace(field); normalized != "" {
			prefixes = append(prefixes, normalized)
		}
	}
	return prefixes
}

func validateNodeRequest(request store.NodeRequest) error {
	routerID, err := netip.ParseAddr(request.RouterID)
	if err != nil || !routerID.Is4() {
		return fmt.Errorf("%w: router_id must be an IPv4 address", ErrInvalid)
	}
	localAddress, err := netip.ParseAddr(request.LocalAddress)
	if err != nil || !desired.ValidTunnelAddress(localAddress) {
		return fmt.Errorf("%w: local_address must be an IPv6 link-local or ULA", ErrInvalid)
	}
	if request.Name == "" {
		return fmt.Errorf("%w: name is required", ErrInvalid)
	}
	for name, path := range map[string]string{
		"wireguard_dir":   request.WireGuardDir,
		"bird_config_dir": request.BirdConfigDir,
	} {
		if path == "" || !strings.HasPrefix(path, "/") {
			return fmt.Errorf("%w: %s must be an absolute path", ErrInvalid, name)
		}
	}
	if strings.ContainsAny(request.EndpointHost, " \t\r\n\"/") {
		return fmt.Errorf("%w: endpoint_host contains unsupported characters", ErrInvalid)
	}
	for _, prefix := range append(append([]string{}, request.OwnPrefixes4...), request.OwnPrefixes6...) {
		if _, parseErr := netip.ParsePrefix(prefix); parseErr != nil {
			return fmt.Errorf("%w: invalid prefix %q", ErrInvalid, prefix)
		}
	}
	return nil
}
