package portal

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"dn42-autopeer/internal/control/store"
)

// AdminPortal is the operator console: users, node approvals, settings and
// the audit trail. Administrators sign in with a portal account; the legacy
// static token still works for scripted deployments.
type AdminPortal struct {
	service *Service
	token   string
	pages   map[string]*template.Template
}

// NewAdmin builds the console. An empty token disables basic-auth access.
func NewAdmin(service *Service, token string) (*AdminPortal, error) {
	if service == nil {
		return nil, errors.New("portal: admin page requires a service")
	}
	pages, err := compilePages()
	if err != nil {
		return nil, fmt.Errorf("portal: compile admin pages: %w", err)
	}
	return &AdminPortal{service: service, token: strings.TrimSpace(token), pages: pages}, nil
}

// Handler returns the admin routes.
func (a *AdminPortal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin", a.dashboard)
	mux.HandleFunc("GET /admin/users", a.users)
	mux.HandleFunc("POST /admin/users", a.createUser)
	mux.HandleFunc("POST /admin/users/{userID}", a.userAction)
	mux.HandleFunc("GET /admin/node-requests", a.requests)
	mux.HandleFunc("POST /admin/node-requests/{requestID}/approve", a.approve)
	mux.HandleFunc("POST /admin/node-requests/{requestID}/reject", a.reject)
	mux.HandleFunc("GET /admin/nodes", a.nodes)
	mux.HandleFunc("POST /admin/nodes/{nodeID}/rotate-token", a.rotateToken)
	mux.HandleFunc("GET /admin/settings", a.settingsPage)
	mux.HandleFunc("POST /admin/settings", a.saveSettings)
	mux.HandleFunc("GET /admin/audit", a.auditPage)
	return withSameOrigin(mux)
}

type adminData struct {
	pageData
	Tab          string
	Stats        store.Stats
	Users        []store.User
	Total        int
	Limit        int
	Offset       int
	PrevOffset   int
	NextOffset   int
	HasMore      bool
	Query        string
	RoleFilter   string
	StatusFilter string
	Audit        []store.AuditEntry
	ActionFilter string
	ActorFilter  string
	Settings     store.Settings
	Token        string
	TokenNode    string
}

func (a *AdminPortal) authorize(w http.ResponseWriter, r *http.Request) (principal, bool) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		session, user, ok, authErr := a.service.opts.Store.AuthenticateSession(r.Context(), cookie.Value)
		if authErr == nil && ok {
			if user.Role != store.RoleAdmin {
				writeStatusPage(w, http.StatusForbidden, "需要管理员权限",
					"当前账户不是管理员，请使用管理员账户登录。")
				return principal{}, false
			}
			return principal{User: user, Session: session}, true
		}
	}
	if a.token != "" {
		if _, password, ok := r.BasicAuth(); ok {
			if subtle.ConstantTimeCompare([]byte(password), []byte(a.token)) == 1 {
				return principal{
					Legacy: true,
					User: store.User{
						Username: "operator",
						Role:     store.RoleAdmin,
						Status:   store.StatusActive,
					},
				}, true
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="dn42-admin"`)
			writeStatusPage(w, http.StatusUnauthorized, "认证失败", "Basic auth 凭据不正确。")
			return principal{}, false
		}
	}
	writeStatusPage(w, http.StatusUnauthorized, "需要登录", "请先登录管理员账户。")
	return principal{}, false
}

func writeStatusPage(w http.ResponseWriter, status int, title, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>%s</title></head>
<body><main><h1>%s</h1><p>%s</p><p><a href="/login">前往登录</a></p></main></body></html>`,
		template.HTMLEscapeString(title), template.HTMLEscapeString(title), template.HTMLEscapeString(message))
}

func (a *AdminPortal) baseData(r *http.Request, p principal, tab, title string) adminData {
	settings, err := a.service.opts.Store.Settings(r.Context())
	if err != nil {
		settings = store.DefaultSettings()
	}
	data := adminData{
		pageData: pageData{
			Title:        title,
			SiteName:     settings.SiteName,
			Announcement: settings.Announcement,
			Nav:          "admin",
			LoggedIn:     true,
			IsAdmin:      p.IsAdmin(),
			ASN:          p.User.ASN,
			User: &viewUser{
				Username: p.User.Username,
				Email:    p.User.Email,
				Role:     p.User.Role,
				ASN:      p.User.ASN,
			},
		},
		Tab:      tab,
		Settings: settings,
	}
	if !p.Legacy {
		data.User.CreatedAt = p.User.CreatedAt
	}
	return data
}

func (a *AdminPortal) render(w http.ResponseWriter, status int, page string, data adminData) {
	renderPage(w, a.pages, status, page, data)
}

func (a *AdminPortal) dashboard(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "dashboard", "管理概览")
	stats, err := a.service.opts.Store.Stats(r.Context())
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Stats = stats
	requests, err := a.service.NodeRequests(r.Context(), "pending")
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Requests = requests
	entries, _, err := a.service.opts.Store.AuditLog(r.Context(), store.AuditFilter{Limit: 8})
	if err == nil {
		data.Audit = entries
	}
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	a.render(w, http.StatusOK, "admin_dashboard", data)
}

func (a *AdminPortal) users(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "users", "用户管理")
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	data.Query = r.URL.Query().Get("q")
	data.RoleFilter = r.URL.Query().Get("role")
	data.StatusFilter = r.URL.Query().Get("status")
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))

	limit := 25
	users, total, err := a.service.opts.Store.ListUsers(r.Context(), store.UserFilter{
		Query:  data.Query,
		Role:   data.RoleFilter,
		Status: data.StatusFilter,
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Users = users
	data.Total = total
	data.Limit = limit
	data.Offset = offset
	data.HasMore = offset+len(users) < total
	if offset > 0 {
		data.PrevOffset = offset - limit
		if data.PrevOffset < 0 {
			data.PrevOffset = 0
		}
	}
	data.NextOffset = offset + limit
	a.render(w, http.StatusOK, "admin_users", data)
}

func (a *AdminPortal) createUser(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectAdmin(w, r, "/admin/users", "", "表单无法解析")
		return
	}

	var asn uint32
	if raw := strings.TrimSpace(r.PostFormValue("asn")); raw != "" {
		parsed, err := parseASNInput(raw)
		if err != nil {
			redirectAdmin(w, r, "/admin/users", "", "ASN 必须是 4242420000 – 4242429999 之间的整数")
			return
		}
		asn = parsed
	}
	role := store.RoleUser
	if r.PostFormValue("role") == store.RoleAdmin {
		role = store.RoleAdmin
	}
	user, err := a.service.opts.Store.CreateUser(r.Context(), store.NewUser{
		Username: r.PostFormValue("username"),
		Email:    r.PostFormValue("email"),
		Password: r.PostFormValue("password"),
		Role:     role,
		ASN:      asn,
	})
	if err != nil {
		redirectAdmin(w, r, "/admin/users", "", humanUserError(err))
		return
	}
	a.audit(r, p, store.AuditUserCreated, "user", user.ID, "role="+user.Role)
	redirectAdmin(w, r, "/admin/users", "用户 "+user.Username+" 已创建。", "")
}

func (a *AdminPortal) userAction(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectAdmin(w, r, "/admin/users", "", "表单无法解析")
		return
	}
	userID := r.PathValue("userID")
	op := r.PostFormValue("op")

	if userID == p.User.ID && (op == "delete" || op == "disable" || op == "demote") {
		redirectAdmin(w, r, "/admin/users", "", "不能对当前登录账户执行该操作")
		return
	}

	var err error
	switch op {
	case "disable":
		_, err = a.service.opts.Store.UpdateUser(r.Context(), userID, store.UserPatch{Status: ptr(store.StatusDisabled)})
	case "enable":
		_, err = a.service.opts.Store.UpdateUser(r.Context(), userID, store.UserPatch{Status: ptr(store.StatusActive)})
	case "promote":
		_, err = a.service.opts.Store.UpdateUser(r.Context(), userID, store.UserPatch{Role: ptr(store.RoleAdmin)})
	case "demote":
		_, err = a.service.opts.Store.UpdateUser(r.Context(), userID, store.UserPatch{Role: ptr(store.RoleUser)})
	case "profile":
		patch := store.UserPatch{Email: ptr(r.PostFormValue("email"))}
		if raw := strings.TrimSpace(r.PostFormValue("asn")); raw != "" {
			parsed, parseErr := parseASNInput(raw)
			if parseErr != nil {
				redirectAdmin(w, r, "/admin/users", "", "ASN 必须是 4242420000 – 4242429999 之间的整数")
				return
			}
			patch.ASN = &parsed
		} else {
			empty := uint32(0)
			patch.ASN = &empty
		}
		_, err = a.service.opts.Store.UpdateUser(r.Context(), userID, patch)
	case "password":
		err = a.service.opts.Store.SetPassword(r.Context(), userID, r.PostFormValue("password"))
	case "reset2fa":
		err = a.service.opts.Store.DisableTOTP(r.Context(), userID)
	case "verify-email":
		var user store.User
		var found bool
		user, found, err = a.service.opts.Store.User(r.Context(), userID)
		if err == nil && !found {
			err = fmt.Errorf("%w: user %s", store.ErrNotFound, userID)
		}
		if err == nil {
			if user.Email == "" {
				err = fmt.Errorf("%w: 该账户没有邮箱", store.ErrInvalidUserInput)
			} else {
				_, err = a.service.opts.Store.MarkEmailVerified(r.Context(), userID, user.Email)
			}
		}
	case "delete":
		err = a.service.opts.Store.DeleteUser(r.Context(), userID)
	default:
		redirectAdmin(w, r, "/admin/users", "", "未知操作")
		return
	}
	if err != nil {
		redirectAdmin(w, r, "/admin/users", "", humanUserError(err))
		return
	}

	switch op {
	case "password":
		a.audit(r, p, store.AuditPasswordReset, "user", userID, "")
	case "reset2fa":
		a.audit(r, p, store.AuditTOTPReset, "user", userID, "")
	case "verify-email":
		a.audit(r, p, store.AuditEmailVerified, "user", userID, "marked by administrator")
	case "delete":
		a.audit(r, p, store.AuditUserDeleted, "user", userID, "")
	default:
		a.audit(r, p, store.AuditUserUpdated, "user", userID, "op="+op)
	}
	redirectAdmin(w, r, "/admin/users", "操作已完成："+op, "")
}

func (a *AdminPortal) requests(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "requests", "节点审批")
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	requests, err := a.service.NodeRequests(r.Context(), r.URL.Query().Get("status"))
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Requests = requests
	a.render(w, http.StatusOK, "admin_requests", data)
}

func (a *AdminPortal) approve(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	node, token, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), true)
	if err != nil {
		a.renderActionError(w, r, p, err)
		return
	}
	a.audit(r, p, store.AuditNodeApproved, "node", node.ID, node.Name)
	data := a.baseData(r, p, "dashboard", "管理概览")
	a.fillDashboard(r, &data)
	data.Notice = fmt.Sprintf("节点 %s 已批准，请立即保存 token。", node.Name)
	data.Token = token
	data.TokenNode = node.Name
	a.render(w, http.StatusOK, "admin_dashboard", data)
}

func (a *AdminPortal) reject(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	requestID := r.PathValue("requestID")
	if _, _, err := a.service.DecideNodeRequest(r.Context(), requestID, false); err != nil {
		a.renderActionError(w, r, p, err)
		return
	}
	a.audit(r, p, store.AuditNodeRejected, "node_request", requestID, "")
	data := a.baseData(r, p, "dashboard", "管理概览")
	a.fillDashboard(r, &data)
	data.Notice = "节点申请已拒绝。"
	a.render(w, http.StatusOK, "admin_dashboard", data)
}

func (a *AdminPortal) nodes(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "nodes", "节点")
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	nodes, err := a.service.Nodes(r.Context())
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Nodes = nodes
	a.render(w, http.StatusOK, "admin_nodes", data)
}

func (a *AdminPortal) rotateToken(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	nodeID := r.PathValue("nodeID")
	node, found, err := a.service.opts.Store.Node(r.Context(), nodeID)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	if !found {
		writeStatusPage(w, http.StatusNotFound, "节点不存在", "该节点已不存在。")
		return
	}
	token, err := a.service.RotateNodeToken(r.Context(), nodeID)
	if err != nil {
		a.renderActionError(w, r, p, err)
		return
	}
	a.audit(r, p, store.AuditNodeTokenRotated, "node", nodeID, node.Name)
	data := a.baseData(r, p, "nodes", "节点")
	data.Nodes = nil
	if nodes, listErr := a.service.Nodes(r.Context()); listErr == nil {
		data.Nodes = nodes
	}
	data.Notice = fmt.Sprintf("节点 %s 的 token 已轮换，旧 token 立即失效。", node.Name)
	data.Token = token
	data.TokenNode = node.Name
	a.render(w, http.StatusOK, "admin_nodes", data)
}

func (a *AdminPortal) settingsPage(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "settings", "系统设置")
	data.Notice = r.URL.Query().Get("notice")
	data.Error = r.URL.Query().Get("error")
	a.render(w, http.StatusOK, "admin_settings", data)
}

func (a *AdminPortal) saveSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectAdmin(w, r, "/admin/settings", "", "表单无法解析")
		return
	}
	hours, err := strconv.Atoi(r.PostFormValue("session_ttl_hours"))
	if err != nil {
		redirectAdmin(w, r, "/admin/settings", "", "会话时长必须是整数小时")
		return
	}
	settings := store.Settings{
		SiteName:             strings.TrimSpace(r.PostFormValue("site_name")),
		PublicDomain:         strings.TrimSpace(r.PostFormValue("public_domain")),
		RegistrationOpen:     r.PostFormValue("registration_open") == "1",
		RequireVerifiedEmail: r.PostFormValue("require_verified_email") == "1",
		SessionTTLHours:      hours,
		Announcement:         strings.TrimSpace(r.PostFormValue("announcement")),
	}
	if err := a.service.opts.Store.SaveSettings(r.Context(), settings); err != nil {
		redirectAdmin(w, r, "/admin/settings", "", humanUserError(err))
		return
	}
	a.audit(r, p, store.AuditSettingsUpdated, "settings", "", "registration_open="+strconv.FormatBool(settings.RegistrationOpen)+
		" require_verified_email="+strconv.FormatBool(settings.RequireVerifiedEmail))
	redirectAdmin(w, r, "/admin/settings", "设置已保存。", "")
}

func (a *AdminPortal) auditPage(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authorize(w, r)
	if !ok {
		return
	}
	data := a.baseData(r, p, "audit", "审计日志")
	data.ActionFilter = r.URL.Query().Get("action")
	data.ActorFilter = r.URL.Query().Get("actor")
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit := 25

	entries, total, err := a.service.opts.Store.AuditLog(r.Context(), store.AuditFilter{
		Action: data.ActionFilter,
		Actor:  data.ActorFilter,
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Audit = entries
	data.Total = total
	data.Limit = limit
	data.Offset = offset
	data.HasMore = offset+len(entries) < total
	if offset > 0 {
		data.PrevOffset = offset - limit
		if data.PrevOffset < 0 {
			data.PrevOffset = 0
		}
	}
	data.NextOffset = offset + limit
	a.render(w, http.StatusOK, "admin_audit", data)
}

func (a *AdminPortal) fillDashboard(r *http.Request, data *adminData) {
	stats, err := a.service.opts.Store.Stats(r.Context())
	if err == nil {
		data.Stats = stats
	}
	requests, err := a.service.NodeRequests(r.Context(), "pending")
	if err == nil {
		data.Requests = requests
	}
	entries, _, err := a.service.opts.Store.AuditLog(r.Context(), store.AuditFilter{Limit: 8})
	if err == nil {
		data.Audit = entries
	}
}

func (a *AdminPortal) renderActionError(w http.ResponseWriter, r *http.Request, p principal, cause error) {
	data := a.baseData(r, p, "dashboard", "管理概览")
	a.fillDashboard(r, &data)
	data.Error = cause.Error()
	status := http.StatusBadRequest
	switch {
	case errors.Is(cause, ErrNotFound), errors.Is(cause, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(cause, store.ErrConflict), errors.Is(cause, ErrNodeDisabled):
		status = http.StatusConflict
	}
	a.render(w, status, "admin_dashboard", data)
}

func (a *AdminPortal) audit(r *http.Request, p principal, action, targetType, targetID, detail string) {
	label := p.User.Username
	if label == "" {
		label = "operator"
	}
	_ = a.service.opts.Store.AppendAudit(r.Context(), store.AuditEntry{
		ActorID:    p.User.ID,
		ActorLabel: label,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
		IP:         clientIP(r),
	})
}

func redirectAdmin(w http.ResponseWriter, r *http.Request, path, notice, errMsg string) {
	query := url.Values{}
	if notice != "" {
		query.Set("notice", notice)
	}
	if errMsg != "" {
		query.Set("error", errMsg)
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func ptr[T any](value T) *T { return &value }
