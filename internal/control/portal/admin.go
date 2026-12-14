package portal

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"dn42-autopeer/internal/control/store"
)

// AdminPortal is the operator-facing HTML approval page. It reuses the same
// admin bearer token as /api/v1, supplied through HTTP Basic auth.
type AdminPortal struct {
	service  *Service
	password string
	page     *template.Template
}

// NewAdmin builds the approval page. An empty token disables it.
func NewAdmin(service *Service, token string) (*AdminPortal, error) {
	if service == nil {
		return nil, errors.New("portal: admin page requires a service")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("portal: admin page requires a token")
	}
	page, err := template.New("admin").Parse(layoutHTML)
	if err != nil {
		return nil, fmt.Errorf("portal: compile admin page: %w", err)
	}
	if _, err := page.Parse(`{{define "body"}}` + adminBody + `{{end}}`); err != nil {
		return nil, fmt.Errorf("portal: compile admin body: %w", err)
	}
	return &AdminPortal{service: service, password: token, page: page}, nil
}

// Handler returns the admin routes.
func (a *AdminPortal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin", a.handlePage)
	mux.HandleFunc("POST /admin/node-requests/{requestID}/approve", a.handleApprove)
	mux.HandleFunc("POST /admin/node-requests/{requestID}/reject", a.handleReject)
	mux.HandleFunc("POST /admin/nodes/{nodeID}/rotate-token", a.handleRotate)
	return mux
}

type adminPageData struct {
	Title        string
	LoggedIn     bool
	ASN          uint32
	Requests     []store.NodeRequest
	Nodes        []store.Node
	Notice       string
	Error        string
	Token        string
	TokenNode    string
	PendingCount int
}

func (a *AdminPortal) handlePage(w http.ResponseWriter, r *http.Request) {
	if !a.authorized(w, r) {
		return
	}
	data, err := a.load(r)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	a.render(w, http.StatusOK, data)
}

func (a *AdminPortal) handleApprove(w http.ResponseWriter, r *http.Request) {
	if !a.authorized(w, r) {
		return
	}
	node, token, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), true)
	if err != nil {
		a.renderError(w, r, err)
		return
	}
	data, err := a.load(r)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Notice = fmt.Sprintf("节点 %s 已批准，请立即保存 token。", node.Name)
	data.Token = token
	data.TokenNode = node.Name
	a.render(w, http.StatusOK, data)
}

func (a *AdminPortal) handleReject(w http.ResponseWriter, r *http.Request) {
	if !a.authorized(w, r) {
		return
	}
	if _, _, err := a.service.DecideNodeRequest(r.Context(), r.PathValue("requestID"), false); err != nil {
		a.renderError(w, r, err)
		return
	}
	data, err := a.load(r)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Notice = "节点申请已拒绝。"
	a.render(w, http.StatusOK, data)
}

func (a *AdminPortal) handleRotate(w http.ResponseWriter, r *http.Request) {
	if !a.authorized(w, r) {
		return
	}
	nodeID := r.PathValue("nodeID")
	node, ok, err := a.service.opts.Store.Node(r.Context(), nodeID)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	token, err := a.service.RotateNodeToken(r.Context(), nodeID)
	if err != nil {
		a.renderError(w, r, err)
		return
	}
	data, err := a.load(r)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Notice = fmt.Sprintf("节点 %s 的 token 已轮换，旧 token 立即失效。", node.Name)
	data.Token = token
	data.TokenNode = node.Name
	a.render(w, http.StatusOK, data)
}

func (a *AdminPortal) load(r *http.Request) (adminPageData, error) {
	requests, err := a.service.NodeRequests(r.Context(), "")
	if err != nil {
		return adminPageData{}, err
	}
	nodes, err := a.service.Nodes(r.Context())
	if err != nil {
		return adminPageData{}, err
	}
	pending := 0
	for _, request := range requests {
		if request.Status == "pending" {
			pending++
		}
	}
	return adminPageData{
		Title:        "管理员审批",
		Requests:     requests,
		Nodes:        nodes,
		PendingCount: pending,
	}, nil
}

func (a *AdminPortal) renderError(w http.ResponseWriter, r *http.Request, cause error) {
	data, err := a.load(r)
	if err != nil {
		http.Error(w, "admin unavailable", http.StatusInternalServerError)
		return
	}
	data.Error = cause.Error()
	status := http.StatusBadRequest
	switch {
	case errors.Is(cause, ErrNotFound), errors.Is(cause, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(cause, store.ErrConflict):
		status = http.StatusConflict
	}
	a.render(w, status, data)
}

func (a *AdminPortal) render(w http.ResponseWriter, status int, data adminPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = a.page.Execute(w, data)
}

func (a *AdminPortal) authorized(w http.ResponseWriter, r *http.Request) bool {
	_, password, ok := r.BasicAuth()
	if ok && subtle.ConstantTimeCompare([]byte(password), []byte(a.password)) == 1 {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="dn42-admin"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

const adminBody = `
{{if .Token}}
<div class="card">
  <h2>新 token（仅显示一次）</h2>
  <p class="muted">节点 {{.TokenNode}}：请立即写入该节点的 agent 配置。</p>
  <p><code class="num">{{.Token}}</code></p>
</div>
{{end}}
{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
{{if .Error}}<p class="notice error">{{.Error}}</p>{{end}}

<div class="card">
  <h1>管理员审批</h1>
  <p class="muted">待审批节点申请：<span class="num">{{.PendingCount}}</span></p>
  {{if .Requests}}
  <table class="table">
    <thead><tr><th>名称</th><th>ASN</th><th>申请者</th><th>Router ID</th><th>本地地址</th><th>状态</th><th></th></tr></thead>
    <tbody>
    {{range .Requests}}
      <tr>
        <td>{{.Name}}</td>
        <td class="num">AS{{.ASN}}</td>
        <td class="num">AS{{.OwnerASN}}</td>
        <td class="num">{{.RouterID}}</td>
        <td class="num">{{.LocalAddress}}</td>
        <td>{{.Status}}</td>
        <td>
          {{if eq .Status "pending"}}
          <div class="actions">
            <form method="post" action="/admin/node-requests/{{.ID}}/approve"><button class="btn btn-inline btn-primary" type="submit">批准</button></form>
            <form method="post" action="/admin/node-requests/{{.ID}}/reject"><button class="btn btn-inline" type="submit">拒绝</button></form>
          </div>
          {{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">没有节点申请。</p>{{end}}
</div>

<div class="card">
  <h2>节点与 token</h2>
  {{if .Nodes}}
  <table class="table">
    <thead><tr><th>名称</th><th>ASN</th><th>启用</th><th></th></tr></thead>
    <tbody>
    {{range .Nodes}}
      <tr>
        <td>{{.Name}}</td>
        <td class="num">AS{{.ASN}}</td>
        <td>{{if .Enabled}}是{{else}}否{{end}}</td>
        <td>
          <form method="post" action="/admin/nodes/{{.ID}}/rotate-token"><button class="btn btn-inline" type="submit">轮换 token</button></form>
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">还没有节点。</p>{{end}}
</div>`
