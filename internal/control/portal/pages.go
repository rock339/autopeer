package portal

import (
	"html/template"
	"net/http"

	"dn42-autopeer/internal/control/store"
)

// pageData is the shared view model for the user-facing pages.
type pageData struct {
	Title           string
	ASN             uint32
	LoggedIn        bool
	Error           string
	Notice          string
	Demo            bool
	LoginConfigured bool
	KioubitLoginURL string
	State           string
	Nodes           []store.Node
	Peers           []peerRow
	Requests        []store.NodeRequest
	Preview         *Preview
	Form            formValues
}

type peerRow struct {
	Peer     store.Peer
	NodeName string
}

type formValues struct {
	NodeID          string
	PublicKey       string
	Endpoint        string
	PeerAddress     string
	ASSet           string
	Description     string
	MTU             string
	EnableIPv4      bool
	EnableIPv6      bool
	ExtendedNextHop bool
}

const layoutHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · dn42 Autopeer</title>
<style>
:root {
  --ds-color-bg-base: #f6f7f9;
  --ds-color-surface: #ffffff;
  --ds-color-surface-subtle: #f9fafb;
  --ds-color-surface-hover: #f2f4f7;
  --ds-color-text-primary: #171a1f;
  --ds-color-text-secondary: #5f6672;
  --ds-color-text-muted: #8a919d;
  --ds-color-border: #e3e6ea;
  --ds-color-border-strong: #d4d8de;
  --ds-color-accent: #1688f8;
  --ds-color-accent-hover: #0877e6;
  --ds-color-accent-soft: #eaf4ff;
  --ds-color-on-dark: #ffffff;
  --ds-shadow-card: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.06);
  --ds-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", ui-sans-serif, system-ui, sans-serif;
  --ds-font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  --ds-font-size-caption: 12px;
  --ds-font-size-body: 14px;
  --ds-font-size-subtitle: 16px;
  --ds-font-size-title: 20px;
  --ds-line-height-caption: 16px;
  --ds-line-height-body: 20px;
  --ds-line-height-subtitle: 24px;
  --ds-line-height-title: 28px;
  --ds-space-1: 4px;
  --ds-space-2: 8px;
  --ds-space-3: 12px;
  --ds-space-4: 16px;
  --ds-space-6: 24px;
  --ds-space-8: 32px;
  --ds-space-10: 40px;
  --ds-space-12: 48px;
  --ds-radius-1: 4px;
  --ds-radius-2: 8px;
  --ds-radius-3: 12px;
  --ds-radius-4: 16px;
  --ds-size-16: 16px;
  --ds-size-24: 24px;
  --ds-size-32: 32px;
  --ds-hit-area-min: 44px;
  --ds-topbar-control-height: 40px;
  --ds-z-sticky: 50;
}
[data-theme="dark"] {
  --ds-color-bg-base: #121418;
  --ds-color-surface: #1b1e24;
  --ds-color-surface-subtle: #252931;
  --ds-color-surface-hover: #2b3038;
  --ds-color-text-primary: #e6e8ec;
  --ds-color-text-secondary: #aeb4be;
  --ds-color-text-muted: #8a919d;
  --ds-color-border: #2b3038;
  --ds-color-border-strong: #363c46;
  --ds-color-accent: #3a9aff;
  --ds-color-accent-hover: #5babff;
  --ds-color-accent-soft: #142a41;
  --ds-shadow-card: none;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--ds-color-bg-base);
  color: var(--ds-color-text-primary);
  font-family: var(--ds-font-sans);
  font-size: var(--ds-font-size-body);
  line-height: var(--ds-line-height-body);
}
.topbar {
  position: sticky;
  top: 0;
  z-index: var(--ds-z-sticky);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--ds-space-4);
  padding: var(--ds-space-3) var(--ds-space-6);
  background: var(--ds-color-surface);
  border-bottom: 1px solid var(--ds-color-border);
}
.topbar .brand { font-size: var(--ds-font-size-subtitle); line-height: var(--ds-line-height-subtitle); }
.page { max-width: 960px; margin: 0 auto; padding: var(--ds-space-6); }
.card {
  background: var(--ds-color-surface);
  border-radius: var(--ds-radius-4);
  box-shadow: var(--ds-shadow-card);
  padding: var(--ds-space-6);
  margin-bottom: var(--ds-space-6);
}
[data-theme="dark"] .card { box-shadow: none; border: 1px solid var(--ds-color-border); }
h1 { font-size: var(--ds-font-size-title); line-height: var(--ds-line-height-title); margin: 0 0 var(--ds-space-4); }
h2 { font-size: var(--ds-font-size-subtitle); line-height: var(--ds-line-height-subtitle); margin: 0 0 var(--ds-space-3); }
p { margin: 0 0 var(--ds-space-3); }
.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--ds-space-4); }
@media (max-width: 720px) { .grid { grid-template-columns: 1fr; } }
.field { display: flex; flex-direction: column; gap: var(--ds-space-1); margin-bottom: var(--ds-space-3); }
label { font-size: var(--ds-font-size-caption); line-height: var(--ds-line-height-caption); color: var(--ds-color-text-secondary); }
input, select, textarea {
  min-height: var(--ds-topbar-control-height);
  padding: 0 var(--ds-space-3);
  border: 1px solid var(--ds-color-border-strong);
  border-radius: var(--ds-radius-2);
  background: var(--ds-color-surface);
  color: var(--ds-color-text-primary);
  font-family: var(--ds-font-sans);
  font-size: var(--ds-font-size-body);
}
textarea { min-height: var(--ds-space-12); padding: var(--ds-space-2) var(--ds-space-3); }
.check { display: flex; align-items: center; gap: var(--ds-space-2); margin-bottom: var(--ds-space-2); }
.check input { min-height: var(--ds-size-24); }
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: var(--ds-hit-area-min);
  padding: 0 var(--ds-space-4);
  border: 1px solid var(--ds-color-border-strong);
  border-radius: var(--ds-radius-2);
  background: var(--ds-color-surface);
  color: var(--ds-color-text-primary);
  font: inherit;
  text-decoration: none;
  cursor: pointer;
}
.btn:hover { background: var(--ds-color-surface-hover); }
.btn-primary {
  background: var(--ds-color-accent);
  border-color: var(--ds-color-accent);
  color: var(--ds-color-on-dark);
}
.btn-primary:hover { background: var(--ds-color-accent-hover); }
.btn-inline { min-height: var(--ds-size-32); padding: 0 var(--ds-space-3); }
.row { display: flex; align-items: center; justify-content: space-between; gap: var(--ds-space-4); flex-wrap: wrap; }
.table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: var(--ds-space-2); border-bottom: 1px solid var(--ds-color-border); vertical-align: top; }
th { font-size: var(--ds-font-size-caption); line-height: var(--ds-line-height-caption); color: var(--ds-color-text-secondary); font-weight: 500; }
.num, code { font-family: var(--ds-font-mono); font-variant-numeric: tabular-nums; font-feature-settings: "tnum" 1; }
code { background: var(--ds-color-surface-subtle); border-radius: var(--ds-radius-1); padding: 0 var(--ds-space-1); }
.muted { color: var(--ds-color-text-secondary); }
.notice { border: 1px solid var(--ds-color-border-strong); border-radius: var(--ds-radius-2); padding: var(--ds-space-3); margin-bottom: var(--ds-space-4); }
.error { border-left: var(--ds-space-1) solid var(--ds-color-border-strong); }
.actions { display: flex; gap: var(--ds-space-2); flex-wrap: wrap; margin-top: var(--ds-space-4); }
</style>
</head>
<body>
<header class="topbar">
  <span class="brand">dn42 Autopeer</span>
  {{if .LoggedIn}}
  <span class="row">
    <span class="num">AS{{.ASN}}</span>
    <form method="post" action="/auth/logout"><button class="btn btn-inline" type="submit">退出</button></form>
  </span>
  {{end}}
</header>
<main class="page">
{{template "body" .}}
</main>
</body>
</html>`

const loginBody = `
<div class="card">
  <h1>登录 dn42 Autopeer</h1>
  {{if .Error}}<p class="notice error">{{.Error}}</p>{{end}}
  {{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
  {{if .LoginConfigured}}
  <p class="muted">使用 Kioubit 证明 ASN 所有权。完成 Kioubit 登录后，把 params 与 signature 粘贴到下面。</p>
  {{if .KioubitLoginURL}}<p><a class="btn" href="{{.KioubitLoginURL}}">打开 Kioubit 登录</a></p>{{end}}
  <form method="post" action="/auth/kioubit/callback">
    <input type="hidden" name="state" value="{{.State}}">
    <div class="field"><label for="params">params</label><textarea id="params" name="params" required></textarea></div>
    <div class="field"><label for="signature">signature</label><textarea id="signature" name="signature" required></textarea></div>
    <button class="btn btn-primary" type="submit">验证并登录</button>
  </form>
  {{else}}
  <p class="notice error">本部署未配置 Kioubit 公钥，无法登录。</p>
  {{end}}
  {{if .Demo}}
  <h2>本地演示</h2>
  <form method="post" action="/demo/login"><button class="btn" type="submit">以 AS{{.ASN}} 演示登录</button></form>
  {{end}}
</div>`

const portalBody = `
{{if .Error}}<p class="notice error">{{.Error}}</p>{{end}}
{{if .Notice}}<p class="notice">{{.Notice}}</p>{{end}}
<div class="card">
  <h1>我的对端</h1>
  {{if .Peers}}
  <table class="table">
    <thead><tr><th>ASN</th><th>节点</th><th>隧道地址</th><th>状态</th><th></th></tr></thead>
    <tbody>
    {{range .Peers}}
      <tr>
        <td class="num">AS{{.Peer.ASN}}</td>
        <td>{{.NodeName}}</td>
        <td class="num">{{.Peer.PeerAddress}}</td>
        <td>{{.Peer.Status}}</td>
        <td>
          <form method="post" action="/portal/peers/{{.Peer.ID}}/delete">
            <button class="btn btn-inline" type="submit">删除</button>
          </form>
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">还没有对端。填写下面的申请表单即可创建。</p>
  {{end}}
</div>

<div class="card">
  <h2>申请对端</h2>
  <form method="post" action="/portal/preview">
    <div class="field">
      <label for="node_id">节点</label>
      <select id="node_id" name="node_id" required>
        {{range .Nodes}}{{if .Enabled}}<option value="{{.ID}}">{{.Name}} · AS{{.ASN}}</option>{{end}}{{end}}
      </select>
    </div>
    <div class="grid">
      <div class="field">
        <label for="public_key">WireGuard 公钥</label>
        <input id="public_key" name="public_key" value="{{.Form.PublicKey}}" required>
      </div>
      <div class="field">
        <label for="peer_address">隧道内 BGP 地址</label>
        <input id="peer_address" name="peer_address" value="{{.Form.PeerAddress}}" placeholder="fe80::90" required>
      </div>
      <div class="field">
        <label for="endpoint">你的 WireGuard 地址（可空）</label>
        <input id="endpoint" name="endpoint" value="{{.Form.Endpoint}}" placeholder="198.51.100.10:51820">
      </div>
      <div class="field">
        <label for="mtu">MTU</label>
        <input id="mtu" name="mtu" value="{{if .Form.MTU}}{{.Form.MTU}}{{else}}1420{{end}}" inputmode="numeric">
      </div>
      <div class="field">
        <label for="as_set">as-set（可空）</label>
        <input id="as_set" name="as_set" value="{{.Form.ASSet}}" placeholder="AS-EXAMPLE">
      </div>
      <div class="field">
        <label for="description">备注（可空）</label>
        <input id="description" name="description" value="{{.Form.Description}}">
      </div>
    </div>
    <div class="check"><input id="enable_ipv4" type="checkbox" name="enable_ipv4" value="1" {{if .Form.EnableIPv4}}checked{{end}}><label for="enable_ipv4">启用 IPv4（需要 extended next hop）</label></div>
    <div class="check"><input id="enable_ipv6" type="checkbox" name="enable_ipv6" value="1" {{if .Form.EnableIPv6}}checked{{end}}><label for="enable_ipv6">启用 IPv6</label></div>
    <div class="check"><input id="extended_next_hop" type="checkbox" name="extended_next_hop" value="1" {{if .Form.ExtendedNextHop}}checked{{end}}><label for="extended_next_hop">IPv4 extended next hop</label></div>
    <button class="btn btn-primary" type="submit">预览并确认</button>
  </form>
</div>

<div class="card">
  <h2>节点申请</h2>
  {{if .Requests}}
  <table class="table">
    <thead><tr><th>名称</th><th>ASN</th><th>状态</th></tr></thead>
    <tbody>
    {{range .Requests}}<tr><td>{{.Name}}</td><td class="num">AS{{.ASN}}</td><td>{{.Status}}</td></tr>{{end}}
    </tbody>
  </table>
  {{else}}<p class="muted">没有节点申请记录。</p>{{end}}
  <form method="post" action="/portal/nodes/request">
    <div class="grid">
      <div class="field"><label for="node_name">节点名称</label><input id="node_name" name="name" required></div>
      <div class="field"><label for="router_id">Router ID</label><input id="router_id" name="router_id" placeholder="172.20.0.1" required></div>
      <div class="field"><label for="local_address">隧道本地地址</label><input id="local_address" name="local_address" placeholder="fe80::1" required></div>
      <div class="field"><label for="endpoint_host">公网地址</label><input id="endpoint_host" name="endpoint_host" placeholder="router.example.net"></div>
      <div class="field"><label for="wireguard_dir">WireGuard 目录</label><input id="wireguard_dir" name="wireguard_dir" value="/etc/wireguard" required></div>
      <div class="field"><label for="bird_config_dir">BIRD 目录</label><input id="bird_config_dir" name="bird_config_dir" value="/etc/bird/dn42" required></div>
      <div class="field"><label for="own_prefixes4">自有 IPv4 前缀</label><input id="own_prefixes4" name="own_prefixes4" placeholder="172.20.90.0/24"></div>
      <div class="field"><label for="own_prefixes6">自有 IPv6 前缀</label><input id="own_prefixes6" name="own_prefixes6" placeholder="fd42:90::/48"></div>
    </div>
    <button class="btn" type="submit">提交节点申请</button>
  </form>
</div>`

const previewBody = `
<div class="card">
  <h1>确认对端</h1>
  <p class="muted">确认后会立即生成配置并下发到节点。</p>
  <table class="table">
    <tbody>
      <tr><th>对端 ASN</th><td class="num">AS{{.Preview.Peer.ASN}}</td></tr>
      <tr><th>节点</th><td>{{.Preview.Node.Name}}</td></tr>
      <tr><th>我方 ASN</th><td class="num">AS{{.Preview.OurASN}}</td></tr>
      <tr><th>我方 BGP 邻居</th><td class="num">{{.Preview.OurLinkLocal}}</td></tr>
      <tr><th>我方 WireGuard 端点</th><td class="num">{{if .Preview.OurEndpointHost}}{{.Preview.OurEndpointHost}}{{else}}未配置{{end}}</td></tr>
      <tr><th>我方公钥</th><td><code>{{if .Preview.OurPublicKey}}{{.Preview.OurPublicKey}}{{else}}（尚未上报）{{end}}</code></td></tr>
      <tr><th>你的隧道地址</th><td class="num">{{.Preview.Peer.PeerAddress}}</td></tr>
      <tr><th>MTU</th><td class="num">{{.Preview.MTU}}</td></tr>
      <tr><th>允许的 origin ASN</th><td class="num">{{range $index, $asn := .Preview.Origins}}{{if $index}}, {{end}}{{$asn}}{{end}}</td></tr>
    </tbody>
  </table>
  <form method="post" action="/portal/peers">
    <input type="hidden" name="node_id" value="{{.Preview.Node.ID}}">
    <input type="hidden" name="public_key" value="{{.Preview.Peer.PublicKey}}">
    <input type="hidden" name="endpoint" value="{{.Preview.Peer.Endpoint}}">
    <input type="hidden" name="peer_address" value="{{.Preview.Peer.PeerAddress}}">
    <input type="hidden" name="as_set" value="{{.Preview.Peer.ASSet}}">
    <input type="hidden" name="description" value="{{.Preview.Peer.Description}}">
    <input type="hidden" name="mtu" value="{{.Preview.MTU}}">
    <input type="hidden" name="enable_ipv4" value="{{if .Preview.Peer.EnableIPv4}}1{{else}}0{{end}}">
    <input type="hidden" name="enable_ipv6" value="{{if .Preview.Peer.EnableIPv6}}1{{else}}0{{end}}">
    <input type="hidden" name="extended_next_hop" value="{{if .Preview.Peer.ExtendedNextHop}}1{{else}}0{{end}}">
    <div class="actions">
      <button class="btn btn-primary" type="submit">确认创建</button>
      <a class="btn" href="/portal">返回</a>
    </div>
  </form>
</div>`

var pageBodies = map[string]string{
	"login":   loginBody,
	"portal":  portalBody,
	"preview": previewBody,
}

// compilePages parses the shared layout together with each page body.
func compilePages() (map[string]*template.Template, error) {
	pages := make(map[string]*template.Template, len(pageBodies))
	for name, body := range pageBodies {
		parsed, err := template.New(name).Parse(layoutHTML)
		if err != nil {
			return nil, err
		}
		if _, err := parsed.Parse(`{{define "body"}}` + body + `{{end}}`); err != nil {
			return nil, err
		}
		pages[name] = parsed
	}
	return pages, nil
}

func (u *UserPortal) render(w http.ResponseWriter, status int, name string, data pageData) {
	page, ok := u.pages[name]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.Execute(w, data); err != nil {
		// Headers are already written; nothing useful left to do.
		return
	}
}
