package portal

import (
	"embed"
	"html/template"
	"net/http"
	"strings"
	"time"

	"dn42-autopeer/internal/control/store"
)

// pageData is the shared view model for user-facing pages.
type pageData struct {
	Title            string
	SiteName         string
	Announcement     string
	Nav              string
	LoggedIn         bool
	IsAdmin          bool
	User             *viewUser
	ASN              uint32
	Error            string
	Notice           string
	Demo             bool
	DemoASN          uint32
	LoginConfigured  bool
	KioubitLoginURL  string
	RegistrationOpen bool
	State            string
	Next             string
	Nodes            []store.Node
	Peers            []peerRow
	Requests         []store.NodeRequest
	Preview          *Preview
	Form             formValues
	Sessions         []sessionRow
	Tokens           []store.APIToken
	NewToken         string
	HasPassword      bool
	EmailVerified    bool
	TOTPEnabled      bool
	TOTPPending      bool
	TOTPSetup        *totpSetupView
	RecoveryCodes    []string
	RecoveryRemain   int
	RecoveryTotal    int
	Challenge        string
}

// viewUser is the safe subset of an account exposed to templates.
type viewUser struct {
	Username  string
	Email     string
	Role      string
	ASN       uint32
	CreatedAt time.Time
}

type peerRow struct {
	Peer     store.Peer
	NodeName string
}

type sessionRow struct {
	Session store.Session
	Current bool
}

type formValues struct {
	Username        string
	Email           string
	ASN             string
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

//go:embed templates/*.html
var templateFS embed.FS

var pageNames = []string{
	"login", "login_totp", "setup", "register", "verify_email", "portal", "preview", "account",
	"admin_dashboard", "admin_users", "admin_requests", "admin_nodes",
	"admin_settings", "admin_audit",
}

var templateFuncs = template.FuncMap{
	"when": formatWhen,
}

func compilePages() (map[string]*template.Template, error) {
	pages := make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		parsed, err := template.New("layout").Funcs(templateFuncs).ParseFS(
			templateFS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = parsed
	}
	return pages, nil
}

func formatWhen(value any) string {
	var stamp time.Time
	switch typed := value.(type) {
	case time.Time:
		stamp = typed
	case *time.Time:
		if typed == nil {
			return "—"
		}
		stamp = *typed
	default:
		return "—"
	}
	if stamp.IsZero() {
		return "—"
	}
	return stamp.Local().Format("2006-01-02 15:04")
}

// renderPage writes one page from the compiled set.
func renderPage(w http.ResponseWriter, pages map[string]*template.Template, status int, name string, data any) {
	page, ok := pages[name]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = page.ExecuteTemplate(w, "layout", data)
}

// render writes one user-facing page.
func (u *UserPortal) render(w http.ResponseWriter, status int, name string, data pageData) {
	renderPage(w, u.pages, status, name, data)
}

// settings loads instance settings, falling back to defaults on error so a
// page never fails because of an unreadable settings row.
func (u *UserPortal) settings(r *http.Request) store.Settings {
	settings, err := u.opts.Store.Settings(r.Context())
	if err != nil {
		return store.DefaultSettings()
	}
	return settings
}

// baseData fills the chrome shared by every page.
func (u *UserPortal) baseData(r *http.Request, title string) pageData {
	settings := u.settings(r)
	data := pageData{
		Title:        title,
		SiteName:     settings.SiteName,
		Announcement: settings.Announcement,
		Demo:         u.opts.DemoASN != 0,
		DemoASN:      u.opts.DemoASN,
	}
	if p, ok := u.current(r); ok {
		data.LoggedIn = true
		data.IsAdmin = p.IsAdmin()
		data.User = &viewUser{
			Username:  p.User.Username,
			Email:     p.User.Email,
			Role:      p.User.Role,
			ASN:       p.User.ASN,
			CreatedAt: p.User.CreatedAt,
		}
		data.ASN = p.User.ASN
		data.HasPassword = p.User.HasPassword()
		data.EmailVerified = p.User.EmailVerified()
		data.TOTPEnabled = p.User.TOTPEnabled()
		data.TOTPPending = p.User.TOTPSecret != "" && !p.User.TOTPEnabled()
	}
	data.LoginConfigured = u.opts.Verifier != nil
	data.KioubitLoginURL = u.opts.KioubitLoginURL
	data.RegistrationOpen = settings.RegistrationOpen
	return data
}

// safeNext only allows local redirect targets.
func safeNext(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return "/portal"
	}
	return value
}
