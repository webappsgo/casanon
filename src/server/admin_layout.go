package server

import (
	"bytes"
	"embed"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/webappsgo/casanon/src/common/i18n"
	sharedtheme "github.com/webappsgo/casanon/src/common/theme"
)

//go:embed static/css/admin.css
var adminCSS embed.FS

type AdminBreadcrumb struct {
	Label string
	Href  string
}

type AdminPageData struct {
	StatusCode           int
	Title                string
	ProjectName          string
	Username             string
	Setup                bool
	ActiveNav            string
	Version              string
	AssetStamp           string
	RuntimeAssetStamp    string
	ToastDuration        int
	ToastWarningDuration int
	ToastPosition        string
	AdminPath            string
	CSRFToken            string
	Status               string
	DatabaseFallback     bool
	OnlineAdmins         []string
	Theme                string
	FontSize             string
	ReduceMotion         bool
	Lang                 string
	Dir                  string
	Breadcrumbs          []AdminBreadcrumb
	ShowUsers            bool
	ShowCluster          bool
	MaintenanceShell     bool
	MetaRefreshAfter     int
	MetaRefreshURL       string

	// Content is trusted internal HTML. Callers must HTML-escape every user,
	// configuration, or other untrusted value before placing it in this field.
	Content      template.HTML
	BrandLogo    template.URL
	BrandFavicon template.URL
}

type adminNavItem struct {
	Label string
	Href  string
	Key   string
}

type adminNavGroup struct {
	Label string
	ID    string
	Icon  string
	Items []adminNavItem
}

type adminPageView struct {
	AdminPageData
	AdminBase         string
	UsernamePath      string
	ThemeClass        string
	DarkThemeColor    string
	LightThemeColor   string
	NavGroups         []adminNavGroup
	StatusClass       string
	FooterStatusClass string
	FooterStatusLabel string
	FooterStatusTitle string
}

var adminPageTemplate = template.Must(template.New("admin-page").Funcs(template.FuncMap{"lower": strings.ToLower, "asset": assetURL, "tr": translateTemplate, "trValue": translateTemplateValue, "trCount": translateTemplateCount}).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="{{.ThemeClass}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  {{if and (gt .MetaRefreshAfter 0) .MetaRefreshURL}}<meta http-equiv="refresh" content="{{.MetaRefreshAfter}}; url={{.MetaRefreshURL}}">{{end}}
  {{if eq .ThemeClass "theme-auto"}}<meta name="theme-color" content="{{.DarkThemeColor}}" media="(prefers-color-scheme: dark)">
  <meta name="theme-color" content="{{.LightThemeColor}}" media="(prefers-color-scheme: light)">{{else if eq .ThemeClass "theme-light"}}<meta name="theme-color" content="{{.LightThemeColor}}">{{else}}<meta name="theme-color" content="{{.DarkThemeColor}}">{{end}}
  <meta name="build-stamp" content="{{.AssetStamp}}">
  <link rel="manifest" href="/manifest.json">
  {{if .BrandFavicon}}<link rel="icon" href="{{.BrandFavicon}}">{{else}}<link rel="icon" type="image/png" sizes="32x32" href="{{asset .AssetStamp "/static/icons/favicon-32.png"}}">
  <link rel="icon" type="image/png" sizes="48x48" href="{{asset .AssetStamp "/static/icons/favicon-48.png"}}">
  <link rel="icon" type="image/png" sizes="16x16" href="{{asset .AssetStamp "/static/icons/favicon-16.png"}}">{{end}}
  <link rel="apple-touch-icon" href="{{asset .AssetStamp "/static/icons/icon-180.png"}}">
  <title>{{.Title}} · {{.ProjectName}} {{tr .Lang "admin.shell.title_suffix"}}</title>
  <link rel="stylesheet" href="{{asset .AssetStamp "/static/css/common.css"}}">
	<link rel="stylesheet" href="{{asset .RuntimeAssetStamp "/static/css/runtime.css"}}">
  <link rel="stylesheet" href="{{asset .AssetStamp "/static/css/components.css"}}">
  <link rel="stylesheet" href="{{asset .AssetStamp "/static/css/admin.css"}}">
</head>
<body class="admin-page admin-shell{{if .Setup}} admin-shell-setup{{end}}{{if .MaintenanceShell}} admin-shell-maintenance{{end}} font-{{.FontSize}}{{if .ReduceMotion}} reduce-motion{{end}}">
  <a class="skip-link" href="#main-content">{{tr .Lang "public.shell.skip_main"}}</a>
  {{if .MaintenanceShell}}{{else if .Setup}}<a class="skip-link" href="#admin-navigation">{{tr .Lang "public.shell.skip_navigation"}}</a>{{else}}
  <a class="skip-link admin-nav-skip-desktop" href="#admin-navigation">{{tr .Lang "public.shell.skip_navigation"}}</a>
  <a class="skip-link admin-nav-skip-mobile" href="#admin-navigation">{{tr .Lang "public.shell.skip_navigation"}}</a>
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{tr .Lang "admin.shell.navigation"}}">
  {{end}}
  <header class="admin-header">
    {{if .MaintenanceShell}}
    <a class="admin-brand" href="{{.AdminBase}}" aria-label="{{trValue .Lang "admin.shell.maintenance_dashboard" "project" .ProjectName}}">{{if .BrandLogo}}<img class="admin-brand-logo" src="{{.BrandLogo}}" alt="">{{else}}{{.ProjectName}}{{end}}</a>
    {{else}}<a class="admin-brand" href="{{.AdminBase}}" aria-label="{{trValue .Lang "admin.shell.admin_dashboard" "project" .ProjectName}}">{{if .BrandLogo}}<img class="admin-brand-logo" src="{{.BrandLogo}}" alt="">{{else}}{{.ProjectName}}{{end}} <span>{{tr .Lang "admin.shell.title_suffix"}}</span></a>
    {{if not .Setup}}<label for="nav-toggle" class="nav-toggle"><span aria-hidden="true">☰</span> {{tr .Lang "admin.shell.navigation"}}</label>{{end}}
    {{end}}
    <div class="admin-header-actions">
      {{if .MaintenanceShell}}<span class="admin-status {{.StatusClass}}"><span class="admin-status-mark" aria-hidden="true"></span>{{.Status}}</span>
      {{else if .Setup}}<span class="admin-status {{.StatusClass}}"><span class="admin-status-mark" aria-hidden="true"></span>{{tr .Lang "admin.shell.initial_setup"}}</span>{{else}}
      <span class="admin-status {{.StatusClass}}"><span class="admin-status-mark" aria-hidden="true"></span>{{.Status}}</span>
      <a class="admin-notifications" href="{{.AdminBase}}/{{.UsernamePath}}/notifications" aria-label="{{tr .Lang "admin.shell.notifications"}}">{{tr .Lang "admin.shell.notifications"}}</a>
      {{if .OnlineAdmins}}<details class="admin-online-menu">
        <summary>{{trCount .Lang "admin.shell.online_admins" (len .OnlineAdmins)}}</summary>
        <ul aria-label="{{tr .Lang "admin.shell.currently_signed_in"}}">{{range .OnlineAdmins}}<li>{{.}}</li>{{end}}</ul>
      </details>{{end}}
      <details class="admin-user-menu">
        <summary class="admin-identity">{{.Username}}</summary>
        <p>{{tr .Lang "admin.shell.signed_in_as"}} <strong>{{.Username}}</strong></p>
        <a href="{{.AdminBase}}/{{.UsernamePath}}/profile">{{tr .Lang "admin.shell.profile"}}</a>
        <a href="{{.AdminBase}}/{{.UsernamePath}}/preferences">{{tr .Lang "admin.shell.appearance_preferences"}}</a>
      </details>
      <form class="admin-logout" method="post" action="/server/auth/logout">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <button type="submit" class="btn btn-secondary" data-loading-text="{{tr .Lang "admin.shell.logging_out"}}">{{tr .Lang "admin.shell.log_out"}}</button>
      </form>
      {{end}}
    </div>
  </header>
  <main id="main-content" class="site-main admin-content-column{{if .MaintenanceShell}} admin-maintenance-content{{end}}" tabindex="-1">
    <div class="container container-md">
    {{if .DatabaseFallback}}<div class="database-fallback-banner" role="alert">{{tr .Lang "admin.database.fallback"}}</div>{{end}}
    {{if .Breadcrumbs}}<nav class="admin-breadcrumbs" aria-label="Breadcrumb">
        <ol>{{range .Breadcrumbs}}<li><a href="{{.Href}}">{{.Label}}</a></li>{{end}}<li aria-current="page">{{.Title}}</li></ol>
    </nav>{{end}}
    {{.Content}}
    </div>
  </main>
  <footer class="admin-footer">
    <div class="admin-footer-content">
      {{if .MaintenanceShell}}<span class="admin-footer-version">{{.ProjectName}} {{.Version}}</span>{{else}}<span class="admin-footer-version"><a href="{{.AdminBase}}/info">{{.ProjectName}} {{.Version}}</a></span>
      <span class="admin-footer-separator" aria-hidden="true">•</span>
      {{end}}
      <span class="admin-footer-separator" aria-hidden="true">•</span>
      <span class="admin-footer-status"><span class="status-indicator status-{{.FooterStatusClass}}" title="{{.FooterStatusTitle}}" aria-hidden="true">●</span> {{.FooterStatusLabel}}</span>
    </div>
  </footer>
  {{if .MaintenanceShell}}{{else if .Setup}}
  <nav id="admin-navigation" class="admin-setup-navigation" aria-label="{{tr .Lang "admin.shell.navigation"}}"><a class="admin-nav-link is-active" href="{{.AdminBase}}/setup" aria-current="page">{{tr .Lang "admin.shell.initial_setup"}}</a></nav>
  {{else}}
  <nav id="admin-navigation" class="nav-panel admin-sidebar-disclosure" aria-label="{{tr .Lang "admin.shell.navigation"}}">
          <label for="nav-toggle" class="nav-close"><span aria-hidden="true">×</span> {{tr .Lang "admin.shell.close_navigation"}}</label>
          <a class="admin-nav-link admin-nav-dashboard{{if eq .ActiveNav "dashboard"}} is-active{{end}}" href="{{.AdminBase}}"{{if eq .ActiveNav "dashboard"}} aria-current="page"{{end}}><span aria-hidden="true">◉</span> {{tr .Lang "admin.shell.dashboard"}}</a>
          {{range .NavGroups}}
          <details class="admin-nav-group"{{range .Items}}{{if eq $.ActiveNav .Key}} open{{end}}{{end}}>
            <summary><span aria-hidden="true">{{.Icon}}</span> <span id="admin-nav-{{.ID}}" role="heading" aria-level="2">{{.Label}}</span></summary>
            <ul>
              {{range .Items}}<li><a class="admin-nav-link{{if eq $.ActiveNav .Key}} is-active{{end}}" href="{{.Href}}"{{if eq $.ActiveNav .Key}} aria-current="page"{{end}}>{{.Label}}</a></li>{{end}}
            </ul>
          </details>
          {{end}}
  </nav>
  {{end}}
  {{if and (not .Setup) (not .MaintenanceShell)}}<label for="nav-toggle" class="nav-overlay" aria-hidden="true"></label>{{end}}
  {{if not .MaintenanceShell}}<div class="toast-container" id="toast-container" role="status" aria-live="polite" aria-atomic="true" aria-label="{{tr .Lang "admin.shell.toast_notifications"}}" data-dismiss-label="{{tr .Lang "admin.shell.dismiss_notification"}}" data-position="{{.ToastPosition}}" data-toast-duration="{{.ToastDuration}}" data-toast-warning-duration="{{.ToastWarningDuration}}"></div>{{end}}
</body>
</html>`))

// RenderAdminPage writes the standalone server administration shell. All
// ordinary fields are escaped by html/template; Content is the sole trusted
// HTML boundary and must be sanitized by its caller.
func RenderAdminPage(w http.ResponseWriter, r *http.Request, page AdminPageData) {
	if !validToastPosition(page.ToastPosition) {
		page.ToastPosition = "top-right"
	}
	if page.RuntimeAssetStamp == "" {
		page.RuntimeAssetStamp = page.AssetStamp
	}
	if page.Title == "" {
		page.Title = "Administration"
	}
	if page.ProjectName == "" {
		page.ProjectName = "Casanon"
	}
	if page.Lang == "" {
		page.Lang = preferredLanguage(r)
	}
	if page.Lang == "" {
		page.Lang = "en"
	}
	if page.Dir == "" {
		page.Dir = i18n.Direction(page.Lang)
	}
	if page.Version == "" {
		page.Version = "unknown"
	}
	if page.Status == "" {
		page.Status = "Status unavailable"
	}
	page.AdminPath = adminPathSegment(page.AdminPath)
	base := path.Join("/server", page.AdminPath)
	theme := page.Theme
	if theme == "" {
		if cookie, err := r.Cookie("theme"); err == nil {
			theme = cookie.Value
		}
	}
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if page.FontSize != "small" && page.FontSize != "medium" && page.FontSize != "large" {
		page.FontSize = "medium"
	}
	statusClass := "admin-status-unknown"
	switch strings.ToLower(page.Status) {
	case "ok", "healthy", "online", "operational":
		statusClass = "admin-status-ok"
	case "warning", "degraded", "maintenance":
		statusClass = "admin-status-warning"
	case "error", "unhealthy", "offline":
		statusClass = "admin-status-error"
	}
	groups := []adminNavGroup{
		{Label: "Server", ID: "server", Icon: "▣", Items: adminItems(base, [][3]string{{"Settings", "settings", "settings"}, {"Database", "database", "database"}, {"Branding & SEO", "branding", "branding"}, {"SEO verification", "seo", "seo"}, {"SSL/TLS", "ssl", "ssl"}, {"Email", "email", "email"}, {"Scheduler", "scheduler", "scheduler"}, {"Logs", "logs", "logs"}, {"Audit logs", "logs/audit", "logs-audit"}, {"Backup", "backup", "backup"}, {"Maintenance", "maintenance", "maintenance"}, {"Updates", "updates", "updates"}, {"Server information", "info", "info"}, {"Metrics", "metrics", "metrics"}, {"URL Detection", "url", "url"}})},
		{Label: "Pages", ID: "pages", Icon: "▤", Items: adminItems(base, [][3]string{{"Content pages", "pages", "pages"}, {"About", "pages/about", "pages-about"}, {"Privacy", "pages/privacy", "pages-privacy"}, {"Contact", "pages/contact", "pages-contact"}, {"Terms", "pages/terms", "pages-terms"}, {"Help", "pages/help", "pages-help"}, {"Footer", "footer", "footer"}})},
		{Label: "Web", ID: "web", Icon: "⌘", Items: adminItems(base, [][3]string{{"Web settings", "web", "web"}, {"Robots.txt", "web/robots", "web-robots"}, {"Well-known entries", "web/well-known", "web-well-known"}})},
		{Label: "Security", ID: "security", Icon: "◆", Items: adminItems(base, [][3]string{{"Security overview", "security", "security"}, {"Security settings", "security/settings", "security-settings"}, {"Authentication", "security/auth", "security-auth"}, {"Disclosure policy", "security/policy", "security-policy"}, {"Security reports", "security/reports", "security-reports"}, {"Acknowledgments", "security/thanks", "security-thanks"}, {"Security keypair", "security/keypair", "security-keypair"}, {"Security.txt", "web/security", "web-security"}, {"Rate limiting", "security/ratelimit", "security-ratelimit"}, {"API Tokens", "security/tokens", "security-tokens"}, {"Firewall", "security/firewall", "security-firewall"}, {"Blocked IPs", "security/blocked-ips", "security-blocked-ips"}, {"Allowlist", "security/allowlist", "security-allowlist"}, {"Locked accounts", "security/locked-accounts", "security-locked-accounts"}, {"Server administrators", "admins", "admins"}})},
		{Label: "Network", ID: "network", Icon: "◎", Items: adminItems(base, [][3]string{{"Network settings", "network", "network"}, {"Tor", "network/tor", "network-tor"}, {"I2P", "network/i2p", "network-i2p"}, {"GeoIP", "network/geoip", "network-geoip"}, {"Blocklists", "network/blocklists", "network-blocklists"}})},
		{Label: "Operations", ID: "operations", Icon: "◷", Items: adminItems(base, [][3]string{{"Notifications", "notifications", "notifications"}, {"Analytics tracking", "tracking", "tracking"}})},
	}
	if page.ShowUsers {
		groups = append(groups[:3], append([]adminNavGroup{{Label: "Users", ID: "users", Icon: "♙", Items: adminItems(base, [][3]string{{"User List", "users", "users"}, {"Invites", "invites", "invites"}, {"Roles", "roles", "roles"}})}}, groups[3:]...)...)
	}
	if page.ShowCluster {
		index := len(groups) - 1
		groups = append(groups[:index], append([]adminNavGroup{{Label: "Cluster", ID: "cluster", Icon: "⌘", Items: adminItems(base, [][3]string{{"Nodes", "nodes", "nodes"}, {"Add Node", "nodes/add", "nodes-add"}, {"Settings", "cluster-settings", "cluster-settings"}})}}, groups[index:]...)...)
	}
	for groupIndex := range groups {
		group := &groups[groupIndex]
		group.Label = i18n.T(page.Lang, "admin.navigation.group."+group.ID)
		for itemIndex := range group.Items {
			item := &group.Items[itemIndex]
			item.Label = i18n.T(page.Lang, adminNavigationTranslationKey(item.Label))
		}
	}
	footerStatusClass, footerStatusLabel, footerStatusTitle := adminFooterStatus(page.Status, page.Lang)
	view := adminPageView{AdminPageData: page, AdminBase: base, UsernamePath: url.PathEscape(page.Username), ThemeClass: "theme-" + theme, DarkThemeColor: sharedtheme.ThemePaletteDark.Background, LightThemeColor: sharedtheme.ThemePaletteLight.Background, NavGroups: groups, StatusClass: statusClass, FooterStatusClass: footerStatusClass, FooterStatusLabel: footerStatusLabel, FooterStatusTitle: footerStatusTitle}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	if page.AssetStamp != "" && (page.StatusCode == 0 || page.StatusCode >= http.StatusOK && page.StatusCode < http.StatusMultipleChoices) && isTopLevelDocument(r) && r.Method == http.MethodGet {
		setBuildPurgeHeaders(w, r, page.AssetStamp, secureCookie(r))
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if page.StatusCode != 0 {
		w.WriteHeader(page.StatusCode)
	}
	var rendered bytes.Buffer
	if err := adminPageTemplate.Execute(&rendered, view); err != nil {
		slog.Error("render administrator page", "error", err)
		return
	}
	_, _ = w.Write(normalizeRenderedPageMarkup(attachServerFlash(rendered.Bytes(), r)))
}

func adminNavigationTranslationKey(label string) string {
	var key strings.Builder
	separator := false
	for _, character := range strings.ToLower(label) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			if separator && key.Len() > 0 {
				key.WriteByte('_')
			}
			key.WriteRune(character)
			separator = false
			continue
		}
		separator = true
	}
	return "admin.navigation.label." + key.String()
}

func adminFooterStatus(status, language string) (class, label, title string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ok", "healthy", "online", "operational":
		return "ok", i18n.T(language, "admin.shell.footer_healthy"), i18n.T(language, "admin.shell.footer_healthy_title")
	case "warning", "degraded", "restart_required", "maintenance":
		return "warning", i18n.T(language, "admin.shell.footer_degraded"), i18n.T(language, "admin.shell.footer_degraded_title")
	default:
		return "error", i18n.T(language, "admin.shell.footer_issues"), i18n.T(language, "admin.shell.footer_issues_title")
	}
}

// ServeAdminCSS serves the admin layout stylesheet for the server's static
// asset route.
func ServeAdminCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	css, err := adminCSS.ReadFile("static/css/admin.css")
	if err != nil {
		http.Error(w, "Stylesheet unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(css)
}

func adminItems(base string, values [][3]string) []adminNavItem {
	items := make([]adminNavItem, 0, len(values))
	for _, value := range values {
		items = append(items, adminNavItem{Label: value[0], Href: path.Join(base, value[1]), Key: value[2]})
	}
	return items
}

func adminPathSegment(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "." || value == ".." || strings.ContainsAny(value, "/\\?#") {
		return "administration"
	}
	return value
}
