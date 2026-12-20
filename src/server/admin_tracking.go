package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

const trackingFormLimit = 16 << 10

var (
	googleTrackingIDPattern = regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`)
	trackingDomainPattern   = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	trackingUUIDPattern     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	trackingNonPublicRanges = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
)

type trackingValidationError string

func (e trackingValidationError) Error() string { return string(e) }

type trackingPageSettings struct {
	Type string
	ID   string
	URL  string
}

func (s *Server) adminTrackingPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings := s.trackingSettings()
		selected := r.URL.Query().Get("type")
		if selected == "" {
			selected = settings.Type
		}
		if r.URL.Query().Has("type") {
			settings = trackingPageSettings{Type: selected}
			settings.ID = r.URL.Query().Get("site_id")
			settings.URL = r.URL.Query().Get("url")
		}
		s.renderAdminTrackingPage(w, r, admin, settings, "", "")
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, trackingFormLimit)
		if r.ParseForm() != nil || !s.validAdminCSRF(r) {
			http.Error(w, "The request could not be verified.", http.StatusForbidden)
			return
		}
		settings := trackingPageSettings{
			Type: strings.ToLower(strings.TrimSpace(r.FormValue("type"))),
			ID:   strings.TrimSpace(r.FormValue("site_id")),
			URL:  strings.TrimSpace(r.FormValue("url")),
		}
		if settings.Type == "none" {
			settings.ID = ""
			settings.URL = ""
		}
		if err := validateTrackingSettings(settings); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			s.renderAdminTrackingPage(w, r, admin, settings, trackingValidationMessage(r, err), "")
			return
		}
		values := map[string]any{
			"tracking.type": settings.Type,
			"tracking.id":   settings.ID,
			"tracking.url":  settings.URL,
		}
		if settings.Type == "none" {
			values["tracking.type"] = ""
		}
		if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			s.renderAdminTrackingPage(w, r, admin, settings, trackingText(r, "save_error", "Tracking settings could not be saved."), "")
			return
		}
		if err := s.applySavedSettings(values); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			s.renderAdminTrackingPage(w, r, admin, settings, trackingText(r, "apply_error", "Tracking settings were saved but could not be applied."), "")
			return
		}
		if s.store != nil {
			_ = s.store.RecordAuditEvent(r.Context(), "config.updated", fmt.Sprint(admin.ID), clientIP(r), "tracking", "analytics settings updated")
		}
		http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/tracking?saved=1", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, trackingText(r, "method_not_allowed", "Method not allowed."), http.StatusMethodNotAllowed)
	}
}

func (s *Server) adminTrackingTestPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, trackingText(r, "method_not_allowed", "Method not allowed."), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, trackingFormLimit)
	if r.ParseForm() != nil || !s.validAdminCSRF(r) {
		http.Error(w, trackingText(r, "csrf_error", "The request could not be verified."), http.StatusForbidden)
		return
	}
	settings := s.trackingSettings()
	if settings.URL == "" {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderAdminTrackingPage(w, r, admin, settings, trackingText(r, "test_needs_url", "Configure a self-hosted analytics URL before testing its connection."), "")
		return
	}
	if err := trackingTestConnection(r.Context(), settings.URL); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		s.renderAdminTrackingPage(w, r, admin, settings, trackingText(r, "test_failure", "The analytics endpoint could not be reached safely."), "")
		return
	}
	s.renderAdminTrackingPage(w, r, admin, settings, "", trackingText(r, "test_success", "Analytics endpoint responded successfully."))
}

func (s *Server) trackingSettings() trackingPageSettings {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return trackingPageSettings{
		Type: settingString(s.options.ServerSettings, "tracking.type"),
		ID:   settingString(s.options.ServerSettings, "tracking.id"),
		URL:  settingString(s.options.ServerSettings, "tracking.url"),
	}
}

func (s *Server) renderAdminTrackingPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, settings trackingPageSettings, problem, notice string) {
	if settings.Type == "" {
		settings.Type = "none"
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, trackingText(r, "title", "Analytics tracking"), trackingText(r, "lead", "Configure an analytics provider. Tracking scripts load only after visitor consent and are disabled on Tor and I2P pages."))
	if r.URL.Query().Get("saved") == "1" {
		fmt.Fprintf(&body, `<p class="status-banner status-success" role="status">%s</p>`, trackingText(r, "saved", "Analytics settings were saved."))
	}
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-error" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if notice != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-success" role="status">%s</p>`, html.EscapeString(notice))
	}
	fmt.Fprintf(&body, `<form class="stack" method="get" action="/server/%s/tracking"><section class="section-card stack"><h2>Analytics provider</h2><label for="tracking-provider">Analytics provider</label><select class="input" id="tracking-provider" name="type">`, html.EscapeString(s.adminPath))
	for _, provider := range []struct{ value, label string }{
		{"none", trackingText(r, "provider.none", "None")}, {"google", trackingText(r, "provider.google", "Google Analytics")}, {"matomo", trackingText(r, "provider.matomo", "Matomo")}, {"piwik", trackingText(r, "provider.piwik", "Piwik")}, {"owa", trackingText(r, "provider.owa", "Open Web Analytics")}, {"fathom", trackingText(r, "provider.fathom", "Fathom")}, {"plausible", trackingText(r, "provider.plausible", "Plausible")}, {"umami", trackingText(r, "provider.umami", "Umami")}, {"simple", trackingText(r, "provider.simple", "Simple Analytics")}, {"cloudflare", trackingText(r, "provider.cloudflare", "Cloudflare Web Analytics")},
	} {
		selected := ""
		if settings.Type == provider.value {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, provider.value, selected, html.EscapeString(provider.label))
	}
	fmt.Fprintf(&body, `</select><button class="btn btn-secondary" type="submit">%s</button></section></form>`, trackingText(r, "select_provider", "Select provider"))

	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/tracking"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="type" value="%s"><section class="section-card stack"><h2>Tracking settings</h2>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(settings.Type))
	if trackingProviderUsesID(settings.Type) {
		fmt.Fprintf(&body, `<label for="tracking-site-id">%s</label><input class="input" id="tracking-site-id" name="site_id" value="%s" maxlength="256" autocomplete="off" required>`, trackingText(r, "site_id", "Tracking/site ID"), html.EscapeString(settings.ID))
		fmt.Fprintf(&body, `<p class="text-muted">%s</p>`, trackingText(r, "site_id_help", "The expected format depends on the selected provider."))
	}
	if trackingProviderUsesURL(settings.Type) {
		urlRequired := trackingProviderRequiresURL(settings.Type)
		required := ""
		if urlRequired {
			required = ` required`
		}
		urlLabel := trackingText(r, "url_optional", "Analytics URL (optional)")
		if urlRequired {
			urlLabel = trackingText(r, "url_required", "Analytics URL (required)")
		}
		fmt.Fprintf(&body, `<label for="tracking-url">%s</label><input class="input" id="tracking-url" name="url" type="url" value="%s" maxlength="2048" autocomplete="url" placeholder="https://analytics.example.test"%s><p class="text-muted">%s</p>`, urlLabel, html.EscapeString(settings.URL), required, trackingText(r, "url_help", "Use an HTTPS URL. The connection test blocks private network addresses and does not follow redirects."))
	}
	fmt.Fprintf(&body, `<button class="btn btn-primary" type="submit">%s</button></section></form>`, trackingText(r, "save", "Save analytics settings"))
	if trackingProviderUsesURL(settings.Type) && settings.URL != "" {
		fmt.Fprintf(&body, `<form method="post" action="/server/%s/tracking/test"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), trackingText(r, "test", "Test connection"))
	}
	preview := trackingScriptPreview(settings)
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p class="text-muted">%s</p><pre><code>%s</code></pre></section>`, trackingText(r, "preview", "Script preview"), trackingText(r, "consent_notice", "This provider markup is rendered only after analytics consent. No tracking code is active on Tor or I2P pages."), html.EscapeString(preview))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: trackingText(r, "title", "Analytics tracking"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "tracking", Content: template.HTML(body.String())})
}

func trackingText(r *http.Request, key, fallback string) string {
	return translateAdminFallback(r, "admin.tracking."+key, fallback)
}

func trackingValidationMessage(r *http.Request, err error) string {
	key, fallback := "error.invalid", "The tracking configuration is invalid."
	switch trackingValidationError(err.Error()) {
	case "admin.tracking.error.id_length":
		key, fallback = "error.id_length", "Tracking/site ID must be at most 256 characters."
	case "admin.tracking.error.url_length":
		key, fallback = "error.url_length", "Analytics URL must be at most 2,048 characters."
	case "admin.tracking.error.select":
		key, fallback = "error.select", "Select an analytics provider."
	case "admin.tracking.error.google_id":
		key, fallback = "error.google_id", "Google Analytics ID must use UA-123456-1 or G-XXXXXXXXXX format."
	case "admin.tracking.error.integer_id":
		key, fallback = "error.integer_id", "Matomo and Piwik site IDs must be integers."
	case "admin.tracking.error.provider_required":
		key, fallback = "error.provider_required", "This provider requires the specified site ID and analytics URL."
	case "admin.tracking.error.site_id":
		key, fallback = "error.site_id", "This provider requires a site ID."
	case "admin.tracking.error.domain":
		key, fallback = "error.domain", "Plausible site ID must be a valid domain name."
	case "admin.tracking.error.uuid":
		key, fallback = "error.uuid", "Umami site ID must be a valid UUID."
	case "admin.tracking.error.beacon":
		key, fallback = "error.beacon", "Cloudflare Web Analytics requires a beacon token."
	case "admin.tracking.error.url":
		key, fallback = "error.url", "Analytics URL must be a valid HTTPS URL without credentials, query, or fragment."
	case "admin.tracking.error.url_unused":
		key, fallback = "error.url_unused", "The selected provider does not use an analytics URL."
	default:
		if err == nil {
			return ""
		}
	}
	return translateAdminFallback(r, "admin.tracking."+key, fallback)
}

func validateTrackingSettings(settings trackingPageSettings) error {
	if len(settings.ID) > 256 {
		return trackingValidationError("admin.tracking.error.id_length")
	}
	if len(settings.URL) > 2048 {
		return trackingValidationError("admin.tracking.error.url_length")
	}
	if settings.Type == "" || settings.Type == "none" {
		if settings.Type == "" {
			return trackingValidationError("admin.tracking.error.select")
		}
		return nil
	}
	switch settings.Type {
	case "google":
		if !googleTrackingIDPattern.MatchString(settings.ID) {
			return trackingValidationError("admin.tracking.error.google_id")
		}
	case "matomo", "piwik":
		id, err := strconv.Atoi(settings.ID)
		if err != nil || id < 0 {
			return trackingValidationError("admin.tracking.error.integer_id")
		}
		if settings.URL == "" {
			return trackingValidationError("admin.tracking.error.provider_required")
		}
	case "owa":
		if settings.ID == "" || settings.URL == "" {
			return trackingValidationError("admin.tracking.error.provider_required")
		}
	case "fathom":
		if settings.ID == "" {
			return trackingValidationError("admin.tracking.error.site_id")
		}
	case "plausible":
		if !trackingDomainPattern.MatchString(settings.ID) {
			return trackingValidationError("admin.tracking.error.domain")
		}
	case "umami":
		if !trackingUUIDPattern.MatchString(settings.ID) {
			return trackingValidationError("admin.tracking.error.uuid")
		}
		if settings.URL == "" {
			return trackingValidationError("admin.tracking.error.provider_required")
		}
	case "simple":
	case "cloudflare":
		if settings.ID == "" {
			return trackingValidationError("admin.tracking.error.beacon")
		}
	default:
		return trackingValidationError("admin.tracking.error.select")
	}
	if trackingProviderUsesURL(settings.Type) && settings.URL != "" {
		if _, err := trackingURL(settings.URL); err != nil {
			return err
		}
	} else if settings.URL != "" {
		return trackingValidationError("admin.tracking.error.url_unused")
	}
	return nil
}

func trackingProviderUsesID(provider string) bool {
	return provider != "none" && provider != "simple" && provider != ""
}

func trackingProviderUsesURL(provider string) bool {
	switch provider {
	case "matomo", "piwik", "owa", "fathom", "plausible", "umami":
		return true
	default:
		return false
	}
}

func trackingProviderRequiresURL(provider string) bool {
	switch provider {
	case "matomo", "piwik", "owa", "umami":
		return true
	default:
		return false
	}
}

func trackingURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return nil, trackingValidationError("admin.tracking.error.url")
	}
	if parsed.RawQuery != "" {
		return nil, trackingValidationError("admin.tracking.error.url")
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, trackingValidationError("admin.tracking.error.url")
		}
	}
	return parsed, nil
}

func trackingScriptPreview(settings trackingPageSettings) string {
	markup, ok := trackerFor(trackingConfig(settings))
	if !ok {
		return "Analytics tracking is disabled."
	}
	preview := markup.tags
	if markup.body != "" {
		if preview != "" {
			preview += "\n"
		}
		preview += `<script async src="/server/tracking.js"></script>` + "\n" + markup.body
	}
	return preview
}

func trackingTestConnection(ctx context.Context, raw string) error {
	parsed, err := trackingURL(raw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return errors.New("analytics host could not be resolved")
	}
	for _, address := range addresses {
		if !trackingTestIPAllowed(address.IP) {
			return errors.New("analytics host resolves to a non-public address")
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	transport := &http.Transport{
		Proxy:           nil,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, address := range addresses {
				conn, dialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, network, net.JoinHostPort(address.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, parsed.String(), nil)
	if err != nil {
		return errors.New("analytics URL could not be requested")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("analytics endpoint could not be reached")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return errors.New("analytics endpoint redirected the connection test")
	}
	return nil
}

func trackingTestIPAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, blocked := range trackingNonPublicRanges {
		if blocked.Contains(address) {
			return false
		}
	}
	return true
}
