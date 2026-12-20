package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
	"golang.org/x/net/publicsuffix"
)

var urlDetectionKeys = []string{
	"url_detection.learning",
	"url_detection.min_samples",
	"url_detection.sample_window",
	"url_detection.log_changes",
	"url_detection.live_reload",
	"server.public_origin",
}

func urlDetectionDefaults() map[string]any {
	return map[string]any{
		"url_detection.learning":      true,
		"url_detection.min_samples":   3,
		"url_detection.sample_window": "5m",
		"url_detection.log_changes":   true,
		"url_detection.live_reload":   true,
		"server.public_origin":        "",
		"server.baseurl":              "/",
	}
}

func (s *Server) currentURLDetectionSettings() map[string]any {
	defaults := urlDetectionDefaults()
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	for key := range defaults {
		if value, exists := s.options.ServerSettings[key]; exists {
			defaults[key] = value
		}
	}
	return defaults
}

func (s *Server) adminURLDetectionPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		s.saveAdminURLDetectionPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminURLDetectionPage(w, r, admin, s.currentURLDetectionSettings(), "", http.StatusOK)
}

func (s *Server) renderAdminURLDetectionPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, values map[string]any, problem string, status int) {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">URL Detection</h1><p class="page-lead">Configure trusted proxy URL learning and the fixed origin used in activation links.</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if s.urlResolver != nil && s.urlResolver.shouldWarnHTTPLinks() {
		body.WriteString(`<p class="status-banner status-warning" role="status">Links are built as http: set server.public_origin to your https origin if your proxy terminates TLS.</p>`)
	}
	csrf := html.EscapeString(adminCSRFValue(r))
	action := html.EscapeString(resolvedURLPath(r, "/server/"+s.adminPath+"/url"))
	fmt.Fprintf(&body, `<form class="stack" method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>Learning</h2>`, action, csrf)
	for _, field := range []struct{ key, label string }{{"url_detection.learning", "Learn domains from trusted proxies"}, {"url_detection.log_changes", "Log URL changes"}, {"url_detection.live_reload", "Apply learned URL changes immediately"}} {
		fmt.Fprintf(&body, `<input type="hidden" name="%s" value="false"><label class="checkbox-row"><input type="checkbox" name="%s" value="true"%s> %s</label>`, html.EscapeString(field.key), html.EscapeString(field.key), checkedBool(values[field.key] == true), html.EscapeString(field.label))
	}
	fmt.Fprintf(&body, `<label for="url-min-samples">Trusted proxy samples</label><input class="input" id="url-min-samples" type="number" min="1" max="1000" name="url_detection.min_samples" value="%v" required><label for="url-sample-window">Sample window</label><input class="input" id="url-sample-window" name="url_detection.sample_window" value="%s" required><p>Explicit DOMAIN entries do not count as samples. Learned hosts are stored only after reaching this threshold.</p></section><section class="section-card"><h2>Public origin</h2><label for="public-origin">Fixed origin for activation links</label><input class="input" id="public-origin" type="url" name="server.public_origin" value="%s" maxlength="512"><p>Leave empty to use the first valid DOMAIN host and the detected startup scheme.</p></section><button class="btn btn-primary" type="submit">Save URL settings</button></form><section class="section-card"><h2>Detected domains</h2><ul>`, values["url_detection.min_samples"], html.EscapeString(fmt.Sprint(values["url_detection.sample_window"])), html.EscapeString(fmt.Sprint(values["server.public_origin"])))
	domains := s.urlDetectionDomains()
	if len(domains) == 0 {
		body.WriteString(`<li>No explicit or learned domains are available.</li>`)
	} else {
		for _, domain := range domains {
			fmt.Fprintf(&body, `<li><code>%s</code></li>`, html.EscapeString(domain))
		}
	}
	wildcard := s.urlDetectionWildcard(domains)
	fmt.Fprintf(&body, `</ul><p>Inferred wildcard: <code>%s</code></p></section>`, html.EscapeString(wildcard))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "URL Detection", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "url", Status: "URL settings", Content: template.HTML(body.String()), StatusCode: status})
}

func (s *Server) saveAdminURLDetectionPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil {
		s.renderAdminURLDetectionPage(w, r, admin, s.currentURLDetectionSettings(), "Provide valid URL settings.", http.StatusBadRequest)
		return
	}
	values := urlDetectionDefaults()
	values["url_detection.learning"] = r.FormValue("url_detection.learning") == "true"
	values["url_detection.log_changes"] = r.FormValue("url_detection.log_changes") == "true"
	values["url_detection.live_reload"] = r.FormValue("url_detection.live_reload") == "true"
	current := s.currentURLDetectionSettings()
	values["url_detection.learning"] = checkboxSubmitted(r, "url_detection.learning", current["url_detection.learning"] == true)
	values["url_detection.log_changes"] = checkboxSubmitted(r, "url_detection.log_changes", current["url_detection.log_changes"] == true)
	values["url_detection.live_reload"] = checkboxSubmitted(r, "url_detection.live_reload", current["url_detection.live_reload"] == true)
	minSamples, err := strconv.Atoi(strings.TrimSpace(r.FormValue("url_detection.min_samples")))
	if err == nil {
		values["url_detection.min_samples"] = minSamples
	}
	values["url_detection.sample_window"] = strings.TrimSpace(r.FormValue("url_detection.sample_window"))
	values["server.public_origin"] = strings.TrimSpace(r.FormValue("server.public_origin"))
	if err != nil || minSamples < 1 || minSamples > 1000 || !validURLSampleWindow(fmt.Sprint(values["url_detection.sample_window"])) {
		s.renderAdminURLDetectionPage(w, r, admin, values, "Sample count or window is invalid.", http.StatusUnprocessableEntity)
		return
	}
	if err := validatePublicOrigin(fmt.Sprint(values["server.public_origin"]), s.options.Mode, s.options.ProjectName); err != nil {
		s.renderAdminURLDetectionPage(w, r, admin, values, "server.public_origin: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	changed := make(map[string]any, len(urlDetectionKeys))
	for _, key := range urlDetectionKeys {
		changed[key] = values[key]
	}
	if s.saveURLDetectionSettings(r, admin, changed) != nil {
		s.renderAdminURLDetectionPage(w, r, admin, values, "URL settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/url?saved=1", http.StatusSeeOther)
}

func checkboxSubmitted(r *http.Request, key string, current bool) bool {
	_, present := r.Form[key]
	if !present {
		return current
	}
	for _, value := range r.Form[key] {
		if value == "true" {
			return true
		}
	}
	return false
}

func validURLSampleWindow(value string) bool {
	duration, err := time.ParseDuration(value)
	return err == nil && duration >= time.Second && duration <= 24*time.Hour
}

func validatePublicOrigin(value, mode, projectName string) error {
	if value == "" {
		return nil
	}
	origin, err := url.Parse(value)
	if err != nil || origin.Scheme == "" || origin.Host == "" || strings.HasSuffix(origin.Host, ":") || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return fmt.Errorf("must be an absolute origin without path, query, fragment or userinfo")
	}
	host := strings.ToLower(origin.Hostname())
	if port := origin.Port(); port != "" {
		portNum, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("has an invalid port")
		}
	}
	privateHost := false
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		privateHost = address.IsLoopback() || address.IsPrivate()
		if !privateHost && !isOwnInterfaceAddress(address) {
			return fmt.Errorf("IP address must be loopback, private or assigned to this node")
		}
	} else if !validConfiguredHost(host, mode != "production", projectName) {
		return fmt.Errorf("host is not valid for the configured mode")
	}
	overlay := strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
	if origin.Scheme != "https" && (origin.Scheme != "http" || !privateHost && !overlay) {
		return fmt.Errorf("clearnet origins must use HTTPS")
	}
	return nil
}

func validConfiguredHost(host string, devMode bool, projectName string) bool {
	if host == "localhost" {
		return devMode
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return true
	}
	if net.ParseIP(host) != nil || strings.ContainsAny(host, "_:%") {
		return false
	}
	if devMode && projectName != "" && host == strings.ToLower(projectName) {
		return true
	}
	if projectName != "" && strings.HasSuffix(host, "."+strings.ToLower(projectName)) {
		return devMode
	}
	if !strings.Contains(host, ".") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	switch strings.ToLower(suffix) {
	case "localhost", "test", "example", "invalid", "local", "lan", "internal", "home", "localdomain", "intranet", "corp", "private", "home.arpa":
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func isOwnInterfaceAddress(address netip.Addr) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, value := range addresses {
			prefix, err := netip.ParsePrefix(value.String())
			if err == nil && prefix.Addr().Unmap() == address.Unmap() {
				return true
			}
		}
	}
	return false
}

func (s *Server) adminURLDetectionSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		domains := s.urlDetectionDomains()
		writeURLDetectionResponse(w, http.StatusOK, s.currentURLDetectionSettings(), domains, s.urlDetectionWildcard(domains))
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	var input map[string]any
	if decoder.Decode(&input) != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide valid URL settings."))
		return
	}
	flat := flattenSettings(input)
	allowed := make(map[string]struct{}, len(urlDetectionKeys))
	for _, key := range urlDetectionKeys {
		allowed[key] = struct{}{}
	}
	values := make(map[string]any, len(flat))
	for key, value := range flat {
		if _, ok := allowed[key]; !ok {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "Unknown or read-only URL setting: "+key))
			return
		}
		values[key] = value
	}
	changed := values
	validated := s.currentURLDetectionSettings()
	for key, value := range values {
		validated[key] = value
	}
	if invalidKey := invalidURLDetectionSetting(validated); invalidKey != "" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", invalidKey+": invalid value"))
		return
	}
	if err := validatePublicOrigin(fmt.Sprint(validated["server.public_origin"]), s.options.Mode, s.options.ProjectName); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "server.public_origin: "+err.Error()))
		return
	}
	if len(values) == 0 {
		domains := s.urlDetectionDomains()
		writeURLDetectionResponse(w, http.StatusOK, s.currentURLDetectionSettings(), domains, s.urlDetectionWildcard(domains))
		return
	}
	if err := s.saveURLDetectionSettings(r, storage.Admin{}, changed); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "URL settings could not be saved."))
		return
	}
	domains := s.urlDetectionDomains()
	writeURLDetectionResponse(w, http.StatusOK, s.currentURLDetectionSettings(), domains, s.urlDetectionWildcard(domains))
}

func invalidURLDetectionSetting(values map[string]any) string {
	if _, ok := values["url_detection.learning"].(bool); !ok {
		return "url_detection.learning"
	}
	if _, ok := values["url_detection.log_changes"].(bool); !ok {
		return "url_detection.log_changes"
	}
	if _, ok := values["url_detection.live_reload"].(bool); !ok {
		return "url_detection.live_reload"
	}
	var minimum int64
	switch value := values["url_detection.min_samples"].(type) {
	case float64:
		minimum = int64(value)
		if float64(minimum) != value {
			return "url_detection.min_samples"
		}
	case int:
		minimum = int64(value)
	case int64:
		minimum = value
	default:
		return "url_detection.min_samples"
	}
	if minimum < 1 || minimum > 1000 {
		return "url_detection.min_samples"
	}
	values["url_detection.min_samples"] = int(minimum)
	window, ok := values["url_detection.sample_window"].(string)
	if !ok || !validURLSampleWindow(window) {
		return "url_detection.sample_window"
	}
	origin, ok := values["server.public_origin"].(string)
	if !ok || len(origin) > 512 {
		return "server.public_origin"
	}
	return ""
}

func (s *Server) saveURLDetectionSettings(r *http.Request, admin storage.Admin, values map[string]any) error {
	if s.options.SaveServerSettings == nil {
		return fmt.Errorf("settings writer unavailable")
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	s.settingsMu.Lock()
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	for key, value := range values {
		s.options.ServerSettings[key] = value
	}
	s.settingsMu.Unlock()
	if s.urlResolver != nil {
		s.urlResolver.updateSettings(values)
	}
	if s.store != nil {
		actor := "api"
		if admin.ID > 0 {
			actor = strconv.FormatInt(admin.ID, 10)
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if err := s.store.RecordAuditEvent(r.Context(), "config.updated", actor, clientIP(r), "url_detection", strings.Join(keys, ",")); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) urlDetectionDomains() []string {
	if s.urlResolver != nil {
		return s.urlResolver.detectedDomains()
	}
	return configuredDomainNames()
}

func (s *Server) urlDetectionWildcard(domains []string) string {
	if s.urlResolver != nil {
		_, wildcard := s.urlResolver.baseDomainAndWildcard()
		return wildcard
	}
	return inferredWildcard(domains)
}

func writeURLDetectionResponse(w http.ResponseWriter, status int, values map[string]any, domains []string, wildcard string) {
	settings := make(map[string]any, len(urlDetectionKeys))
	for _, key := range urlDetectionKeys {
		settings[key] = values[key]
	}
	writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(settings), "detected_domains": domains, "inferred_wildcard": wildcard}})
}

func configuredDomainNames() []string {
	seen := make(map[string]struct{})
	var domains []string
	devMode, projectName := false, ""
	if state := activeURLResolver.Load(); state != nil {
		devMode, projectName = state.mode != "production", state.projectName
	}
	for _, item := range strings.Split(os.Getenv("DOMAIN"), ",") {
		if host := normalizedDomainHost(item); host != "" && !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p") && !strings.HasSuffix(host, ".exit") {
			name := strings.ToLower(requestHostName(host))
			if !validConfiguredHost(name, devMode, projectName) {
				slog.Warn("invalid DOMAIN host ignored", "host", name)
				continue
			}
			if _, exists := seen[name]; !exists {
				seen[name] = struct{}{}
				domains = append(domains, name)
			}
		}
	}
	return domains
}

func inferredWildcard(domains []string) string {
	bases := make(map[string]bool)
	for _, host := range domains {
		base, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			continue
		}
		if host != base {
			bases[base] = true
		}
	}
	for base := range bases {
		for _, host := range domains {
			if host == base {
				return "*." + base
			}
		}
	}
	return ""
}
