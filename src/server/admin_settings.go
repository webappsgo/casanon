package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

var editableServerSettings = []string{
	"server.address", "server.daemonize", "server.fqdn", "server.mode", "server.pid", "server.port",
}

var editableSecuritySettings = []string{
	"server.admin_path", "limit.read.requests", "limit.read.window", "limit.write.requests", "limit.write.window",
	"limit.health.requests", "limit.health.window", "limit.global_burst", "limit.strict.requests", "limit.auth_failures.requests",
	"limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests", "limit.file_upload.requests",
	"limit.strict.window", "limit.auth_failures.window", "limit.file_upload.window", "web.cors", "web.csp.enabled",
	"web.hsts.enabled", "web.hsts.max_age_seconds", "security.ip_block.enabled", "security.ip_block.escalation",
	"security.ip_block.first_duration", "security.ip_block.max_duration", "security.ip_block.history_retention_days",
	"security.account_lockout.soft_lock_attempts", "security.account_lockout.soft_lock_window", "security.account_lockout.soft_lock_duration",
	"security.account_lockout.hard_lock_attempts", "security.account_lockout.hard_lock_window", "security.account_lockout.hard_lock_duration",
	"security.account_lockout.permanent_lock_attempts", "security.account_lockout.permanent_lock_window",
	"security.reports.retention_days",
}

func (s *Server) adminServerSettings(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	values := s.serverSettings()
	sources := s.serverSettingSources()
	csrfToken := adminCSRFValue(r)
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Server Settings</h1><p class="page-lead">Process identity and listener settings.</p></header>`)
	body.WriteString(`<form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/settings"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrfToken) + `"><section class="section-card"><h2>General</h2>`)
	for _, key := range editableServerSettings {
		value := values[key]
		source := sources[key]
		readonly := source == "" || strings.HasPrefix(source, "environment variable ") || strings.HasPrefix(source, "command-line flag ")
		label := strings.TrimPrefix(key, "server.")
		fmt.Fprintf(&body, `<div class="form-field"><label for="setting-%s">%s</label>`, html.EscapeString(label), html.EscapeString(label))
		switch key {
		case "server.mode":
			body.WriteString(`<select class="input" id="setting-mode" name="server.mode"`)
			if readonly {
				body.WriteString(` disabled`)
			}
			body.WriteString(`>`)
			for _, mode := range []string{"production", "development", "debug"} {
				selected := ""
				if value == mode {
					selected = ` selected`
				}
				fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, mode, selected, mode)
			}
			body.WriteString(`</select>`)
		case "server.daemonize", "server.pid":
			checked := ""
			if value == true {
				checked = ` checked`
			}
			if !readonly {
				fmt.Fprintf(&body, `<input type="hidden" name="%s" value="false">`, html.EscapeString(key))
			}
			fmt.Fprintf(&body, `<input id="setting-%s" name="%s" type="checkbox" value="true"%s`, html.EscapeString(label), html.EscapeString(key), checked)
			if readonly {
				body.WriteString(` disabled`)
			}
			body.WriteString(`>`)
		default:
			fmt.Fprintf(&body, `<input class="input" id="setting-%s" name="%s" value="%s"`, html.EscapeString(label), html.EscapeString(key), html.EscapeString(fmt.Sprint(value)))
			if readonly {
				body.WriteString(` readonly`)
			}
			body.WriteString(`>`)
		}
		if readonly {
			if source == "" {
				body.WriteString(`<p class="field-help">Read only: configuration source is unavailable.</p>`)
			} else {
				fmt.Fprintf(&body, `<p class="field-help">Read only: %s.</p>`, html.EscapeString(source))
			}
		} else if source != "" {
			fmt.Fprintf(&body, `<p class="field-help">Source: %s</p>`, html.EscapeString(source))
		}
		if key == "server.port" || key == "server.address" || key == "server.mode" || key == "server.daemonize" || key == "server.pid" {
			body.WriteString(`<p class="field-help">Requires restart.</p>`)
		}
		body.WriteString(`</div>`)
	}
	body.WriteString(`<button class="btn btn-primary" type="submit">Save All</button></section></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Server Settings", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: "settings", Status: "Status unavailable", Content: template.HTML(body.String())})
}

func (s *Server) saveAdminServerSettings(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	values := make(map[string]any)
	for _, key := range editableServerSettings {
		if _, present := r.Form[key]; !present {
			continue
		}
		if key == "server.daemonize" || key == "server.pid" {
			values[key] = containsValue(r.Form[key], "true")
			continue
		}
		if key == "proxy.trusted" {
			values[key] = splitSettingLines(r.FormValue(key))
			continue
		}
		values[key] = r.FormValue(key)
	}
	if len(values) == 0 {
		http.Error(w, "Select an editable server setting to save.", http.StatusUnprocessableEntity)
		return
	}
	if err := validateServerSettings(values); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, "Server settings cannot be saved in this process.", http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		http.Error(w, "Server settings could not be saved: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		http.Error(w, "Proxy settings were saved but could not be applied.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/settings", http.StatusSeeOther)
}

func (s *Server) adminServerSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.serverSettings()), "sources": s.serverSettingSources()}})
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var input map[string]any
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid settings object."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one settings object."))
		return
	}
	flat := flattenSettings(input)
	if len(flat) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one supported setting."))
		return
	}
	if err := validateServerSettings(flat); err != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if strings.HasPrefix(err.Error(), "unknown setting ") {
			status = http.StatusBadRequest
			code = "UNKNOWN_SETTING"
		}
		writeJSON(w, status, apiError(code, err.Error()))
		return
	}
	previous := s.serverSettings()
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Server settings cannot be saved in this process."))
		return
	}
	if err := s.options.SaveServerSettings(flat); err != nil {
		status := http.StatusServiceUnavailable
		if strings.Contains(err.Error(), "overridden") {
			status = http.StatusConflict
		}
		writeJSON(w, status, apiError("SETTINGS_WRITE_FAILED", err.Error()))
		return
	}
	if err := s.applySavedSettings(flat); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Settings were saved but could not be applied."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.serverSettings()), "restart_required": serverSettingsRequireRestart(previous, flat)}})
}

func (s *Server) serverSettings() map[string]any {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	values := make(map[string]any, len(editableServerSettings)+len(editableSecuritySettings)+len(editableMetricsSettings)+len(sslSettingsKeys))
	for _, key := range editableServerSettings {
		values[key] = s.options.ServerSettings[key]
	}
	for _, key := range editableSecuritySettings {
		values[key] = s.options.ServerSettings[key]
	}
	for _, key := range editableMetricsSettings {
		value, ok := s.options.ServerSettings[key]
		if !ok {
			value = metricSettingDefault(s.options, key)
		}
		values[key] = value
	}
	for _, key := range sslSettingsKeys {
		values[key] = s.options.ServerSettings[key]
	}
	for _, key := range emailSettingKeys {
		values[key] = s.options.ServerSettings[key]
	}
	return values
}

func (s *Server) proxySettings() (string, []string) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	header := s.options.ProxyIPHeader
	if header == "" {
		header = "auto"
	}
	return header, append([]string{}, s.options.TrustedProxies...)
}

func (s *Server) applyProxySettings() error {
	trusted, header, err := config.LoadProxySettings(s.configDir)
	if err != nil {
		return err
	}
	s.settingsMu.Lock()
	s.options.TrustedProxies = trusted
	s.options.ProxyIPHeader = header
	s.settingsMu.Unlock()
	s.proxyTrust.updateSettings(trusted, header)
	return nil
}

func (s *Server) applySavedSettings(values map[string]any) error {
	proxyChanged := false
	s.settingsMu.Lock()
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	for key, value := range values {
		if key == "proxy.trusted" {
			value, _ = normalizeSettingProxies(value)
		}
		s.options.ServerSettings[key] = value
		proxyChanged = proxyChanged || strings.HasPrefix(key, "proxy.")
	}
	if policy, ok := values["web.cors"].(string); ok {
		s.options.CORSPolicy = policy
	}
	if enabled, ok := values["metrics.enabled"].(bool); ok {
		s.options.MetricsEnabled = enabled
	}
	if enabled, ok := values["metrics.root.enabled"].(bool); ok {
		s.options.MetricsRootEnabled = enabled
	}
	if enabled, ok := values["i2p.enabled"].(bool); ok {
		s.options.I2PEnabled = enabled
	}
	if enabled, ok := values["metrics.allow_unauthenticated"].(bool); ok {
		s.options.MetricsAllowUnauthenticated = enabled
	}
	if enabled, ok := values["metrics.include_system"].(bool); ok {
		s.options.MetricsIncludeSystem = enabled
	}
	if enabled, ok := values["metrics.include_runtime"].(bool); ok {
		s.options.MetricsIncludeRuntime = enabled
	}
	s.settingsMu.Unlock()
	if proxyChanged {
		return s.applyProxySettings()
	}
	return nil
}

func (s *Server) serverMode() string {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.options.Mode
}

func (s *Server) serverSettingSources() map[string]string {
	sources, err := config.ServerSettingSources(s.configDir, s.options.SettingsArgs)
	if err != nil {
		return map[string]string{}
	}
	filtered := make(map[string]string, len(editableServerSettings)+len(editableSecuritySettings))
	for _, key := range append(append([]string(nil), editableServerSettings...), editableSecuritySettings...) {
		if source, ok := sources[key]; ok {
			filtered[key] = source
		}
	}
	return filtered
}

func nestedSettings(flat map[string]any) map[string]any {
	result := make(map[string]any)
	for key, value := range flat {
		parts := strings.Split(key, ".")
		if len(parts) < 2 {
			continue
		}
		current := result
		for _, part := range parts[:len(parts)-1] {
			values, _ := current[part].(map[string]any)
			if values == nil {
				values = make(map[string]any)
				current[part] = values
			}
			current = values
		}
		current[parts[len(parts)-1]] = value
	}
	return result
}

func flattenSettings(input map[string]any) map[string]any {
	flat := make(map[string]any)
	var visit func(string, any)
	visit = func(prefix string, value any) {
		if children, ok := value.(map[string]any); ok {
			for key, child := range children {
				name := key
				if prefix != "" {
					name = prefix + "." + key
				}
				visit(name, child)
			}
			return
		}
		flat[prefix] = value
	}
	for key, value := range input {
		visit(key, value)
	}
	return flat
}

func validateServerSettings(values map[string]any) error {
	for key, value := range values {
		if !containsEditableServerSetting(key) {
			return fmt.Errorf("unknown setting %q", key)
		}
		if containsEditableSecuritySetting(key) {
			if !config.SecuritySettingUsable(key, value) && !config.RateLimitSettingUsable(key, value) {
				return fmt.Errorf("invalid value for %s", key)
			}
			continue
		}
		switch key {
		case "server.address":
			text, ok := value.(string)
			if !ok || net.ParseIP(strings.Trim(text, "[]")) == nil {
				return errors.New("server.address must be an IP address")
			}
		case "server.port":
			text, ok := value.(string)
			if !ok {
				return errors.New("server.port must be text")
			}
			port, err := strconv.Atoi(strings.TrimSpace(text))
			if err != nil || port < 1 || port > 65535 || port == 443 {
				return errors.New("server.port must be one supported HTTP port from 1 to 65535; HTTPS listeners are not active yet")
			}
		case "server.mode":
			mode, ok := value.(string)
			if !ok || (mode != "production" && mode != "development" && mode != "debug") {
				return errors.New("server.mode must be production, development, or debug")
			}
		case "server.fqdn":
			fqdn, ok := value.(string)
			if !ok || len(fqdn) > 253 || strings.TrimSpace(fqdn) != fqdn || fqdn == "" {
				return errors.New("server.fqdn must be a non-empty hostname of at most 253 characters")
			}
		case "server.pid", "server.daemonize":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s must be a boolean", key)
			}
		}
	}
	return nil
}

func validateNetworkSettings(values map[string]any) error {
	process := make(map[string]any)
	for key, value := range values {
		switch key {
		case "server.address", "server.port":
			process[key] = value
		case "proxy.ip_header":
			if !settingIsSupportedProxyHeader(value) {
				return errors.New("proxy.ip_header must be auto or an HTTP token header name of at most 64 characters")
			}
		case "proxy.trusted":
			entries, ok := value.([]string)
			if !ok {
				return errors.New("proxy.trusted must be a list of IP addresses or CIDRs")
			}
			if _, err := normalizeNetworkProxyAddresses(entries); err != nil {
				return errors.New("proxy.trusted must contain only IP addresses or CIDRs")
			}
		default:
			return fmt.Errorf("unknown network setting %q", key)
		}
	}
	return validateServerSettings(process)
}

func containsEditableServerSetting(key string) bool {
	for _, candidate := range editableServerSettings {
		if key == candidate {
			return true
		}
	}
	return containsEditableSecuritySetting(key)
}

func containsEditableSecuritySetting(key string) bool {
	for _, candidate := range editableSecuritySettings {
		if key == candidate {
			return true
		}
	}
	return false
}

func containsValue(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func serverSettingsRequireRestart(previous, updated map[string]any) bool {
	for _, key := range []string{"server.address", "server.port", "server.mode", "server.daemonize", "server.pid", "metrics.include_system", "metrics.include_runtime", "i2p.enabled", "i2p.binary", "i2p.sam_address"} {
		if value, exists := updated[key]; exists && value != previous[key] {
			return true
		}
	}
	return false
}

func settingIsSupportedProxyHeader(value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	return config.ValidProxyIPHeader(text)
}

func normalizeSettingProxies(value any) ([]string, error) {
	return config.NormalizeTrustedProxies(value)
}

func splitSettingLines(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func decodeExtraJSON(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("extra JSON value")
	}
	return err
}
