package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/storage"
)

type securitySettingField struct {
	key     string
	label   string
	help    string
	section string
	kind    string
	min     int64
}

var securitySettingFields = []securitySettingField{
	{key: "server.admin_path", label: "Administrator path", help: "A single lowercase path segment. The new path takes effect after a graceful reload.", section: "Security", kind: "text"},
	{key: "web.cors", label: "CORS origins", help: "Use * to allow every origin, a comma-separated list of origins, or an empty value to disable CORS.", section: "Security", kind: "text"},
	{key: "web.csp.enabled", label: "Content Security Policy", section: "Security", kind: "bool"},
	{key: "web.hsts.enabled", label: "HTTP Strict Transport Security", section: "Security", kind: "bool"},
	{key: "web.hsts.max_age_seconds", label: "HSTS max age (seconds)", help: "Zero disables HSTS. Values below one year make the site ineligible for preload.", section: "Security", kind: "duration", min: 0},
	{key: "security.account_lockout.soft_lock_attempts", label: "Soft-lock attempts", section: "Account lockout", kind: "number", min: 1},
	{key: "security.account_lockout.soft_lock_window", label: "Soft-lock window (seconds)", section: "Account lockout", kind: "duration", min: 1},
	{key: "security.account_lockout.soft_lock_duration", label: "Soft-lock duration (seconds)", section: "Account lockout", kind: "duration", min: 1},
	{key: "security.account_lockout.hard_lock_attempts", label: "Hard-lock attempts", section: "Account lockout", kind: "number", min: 1},
	{key: "security.account_lockout.hard_lock_window", label: "Hard-lock window (seconds)", section: "Account lockout", kind: "duration", min: 1},
	{key: "security.account_lockout.hard_lock_duration", label: "Hard-lock duration (seconds)", section: "Account lockout", kind: "duration", min: 1},
	{key: "security.account_lockout.permanent_lock_attempts", label: "Account-lock attempts", section: "Account lockout", kind: "number", min: 1},
	{key: "security.account_lockout.permanent_lock_window", label: "Account-lock window (seconds)", section: "Account lockout", kind: "duration", min: 1},
	{key: "security.ip_block.enabled", label: "IP blocking", section: "IP blocking", kind: "bool"},
	{key: "security.ip_block.escalation", label: "Escalate repeat offenses", section: "IP blocking", kind: "bool"},
	{key: "security.ip_block.first_duration", label: "First block duration (seconds)", section: "IP blocking", kind: "duration", min: 1},
	{key: "security.ip_block.max_duration", label: "Maximum block duration (seconds)", section: "IP blocking", kind: "duration", min: 1},
}

var securitySettingDefaults = map[string]any{
	"server.admin_path":        "administration",
	"web.cors":                 "*",
	"web.csp.enabled":          true,
	"web.hsts.enabled":         true,
	"web.hsts.max_age_seconds": 63072000,
	"security.account_lockout.soft_lock_attempts":      5,
	"security.account_lockout.soft_lock_window":        "15m",
	"security.account_lockout.soft_lock_duration":      "15m",
	"security.account_lockout.hard_lock_attempts":      10,
	"security.account_lockout.hard_lock_window":        "1h",
	"security.account_lockout.hard_lock_duration":      "1h",
	"security.account_lockout.permanent_lock_attempts": 15,
	"security.account_lockout.permanent_lock_window":   "24h",
	"security.ip_block.enabled":                        true,
	"security.ip_block.escalation":                     true,
	"security.ip_block.first_duration":                 "1h",
	"security.ip_block.max_duration":                   "168h",
}

func (s *Server) adminSecurityOverviewPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.security.overview.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.security.overview.lead")) + `</p></header>`)
	body.WriteString(`<section class="section-card" aria-labelledby="security-policy-title"><h2 id="security-policy-title">` + html.EscapeString(translateAdmin(r, "admin.security.overview.policy")) + `</h2><ul><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/settings">` + html.EscapeString(translateAdmin(r, "admin.security.overview.settings")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/ratelimit">` + html.EscapeString(translateAdmin(r, "admin.security.overview.ratelimit")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/tokens">` + html.EscapeString(translateAdmin(r, "admin.security.overview.tokens")) + `</a></li></ul></section>`)
	body.WriteString(`<section class="section-card" aria-labelledby="security-address-title"><h2 id="security-address-title">` + html.EscapeString(translateAdmin(r, "admin.security.overview.address")) + `</h2><ul><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/firewall">` + html.EscapeString(translateAdmin(r, "admin.security.overview.firewall")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips">` + html.EscapeString(translateAdmin(r, "admin.security.overview.blocked")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/allowlist">` + html.EscapeString(translateAdmin(r, "admin.security.overview.allowlist")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/locked-accounts">` + html.EscapeString(translateAdmin(r, "admin.security.overview.locked")) + `</a></li></ul></section>`)
	method := "password"
	if cookie, err := r.Cookie("casanon_admin_session"); err == nil {
		if value, err := s.store.AdminSessionAuthMethod(r.Context(), cookie.Value); err == nil {
			method = value
		}
	}
	masked := s.operatorTokenDisplay()
	if masked == "" {
		masked = "Unavailable"
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="operator-token-title"><h2 id="operator-token-title">Operator token</h2><p>Current value: <code>%s</code></p><form class="stack" method="post" action="/server/%s/security/token/regenerate"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(masked), html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	if method == "server_token" {
		body.WriteString(`<label for="operator-reauth">Current operator token</label><input class="input" id="operator-reauth" name="server_token" type="password" autocomplete="current-password" required>`)
	} else {
		body.WriteString(`<label for="operator-reauth">Current password</label><input class="input" id="operator-reauth" name="current_password" type="password" autocomplete="current-password" required>`)
	}
	body.WriteString(`<button class="btn btn-secondary" type="submit">Regenerate operator token</button></form></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.security.overview.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, ActiveNav: "security", Status: translateAdmin(r, "admin.security.overview.status"), Content: template.HTML(body.String())})
}

func (s *Server) adminSecuritySettingsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminSecuritySettingsPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminSecuritySettingsPage(w, r, admin, nil, "", http.StatusOK)
}

func (s *Server) renderAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, values map[string]any, problem string, status int) {
	if values == nil {
		values = s.currentSecuritySettings()
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.security.settings.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.security.settings.lead")) + `</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.security.settings.saved")) + `</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/security/settings"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	section := ""
	for _, field := range securitySettingFields {
		if section != field.section {
			if section != "" {
				body.WriteString(`</section>`)
			}
			section = field.section
			id := strings.NewReplacer(" ", "-", "&", "").Replace(strings.ToLower(section))
			fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="security-settings-%s"><h2 id="security-settings-%s">%s</h2>`, html.EscapeString(id), html.EscapeString(id), html.EscapeString(translateAdmin(r, securitySectionTranslationKey(section))))
		}
		fieldID := strings.ReplaceAll(field.key, ".", "-")
		label := translateAdminFallback(r, "admin.security.settings.fields."+strings.ReplaceAll(field.key, ".", "_")+".label", field.label)
		fmt.Fprintf(&body, `<div class="form-field"><label for="%s">%s</label>`, html.EscapeString(fieldID), html.EscapeString(label))
		fieldError := problem != "" && strings.Contains(problem, field.key)
		invalid := ""
		if fieldError {
			invalid = ` aria-invalid="true" aria-describedby="` + html.EscapeString(fieldID) + `-error"`
		}
		if field.kind == "bool" {
			checked := ""
			if values[field.key] == true {
				checked = ` checked`
			}
			fmt.Fprintf(&body, `<input type="hidden" name="%s" value="false"><input id="%s" name="%s" type="checkbox" value="true"%s%s>`, html.EscapeString(field.key), html.EscapeString(fieldID), html.EscapeString(field.key), checked, invalid)
		} else {
			typeName := "text"
			min := ""
			if field.kind == "number" || field.kind == "duration" {
				typeName = "number"
				min = fmt.Sprintf(` min="%d" step="1"`, field.min)
			}
			value := fmt.Sprint(values[field.key])
			if field.kind == "duration" {
				seconds := securityDurationSeconds(values[field.key])
				value = strconv.FormatInt(seconds, 10)
			}
			fmt.Fprintf(&body, `<input class="input" id="%s" name="%s" type="%s"%s required value="%s"%s>`, html.EscapeString(fieldID), html.EscapeString(field.key), typeName, min, html.EscapeString(value), invalid)
		}
		helpKey := "admin.security.settings.fields." + strings.ReplaceAll(field.key, ".", "_") + ".help"
		help := translateAdminFallback(r, helpKey, field.help)
		if field.kind == "duration" {
			duration := securityDurationDisplay(securityDurationSeconds(values[field.key]))
			current := strings.ReplaceAll(translateAdmin(r, "admin.security.settings.current_value"), "{duration}", duration)
			if help != "" {
				fmt.Fprintf(&body, `<p class="field-help">%s %s</p>`, html.EscapeString(help), html.EscapeString(current))
			} else {
				fmt.Fprintf(&body, `<p class="field-help">%s</p>`, html.EscapeString(current))
			}
		} else if help != "" {
			fmt.Fprintf(&body, `<p class="field-help">%s</p>`, html.EscapeString(help))
		}
		if fieldError {
			fmt.Fprintf(&body, `<p class="field-error" id="%s-error" role="alert">%s</p>`, html.EscapeString(fieldID), html.EscapeString(problem))
		}
		body.WriteString(`</div>`)
	}
	if section != "" {
		body.WriteString(`</section>`)
	}
	for _, rateSection := range []string{"read", "write", "health", "strict", "auth_failures", "file_upload", "global"} {
		fmt.Fprintf(&body, `<section class="section-card"><h2>Rate limit: %s</h2>`, html.EscapeString(rateSection))
		for _, key := range rateLimitFields {
			if !strings.HasPrefix(key, "limit."+rateSection+".") && (rateSection != "global" || key != "limit.global_burst") {
				continue
			}
			label, help, isWindow := rateLimitFieldDescription(key)
			id := strings.ReplaceAll(key, ".", "-")
			max := 1_000_000
			if isWindow {
				max = 86_400
				help += " Effective value: " + rateLimitWindowDisplay(rateLimitInt(values[key])) + "."
			}
			fmt.Fprintf(&body, `<div class="form-field"><label for="%s">%s</label><input class="input" id="%s" name="%s" type="number" min="1" max="%d" step="1" required value="%d"><p class="field-help">%s</p></div>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(key), max, rateLimitInt(values[key]), html.EscapeString(help))
		}
		body.WriteString(`</section>`)
	}
	body.WriteString(`<button class="btn btn-primary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.security.settings.save")) + `</button></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: status, Title: translateAdmin(r, "admin.security.settings.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-settings", Status: translateAdmin(r, "admin.security.settings.status"), Content: template.HTML(body.String())})
}

func securitySectionTranslationKey(section string) string {
	switch section {
	case "Account lockout":
		return "admin.security.settings.section.lockout"
	case "IP blocking":
		return "admin.security.settings.section.ip_block"
	default:
		return "admin.security.settings.section.security"
	}
}

func (s *Server) adminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.currentSecuritySettings())}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.UseNumber()
	var input map[string]any
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one valid security settings object."))
		return
	}
	values, err := parseSecuritySettingsJSON(flattenSettings(input))
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if errors.Is(err, errUnknownSecuritySetting) {
			status = http.StatusBadRequest
			code = "UNKNOWN_SETTING"
		}
		writeJSON(w, status, apiError(code, err.Error()))
		return
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one security setting."))
		return
	}
	if err := s.validateSecurityAdminPath(values); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if err := s.saveSecuritySettings(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Security settings could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.currentSecuritySettings())}})
}

func (s *Server) saveAdminSecuritySettingsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.renderAdminSecuritySettingsPage(w, r, admin, nil, "The security settings form could not be read.", http.StatusBadRequest)
		return
	}
	values, err := parseSecuritySettings(r.Form)
	if err != nil {
		s.renderAdminSecuritySettingsPage(w, r, admin, mergeRateLimitValues(s.currentSecuritySettings(), securityValuesForDisplay(values)), err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.validateSecurityAdminPath(values); err != nil {
		s.renderAdminSecuritySettingsPage(w, r, admin, mergeRateLimitValues(s.currentSecuritySettings(), securityValuesForDisplay(values)), err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.saveSecuritySettings(values); err != nil {
		s.renderAdminSecuritySettingsPage(w, r, admin, s.currentSecuritySettings(), "Security settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/settings?saved=1", http.StatusSeeOther)
}

func (s *Server) currentSecuritySettings() map[string]any {
	values := make(map[string]any, len(securitySettingDefaults)+len(rateLimitDefaults))
	for key, value := range securitySettingDefaults {
		values[key] = value
	}
	for key, value := range rateLimitDefaults {
		values[key] = value
	}
	settings := s.adminRateLimitSettings()
	for key, value := range settings {
		values[key] = value
	}
	s.settingsMu.RLock()
	for key := range securitySettingDefaults {
		if value, ok := s.options.ServerSettings[key]; ok {
			values[key] = value
		}
	}
	s.settingsMu.RUnlock()
	for _, field := range securitySettingFields {
		if field.kind == "duration" {
			values[field.key] = securityDurationSeconds(values[field.key])
		}
	}
	return values
}

var errUnknownSecuritySetting = errors.New("unknown security setting")

func parseSecuritySettings(input map[string][]string) (map[string]any, error) {
	fields := make(map[string]securitySettingField, len(securitySettingFields)+len(rateLimitFields))
	for _, field := range securitySettingFields {
		fields[field.key] = field
	}
	for _, key := range rateLimitFields {
		fields[key] = securitySettingField{key: key, kind: "number", min: 1}
	}
	values := make(map[string]any)
	rateValues := make(map[string][]string)
	for key, raw := range input {
		if key == "csrf_token" {
			continue
		}
		field, ok := fields[key]
		if !ok {
			return values, fmt.Errorf("%w: %q", errUnknownSecuritySetting, key)
		}
		if strings.HasPrefix(key, "limit.") {
			rateValues[key] = raw
			continue
		}
		if field.kind == "bool" {
			values[key] = containsValue(raw, "true")
			continue
		}
		if len(raw) != 1 {
			return values, fmt.Errorf("%s must be a single value", key)
		}
		if field.kind == "text" {
			values[key] = strings.TrimSpace(raw[0])
			continue
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(raw[0]), 10, 64)
		if err != nil || parsed < field.min {
			return values, fmt.Errorf("%s must be an integer of at least %d", key, field.min)
		}
		values[key] = parsed
	}
	if len(rateValues) > 0 {
		parsed, err := parseRateLimitValues(rateValues, false)
		if err != nil {
			return values, err
		}
		for key, value := range parsed {
			values[key] = value
		}
	}
	return validateSecuritySettingValues(values)
}

func (s *Server) validateSecurityAdminPath(values map[string]any) error {
	value, ok := values["server.admin_path"].(string)
	if !ok || value == s.adminPath {
		return nil
	}
	for _, route := range s.registry.Routes() {
		if route.Kind != "page" || !strings.HasPrefix(route.Path, "/server/") || strings.HasPrefix(route.Path, "/server/"+s.adminPath) {
			continue
		}
		if strings.HasPrefix(route.Path, "/server/"+value) {
			return fmt.Errorf("server.admin_path conflicts with existing route %q", route.Path)
		}
	}
	return nil
}

func parseSecuritySettingsJSON(input map[string]any) (map[string]any, error) {
	flattened := make(map[string]any)
	var flatten func(string, any)
	flatten = func(prefix string, raw any) {
		if nested, ok := raw.(map[string]any); ok {
			for key, value := range nested {
				name := key
				if prefix != "" {
					name = prefix + "." + key
				}
				flatten(name, value)
			}
			return
		}
		flattened[prefix] = raw
	}
	for key, value := range input {
		flatten(key, value)
	}
	input = flattened
	fields := make(map[string]securitySettingField, len(securitySettingFields)+len(rateLimitFields))
	for _, field := range securitySettingFields {
		fields[field.key] = field
	}
	for _, key := range rateLimitFields {
		fields[key] = securitySettingField{key: key, kind: "number", min: 1}
	}
	values := make(map[string]any, len(input))
	rateFields := make(map[string][]string)
	for key, raw := range input {
		field, ok := fields[key]
		if !ok {
			return values, fmt.Errorf("%w: %q", errUnknownSecuritySetting, key)
		}
		if strings.HasPrefix(key, "limit.") {
			rateFields[key] = []string{fmt.Sprint(raw)}
			continue
		}
		switch field.kind {
		case "text":
			value, ok := raw.(string)
			if !ok {
				return values, fmt.Errorf("%s must be text", key)
			}
			values[key] = strings.TrimSpace(value)
		case "bool":
			value, ok := raw.(bool)
			if !ok {
				return values, fmt.Errorf("%s must be a boolean", key)
			}
			values[key] = value
		case "number", "duration":
			value, valid := rateLimitNumber(raw)
			if !valid || int64(value) < field.min {
				return values, fmt.Errorf("%s must be an integer of at least %d", key, field.min)
			}
			values[key] = value
		}
	}
	if len(rateFields) > 0 {
		parsed, err := parseRateLimitValues(rateFields, false)
		if err != nil {
			return values, err
		}
		for key, value := range parsed {
			values[key] = value
		}
	}
	return validateSecuritySettingValues(values)
}

func validateSecuritySettingValues(values map[string]any) (map[string]any, error) {
	for key, value := range values {
		switch key {
		case "server.admin_path":
			text, ok := value.(string)
			if !ok || !config.ValidAdminPath(text) {
				return values, errors.New("server.admin_path must be a non-reserved 2–32 character lowercase path segment")
			}
		case "web.cors":
			text, ok := value.(string)
			if !ok || !validCORSPolicy(text) {
				return values, errors.New("web.cors must be *, a comma-separated origin list, or empty")
			}
		case "web.hsts.max_age_seconds":
			if !validSettingInteger(value, 0) {
				return values, errors.New("web.hsts.max_age_seconds must be a non-negative integer")
			}
		}
		for _, field := range securitySettingFields {
			if field.key == key && field.kind == "duration" && key != "web.hsts.max_age_seconds" {
				seconds := securityDurationSeconds(value)
				if !validateSecurityDuration(seconds) {
					return values, fmt.Errorf("%s is outside the supported duration range", key)
				}
				break
			}
		}
	}
	return encodeSecurityDurations(values), nil
}

func encodeSecurityDurations(values map[string]any) map[string]any {
	encoded := make(map[string]any, len(values))
	for key, value := range values {
		for _, field := range securitySettingFields {
			if field.key == key && field.kind == "duration" && key != "web.hsts.max_age_seconds" {
				seconds, _ := rateLimitNumber(value)
				value = formatSecurityDuration(time.Duration(seconds) * time.Second)
				break
			}
		}
		encoded[key] = value
	}
	return encoded
}

func securityDurationSeconds(value any) int64 {
	switch typed := value.(type) {
	case string:
		if strings.HasSuffix(typed, "d") {
			days, err := strconv.ParseInt(strings.TrimSuffix(typed, "d"), 10, 64)
			if err == nil && days >= 0 && days <= int64((time.Duration(1<<63-1))/time.Hour/24) {
				return days * 24 * 60 * 60
			}
		}
		duration, err := time.ParseDuration(typed)
		if err == nil && duration >= 0 {
			return int64(duration / time.Second)
		}
	case int:
		return int64(typed)
	case int64:
		return typed
	case json.Number:
		parsed, _ := typed.Int64()
		return parsed
	}
	return 0
}

func securityDurationDisplay(seconds int64) string {
	return fmt.Sprintf("%d seconds (%s)", seconds, humanDuration(time.Duration(seconds)*time.Second))
}

func formatSecurityDuration(value time.Duration) string {
	seconds := int64(value / time.Second)
	for _, unit := range []struct {
		seconds int64
		name    string
	}{{86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}} {
		if seconds > 0 && seconds%unit.seconds == 0 {
			return strconv.FormatInt(seconds/unit.seconds, 10) + unit.name
		}
	}
	return "0s"
}

func validSettingInteger(value any, min int64) bool {
	parsed, ok := rateLimitNumber(value)
	return ok && int64(parsed) >= min
}

func securityValuesForDisplay(values map[string]any) map[string]any {
	display := make(map[string]any, len(values))
	for key, value := range values {
		if strings.HasPrefix(key, "limit.") {
			display[key] = value
			continue
		}
		for _, field := range securitySettingFields {
			if field.key == key && field.kind == "duration" {
				display[key] = value
				break
			}
		}
	}
	return display
}

func (s *Server) saveSecuritySettings(values map[string]any) error {
	if s.options.SaveServerSettings == nil {
		return errors.New("security settings persistence is unavailable")
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	if err := s.applySavedSettings(values); err != nil {
		return err
	}
	if policy, ok := values["web.cors"].(string); ok {
		s.settingsMu.Lock()
		s.options.CORSPolicy = policy
		s.options.CORSConfigured = true
		s.settingsMu.Unlock()
	}
	if s.options.RateLimiter != nil {
		settings := s.currentSecuritySettings()
		limits := ratelimit.DefaultLimits()
		for name, class := range map[string]ratelimit.Class{"read": ratelimit.Read, "write": ratelimit.Write, "health": ratelimit.Health, "strict": ratelimit.Strict, "auth_failures": ratelimit.AuthFailures, "file_upload": ratelimit.FileUpload} {
			limits[class] = ratelimit.Limit{Requests: rateLimitInt(settings["limit."+name+".requests"]), Window: time.Duration(rateLimitInt(settings["limit."+name+".window"])) * time.Second}
		}
		limits[ratelimit.AuthPrefix] = ratelimit.Limit{Requests: rateLimitInt(settings["limit.auth_failures.prefix_requests"]), Window: limits[ratelimit.AuthFailures].Window}
		limits[ratelimit.AuthGlobal] = ratelimit.Limit{Requests: rateLimitInt(settings["limit.auth_failures.global_requests"]), Window: limits[ratelimit.AuthFailures].Window}
		global := limits[ratelimit.GlobalBurst]
		global.Requests = rateLimitInt(settings["limit.global_burst"])
		limits[ratelimit.GlobalBurst] = global
		return s.options.RateLimiter.SetLimits(limits)
	}
	return nil
}

func validateSecurityDuration(seconds int64) bool {
	return seconds > 0 && seconds <= int64((time.Duration(1<<63-1))/time.Second)
}
