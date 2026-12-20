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

	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/storage"
)

var rateLimitFields = []string{
	"limit.read.requests", "limit.read.window",
	"limit.write.requests", "limit.write.window",
	"limit.health.requests", "limit.health.window",
	"limit.strict.requests", "limit.strict.window",
	"limit.auth_failures.requests", "limit.auth_failures.window",
	"limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests",
	"limit.file_upload.requests", "limit.file_upload.window",
	"limit.global_burst",
}

var rateLimitDefaults = func() map[string]any {
	limits := ratelimit.DefaultLimits()
	return map[string]any{
		"limit.read.requests":                 limits[ratelimit.Read].Requests,
		"limit.read.window":                   int(limits[ratelimit.Read].Window / time.Second),
		"limit.write.requests":                limits[ratelimit.Write].Requests,
		"limit.write.window":                  int(limits[ratelimit.Write].Window / time.Second),
		"limit.health.requests":               limits[ratelimit.Health].Requests,
		"limit.health.window":                 int(limits[ratelimit.Health].Window / time.Second),
		"limit.strict.requests":               limits[ratelimit.Strict].Requests,
		"limit.strict.window":                 int(limits[ratelimit.Strict].Window / time.Second),
		"limit.auth_failures.requests":        limits[ratelimit.AuthFailures].Requests,
		"limit.auth_failures.window":          int(limits[ratelimit.AuthFailures].Window / time.Second),
		"limit.auth_failures.prefix_requests": limits[ratelimit.AuthPrefix].Requests,
		"limit.auth_failures.global_requests": limits[ratelimit.AuthGlobal].Requests,
		"limit.file_upload.requests":          limits[ratelimit.FileUpload].Requests,
		"limit.file_upload.window":            int(limits[ratelimit.FileUpload].Window / time.Second),
		"limit.global_burst":                  limits[ratelimit.GlobalBurst].Requests,
	}
}()

func (s *Server) adminRateLimitPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminRateLimitPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminRateLimitPage(w, r, admin, nil, "")
}

func (s *Server) renderAdminRateLimitPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, values map[string]any, problem string) {
	status := http.StatusOK
	if problem != "" {
		status = http.StatusUnprocessableEntity
	}
	s.renderAdminRateLimitPageStatus(w, r, admin, values, problem, status)
}

func (s *Server) renderAdminRateLimitPageStatus(w http.ResponseWriter, r *http.Request, admin storage.Admin, values map[string]any, problem string, status int) {
	if values == nil {
		values = s.adminRateLimitSettings()
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.security.ratelimit.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.security.ratelimit.lead")) + `</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.security.ratelimit.saved")) + `</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/security/ratelimit"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	for _, section := range []struct {
		name, title string
		fields      []string
	}{
		{name: "read", title: "Read requests", fields: []string{"limit.read.requests", "limit.read.window"}},
		{name: "write", title: "Write requests", fields: []string{"limit.write.requests", "limit.write.window"}},
		{name: "health", title: "Health and status", fields: []string{"limit.health.requests", "limit.health.window"}},
		{name: "strict", title: "Strict token actions", fields: []string{"limit.strict.requests", "limit.strict.window"}},
		{name: "auth_failures", title: "Failed authentication", fields: []string{"limit.auth_failures.requests", "limit.auth_failures.window", "limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests"}},
		{name: "file_upload", title: "File uploads", fields: []string{"limit.file_upload.requests", "limit.file_upload.window"}},
		{name: "global", title: "Global burst ceiling", fields: []string{"limit.global_burst"}},
	} {
		sectionTitle := translateAdminFallback(r, "admin.security.ratelimit.section."+section.name, section.title)
		fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="ratelimit-%s"><h2 id="ratelimit-%s">%s</h2>`, html.EscapeString(section.name), html.EscapeString(section.name), html.EscapeString(sectionTitle))
		for _, key := range section.fields {
			label, help, isWindow := rateLimitFieldDescription(key)
			prefix := "admin.security.ratelimit.fields." + strings.ReplaceAll(key, ".", "_") + "."
			label = translateAdminFallback(r, prefix+"label", label)
			help = translateAdminFallback(r, prefix+"help", help)
			if isWindow {
				duration := rateLimitWindowDisplay(rateLimitInt(values[key]))
				help += " " + strings.ReplaceAll(translateAdmin(r, "admin.security.ratelimit.effective_value"), "{duration}", duration)
			}
			id := strings.ReplaceAll(key, ".", "-")
			fieldError := problem != "" && strings.Contains(problem, key)
			invalid := ""
			if fieldError {
				invalid = ` aria-invalid="true" aria-describedby="` + html.EscapeString(id) + `-error"`
			}
			max := 1_000_000
			if isWindow {
				max = 86_400
			}
			fmt.Fprintf(&body, `<div class="form-field"><label for="%s">%s</label><input class="input" id="%s" name="%s" type="number" min="1" max="%d" step="1" required value="%d"%s><p class="field-help">%s</p>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(key), max, rateLimitInt(values[key]), invalid, html.EscapeString(help))
			if fieldError {
				fmt.Fprintf(&body, `<p class="field-error" id="%s-error" role="alert">%s</p>`, html.EscapeString(id), html.EscapeString(problem))
			}
			body.WriteString(`</div>`)
		}
		body.WriteString(`</section>`)
	}
	body.WriteString(`<button class="btn btn-primary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.security.ratelimit.save")) + `</button></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: status, Title: translateAdmin(r, "admin.security.ratelimit.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-ratelimit", Status: translateAdmin(r, "admin.security.ratelimit.status"), Content: template.HTML(body.String())})
}

func rateLimitFieldDescription(key string) (string, string, bool) {
	switch key {
	case "limit.read.requests":
		return "Read requests per window", "GET and HEAD requests per IP for anonymous clients or per token for authenticated API clients.", false
	case "limit.read.window":
		return "Read window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.write.requests":
		return "Write requests per window", "POST, PUT, PATCH, and DELETE requests per IP for anonymous clients or per token or account for authenticated clients.", false
	case "limit.write.window":
		return "Write window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.health.requests":
		return "Health requests per window", "Health and status requests per IP for anonymous clients or per token/account for authenticated clients.", false
	case "limit.health.window":
		return "Health window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.strict.requests":
		return "Strict actions per window", "Token issue, reveal, rotate, revoke, and restore attempts. Anonymous restore uses a per-IP budget; authenticated actions use a per-owner budget.", false
	case "limit.strict.window":
		return "Strict window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.auth_failures.requests":
		return "Failed authentications per IP", "Failed authentications are counted per IP. At the limit, all requests from that IP receive 429 until the sliding-window count falls below the limit; successful requests do not reset it.", false
	case "limit.auth_failures.window":
		return "Authentication window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.auth_failures.prefix_requests":
		return "Failures per token prefix", "Failed comparisons against one existing token prefix across all IP addresses. A valid token is never blocked by this budget.", false
	case "limit.auth_failures.global_requests":
		return "Failed attempts server-wide", "Failed authentication attempts shared across the server. A valid token is never blocked by this budget.", false
	case "limit.file_upload.requests":
		return "Uploads per window", "Per authenticated principal and client IP.", false
	case "limit.file_upload.window":
		return "Upload window (seconds)", "Sliding-window duration in seconds, from 1 to 86,400.", true
	case "limit.global_burst":
		return "Global requests per minute", "Absolute ceiling per IP for anonymous clients or per token for authenticated API clients, across endpoint classes.", false
	default:
		return key, "", false
	}
}

func rateLimitWindowDisplay(seconds int) string {
	return fmt.Sprintf("%d seconds (%s)", seconds, humanDuration(time.Duration(seconds)*time.Second))
}

func (s *Server) adminRateLimitSettings() map[string]any {
	settings := make(map[string]any, len(rateLimitDefaults))
	for key, value := range rateLimitDefaults {
		settings[key] = value
	}
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	for _, key := range rateLimitFields {
		if value, ok := s.options.ServerSettings[key]; ok {
			if parsed, valid := rateLimitNumber(value); valid && parsed >= 1 && parsed <= 1_000_000 {
				if strings.HasSuffix(key, ".window") && parsed > 86_400 {
					continue
				}
				settings[key] = parsed
			}
		}
	}
	return settings
}

func (s *Server) saveAdminRateLimitPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.renderAdminRateLimitPage(w, r, admin, nil, "The rate-limit form could not be read.")
		return
	}
	values, err := parseRateLimitValues(r.Form, true)
	if err != nil {
		s.renderAdminRateLimitPage(w, r, admin, mergeRateLimitValues(s.adminRateLimitSettings(), values), err.Error())
		return
	}
	if err := s.saveRateLimitValues(values); err != nil {
		s.renderAdminRateLimitPageStatus(w, r, admin, mergeRateLimitValues(s.adminRateLimitSettings(), values), "Rate-limit settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/ratelimit?saved=1", http.StatusSeeOther)
}

func (s *Server) adminRateLimitAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminRateLimitSettings())}})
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
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid rate-limit settings object."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one rate-limit settings object."))
		return
	}
	values, err := parseRateLimitValuesJSON(flattenSettings(input))
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if errors.Is(err, errUnknownRateLimitField) {
			status = http.StatusBadRequest
			code = "UNKNOWN_SETTING"
		}
		writeJSON(w, status, apiError(code, err.Error()))
		return
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one rate-limit setting."))
		return
	}
	if err := s.saveRateLimitValues(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Rate-limit settings could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminRateLimitSettings())}})
}

var errUnknownRateLimitField = errors.New("unknown rate-limit setting")

func parseRateLimitValues(input map[string][]string, form bool) (map[string]any, error) {
	values := make(map[string]any)
	allowed := make(map[string]struct{}, len(rateLimitFields))
	for _, key := range rateLimitFields {
		allowed[key] = struct{}{}
	}
	for key, raw := range input {
		if key == "csrf_token" && form {
			continue
		}
		if _, ok := allowed[key]; !ok {
			return values, fmt.Errorf("%w: %q", errUnknownRateLimitField, key)
		}
		if len(raw) != 1 {
			return values, fmt.Errorf("%s must be a single integer value", key)
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(raw[0]))
		if err != nil || parsed < 1 || parsed > 1_000_000 || strings.HasSuffix(key, ".window") && parsed > 86_400 {
			return values, fmt.Errorf("%s must be an integer from 1 to %d", key, rateLimitMaximum(key))
		}
		values[key] = parsed
	}
	return values, nil
}

func parseRateLimitValuesJSON(input map[string]any) (map[string]any, error) {
	values := make(map[string]any)
	allowed := make(map[string]struct{}, len(rateLimitFields))
	for _, key := range rateLimitFields {
		allowed[key] = struct{}{}
	}
	for key, raw := range input {
		if _, ok := allowed[key]; !ok {
			return values, fmt.Errorf("%w: %q", errUnknownRateLimitField, key)
		}
		parsed, valid := rateLimitNumber(raw)
		if !valid || parsed < 1 || parsed > 1_000_000 || strings.HasSuffix(key, ".window") && parsed > 86_400 {
			return values, fmt.Errorf("%s must be an integer from 1 to %d", key, rateLimitMaximum(key))
		}
		values[key] = parsed
	}
	return values, nil
}

func rateLimitNumber(value any) (int, bool) {
	switch typed := value.(type) {
	case int:
		return typed, true
	case int64:
		return int(typed), int64(int(typed)) == typed
	case float64:
		return int(typed), float64(int(typed)) == typed
	case json.Number:
		parsed, err := typed.Int64()
		return int(parsed), err == nil && int64(int(parsed)) == parsed
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(typed))
		return parsed, err == nil
	default:
		return 0, false
	}
}

func rateLimitInt(value any) int {
	parsed, _ := rateLimitNumber(value)
	return parsed
}

func rateLimitMaximum(key string) int {
	if strings.HasSuffix(key, ".window") {
		return 86_400
	}
	return 1_000_000
}

func mergeRateLimitValues(current, updates map[string]any) map[string]any {
	merged := make(map[string]any, len(current)+len(updates))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range updates {
		merged[key] = value
	}
	return merged
}

func (s *Server) saveRateLimitValues(values map[string]any) error {
	if s.options.SaveServerSettings == nil {
		return errors.New("settings persistence is unavailable")
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	if err := s.applySavedSettings(values); err != nil {
		return err
	}
	if s.options.RateLimiter == nil {
		return nil
	}
	settings := s.adminRateLimitSettings()
	limits := ratelimit.DefaultLimits()
	for className, class := range map[string]ratelimit.Class{"read": ratelimit.Read, "write": ratelimit.Write, "health": ratelimit.Health, "strict": ratelimit.Strict, "auth_failures": ratelimit.AuthFailures, "file_upload": ratelimit.FileUpload} {
		requests := rateLimitInt(settings["limit."+className+".requests"])
		window := rateLimitInt(settings["limit."+className+".window"])
		limits[class] = ratelimit.Limit{Requests: requests, Window: time.Duration(window) * time.Second}
	}
	limits[ratelimit.AuthPrefix] = ratelimit.Limit{Requests: rateLimitInt(settings["limit.auth_failures.prefix_requests"]), Window: limits[ratelimit.AuthFailures].Window}
	limits[ratelimit.AuthGlobal] = ratelimit.Limit{Requests: rateLimitInt(settings["limit.auth_failures.global_requests"]), Window: limits[ratelimit.AuthFailures].Window}
	global := limits[ratelimit.GlobalBurst]
	global.Requests = rateLimitInt(settings["limit.global_burst"])
	limits[ratelimit.GlobalBurst] = global
	return s.options.RateLimiter.SetLimits(limits)
}
