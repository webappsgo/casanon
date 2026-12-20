package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

var editableMetricsSettings = []string{
	"metrics.enabled", "metrics.root.enabled", "metrics.include_system", "metrics.include_runtime", "metrics.allow_unauthenticated",
}

func (s *Server) adminMetrics(w http.ResponseWriter, r *http.Request, admin storage.Admin, shownToken string) {
	settings := s.serverSettings()
	csrf := adminCSRFValue(r)
	var content strings.Builder
	content.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.metrics.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.metrics.lead")) + `</p></header>`)
	content.WriteString(`<form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/metrics"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.metrics.settings")) + `</h2>`)
	labels := map[string]string{
		"metrics.enabled": translateAdmin(r, "admin.metrics.enable"), "metrics.root.enabled": translateAdmin(r, "admin.metrics.root_aliases"),
		"metrics.include_system": translateAdmin(r, "admin.metrics.include_system"), "metrics.include_runtime": translateAdmin(r, "admin.metrics.include_runtime"),
		"metrics.allow_unauthenticated": translateAdmin(r, "admin.metrics.allow_unauthenticated"),
	}
	for _, key := range editableMetricsSettings {
		value, ok := settings[key].(bool)
		if !ok {
			value = metricSettingDefault(s.options, key)
		}
		fmt.Fprintf(&content, `<input type="hidden" name="%s_present" value="1"><label class="checkbox-row"><input type="checkbox" name="%s" value="true" %s> %s</label>`, html.EscapeString(key), html.EscapeString(key), checked(value), html.EscapeString(labels[key]))
	}
	content.WriteString(`<p>` + html.EscapeString(translateAdmin(r, "admin.metrics.settings_help")) + `</p><button class="btn btn-primary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.metrics.save_settings")) + `</button></section></form>`)
	s.settingsMu.RLock()
	metricsEnabled := s.options.MetricsEnabled
	rootEnabled := s.options.MetricsRootEnabled
	prometheusTokenSet := s.options.MetricsPrometheusToken != ""
	grafanaTokenSet := s.options.MetricsGrafanaToken != ""
	lokiTokenSet := s.options.MetricsLokiToken != ""
	s.settingsMu.RUnlock()
	prometheusPath := "/server/metrics"
	if rootEnabled {
		prometheusPath = "/metrics"
	}
	prometheusURL, absolute := BuildAbsoluteURL(r, prometheusPath)
	if !absolute {
		prometheusURL = BuildURL(r, prometheusPath)
	}
	if prometheusURL == "" {
		prometheusURL = prometheusPath
	}
	content.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.metrics.endpoint_status")) + `</h2><dl>`)
	endpointStatus := translateAdmin(r, "admin.metrics.enabled")
	if !metricsEnabled {
		endpointStatus = translateAdmin(r, "admin.metrics.disabled")
	}
	for _, endpoint := range []struct{ path, label string }{
		{"/server/metrics", translateAdmin(r, "admin.metrics.prometheus")}, {"/server/metrics/grafana", translateAdmin(r, "admin.metrics.grafana_dashboard")}, {"/server/metrics/loki", translateAdmin(r, "admin.metrics.loki_status")},
	} {
		fmt.Fprintf(&content, `<div><dt>%s</dt><dd><code>%s</code> — %s</dd></div>`, html.EscapeString(endpoint.label), html.EscapeString(endpoint.path), endpointStatus)
	}
	rootStatus := translateAdmin(r, "admin.metrics.disabled")
	if metricsEnabled && rootEnabled {
		rootStatus = translateAdmin(r, "admin.metrics.enabled")
	}
	fmt.Fprintf(&content, `<div><dt>%s</dt><dd><code>/metrics</code> — %s</dd></div></dl><p>%s: Prometheus %s, Grafana %s, Loki %s.</p></section>`, html.EscapeString(translateAdmin(r, "admin.metrics.root_alias")), rootStatus, html.EscapeString(translateAdmin(r, "admin.metrics.credentials")), tokenStatusTranslated(r, prometheusTokenSet), tokenStatusTranslated(r, grafanaTokenSet), tokenStatusTranslated(r, lokiTokenSet))
	content.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.metrics.service_tokens")) + `</h2><p>` + html.EscapeString(translateAdmin(r, "admin.metrics.tokens_help")) + `</p>`)
	for _, service := range []struct{ id, label string }{{"prometheus", "Prometheus"}, {"grafana", "Grafana"}, {"loki", "Loki status"}} {
		serviceLabel := translateAdmin(r, "admin.metrics.service."+service.id)
		fmt.Fprintf(&content, `<form class="stack" method="post" action="/server/%s/metrics"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="token_service" value="%s"><label for="metrics-token-%s">%s</label><input class="input" id="metrics-token-%s" name="token" type="password" autocomplete="new-password" placeholder="xxxxx"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(csrf), service.id, service.id, html.EscapeString(strings.NewReplacer("{service}", serviceLabel).Replace(translateAdmin(r, "admin.metrics.token_label"))), service.id, html.EscapeString(strings.NewReplacer("{service}", serviceLabel).Replace(translateAdmin(r, "admin.metrics.token_save"))))
	}
	fmt.Fprintf(&content, `<p>%s: <code>%s</code></p></section>`, html.EscapeString(translateAdmin(r, "admin.metrics.scrape_url")), html.EscapeString(prometheusURL))
	if shownToken != "" {
		content.WriteString(`<section class="section-card" aria-labelledby="new-metrics-token"><h2 id="new-metrics-token">` + html.EscapeString(translateAdmin(r, "admin.metrics.new_token")) + `</h2><p>` + html.EscapeString(translateAdmin(r, "admin.metrics.copy_once")) + `</p><output class="api-token"><code>` + html.EscapeString(shownToken) + `</code></output></section>`)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.metrics.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "metrics", Content: template.HTML(content.String())})
}

func tokenStatusTranslated(r *http.Request, set bool) string {
	if set {
		return translateAdmin(r, "admin.metrics.configured")
	}
	return translateAdmin(r, "admin.metrics.missing")
}

func metricSettingDefault(options Options, key string) bool {
	switch key {
	case "metrics.enabled":
		return options.MetricsEnabled
	case "metrics.root.enabled":
		return options.MetricsRootEnabled
	case "metrics.include_system":
		return options.MetricsIncludeSystem
	case "metrics.include_runtime":
		return options.MetricsIncludeRuntime
	case "metrics.allow_unauthenticated":
		return options.MetricsAllowUnauthenticated
	default:
		return false
	}
}

func (s *Server) saveAdminMetrics(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if service := r.FormValue("token_service"); service != "" {
		if s.options.SaveMetricsToken == nil {
			http.Error(w, translateAdmin(r, "admin.metrics.error.tokens_unavailable"), http.StatusServiceUnavailable)
			return
		}
		token, err := s.options.SaveMetricsToken(service, r.FormValue("token"))
		if err != nil {
			http.Error(w, translateAdmin(r, "admin.metrics.error.token_save"), http.StatusUnprocessableEntity)
			return
		}
		s.settingsMu.Lock()
		switch service {
		case "prometheus":
			s.options.MetricsPrometheusToken = token
		case "grafana":
			s.options.MetricsGrafanaToken = token
		case "loki":
			s.options.MetricsLokiToken = token
		}
		s.settingsMu.Unlock()
		s.adminMetrics(w, r, admin, token)
		return
	}
	values := make(map[string]any, len(editableMetricsSettings))
	for _, key := range editableMetricsSettings {
		if r.FormValue(key+"_present") != "1" {
			http.Error(w, translateAdmin(r, "admin.metrics.error.incomplete"), http.StatusUnprocessableEntity)
			return
		}
		values[key] = containsValue(r.Form[key], "true")
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, translateAdmin(r, "admin.metrics.error.settings_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		http.Error(w, translateAdmin(r, "admin.metrics.error.settings_save"), http.StatusServiceUnavailable)
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		http.Error(w, translateAdmin(r, "admin.metrics.error.settings_apply"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/metrics?saved=1", http.StatusSeeOther)
}

func (s *Server) adminMetricsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"settings": map[string]any{"metrics": nestedSettings(s.serverSettings())["metrics"]},
			"tokens":   map[string]string{"prometheus": "xxxxx", "grafana": "xxxxx", "loki": "xxxxx"},
		}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var input struct {
		Settings         map[string]any `json:"settings"`
		RegenerateTokens []string       `json:"regenerate_tokens"`
	}
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide valid metrics settings."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one metrics settings object."))
		return
	}
	values, err := flattenMetricSettings(input.Settings)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if len(values) == 0 && len(input.RegenerateTokens) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide metrics settings or tokens to regenerate."))
		return
	}
	previous := s.serverSettings()
	if len(values) > 0 {
		if s.options.SaveServerSettings == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Metrics settings cannot be saved in this process."))
			return
		}
		if err := s.options.SaveServerSettings(values); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Metrics settings could not be saved."))
			return
		}
		if err := s.applySavedSettings(values); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Metrics settings were saved but could not be applied."))
			return
		}
	}
	tokens := make(map[string]string)
	for _, service := range input.RegenerateTokens {
		if service != "prometheus" && service != "grafana" && service != "loki" {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Only Prometheus, Grafana, and Loki status tokens can be regenerated."))
			return
		}
		if _, exists := tokens[service]; exists {
			continue
		}
		if s.options.SaveMetricsToken == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_UNAVAILABLE", "Metrics tokens cannot be updated in this process."))
			return
		}
		token, err := s.options.SaveMetricsToken(service, "")
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_WRITE_FAILED", "Metrics token could not be saved."))
			return
		}
		tokens[service] = token
		s.settingsMu.Lock()
		switch service {
		case "prometheus":
			s.options.MetricsPrometheusToken = token
		case "grafana":
			s.options.MetricsGrafanaToken = token
		case "loki":
			s.options.MetricsLokiToken = token
		}
		s.settingsMu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"settings":         map[string]any{"metrics": nestedSettings(s.serverSettings())["metrics"]},
		"restart_required": serverSettingsRequireRestart(previous, values), "tokens": tokens,
	}})
}

func flattenMetricSettings(input map[string]any) (map[string]any, error) {
	values := make(map[string]any)
	for key, raw := range input {
		if key == "root" {
			group, ok := raw.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("metrics.root must be an object")
			}
			for name, value := range group {
				values["metrics.root."+name] = value
			}
			continue
		}
		values["metrics."+key] = raw
	}
	allowed := make(map[string]struct{}, len(editableMetricsSettings))
	for _, key := range editableMetricsSettings {
		allowed[key] = struct{}{}
	}
	for key, value := range values {
		if _, ok := allowed[key]; !ok {
			return nil, fmt.Errorf("unknown metrics setting %q", key)
		}
		if _, ok := value.(bool); !ok {
			return nil, fmt.Errorf("%s must be a boolean", key)
		}
	}
	return values, nil
}
