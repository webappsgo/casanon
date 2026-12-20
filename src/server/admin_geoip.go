package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/geoip"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) geoIPPolicy() geoip.Policy {
	s.geoipPolicyMu.RLock()
	defer s.geoipPolicyMu.RUnlock()
	return s.geoipPolicy
}

func (s *Server) setGeoIPPolicy(policy geoip.Policy) {
	s.geoipPolicyMu.Lock()
	s.geoipPolicy = policy
	s.geoipPolicyMu.Unlock()
}

func (s *Server) adminGeoIPPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminGeoIPPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminGeoIP(w, r, admin, s.geoIPPolicy(), "")
}

func (s *Server) renderAdminGeoIP(w http.ResponseWriter, r *http.Request, admin storage.Admin, policy geoip.Policy, problem string) {
	s.renderAdminGeoIPStatus(w, r, admin, policy, problem, http.StatusOK)
}

func (s *Server) renderAdminGeoIPStatus(w http.ResponseWriter, r *http.Request, admin storage.Admin, policy geoip.Policy, problem string, status int) {
	w.WriteHeader(status)
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.geoip.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.geoip.lead")) + `</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(geoIPPageMessage(r, problem)))
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.geoip.saved")) + `</p>`)
	}
	if s.options.GeoIPManager == nil {
		body.WriteString(`<p class="status-banner status-warning" role="status">` + html.EscapeString(translateAdmin(r, "admin.geoip.unavailable")) + `</p>`)
	} else {
		body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.geoip.databases")) + `</h2><ul>`)
		for _, state := range s.options.GeoIPManager.States(time.Now()) {
			fmt.Fprintf(&body, `<li><strong><code translate="no">%s</code></strong>: %s; <code translate="no">%s</code>; %s %d; %d bytes</li>`, html.EscapeString(state.File), html.EscapeString(geoIPDatabaseStatus(r, state.Status)), html.EscapeString(state.DatabaseType), html.EscapeString(translateAdmin(r, "admin.geoip.build")), state.BuildEpoch, state.Size)
		}
		body.WriteString(`</ul></section>`)
	}
	if notice := r.URL.Query().Get("updated"); notice == "1" {
		body.WriteString(`<p class="status-banner" role="status">` + html.EscapeString(translateAdmin(r, "admin.geoip.update_requested")) + `</p>`)
	}
	body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.geoip.apply_preset")) + `</h2><div class="form-group"><label for="geoip-preset-choice">` + html.EscapeString(translateAdmin(r, "admin.geoip.preset")) + `</label><select class="input" id="geoip-preset-choice" data-geoip-preset><option value="">` + html.EscapeString(translateAdmin(r, "admin.geoip.choose_preset")) + `</option>`)
	var presetNames []string
	for name := range policy.Presets {
		presetNames = append(presetNames, name)
	}
	sort.Strings(presetNames)
	for _, name := range presetNames {
		fmt.Fprintf(&body, `<option value="%s" data-countries="%s">%s</option>`, html.EscapeString(name), html.EscapeString(strings.Join(policy.Presets[name], ",")), html.EscapeString(name))
	}
	body.WriteString(`</select></div><div class="form-group"><label for="geoip-preset-target">` + html.EscapeString(translateAdmin(r, "admin.geoip.fill")) + `</label><select class="input" id="geoip-preset-target" data-geoip-preset-target><option value="deny_countries">` + html.EscapeString(translateAdmin(r, "admin.geoip.deny_countries")) + `</option><option value="allow_countries">` + html.EscapeString(translateAdmin(r, "admin.geoip.allow_countries")) + `</option></select><p class="field-help">` + html.EscapeString(translateAdmin(r, "admin.geoip.preset_help")) + `</p></div></section>`)
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/network/geoip"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>%s</h2><div class="form-group"><label for="geoip-deny">%s</label><textarea class="input" id="geoip-deny" name="deny_countries" rows="4">%s</textarea></div><div class="form-group"><label for="geoip-allow">%s</label><textarea class="input" id="geoip-allow" name="allow_countries" rows="4">%s</textarea></div><div class="form-group"><label for="geoip-unknown">%s</label><select class="input" id="geoip-unknown" name="unknown_behavior">%s</select></div><div class="form-group"><label for="geoip-tor">%s</label><select class="input" id="geoip-tor" name="tor_behavior">%s</select></div><div class="form-group"><label for="geoip-restrictions">%s</label><textarea class="input" id="geoip-restrictions" name="content_restrictions" rows="5">%s</textarea></div><div class="form-group"><label for="geoip-presets">%s</label><textarea class="input" id="geoip-presets" name="presets" rows="5">%s</textarea></div><div class="form-group"><label for="geoip-preset-name">%s</label><input class="input" id="geoip-preset-name" name="preset_name" maxlength="64"></div><div class="form-group"><label for="geoip-preset-source">%s</label><select class="input" id="geoip-preset-source" name="preset_source"><option value="deny">%s</option><option value="allow">%s</option></select></div><button class="btn btn-primary" type="submit">%s</button></section></form>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.geoip.country_policy")), html.EscapeString(translateAdmin(r, "admin.geoip.deny_countries")), html.EscapeString(strings.Join(policy.DenyCountries, " ")), html.EscapeString(translateAdmin(r, "admin.geoip.allow_countries")), html.EscapeString(strings.Join(policy.AllowCountries, " ")), html.EscapeString(translateAdmin(r, "admin.geoip.unknown_location")), geoIPSelect(r, policy.UnknownBehavior), html.EscapeString(translateAdmin(r, "admin.geoip.tor_requests")), geoIPSelect(r, policy.TorBehavior), html.EscapeString(translateAdmin(r, "admin.geoip.content_restrictions")), html.EscapeString(geoIPJSON(policy.ContentRestrictions)), html.EscapeString(translateAdmin(r, "admin.geoip.country_presets")), html.EscapeString(formatGeoIPPresets(policy.Presets)), html.EscapeString(translateAdmin(r, "admin.geoip.save_selection")), html.EscapeString(translateAdmin(r, "admin.geoip.preset_source")), html.EscapeString(translateAdmin(r, "admin.geoip.deny_countries")), html.EscapeString(translateAdmin(r, "admin.geoip.allow_countries")), html.EscapeString(translateAdmin(r, "admin.geoip.save")))
	body.WriteString(`<form method="post" action="/server/` + html.EscapeString(s.adminPath) + `/network/geoip/update"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><button class="btn" type="submit">` + html.EscapeString(translateAdmin(r, "admin.geoip.update_now")) + `</button></form><section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.geoip.attribution")) + `</h2><p><a href="https://db-ip.com/">IP Geolocation by DB-IP</a></p></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.geoip.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "network-geoip", Status: translateAdmin(r, "admin.geoip.status"), Content: template.HTML(body.String())})
}

func geoIPSelect(r *http.Request, selected string) string {
	var result strings.Builder
	for _, value := range []string{"allow", "block"} {
		selectedAttr := ""
		if value == selected {
			selectedAttr = " selected"
		}
		fmt.Fprintf(&result, `<option value="%s"%s>%s</option>`, value, selectedAttr, html.EscapeString(translateAdmin(r, "admin.geoip.behavior."+value)))
	}
	return result.String()
}

func geoIPDatabaseStatus(r *http.Request, status string) string {
	if value := translateAdmin(r, "admin.geoip.database_status."+status); value != "admin.geoip.database_status."+status {
		return value
	}
	return status
}

func geoIPPageMessage(r *http.Request, message string) string {
	keys := map[string]string{
		"The GeoIP form could not be read.": "form_error",
		"The request could not be verified.": "csrf_error",
		"GeoIP settings cannot be saved in this process.": "save_unavailable",
		"GeoIP settings could not be saved.": "save_error",
		"content restrictions must be a JSON object": "error.json_object",
		"each preset must use name: CODE,CODE": "error.preset_format",
		"preset source must be deny or allow": "error.preset_source",
	}
	if key, ok := keys[message]; ok {
		return translateAdmin(r, "admin.geoip."+key)
	}
	return translateAdmin(r, "admin.geoip.validation_error")
}

func geoIPJSON(value any) string {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}

func formatGeoIPPresets(presets map[string][]string) string {
	var names []string
	for name := range presets {
		names = append(names, name)
	}
	// Sorting keeps the editable representation stable across requests.
	sort.Strings(names)
	var lines []string
	for _, name := range names {
		lines = append(lines, name+": "+strings.Join(presets[name], ","))
	}
	return strings.Join(lines, "\n")
}

func (s *Server) saveAdminGeoIPPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.renderAdminGeoIPStatus(w, r, admin, s.geoIPPolicy(), "The GeoIP form could not be read.", http.StatusBadRequest)
		return
	}
	if !s.validAdminGeoIPCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	policy, err := parseGeoIPForm(r)
	if err != nil {
		s.renderAdminGeoIPStatus(w, r, admin, policy, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if s.options.SaveServerSettings == nil {
		s.renderAdminGeoIPStatus(w, r, admin, policy, "GeoIP settings cannot be saved in this process.", http.StatusServiceUnavailable)
		return
	}
	values := map[string]any{"geoip.deny_countries": policy.DenyCountries, "geoip.allow_countries": policy.AllowCountries, "geoip.unknown_behavior": policy.UnknownBehavior, "geoip.tor_behavior": policy.TorBehavior, "geoip.content_restrictions": policy.ContentRestrictions, "geoip.presets": policy.Presets}
	if err := s.options.SaveServerSettings(values); err != nil {
		s.renderAdminGeoIPStatus(w, r, admin, policy, "GeoIP settings could not be saved.", http.StatusInternalServerError)
		return
	}
	s.setGeoIPPolicy(policy)
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/geoip?saved=1", http.StatusSeeOther)
}

func parseGeoIPForm(r *http.Request) (geoip.Policy, error) {
	allowed := map[string]bool{"csrf_token": true, "deny_countries": true, "allow_countries": true, "unknown_behavior": true, "tor_behavior": true, "content_restrictions": true, "presets": true, "preset_name": true, "preset_source": true}
	for key := range r.Form {
		if !allowed[key] {
			return geoip.Policy{}, fmt.Errorf("unsupported GeoIP field %q", key)
		}
	}
	policy := geoip.Policy{DenyCountries: parseGeoIPCountries(r.FormValue("deny_countries")), AllowCountries: parseGeoIPCountries(r.FormValue("allow_countries")), UnknownBehavior: r.FormValue("unknown_behavior"), TorBehavior: r.FormValue("tor_behavior"), ContentRestrictions: map[string][]string{}, Presets: map[string][]string{}}
	if raw := strings.TrimSpace(r.FormValue("content_restrictions")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &policy.ContentRestrictions); err != nil {
			return policy, errors.New("content restrictions must be a JSON object")
		}
	}
	for _, line := range strings.Split(r.FormValue("presets"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, codes, ok := strings.Cut(line, ":")
		if !ok {
			return policy, errors.New("each preset must use name: CODE,CODE")
		}
		policy.Presets[strings.TrimSpace(name)] = parseGeoIPCountries(codes)
	}
	name := strings.TrimSpace(r.FormValue("preset_name"))
	if name != "" {
		source := r.FormValue("preset_source")
		if source != "deny" && source != "allow" {
			return policy, errors.New("preset source must be deny or allow")
		}
		if source == "deny" {
			policy.Presets[name] = append([]string(nil), policy.DenyCountries...)
		} else {
			policy.Presets[name] = append([]string(nil), policy.AllowCountries...)
		}
	}
	return geoip.NormalizePolicy(policy)
}

func (s *Server) adminGeoIPUpdatePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.ParseForm() != nil || len(r.Form) != 1 {
		http.Error(w, "Invalid update request", http.StatusBadRequest)
		return
	}
	if !s.validAdminGeoIPCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if s.options.Scheduler == nil {
		http.Error(w, "GeoIP scheduler is unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := s.options.Scheduler.RunNow(r.Context(), "geoip_update"); err != nil {
		http.Error(w, "GeoIP update could not be started", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/geoip?updated=1", http.StatusSeeOther)
	_ = admin
}

func (s *Server) validAdminGeoIPCSRF(r *http.Request) bool {
	return s.validAdminCSRF(r)
}

func (s *Server) adminGeoIPUpdateAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if readErr != nil || len(strings.TrimSpace(string(body))) > 0 {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", "The update action accepts no fields."))
		return
	}
	if s.options.Scheduler == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "GeoIP scheduler is unavailable."))
		return
	}
	if err := s.options.Scheduler.RunNow(r.Context(), "geoip_update"); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SCHEDULER_UNAVAILABLE", "GeoIP update could not be started."))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"state": "accepted"}})
}

func (s *Server) adminGeoIPAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		result := s.geoIPPolicy()
		data := map[string]any{"deny_countries": result.DenyCountries, "allow_countries": result.AllowCountries, "unknown_behavior": result.UnknownBehavior, "tor_behavior": result.TorBehavior, "content_restrictions": result.ContentRestrictions, "presets": result.Presets, "databases": []any{}}
		if s.options.GeoIPManager != nil {
			states := s.options.GeoIPManager.States(time.Now())
			databases := make([]map[string]any, 0, len(states))
			for _, state := range states {
				databases = append(databases, map[string]any{"file": state.File, "database_type": state.DatabaseType, "build_epoch": state.BuildEpoch, "size": state.Size})
			}
			data["databases"] = databases
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	policy, fields, err := parseGeoIPPatch(w, r, s.geoIPPolicy())
	if err != nil {
		status := http.StatusUnprocessableEntity
		if strings.HasPrefix(err.Error(), "unknown field") || strings.Contains(err.Error(), "invalid JSON") {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if len(fields) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one GeoIP setting."))
		return
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "GeoIP settings cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(fields); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "GeoIP settings could not be saved."))
		return
	}
	s.setGeoIPPolicy(policy)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"deny_countries": policy.DenyCountries, "allow_countries": policy.AllowCountries, "unknown_behavior": policy.UnknownBehavior, "tor_behavior": policy.TorBehavior, "content_restrictions": policy.ContentRestrictions, "presets": policy.Presets}})
}

func parseGeoIPPatch(w http.ResponseWriter, r *http.Request, current geoip.Policy) (geoip.Policy, map[string]any, error) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var raw map[string]json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return geoip.Policy{}, nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return geoip.Policy{}, nil, errors.New("invalid JSON trailing data")
	}
	values := map[string]any{}
	if value, ok := raw["deny_countries"]; ok {
		if !jsonArray(value) || json.Unmarshal(value, &current.DenyCountries) != nil {
			return current, nil, errors.New("deny_countries must be an array")
		}
		values["geoip.deny_countries"] = current.DenyCountries
	}
	if value, ok := raw["allow_countries"]; ok {
		if !jsonArray(value) || json.Unmarshal(value, &current.AllowCountries) != nil {
			return current, nil, errors.New("allow_countries must be an array")
		}
		values["geoip.allow_countries"] = current.AllowCountries
	}
	if value, ok := raw["unknown_behavior"]; ok {
		if err := json.Unmarshal(value, &current.UnknownBehavior); err != nil {
			return current, nil, errors.New("unknown_behavior must be a string")
		}
		values["geoip.unknown_behavior"] = current.UnknownBehavior
	}
	if value, ok := raw["tor_behavior"]; ok {
		if err := json.Unmarshal(value, &current.TorBehavior); err != nil {
			return current, nil, errors.New("tor_behavior must be a string")
		}
		values["geoip.tor_behavior"] = current.TorBehavior
	}
	if value, ok := raw["content_restrictions"]; ok {
		if !jsonObject(value) || json.Unmarshal(value, &current.ContentRestrictions) != nil {
			return current, nil, errors.New("content_restrictions must be an object")
		}
		values["geoip.content_restrictions"] = current.ContentRestrictions
	}
	if value, ok := raw["presets"]; ok {
		if !jsonObject(value) || json.Unmarshal(value, &current.Presets) != nil {
			return current, nil, errors.New("presets must be an object")
		}
		values["geoip.presets"] = current.Presets
	}
	for key := range raw {
		switch key {
		case "deny_countries", "allow_countries", "unknown_behavior", "tor_behavior", "content_restrictions", "presets":
		default:
			return current, nil, fmt.Errorf("unknown field %q", key)
		}
	}
	policy, err := geoip.NormalizePolicy(current)
	return policy, values, err
}

func jsonArray(value json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(value))
	return len(trimmed) > 0 && trimmed[0] == '['
}
func jsonObject(value json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(value))
	return len(trimmed) > 0 && trimmed[0] == '{'
}
