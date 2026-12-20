package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminPrivacyPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminPrivacyPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), "", http.StatusOK)
}

func (s *Server) adminPrivacySettings() map[string]any {
	settings := config.DefaultPrivacySettings()
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	for key := range settings {
		if value, ok := s.options.ServerSettings[key]; ok && config.ValidatePrivacySetting(key, value) == nil {
			settings[key] = value
		}
	}
	return settings
}

func (s *Server) renderAdminPrivacy(w http.ResponseWriter, r *http.Request, admin storage.Admin, settings map[string]any, problem string, status int) {
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	getBool := func(key string) bool { value, _ := settings[key].(bool); return value }
	getText := func(key string) string { value, _ := settings[key].(string); return value }
	checked := func(key string) string {
		if getBool(key) {
			return " checked"
		}
		return ""
	}
	checkedField := func(key, label string) string {
		id := strings.ReplaceAll(key, ".", "-")
		return fmt.Sprintf(`<input type="hidden" name="%s" value="false"><label class="checkbox-row" for="%s"><input id="%s" name="%s" type="checkbox" value="true"%s> %s</label>`, html.EscapeString(key), html.EscapeString(id), html.EscapeString(id), html.EscapeString(key), checked(key), html.EscapeString(label))
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Privacy settings</h1><p class="page-lead">Configure the privacy facts and consent choices shown to visitors. Text is displayed as plain text.</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Privacy settings were saved.</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/privacy"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	body.WriteString(`<section class="section-card"><h2>Data policies</h2>` + checkedField("privacy.data.sold", "Data is sold or shared for value") + `<p class="field-help">When enabled, visitors see the sale notice and CCPA opt-out controls.</p><label for="privacy-stored">Stored on this server</label><input class="input" id="privacy-stored" type="text" value="true" readonly><label for="privacy-sharing">Sharing conditions (JSON)</label><textarea class="input" id="privacy-sharing" name="privacy.data.sharing" rows="8">` + html.EscapeString(privacyJSON(settings["privacy.data.sharing"])) + `</textarea></section>`)
	body.WriteString(`<section class="section-card"><h2>Consent banner</h2>`)
	for _, field := range []struct{ key, label string }{{"privacy.consent.message", "Message when data is not sold"}, {"privacy.consent.message_if_sold", "Message when data is sold"}, {"privacy.consent.policy_text", "Privacy policy link text"}, {"privacy.consent.policy_url", "Privacy policy URL"}, {"privacy.consent.policy_version", "Policy version"}, {"privacy.consent.buttons_decline", "Decline button label"}, {"privacy.consent.buttons_accept", "Accept button label"}, {"privacy.consent.preferences_text", "Manage preferences label"}} {
		fmt.Fprintf(&body, `<div class="form-field"><label for="%s">%s</label><input class="input" id="%s" name="%s" value="%s" maxlength="2000"></div>`, html.EscapeString(strings.ReplaceAll(field.key, ".", "-")), html.EscapeString(field.label), html.EscapeString(strings.ReplaceAll(field.key, ".", "-")), html.EscapeString(field.key), html.EscapeString(getText(field.key)))
	}
	body.WriteString(checkedField("privacy.consent.show_until_acknowledged", "Show until acknowledged") + checkedField("privacy.consent.show_preferences", "Offer preference management") + `</section><section class="section-card"><h2>Cookie categories</h2>` + checkedField("privacy.cookies.preferences_enabled", "Offer preference cookies") + checkedField("privacy.cookies.analytics_enabled", "Offer analytics cookies") + `<p class="field-help">Essential cookies are fixed on and cannot be disabled.</p></section>`)
	body.WriteString(`<section class="section-card"><h2>Data retention</h2><label for="privacy-retention-period">Retention period</label><textarea class="input" id="privacy-retention-period" name="privacy.retention.period" rows="4" maxlength="2000">` + html.EscapeString(getText("privacy.retention.period")) + `</textarea>` + checkedField("privacy.retention.export_available", "Data export is available") + checkedField("privacy.retention.deletion_available", "Data deletion is available") + `</section><section class="section-card"><h2>Third-party services</h2><p>Use HTTPS policy URLs. The service list is shown to visitors.</p><label for="privacy-services">Services (JSON)</label><textarea class="input" id="privacy-services" name="privacy.third_party.services" rows="8">` + html.EscapeString(privacyJSON(settings["privacy.third_party.services"])) + `</textarea></section><button class="btn btn-primary" type="submit">Save privacy settings</button></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Privacy settings", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "privacy", Status: "Status unavailable", Content: template.HTML(body.String())})
}

func privacyJSON(value any) string {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "[]"
	}
	return string(data)
}

func privacySettingKeys() []string {
	keys := make([]string, 0, len(config.DefaultPrivacySettings()))
	for key := range config.DefaultPrivacySettings() {
		if key != "privacy.data.stored_on_server" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func (s *Server) saveAdminPrivacyPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), "The privacy settings form could not be read.", http.StatusBadRequest)
		return
	}
	if !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	values, err := privacyFormValues(r)
	if err != nil {
		s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), err.Error(), http.StatusBadRequest)
		return
	}
	if s.options.SaveServerSettings == nil {
		s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), "Privacy settings cannot be saved in this process.", http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), "Privacy settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		s.renderAdminPrivacy(w, r, admin, s.adminPrivacySettings(), "Saved privacy settings could not be applied.", http.StatusInternalServerError)
		return
	}
	s.auditPrivacyUpdate(r, admin, values)
	http.Redirect(w, r, "/server/"+s.adminPath+"/privacy?saved=1", http.StatusSeeOther)
}

func privacyFormValues(r *http.Request) (map[string]any, error) {
	values := make(map[string]any)
	for _, key := range privacySettingKeys() {
		entries, present := r.Form[key]
		if !present || len(entries) == 0 {
			return nil, fmt.Errorf("%s is required", key)
		}
		var value any = entries[len(entries)-1]
		switch key {
		case "privacy.data.sold", "privacy.data.stored_on_server", "privacy.retention.export_available", "privacy.retention.deletion_available", "privacy.consent.show_until_acknowledged", "privacy.consent.show_preferences", "privacy.cookies.preferences_enabled", "privacy.cookies.analytics_enabled":
			if entries[0] == "false" && len(entries) > 1 {
				value = entries[len(entries)-1]
			}
			text, ok := value.(string)
			if !ok || text != "true" && text != "false" {
				return nil, fmt.Errorf("%s must be true or false", key)
			}
			value = text == "true"
		case "privacy.data.sharing", "privacy.third_party.services":
			var decoded any
			if json.Unmarshal([]byte(entries[len(entries)-1]), &decoded) != nil {
				return nil, fmt.Errorf("%s must be valid JSON", key)
			}
			value = decoded
		}
		if err := config.ValidatePrivacySetting(key, value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	return values, nil
}

func (s *Server) adminPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminPrivacySettings())}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	var input struct {
		Settings map[string]any `json:"settings"`
	}
	if decoder.Decode(&input) != nil || decodeExtraJSON(decoder) != nil || input.Settings == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one privacy settings object."))
		return
	}
	flat := flattenSettings(input.Settings)
	if len(flat) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide at least one privacy setting."))
		return
	}
	for key, value := range flat {
		if _, known := config.DefaultPrivacySettings()[key]; !known || key == "privacy.data.stored_on_server" {
			writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Unknown or read-only privacy setting: "+key))
			return
		}
		if number, ok := value.(json.Number); ok {
			if integer, err := number.Int64(); err == nil {
				value = integer
				flat[key] = value
			}
		}
		if err := config.ValidatePrivacySetting(key, value); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Privacy settings cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(flat); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Privacy settings could not be saved."))
		return
	}
	if err := s.applySavedSettings(flat); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Saved privacy settings could not be applied."))
		return
	}
	s.auditPrivacyUpdate(r, admin, flat)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminPrivacySettings())}})
}

func (s *Server) auditPrivacyUpdate(r *http.Request, admin storage.Admin, values map[string]any) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	details, _ := json.Marshal(map[string]any{"changed_keys": keys})
	_ = s.store.RecordAuditEvent(r.Context(), "config.updated", fmt.Sprint(admin.ID), clientIP(r), "privacy", string(details))
}
