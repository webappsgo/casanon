package server

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminI2PPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminI2PPage(w, r, admin)
		return
	}
	s.renderAdminI2PPage(w, r, admin, "")
}

func (s *Server) renderAdminI2PPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, problem string) {
	feature := s.currentI2PFeature()
	status := translateI2PState(r, feature.State)
	message := translateI2PStateMessage(r, feature.State)
	settings := s.serverSettings()
	enabled, _ := settings["i2p.enabled"].(bool)
	binary := i2PSettingText(settings["i2p.binary"])
	samAddress := i2PSettingText(settings["i2p.sam_address"])
	if r.Method == http.MethodPost && r.Form != nil {
		enabled = false
		for _, value := range r.Form["enabled"] {
			enabled = enabled || value == "true"
		}
		if _, exists := r.Form["binary"]; exists {
			binary = r.Form.Get("binary")
		}
		if _, exists := r.Form["sam_address"]; exists {
			samAddress = r.Form.Get("sam_address")
		}
	}
	address := template.HTMLEscapeString(translateAdmin(r, "admin.i2p.address_unavailable"))
	if feature.Hostname != "" {
		address = `<code class="i2p-address" id="i2p-address">` + template.HTMLEscapeString(feature.Hostname) + `</code> <button class="btn copy-button" type="button" data-copy-target="i2p-address">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.copy_address")) + `</button>`
	}
	content := `<header class="page-header"><h1 class="page-title">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.title")) + `</h1><p class="page-lead">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.lead")) + `</p></header>` +
		`<section class="section-card" aria-labelledby="i2p-status-heading"><h2 id="i2p-status-heading">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.status_heading")) + `</h2><p><strong>` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.status_label")) + `:</strong> ` + template.HTMLEscapeString(status) + `</p><p role="status">` + template.HTMLEscapeString(message) + `</p><dl><dt>` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.provider")) + `</dt><dd>` + template.HTMLEscapeString(feature.Provider) + `</dd><dt>` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.binary_path")) + `</dt><dd class="long-string">` + template.HTMLEscapeString(i2PAvailableText(r, feature.BinaryPath)) + `</dd><dt>` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.sam_address")) + `</dt><dd class="long-string">` + template.HTMLEscapeString(i2PAvailableText(r, feature.SAMAddress)) + `</dd><dt>` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.uptime")) + `</dt><dd>` + i2PUptime(feature.StartedAt) + `</dd></dl></section>` +
		`<section class="section-card" aria-labelledby="i2p-address-heading"><h2 id="i2p-address-heading">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.address_heading")) + `</h2><p>` + address + `</p></section>`
	if notice := r.URL.Query().Get("saved"); notice == "1" {
		content += `<p class="status-banner" role="status">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.saved")) + `</p>`
	}
	if problem != "" {
		content += `<p class="status-banner status-warning" role="alert">` + template.HTMLEscapeString(translateI2PPageError(r, problem)) + `</p>`
	}
	content += `<form class="stack" method="post" action="/server/` + template.HTMLEscapeString(s.adminPath) + `/network/i2p"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(adminCSRFValue(r)) + `"><section class="section-card" aria-labelledby="i2p-settings-heading"><h2 id="i2p-settings-heading">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.configuration")) + `</h2><input type="hidden" name="enabled" value="false"><label><input type="checkbox" name="enabled" value="true"` + i2PChecked(enabled) + `> ` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.enable")) + `</label><div class="form-field"><label for="i2p-binary">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.binary_label")) + `</label><input class="input" id="i2p-binary" name="binary" value="` + template.HTMLEscapeString(binary) + `"><p class="field-help">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.binary_help")) + `</p></div><div class="form-field"><label for="i2p-sam-address">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.sam_label")) + `</label><input class="input" id="i2p-sam-address" name="sam_address" value="` + template.HTMLEscapeString(samAddress) + `"><p class="field-help">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.sam_help")) + `</p></div><button class="btn btn-primary" type="submit">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.save")) + `</button></section></form>`
	if enabled {
		content += `<section class="section-card" aria-labelledby="i2p-actions-heading"><h2 id="i2p-actions-heading">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.actions")) + `</h2><form method="post" action="/server/` + template.HTMLEscapeString(s.adminPath) + `/network/i2p/restart"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(adminCSRFValue(r)) + `"><button class="btn" type="submit">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.restart")) + `</button></form><form class="stack" method="post" action="/server/` + template.HTMLEscapeString(s.adminPath) + `/network/i2p/regenerate"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(adminCSRFValue(r)) + `"><label for="i2p-confirm-regenerate">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.confirm_regenerate")) + `</label><input class="input" id="i2p-confirm-regenerate" name="confirm" required><button class="btn btn-danger" type="submit">` + template.HTMLEscapeString(translateAdmin(r, "admin.i2p.regenerate")) + `</button></form></section>`
	}
	s.renderAdminPage(w, r, admin, AdminPageData{
		Title: translateAdmin(r, "admin.i2p.title"), Username: admin.Username, Version: s.options.Version,
		AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "network-i2p",
		Status: translateI2PState(r, feature.Status), Content: template.HTML(content),
	})
}

func translateI2PState(r *http.Request, state string) string {
	return translateAdmin(r, "admin.i2p.state."+state)
}

func translateI2PStateMessage(r *http.Request, state string) string {
	key := "admin.i2p.message.preparing"
	switch state {
	case "running":
		key = "admin.i2p.message.running"
	case "disabled":
		key = "admin.i2p.message.disabled"
	case "no_provider":
		key = "admin.i2p.message.no_provider"
	case "error", "unavailable":
		key = "admin.i2p.message.unavailable"
	}
	return translateAdmin(r, key)
}

func i2PAvailableText(r *http.Request, value string) string {
	if value == "" {
		return translateAdmin(r, "admin.i2p.unavailable")
	}
	return value
}

func translateI2PPageError(r *http.Request, message string) string {
	keys := map[string]string{
		"The I2P settings form could not be read.": "admin.i2p.error.form",
		"I2P settings cannot be saved in this process.": "admin.i2p.error.save_unavailable",
		"I2P settings could not be saved.": "admin.i2p.error.save",
		"Saved I2P settings could not be applied.": "admin.i2p.error.apply",
		"Type REGENERATE to replace the I2P address.": "admin.i2p.error.confirm_regenerate",
		"The I2P address cannot be regenerated in this process.": "admin.i2p.error.regenerate_unavailable",
		"Enable I2P before regenerating the address.": "admin.i2p.error.enable_regenerate",
	}
	if key, ok := keys[message]; ok {
		return translateAdmin(r, key)
	}
	return translateAdmin(r, "admin.i2p.error.invalid")
}

func (s *Server) saveAdminI2PPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		s.renderAdminI2PPageError(w, r, admin, "The I2P settings form could not be read.")
		return
	}
	values, err := parseI2PForm(r)
	if err != nil {
		s.renderAdminI2PPageError(w, r, admin, err.Error())
		return
	}
	if s.options.SaveServerSettings == nil {
		s.renderAdminI2PPageError(w, r, admin, "I2P settings cannot be saved in this process.")
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		s.renderAdminI2PPageError(w, r, admin, "I2P settings could not be saved.")
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		s.renderAdminI2PPageError(w, r, admin, "Saved I2P settings could not be applied.")
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/i2p?saved=1&restart_required=1", http.StatusSeeOther)
}

func (s *Server) adminI2PAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodPost {
		settings, err := parseI2PJSON(r)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "config": publicI2PConfig(settings)}})
		return
	}
	if r.Method == http.MethodPatch {
		settings, err := parseI2PJSON(r)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		if len(settings) == 0 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one I2P setting."))
			return
		}
		previous := s.serverSettings()
		if s.options.SaveServerSettings == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "I2P settings cannot be saved in this process."))
			return
		}
		if err := s.options.SaveServerSettings(settings); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "I2P settings could not be saved."))
			return
		}
		if err := s.applySavedSettings(settings); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Saved I2P settings could not be applied."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"config": publicI2PConfig(i2PSettingsOverlay(previous, settings)), "restart_required": true}})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, PATCH, POST")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET, PATCH, or POST."))
		return
	}
	feature := s.currentI2PFeature()
	status := map[string]any{
		"state": feature.State, "status": feature.Status, "enabled": feature.Enabled,
		"running": feature.Running, "provider": feature.Provider,
		"binary_path": feature.BinaryPath, "sam_address": feature.SAMAddress,
		"uptime_seconds": int64(0),
	}
	if !feature.StartedAt.IsZero() {
		status["uptime_seconds"] = int64(time.Since(feature.StartedAt).Seconds())
	}
	if feature.Hostname != "" {
		status["eepsite_address"] = feature.Hostname
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"status": status, "config": publicI2PConfig(s.serverSettings())}})
}

func (s *Server) adminI2PRestartAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.I2PRestart == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("I2P_UNAVAILABLE", "The I2P provider cannot be restarted in this process."))
		return
	}
	if !s.currentI2PFeature().Enabled {
		writeJSON(w, http.StatusConflict, apiError("I2P_DISABLED", "Enable I2P before restarting the provider."))
		return
	}
	go func() { _ = s.options.I2PRestart(context.Background()) }()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"state": "restarting"}})
}

func (s *Server) renderAdminI2PPageError(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string) {
	w.WriteHeader(http.StatusUnprocessableEntity)
	s.renderAdminI2PPage(w, r, admin, message)
}

func (s *Server) adminI2PRegenerateAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	var request struct {
		Confirm string `json:"confirm"`
	}
	if decoder.Decode(&request) != nil || decodeExtraJSON(decoder) != nil || request.Confirm != "REGENERATE" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("CONFIRMATION_REQUIRED", "Type REGENERATE to replace the I2P address."))
		return
	}
	if s.options.I2PRegenerate == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("I2P_UNAVAILABLE", "The I2P address cannot be regenerated in this process."))
		return
	}
	if !s.currentI2PFeature().Enabled {
		writeJSON(w, http.StatusConflict, apiError("I2P_DISABLED", "Enable I2P before regenerating the address."))
		return
	}
	go func() { _ = s.options.I2PRegenerate(context.Background()) }()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"state": "regenerating"}})
}

func (s *Server) adminI2PRestartPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if s.options.I2PRestart == nil {
		http.Error(w, "I2P provider cannot be restarted in this process.", http.StatusServiceUnavailable)
		return
	}
	if !s.currentI2PFeature().Enabled {
		http.Error(w, "Enable I2P before restarting the provider.", http.StatusConflict)
		return
	}
	go func() { _ = s.options.I2PRestart(context.Background()) }()
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/i2p?restarting=1", http.StatusSeeOther)
}

func (s *Server) adminI2PRegeneratePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.FormValue("confirm") != "REGENERATE" {
		s.renderAdminI2PPageError(w, r, admin, "Type REGENERATE to replace the I2P address.")
		return
	}
	if s.options.I2PRegenerate == nil {
		s.renderAdminI2PPageError(w, r, admin, "The I2P address cannot be regenerated in this process.")
		return
	}
	if !s.currentI2PFeature().Enabled {
		s.renderAdminI2PPageError(w, r, admin, "Enable I2P before regenerating the address.")
		return
	}
	go func() { _ = s.options.I2PRegenerate(context.Background()) }()
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/i2p?regenerating=1", http.StatusSeeOther)
}

func parseI2PForm(r *http.Request) (map[string]any, error) {
	for key := range r.Form {
		if key != "csrf_token" && key != "enabled" && key != "binary" && key != "sam_address" {
			return nil, errors.New("unsupported I2P setting " + key)
		}
	}
	if r.Form.Get("csrf_token") == "" {
		return nil, errors.New("missing CSRF token")
	}
	enabled := false
	for _, value := range r.Form["enabled"] {
		if value == "true" {
			enabled = true
		}
	}
	values := map[string]any{"i2p.enabled": enabled}
	values["i2p.binary"] = r.Form.Get("binary")
	values["i2p.sam_address"] = r.Form.Get("sam_address")
	return validateI2PSettings(values)
}

func parseI2PJSON(r *http.Request) (map[string]any, error) {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	var input map[string]json.RawMessage
	if err := decoder.Decode(&input); err != nil || input == nil {
		return nil, errors.New("request body must be a JSON object")
	}
	if err := decodeExtraJSON(decoder); err != nil {
		return nil, errors.New("request body contains trailing data")
	}
	values := make(map[string]any, len(input))
	for key, raw := range input {
		switch key {
		case "enabled":
			var value any
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, errors.New("enabled must be a boolean")
			}
			values["i2p.enabled"] = value
		case "binary", "sam_address":
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, errors.New(key + " must be a string")
			}
			values["i2p."+key] = value
		default:
			return nil, errors.New("unknown I2P setting " + key)
		}
	}
	return validateI2PSettings(values)
}

func validateI2PSettings(values map[string]any) (map[string]any, error) {
	validated := make(map[string]any, len(values))
	for key, value := range values {
		switch key {
		case "i2p.enabled":
			parsed, ok := parseI2PBool(value)
			if !ok {
				return nil, errors.New("enabled must be a boolean")
			}
			validated[key] = parsed
		case "i2p.binary":
			text, ok := value.(string)
			if !ok || len(text) > 4096 || strings.ContainsAny(text, "\r\n\x00") {
				return nil, errors.New("binary is invalid")
			}
			validated[key] = text
		case "i2p.sam_address":
			text, ok := value.(string)
			if !ok || !config.ValidI2PSAMAddress(text) {
				return nil, errors.New("sam_address must be host:port or empty")
			}
			validated[key] = text
		default:
			return nil, errors.New("unknown I2P setting " + key)
		}
	}
	return validated, nil
}

func parseI2PBool(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0":
			return false, true
		}
	}
	return false, false
}

func publicI2PConfig(values map[string]any) map[string]any {
	enabled, _ := values["i2p.enabled"].(bool)
	return map[string]any{
		"enabled": enabled, "binary": i2PSettingText(values["i2p.binary"]),
		"sam_address": i2PSettingText(values["i2p.sam_address"]),
	}
}

func i2PSettingsOverlay(base, changes map[string]any) map[string]any {
	result := make(map[string]any, len(base)+len(changes))
	for key, value := range base {
		result[key] = value
	}
	for key, value := range changes {
		result[key] = value
	}
	return result
}

func i2PSettingText(value any) string {
	text, _ := value.(string)
	return text
}

func i2PChecked(checked bool) string {
	if checked {
		return " checked"
	}
	return ""
}

func i2PUptime(startedAt time.Time) string {
	if startedAt.IsZero() {
		return "Unavailable"
	}
	return humanDuration(time.Since(startedAt))
}
