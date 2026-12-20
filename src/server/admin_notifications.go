package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

var adminNotificationDefaults = map[string]any{
	"notify.webui.position":                  "top-right",
	"notify.webui.duration":                  3,
	"notify.webui.warning_duration":          5,
	"notify.email.events_backup_complete":    false,
	"notify.email.events_backup_failed":      true,
	"notify.email.events_ssl_expiring":       true,
	"notify.email.ssl_expiring_days":         7,
	"notify.email.events_ssl_renewal_failed": true,
	"notify.email.events_security_alert":     true,
	"notify.email.events_password_changed":   true,
	"notify.email.events_update_available":   false,
	"notify.email.events_startup":            false,
	"notify.email.events_shutdown":           false,
	"notify.email.events_ssl_renewed":        false,
	"notify.email.events_login_alert":        true,
	"notify.email.events_scheduler_error":    true,
	"notify.email.events_token_regenerated":  true,
	"notify.email.events_update_installed":   true,
	"notify.email.events_update_failed":      true,
	"notify.email.events_update_staged":      true,
	"notify.email.events_welcome":            true,
	"notify.retention_days":                  int64(30),
	"notify.database_error.enabled":          true,
	"notify.database_error.failures":         int64(3),
	"notify.database_error.repeat":           "24h",
	"notify.disk_low.enabled":                true,
	"notify.disk_low.threshold_percent":      int64(85),
	"notify.disk_low.repeat":                 "24h",
}

var requiredAdminNotificationEvents = []string{"login_alert", "password_changed", "two_factor_changed", "recovery_key_used", "recovery_keys_low"}

var adminNotificationPreferenceEvents = map[string]map[string]bool{
	"webui": {
		"login_alert": true, "password_changed": true, "two_factor_changed": true, "recovery_key_used": true, "recovery_keys_low": true,
		"token_regenerated": true, "ssl_expiring": true, "ssl_renewed": true, "ssl_renewal_failed": true, "update_available": true, "disk_low": true,
		"backup_complete": true, "backup_failed": true, "scheduler_error": true, "scheduler.task_manual_run": true, "admin.login": true, "admin.logout": false,
	},
	"email": {
		"login_alert": true, "password_changed": true, "two_factor_changed": true, "recovery_key_used": true, "recovery_keys_low": true,
		"token_regenerated": true, "ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "update_available": false, "disk_low": true,
		"backup_complete": false, "backup_failed": true, "scheduler_error": true,
	},
}

var requiredAdminNotificationEventSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(requiredAdminNotificationEvents))
	for _, event := range requiredAdminNotificationEvents {
		set[event] = struct{}{}
	}
	return set
}()

func (s *Server) adminNotificationsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings := s.adminNotificationSettings()
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.lead")) + `</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.saved")) + `</p>`)
	}
	if !s.emailAvailable() {
		body.WriteString(`<p class="status-banner status-warning" role="status">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.smtp_unavailable")) + `</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/notifications"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>%s</h2>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.notifications.settings.email_events")))
	for _, field := range []struct {
		key, label, description string
	}{
		{"notify.email.events_backup_complete", "Backup completed", "Send an email when a backup succeeds."},
		{"notify.email.events_backup_failed", "Backup failed", "Send an email when a backup fails."},
		{"notify.email.events_ssl_expiring", "Certificate expiring", "Enable urgent certificate expiry email notifications."},
		{"notify.email.events_ssl_renewal_failed", "Certificate renewal failed", "Send an email when automatic certificate renewal fails."},
		{"notify.email.events_security_alert", "Security alert", "Send an email for security events."},
		{"notify.email.events_password_changed", "Password changed", "Send an email when an administrator changes a password."},
		{"notify.email.events_update_available", "Update available", "Send an email when a new release is available."},
		{"notify.email.events_startup", "Server startup", "Send an email when the server starts."},
		{"notify.email.events_shutdown", "Server shutdown", "Send an email when the server stops."},
		{"notify.email.events_ssl_renewed", "Certificate renewed", "Send an email when a certificate renews."},
		{"notify.email.events_login_alert", "New login", "Send an email for a new administrator IP or device."},
		{"notify.email.events_scheduler_error", "Scheduled task failure", "Send an email when a scheduled task fails."},
		{"notify.email.events_token_regenerated", "API token regenerated", "Send an email when an API token is regenerated."},
		{"notify.email.events_update_installed", "Update installed", "Send an email when an update is installed."},
		{"notify.email.events_update_failed", "Update failed", "Send an email when an update fails."},
		{"notify.email.events_update_staged", "Update staged", "Send an email when an update is staged."},
		{"notify.email.events_welcome", "Welcome email", "Enable transactional welcome emails."},
	} {
		checked := ""
		if value, ok := settings[field.key].(bool); ok && value {
			checked = ` checked`
		}
		name := html.EscapeString(field.key)
		id := "notification-" + strings.TrimPrefix(strings.ReplaceAll(field.key, ".", "-"), "notify-email-")
		event := strings.TrimPrefix(field.key, "notify.email.events_")
		fmt.Fprintf(&body, `<div class="form-field"><input type="hidden" name="%s" value="false"><label class="checkbox-row" for="%s"><input id="%s" name="%s" type="checkbox" value="true"%s> %s</label><p class="field-help">%s</p></div>`, name, html.EscapeString(id), html.EscapeString(id), name, checked, html.EscapeString(translateAdmin(r, "admin.notifications.email_event."+event)), html.EscapeString(translateAdmin(r, "admin.notifications.email_event_help."+event)))
	}
	for _, key := range []string{"notify.retention_days", "notify.database_error.enabled", "notify.database_error.failures", "notify.database_error.repeat", "notify.disk_low.enabled", "notify.disk_low.threshold_percent", "notify.disk_low.repeat"} {
		label := strings.TrimPrefix(key, "notify.")
		labelText := translateAdmin(r, "admin.notifications.setting."+label)
		id := html.EscapeString(strings.ReplaceAll(label, ".", "-"))
		if _, ok := adminNotificationDefaults[key].(bool); ok {
			checked := ""
			if settings[key] == true {
				checked = ` checked`
			}
			fmt.Fprintf(&body, `<input type="hidden" name="%s" value="false"><div class="form-field"><label class="checkbox-row" for="setting-%s"><input id="setting-%s" name="%s" type="checkbox" value="true"%s> %s</label></div>`, html.EscapeString(key), id, id, html.EscapeString(key), checked, html.EscapeString(labelText))
			continue
		}
		inputType := "text"
		if _, ok := adminNotificationDefaults[key].(int64); ok {
			inputType = "number"
		}
		fmt.Fprintf(&body, `<div class="form-field"><label for="setting-%s">%s</label><input class="input" id="setting-%s" name="%s" type="%s" value="%s"></div>`, id, html.EscapeString(labelText), id, html.EscapeString(key), inputType, html.EscapeString(fmt.Sprint(settings[key])))
	}
	selectedDays := strconv.FormatInt(settings["notify.email.ssl_expiring_days"].(int64), 10)
	body.WriteString(`<div class="form-field"><label for="ssl-expiring-days">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.earliest_reminder")) + `</label><select class="input" id="ssl-expiring-days" name="notify.email.ssl_expiring_days">`)
	for _, days := range []string{"7", "3", "1"} {
		selected := ""
		if selectedDays == days {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, days, selected, html.EscapeString(strings.ReplaceAll(translateAdmin(r, "admin.notifications.settings.days_before_expiry"), "{days}", days)))
	}
	body.WriteString(`</select><p class="field-help">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.expiry_reminders_help")) + `</p></div><button class="btn btn-primary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.save")) + `</button></section></form>`)
	bodyText := body.String()
	webUI := `<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.web_notifications")) + `</h2><div class="form-field"><label for="toast-position">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.toast_position")) + `</label><select class="input" id="toast-position" name="notify.webui.position">`
	for _, position := range []string{"top-right", "top-left", "bottom-right", "bottom-left"} {
		selected := ""
		if settings["notify.webui.position"] == position {
			selected = ` selected`
		}
		webUI += fmt.Sprintf(`<option value="%s"%s>%s</option>`, position, selected, html.EscapeString(translateAdmin(r, "admin.notifications.settings.position."+position)))
	}
	webUI += `</select></div><div class="form-field"><label for="toast-duration">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.success_duration")) + `</label><input class="input" id="toast-duration" name="notify.webui.duration" type="number" min="0" value="` + strconv.FormatInt(notificationNonnegativeSeconds(settings["notify.webui.duration"], 3), 10) + `"></div><div class="form-field"><label for="toast-warning-duration">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.warning_duration")) + `</label><input class="input" id="toast-warning-duration" name="notify.webui.warning_duration" type="number" min="0" value="` + strconv.FormatInt(notificationNonnegativeSeconds(settings["notify.webui.warning_duration"], 5), 10) + `"></div><p class="field-help">` + html.EscapeString(translateAdmin(r, "admin.notifications.settings.duration_help")) + `</p></section>`
	body.Reset()
	body.WriteString(strings.Replace(bodyText, `</form>`, webUI+`</form>`, 1))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.notifications.settings.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "notifications", Status: translateAdmin(r, "admin.notifications.settings.status"), Content: template.HTML(body.String())})
}

func (s *Server) adminNotificationSettings() map[string]any {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	settings := make(map[string]any, len(adminNotificationDefaults))
	for key, fallback := range adminNotificationDefaults {
		value, ok := s.options.ServerSettings[key]
		if !ok {
			value = fallback
		}
		if key == "notify.email.ssl_expiring_days" {
			settings[key] = notificationExpiryDays(value)
			continue
		}
		if key == "notify.webui.position" {
			position, valid := value.(string)
			if !valid || !validToastPosition(position) {
				value = fallback
			}
			settings[key] = value
			continue
		}
		if key == "notify.webui.duration" || key == "notify.webui.warning_duration" {
			fallbackSeconds := int64(3)
			if key == "notify.webui.warning_duration" {
				fallbackSeconds = 5
			}
			settings[key] = notificationNonnegativeSeconds(value, fallbackSeconds)
			continue
		}
		switch fallback := fallback.(type) {
		case bool:
			parsed, valid := parseI2PBool(value)
			if !valid {
				parsed = fallback
			}
			settings[key] = parsed
		case int64:
			settings[key] = notificationInteger(value, fallback, key)
		case string:
			parsed, valid := value.(string)
			if !valid || !validNotificationDuration(parsed) {
				parsed = fallback
			}
			settings[key] = parsed
		}
	}
	return settings
}

func validToastPosition(value string) bool {
	switch value {
	case "top-right", "top-left", "bottom-right", "bottom-left":
		return true
	default:
		return false
	}
}

func notificationNonnegativeSeconds(value any, fallback int64) int64 {
	var seconds int64
	switch typed := value.(type) {
	case int:
		seconds = int64(typed)
	case int64:
		seconds = typed
	case string:
		seconds, _ = strconv.ParseInt(typed, 10, 64)
	}
	if seconds < 0 {
		return fallback
	}
	return seconds
}

func notificationExpiryDays(value any) int64 {
	var days int64
	switch typed := value.(type) {
	case int:
		days = int64(typed)
	case int64:
		days = typed
	case string:
		days, _ = strconv.ParseInt(typed, 10, 64)
	}
	if days != 7 && days != 3 && days != 1 {
		return 7
	}
	return days
}

func notificationInteger(value any, fallback int64, key string) int64 {
	var parsed int64
	switch typed := value.(type) {
	case int:
		parsed = int64(typed)
	case int64:
		parsed = typed
	case string:
		parsed, _ = strconv.ParseInt(typed, 10, 64)
	default:
		return fallback
	}
	maximum := int64(3650)
	if key == "notify.database_error.failures" {
		maximum = int64(^uint64(0) >> 1)
	}
	if key == "notify.disk_low.threshold_percent" {
		maximum = 100
	}
	if parsed < 1 || parsed > maximum {
		return fallback
	}
	return parsed
}

func validNotificationDuration(value string) bool {
	duration, err := time.ParseDuration(value)
	return err == nil && duration > 0
}

func (s *Server) saveAdminNotificationsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, translateAdmin(r, "admin.notifications.settings.error.method"), http.StatusMethodNotAllowed)
		return
	}
	values := make(map[string]any, len(adminNotificationDefaults))
	for key, fallback := range adminNotificationDefaults {
		entries, ok := r.Form[key]
		if !ok || len(entries) == 0 {
			http.Error(w, translateAdmin(r, "admin.notifications.settings.error.all_required"), http.StatusUnprocessableEntity)
			return
		}
		if key == "notify.email.ssl_expiring_days" {
			if len(entries) != 1 {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.expiry_invalid"), http.StatusUnprocessableEntity)
				return
			}
			days, err := strconv.ParseInt(entries[0], 10, 64)
			if err != nil || (days != 7 && days != 3 && days != 1) {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.expiry_days"), http.StatusUnprocessableEntity)
				return
			}
			values[key] = days
			continue
		}
		if key == "notify.webui.position" {
			if len(entries) != 1 || !validToastPosition(entries[0]) {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.position"), http.StatusUnprocessableEntity)
				return
			}
			values[key] = entries[0]
			continue
		}
		if key == "notify.webui.duration" || key == "notify.webui.warning_duration" {
			if len(entries) != 1 {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.duration"), http.StatusUnprocessableEntity)
				return
			}
			seconds, err := strconv.ParseInt(entries[0], 10, 64)
			if err != nil || seconds < 0 {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.duration_nonnegative"), http.StatusUnprocessableEntity)
				return
			}
			values[key] = seconds
			continue
		}
		switch fallback.(type) {
		case bool:
			for _, entry := range entries {
				if entry != "true" && entry != "false" {
					http.Error(w, translateAdmin(r, "admin.notifications.settings.error.boolean"), http.StatusUnprocessableEntity)
					return
				}
			}
			values[key] = containsValue(entries, "true")
		case int64:
			if len(entries) != 1 {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.single_integer"), http.StatusUnprocessableEntity)
				return
			}
			parsed, err := strconv.ParseInt(entries[0], 10, 64)
			if err != nil || notificationInteger(parsed, -1, key) < 0 {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.range"), http.StatusUnprocessableEntity)
				return
			}
			values[key] = parsed
		case string:
			if len(entries) != 1 || !validNotificationDuration(entries[0]) {
				http.Error(w, translateAdmin(r, "admin.notifications.settings.error.repeat"), http.StatusUnprocessableEntity)
				return
			}
			values[key] = entries[0]
		}
	}
	for key := range r.Form {
		if key == "csrf_token" {
			continue
		}
		if _, ok := adminNotificationDefaults[key]; !ok {
			http.Error(w, translateAdmin(r, "admin.notifications.settings.error.unknown"), http.StatusUnprocessableEntity)
			return
		}
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, translateAdmin(r, "admin.notifications.settings.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		http.Error(w, translateAdmin(r, "admin.notifications.settings.error.save"), http.StatusServiceUnavailable)
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		http.Error(w, translateAdmin(r, "admin.notifications.settings.error.apply"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/notifications?saved=1", http.StatusSeeOther)
}

func (s *Server) adminNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminNotificationSettings())}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var input struct {
		Settings map[string]any `json:"settings"`
	}
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide valid notification settings."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one notification settings object."))
		return
	}
	values := flattenSettings(input.Settings)
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one notification setting."))
		return
	}
	for key, value := range values {
		if _, ok := adminNotificationDefaults[key]; !ok {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "Unknown notification setting: "+key))
			return
		}
		if key == "notify.email.ssl_expiring_days" {
			number, ok := value.(json.Number)
			if ok {
				parsed, err := number.Int64()
				if err == nil {
					value = parsed
				}
			}
			days, valid := value.(int64)
			if !valid || (days != 7 && days != 3 && days != 1) {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "notify.email.ssl_expiring_days must be 7, 3, or 1."))
				return
			}
			values[key] = days
			continue
		}
		if key == "notify.webui.position" {
			position, valid := value.(string)
			if !valid || !validToastPosition(position) {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" must be a supported toast position."))
				return
			}
			values[key] = position
			continue
		}
		if key == "notify.webui.duration" || key == "notify.webui.warning_duration" {
			number, ok := value.(json.Number)
			seconds, err := int64(0), error(nil)
			if ok {
				seconds, err = number.Int64()
			}
			if !ok || err != nil || seconds < 0 {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" must be a nonnegative integer."))
				return
			}
			values[key] = seconds
			continue
		}
		switch adminNotificationDefaults[key].(type) {
		case bool:
			if _, ok := value.(bool); !ok {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" must be a boolean."))
				return
			}
		case int64:
			number, ok := value.(json.Number)
			parsed, err := int64(0), error(nil)
			if ok {
				parsed, err = number.Int64()
			}
			if !ok || err != nil || notificationInteger(parsed, -1, key) < 0 {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" is outside its allowed integer range."))
				return
			}
			values[key] = parsed
		case string:
			textValue, ok := value.(string)
			if !ok || !validNotificationDuration(textValue) {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" must be a positive duration."))
				return
			}
			values[key] = textValue
		}
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Notification settings cannot be saved in this process."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Notification settings could not be saved."))
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Notification settings were saved but could not be applied."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": nestedSettings(s.adminNotificationSettings())}})
}

func (s *Server) adminNotificationPreferencesPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method == http.MethodPost {
		s.saveAdminNotificationPreferencesPage(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		http.Error(w, translateAdmin(r, "admin.notifications.error.forbidden"), http.StatusForbidden)
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.notifications.error.preferences_unavailable"), http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.notifications.preferences.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.notifications.preferences.lead")) + `</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.notifications.preferences.saved")) + `</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/%s/notifications/preferences"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)))
	for _, group := range adminNotificationPreferenceGroups {
		fmt.Fprintf(&body, `<section class="section-card stack"><h2>%s</h2>`, html.EscapeString(translateAdmin(r, "admin.notifications.group."+group.key)))
		for _, row := range group.rows {
			label := translateAdmin(r, "admin.notifications.event."+row.event)
			if _, required := requiredAdminNotificationEventSet[row.event]; required {
				fmt.Fprintf(&body, `<div class="form-field"><p><strong>%s</strong></p><p class="field-help">%s</p><label><input type="checkbox" checked disabled> %s</label>`, html.EscapeString(label), html.EscapeString(translateAdmin(r, "admin.notifications.preferences.required")), html.EscapeString(translateAdmin(r, "admin.notifications.channel.webui")))
				if s.emailAvailable() {
					fmt.Fprintf(&body, `<label><input type="checkbox" checked disabled> %s</label>`, html.EscapeString(translateAdmin(r, "admin.notifications.channel.email")))
				}
				body.WriteString(`</div>`)
				continue
			}
			for _, channel := range []string{"webui", "email"} {
				if channel == "email" && !hasAdminEmailPreference(row.event) {
					continue
				}
				if channel == "email" && !s.emailAvailable() {
					continue
				}
				checked := ""
				if adminNotificationPreferenceValue(preferences, channel, row.event) {
					checked = ` checked`
				}
				fieldName := "notifications." + channel + "." + row.event
				fieldID := "notification-" + channel + "-" + row.event
				fmt.Fprintf(&body, `<div class="form-field"><input type="hidden" name="%s" value="false"><label class="checkbox-row" for="%s"><input id="%s" name="%s" type="checkbox" value="true"%s> %s — %s</label></div>`, html.EscapeString(fieldName), html.EscapeString(fieldID), html.EscapeString(fieldID), html.EscapeString(fieldName), checked, html.EscapeString(label), html.EscapeString(translateAdmin(r, "admin.notifications.channel."+channel)))
			}
		}
		body.WriteString(`</section>`)
	}
	fmt.Fprintf(&body, `<button class="btn btn-primary" type="submit">%s</button></form>`, html.EscapeString(translateAdmin(r, "admin.notifications.preferences.save")))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.notifications.preferences.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "notifications", Content: template.HTML(body.String())})
}

type adminNotificationPreferenceRow struct{ event, label string }
type notificationPreferenceGroup struct {
	key   string
	rows  []adminNotificationPreferenceRow
}

var adminNotificationPreferenceGroups = []notificationPreferenceGroup{
	{key: "security", rows: []adminNotificationPreferenceRow{{"login_alert", "Login from a new IP or device"}, {"password_changed", "Password changed"}, {"two_factor_changed", "Two-factor authentication changed"}, {"recovery_key_used", "Recovery key used"}, {"recovery_keys_low", "Recovery keys running low"}, {"token_regenerated", "API token regenerated"}}},
	{key: "server", rows: []adminNotificationPreferenceRow{{"ssl_expiring", "SSL certificate expiring"}, {"ssl_renewed", "SSL certificate renewed"}, {"ssl_renewal_failed", "SSL certificate renewal failed"}, {"update_available", "Update available"}, {"disk_low", "Disk space low"}}},
	{key: "backup", rows: []adminNotificationPreferenceRow{{"backup_complete", "Backup completed"}, {"backup_failed", "Backup failed"}}},
	{key: "scheduler", rows: []adminNotificationPreferenceRow{{"scheduler_error", "Scheduled task failed"}, {"scheduler.task_manual_run", "Task manually triggered"}}},
	{key: "other_admins", rows: []adminNotificationPreferenceRow{{"admin.login", "Administrator logged in"}, {"admin.logout", "Administrator logged out"}}},
}

func hasAdminEmailPreference(event string) bool {
	_, ok := adminNotificationPreferenceEvents["email"][event]
	return ok
}

func adminNotificationPreferenceValue(preferences storage.AdminNotificationPreferences, channel, event string) bool {
	if channel == "email" {
		return preferences.Email[event]
	}
	return preferences.WebUI[event]
}

func adminNotificationEmailConfigKey(event string) string {
	switch event {
	case "login_alert":
		return "notify.email.events_login_alert"
	case "password_changed":
		return "notify.email.events_password_changed"
	case "two_factor_changed", "recovery_key_used", "recovery_keys_low":
		return "notify.email.events_security_alert"
	case "token_regenerated":
		return "notify.email.events_token_regenerated"
	case "ssl_expiring":
		return "notify.email.events_ssl_expiring"
	case "ssl_renewed":
		return "notify.email.events_ssl_renewed"
	case "ssl_renewal_failed":
		return "notify.email.events_ssl_renewal_failed"
	case "update_available":
		return "notify.email.events_update_available"
	case "disk_low":
		return "notify.email.events_disk_low"
	case "backup_complete":
		return "notify.email.events_backup_complete"
	case "backup_failed":
		return "notify.email.events_backup_failed"
	case "scheduler_error":
		return "notify.email.events_scheduler_error"
	default:
		return ""
	}
}

func (s *Server) effectiveAdminNotificationPreferences(ctx context.Context, admin storage.Admin) (storage.AdminNotificationPreferences, error) {
	if s.store == nil {
		return storage.AdminNotificationPreferences{}, fmt.Errorf("notification store is unavailable")
	}
	stored, err := s.store.AdminNotificationPreferences(ctx, admin.ID)
	if err != nil {
		return storage.AdminNotificationPreferences{}, err
	}
	result := storage.AdminNotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	for channel, events := range adminNotificationPreferenceEvents {
		for event, defaultValue := range events {
			value := defaultValue
			if channel == "email" {
				if key := adminNotificationEmailConfigKey(event); key != "" {
					if configured, ok := s.options.ServerSettings[key].(bool); ok {
						value = configured
					}
				}
			}
			if channel == "webui" {
				if storedValue, exists := stored.WebUI[event]; exists {
					value = storedValue
				}
				result.WebUI[event] = value
			} else {
				if storedValue, exists := stored.Email[event]; exists {
					value = storedValue
				}
				result.Email[event] = value
			}
		}
	}
	for _, event := range requiredAdminNotificationEvents {
		result.WebUI[event] = true
		result.Email[event] = true
	}
	return result, nil
}

func (s *Server) createAdminNotificationForAdmin(ctx context.Context, admin storage.Admin, event string, notification storage.AdminNotification) error {
	preferences, err := s.effectiveAdminNotificationPreferences(ctx, admin)
	if err != nil {
		return err
	}
	if !preferences.WebUI[event] {
		return nil
	}
	_, err = s.store.CreateAdminNotification(ctx, admin.ID, notification, s.notificationRetentionDays())
	return err
}

func (s *Server) saveAdminNotificationPreferencesPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		http.Error(w, translateAdmin(r, "admin.notifications.error.forbidden"), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !sameOriginRequest(r) || r.ParseForm() != nil || !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	patch := make(storage.AdminNotificationPreferencePatch)
	seen := make(map[string]struct{})
	for key, values := range r.Form {
		if key == "csrf_token" {
			continue
		}
		parts := strings.SplitN(key, ".", 3)
		if len(parts) != 3 || parts[0] != "notifications" || (parts[1] != "webui" && parts[1] != "email") || len(values) == 0 {
			http.Error(w, "Notification preference form contains an unknown field.", http.StatusUnprocessableEntity)
			return
		}
		if _, ok := adminNotificationPreferenceEvents[parts[1]][parts[2]]; !ok {
			http.Error(w, "Unknown notification preference: "+parts[2], http.StatusUnprocessableEntity)
			return
		}
		if len(values) > 2 || len(values) == 2 && (values[0] != "false" || values[1] != "true") {
			http.Error(w, "Notification preference values must be boolean.", http.StatusUnprocessableEntity)
			return
		}
		for _, value := range values {
			if value != "true" && value != "false" {
				http.Error(w, "Notification preference values must be boolean.", http.StatusUnprocessableEntity)
				return
			}
		}
		seen[key] = struct{}{}
		if _, required := requiredAdminNotificationEventSet[parts[2]]; required {
			if !containsValue(values, "true") {
				http.Error(w, "Required security notifications cannot be disabled.", http.StatusUnprocessableEntity)
				return
			}
			continue
		}
		if patch[parts[1]] == nil {
			patch[parts[1]] = make(map[string]bool)
		}
		patch[parts[1]][parts[2]] = containsValue(values, "true")
	}
	for channel, events := range adminNotificationPreferenceEvents {
		for event := range events {
			if channel == "email" && !s.emailAvailable() {
				continue
			}
			key := "notifications." + channel + "." + event
			if _, required := requiredAdminNotificationEventSet[event]; required {
				continue
			}
			if _, ok := seen[key]; !ok {
				http.Error(w, "All notification preference settings must be submitted.", http.StatusUnprocessableEntity)
				return
			}
		}
	}
	if len(patch) == 0 {
		http.Error(w, "Provide at least one notification preference.", http.StatusUnprocessableEntity)
		return
	}
	if s.store == nil {
		http.Error(w, "Notification preferences are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := s.store.SaveAdminNotificationPreferences(r.Context(), admin.ID, patch); err != nil {
		http.Error(w, "Notification preferences could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/notifications/preferences?saved=1", http.StatusSeeOther)
}

func (s *Server) adminNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "The requested administrator does not match this token."))
		return
	}
	if r.Method == http.MethodGet {
		preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Notification preferences are unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": map[string]any{"webui": preferences.WebUI, "email": preferences.Email}, "required": requiredAdminNotificationEvents}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var input struct {
		Notifications map[string]map[string]any `json:"notifications"`
	}
	if err := decoder.Decode(&input); err != nil || input.Notifications == nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one notification preferences object."))
		return
	}
	patch := make(storage.AdminNotificationPreferencePatch)
	for channel, events := range input.Notifications {
		allowedEvents, channelExists := adminNotificationPreferenceEvents[channel]
		if !channelExists {
			writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Unknown notification channel: "+channel))
			return
		}
		if len(events) == 0 {
			writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide at least one event for channel "+channel+"."))
			return
		}
		patch[channel] = make(map[string]bool)
		for event, raw := range events {
			if _, ok := allowedEvents[event]; !ok {
				writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Unknown notification event: "+event))
				return
			}
			enabled, ok := raw.(bool)
			if !ok {
				writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Notification preference must be boolean: "+channel+"."+event))
				return
			}
			if _, required := requiredAdminNotificationEventSet[event]; required {
				if !enabled {
					writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Required security notification cannot be disabled: "+event))
					return
				}
				continue
			}
			patch[channel][event] = enabled
		}
	}
	if len(patch) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide at least one notification preference."))
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Notification preferences are unavailable."))
		return
	}
	if err := s.store.SaveAdminNotificationPreferences(r.Context(), admin.ID, patch); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_SAVE_FAILED", "Notification preferences could not be saved."))
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Notification preferences were saved but could not be read."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": map[string]any{"webui": preferences.WebUI, "email": preferences.Email}, "required": requiredAdminNotificationEvents}})
}

func (s *Server) adminNotificationCenterPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if s.store == nil {
		http.Error(w, translateAdmin(r, "admin.notifications.error.history_unavailable"), http.StatusServiceUnavailable)
		return
	}
	items, err := s.store.AdminNotifications(r.Context(), admin.ID, false, s.notificationRetentionDays())
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.notifications.error.history_unavailable"), http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.notifications.history.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.notifications.history.lead")) + `</p></header>`)
	if r.URL.Query().Get("cleared") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.notifications.history.cleared")) + `</p>`)
	}
	if len(items) > 0 {
		fmt.Fprintf(&body, `<form method="post" action="/server/%s/%s/notifications/read-all"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.notifications.history.mark_all_read")))
		body.WriteString(`<ul class="hub-list">`)
		for _, item := range items {
			fmt.Fprintf(&body, `<li class="hub-item"><div class="hub-link"><span class="hub-title">%s</span><span class="hub-desc">%s</span><span class="text-muted">%s · %s</span>`, html.EscapeString(item.Title), html.EscapeString(item.Message), html.EscapeString(notificationEventType(r, item.Type)), html.EscapeString(item.CreatedAt.Format(time.RFC3339)))
			if item.Link != "" {
				fmt.Fprintf(&body, `<p><a href="%s">%s</a></p>`, html.EscapeString(item.Link), html.EscapeString(translateAdmin(r, "admin.notifications.history.open")))
			}
			if !item.Read {
				fmt.Fprintf(&body, `<form method="post" action="/server/%s/%s/notifications/%s/read"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), url.PathEscape(item.ID), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.notifications.history.mark_read")))
			}
			body.WriteString(`</div></li>`)
		}
		body.WriteString(`</ul>`)
		if r.URL.Query().Get("confirm_clear") == "1" {
			fmt.Fprintf(&body, `<dialog open aria-labelledby="clear-notifications-title"><h2 id="clear-notifications-title">%s</h2><p>%s</p><form method="post" action="/server/%s/%s/notifications/clear"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">%s</button> <a class="btn btn-secondary" href="/server/%s/%s/notifications">%s</a></form></dialog>`, html.EscapeString(translateAdmin(r, "admin.notifications.history.confirm_title")), html.EscapeString(translateAdmin(r, "admin.notifications.history.confirm_copy")), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.notifications.history.clear")), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(translateAdmin(r, "admin.notifications.history.cancel")))
		} else {
			fmt.Fprintf(&body, `<p><a class="btn btn-secondary" href="/server/%s/%s/notifications?confirm_clear=1">%s</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(translateAdmin(r, "admin.notifications.history.clear")))
		}
	} else {
		body.WriteString(`<section class="section-card"><p>` + html.EscapeString(translateAdmin(r, "admin.notifications.history.empty")) + `</p></section>`)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.notifications.history.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "notifications", Content: template.HTML(body.String())})
}

func notificationEventType(r *http.Request, event string) string {
	if translated := translateAdmin(r, "admin.notifications.type."+event); translated != "admin.notifications.type."+event {
		return translated
	}
	return event
}

func notificationRetentionDays(settings map[string]any) int {
	if value, ok := settings["notify.retention_days"].(int); ok && value >= 1 && value <= 3650 {
		return value
	}
	if value, ok := settings["notify.retention_days"].(int64); ok && value >= 1 && value <= 3650 {
		return int(value)
	}
	return storage.DefaultAdminNotificationRetentionDays
}

func (s *Server) notificationRetentionDays() int {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return notificationRetentionDays(s.options.ServerSettings)
}

func (s *Server) adminNotificationHistoryActionPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !sameOriginRequest(r) || r.ParseForm() != nil || !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if s.store == nil {
		http.Error(w, "Notification history is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if r.PathValue("notification_id") != "" {
		if err := s.store.MarkAdminNotificationRead(r.Context(), admin.ID, r.PathValue("notification_id")); err != nil {
			http.Error(w, "Notification was not found.", http.StatusNotFound)
			return
		}
	} else if err := s.store.MarkAllAdminNotificationsRead(r.Context(), admin.ID); err != nil {
		http.Error(w, "Notification history is unavailable.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/notifications", http.StatusSeeOther)
}

func (s *Server) adminNotificationClearPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !sameOriginRequest(r) || r.ParseForm() != nil || !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if s.store == nil {
		http.Error(w, "Notification history is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := s.store.ClearAdminNotifications(r.Context(), admin.ID); err != nil {
		http.Error(w, "Notification history could not be cleared.", http.StatusServiceUnavailable)
		return
	}
	_ = s.store.RecordAuditEvent(r.Context(), "notifications.cleared", fmt.Sprint(admin.ID), clientIP(r), "admin_notifications/"+admin.Username, "personal notification center cleared")
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/notifications?cleared=1", http.StatusSeeOther)
}

func (s *Server) adminNotificationHistoryAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if requested := r.PathValue("admin_username"); requested != "" && !strings.EqualFold(requested, admin.Username) {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "The requested administrator does not match this token."))
		return
	}
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("NOTIFICATIONS_UNAVAILABLE", "Notification history is unavailable."))
		return
	}
	switch r.Method {
	case http.MethodGet:
		unreadOnly := false
		if value := r.URL.Query().Get("unread"); value != "" {
			if value != "true" && value != "false" {
				writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "unread must be true or false."))
				return
			}
			unreadOnly = value == "true"
		}
		items, err := s.store.AdminNotifications(r.Context(), admin.ID, unreadOnly, s.notificationRetentionDays())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("NOTIFICATIONS_UNAVAILABLE", "Notification history is unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": items}})
	case http.MethodDelete:
		if err := s.store.ClearAdminNotifications(r.Context(), admin.ID); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("NOTIFICATIONS_CLEAR_FAILED", "Notification history could not be cleared."))
			return
		}
		_ = s.store.RecordAuditEvent(r.Context(), "notifications.cleared", fmt.Sprint(admin.ID), clientIP(r), "admin_notifications/"+admin.Username, "personal notification center cleared")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"deleted": true}})
	case http.MethodPost:
		if r.PathValue("notification_id") != "" {
			if err := s.store.MarkAdminNotificationRead(r.Context(), admin.ID, r.PathValue("notification_id")); err != nil {
				writeJSON(w, http.StatusNotFound, apiError("NOTIFICATION_NOT_FOUND", "Notification was not found."))
				return
			}
		} else {
			if err := s.store.MarkAllAdminNotificationsRead(r.Context(), admin.ID); err != nil {
				writeJSON(w, http.StatusServiceUnavailable, apiError("NOTIFICATIONS_UNAVAILABLE", "Notification history is unavailable."))
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"updated": true}})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET, POST, or DELETE."))
	}
}

func (s *Server) adminPersonalNotificationAPIFallback(w http.ResponseWriter, r *http.Request) {
	base := "/api/v1/server/" + s.adminPath + "/"
	if !strings.HasPrefix(r.URL.Path, base) {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, base), "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] == "preferences" && (r.Method == http.MethodGet || r.Method == http.MethodPatch) {
		s.adminPreferencesAPI(w, r)
		return
	}
	if len(parts) < 2 || parts[0] == "" || parts[1] != "notifications" {
		http.NotFound(w, r)
		return
	}
	r.SetPathValue("admin_username", parts[0])
	switch {
	case r.Method == http.MethodGet && len(parts) == 2:
		s.adminNotificationHistoryAPI(w, r)
	case (r.Method == http.MethodGet || r.Method == http.MethodPatch) && len(parts) == 3 && parts[2] == "preferences":
		s.adminNotificationPreferencesAPI(w, r)
	case r.Method == http.MethodDelete && len(parts) == 2:
	case r.Method == http.MethodPost && len(parts) == 3 && parts[2] == "read-all":
	case r.Method == http.MethodPost && len(parts) == 4 && parts[3] == "read" && parts[2] != "":
		r.SetPathValue("notification_id", parts[2])
	default:
		http.NotFound(w, r)
		return
	}
	s.adminNotificationHistoryAPI(w, r)
}
