package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminUpdatesPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if s.options.Updates == nil {
		http.Error(w, updatePageText(r, "unavailable", "Update operations are unavailable."), http.StatusServiceUnavailable)
		return
	}
	snapshot, err := s.options.Updates.Snapshot(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, updatePageText(r, "unavailable", "Update status is unavailable."), http.StatusServiceUnavailable)
		return
	}
	settings := s.updateSettings()
	branch := updatePageSetting(settings, "update.branch", "stable")
	autoInstall := settings["update.auto_install"] == true
	deferDays := updatePageSetting(settings, "update.defer_days", "0")
	csrf := adminCSRFValue(r)
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, updatePageText(r, "title", "Updates"), updatePageText(r, "lead", "Review server update status and choose the release channel."))
	if message := updatePageFlash(r, r.URL.Query().Get("status")); message != "" {
		fmt.Fprintf(&body, `<p class="status-banner" role="status">%s</p>`, html.EscapeString(message))
	}
	body.WriteString(`<section class="section-card" aria-labelledby="updates-status-heading"><h2 id="updates-status-heading">` + updatePageText(r, "status_heading", "Update status") + `</h2><dl>`)
	for _, row := range []struct{ name, label string }{{"current", "Current version"}, {"latest", "Latest available"}, {"channel", "Release channel"}, {"checked_at", "Last successful check"}, {"status", "Check status"}} {
		value := updatePageValue(snapshot[row.name])
		if timestamp, ok := snapshot[row.name].(time.Time); ok && !timestamp.IsZero() {
			value = timestamp.UTC().Format(time.RFC3339)
		}
		if row.name == "status" && value != "" {
			value = updatePageText(r, "state_"+value, value)
		}
		if value == "" {
			value = updatePageText(r, "not_checked", "No successful check is recorded.")
		}
		fmt.Fprintf(&body, `<div><dt>%s</dt><dd class="long-string">%s</dd></div>`, updatePageText(r, strings.ReplaceAll(row.label, " ", "_"), row.label), html.EscapeString(value))
	}
	body.WriteString(`</dl><form method="post" action="/server/` + html.EscapeString(s.adminPath) + `/updates/check"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><button class="btn btn-secondary" type="submit">` + updatePageText(r, "check", "Check for updates") + `</button></form></section>`)
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="updates-settings-heading"><h2 id="updates-settings-heading">%s</h2><form class="stack" method="post" action="/server/%s/updates"><input type="hidden" name="csrf_token" value="%s"><div class="form-field"><label for="update-branch">%s</label><select class="input" id="update-branch" name="update.branch">`, updatePageText(r, "settings_heading", "Update settings"), html.EscapeString(s.adminPath), html.EscapeString(csrf), updatePageText(r, "branch", "Release channel"))
	for _, option := range []string{"stable", "beta", "devel"} {
		selected := ""
		if option == branch {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, option, selected, updatePageText(r, "channel_"+option, option))
	}
	body.WriteString(`</select><p class="field-help">` + updatePageText(r, "branch_help", "Channels include all releases at the same or greater stability.") + `</p></div><div class="form-field"><input type="hidden" name="update.auto_install" value="false"><label for="update-auto-install"><input id="update-auto-install" type="checkbox" name="update.auto_install" value="true"`)
	if autoInstall {
		body.WriteString(` checked`)
	}
	body.WriteString(`> ` + updatePageText(r, "auto_install", "Automatically stage eligible updates") + `</label><p class="field-help">` + updatePageText(r, "auto_install_help", "Automatic installation is attempted only when this server started elevated. Otherwise admins receive an update notice.") + `</p></div>`)
	fmt.Fprintf(&body, `<div class="form-field"><label for="update-defer-days">%s</label><input class="input" id="update-defer-days" type="number" min="0" max="365" name="update.defer_days" value="%s" required><p class="field-help">%s</p></div>`, updatePageText(r, "defer_days", "Defer stable and beta releases (days)"), html.EscapeString(deferDays), updatePageText(r, "defer_help", "Choose 0–365 days. Manual checks ignore this delay; devel releases are not deferred."))
	fmt.Fprintf(&body, `<div class="form-field"><label for="update-cli-min">%s</label><input class="input" id="update-cli-min" name="update.cli_min_version" value="%s" autocomplete="off"></div><div class="form-field"><label for="update-agent-min">%s</label><input class="input" id="update-agent-min" name="update.agent_min_version" value="%s" autocomplete="off"></div><button class="btn btn-primary" type="submit">%s</button></form></section>`, updatePageText(r, "cli_min", "Minimum CLI version"), html.EscapeString(updatePageSetting(settings, "update.cli_min_version", "")), updatePageText(r, "agent_min", "Minimum agent version"), html.EscapeString(updatePageSetting(settings, "update.agent_min_version", "")), updatePageText(r, "save", "Save update settings"))
	dismissed, _ := snapshot["dismissed"].(bool)
	if available, _ := snapshot["update_available"].(bool); available && !dismissed {
		version := updatePageValue(snapshot["latest"])
		fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="updates-actions-heading"><h2 id="updates-actions-heading">%s</h2><p>%s <code class="long-string">%s</code></p><form class="stack" method="post" action="/server/%s/updates/apply"><input type="hidden" name="csrf_token" value="%s"><label for="update-confirm">%s</label><input class="input" id="update-confirm" name="confirm" autocomplete="off" required><button class="btn btn-primary" type="submit">%s</button></form><form method="post" action="/server/%s/updates/dismiss"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="version" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form></section>`, updatePageText(r, "actions_heading", "Available update"), updatePageText(r, "version", "Version:"), html.EscapeString(version), html.EscapeString(s.adminPath), html.EscapeString(csrf), updatePageText(r, "apply_confirm", "Type UPDATE to stage and apply this release"), updatePageText(r, "apply", "Apply update"), html.EscapeString(s.adminPath), html.EscapeString(csrf), html.EscapeString(version), updatePageText(r, "dismiss", "Dismiss this version"))
	}
	if pending, _ := snapshot["update_pending"].(bool); pending {
		fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="updates-restart-heading"><h2 id="updates-restart-heading">%s</h2><form class="stack" method="post" action="/server/%s/restart"><input type="hidden" name="csrf_token" value="%s"><label for="restart-confirm">%s</label><input class="input" id="restart-confirm" name="confirm" autocomplete="off" required><button class="btn btn-secondary" type="submit">%s</button></form></section>`, updatePageText(r, "restart_heading", "Restart server"), html.EscapeString(s.adminPath), html.EscapeString(csrf), updatePageText(r, "restart_confirm", "Type RESTART to restart the server"), updatePageText(r, "restart", "Restart server"))
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: updatePageText(r, "title", "Updates"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "updates", Content: template.HTML(body.String())})
}

func (s *Server) saveAdminUpdatesPage(w http.ResponseWriter, r *http.Request, _ storage.Admin) {
	branch := strings.ToLower(strings.TrimSpace(r.FormValue("update.branch")))
	switch branch {
	case "daily", "rolling", "dev", "development":
		branch = "devel"
	}
	deferDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("update.defer_days")))
	if err != nil {
		http.Error(w, updatePageText(r, "invalid_defer", "The release delay must be an integer from 0 to 365."), http.StatusUnprocessableEntity)
		return
	}
	values := map[string]any{
		"update.branch": branch, "update.auto_install": hasFormTrue(r.Form["update.auto_install"]),
		"update.defer_days": float64(deferDays), "update.cli_min_version": strings.TrimSpace(r.FormValue("update.cli_min_version")),
		"update.agent_min_version": strings.TrimSpace(r.FormValue("update.agent_min_version")),
	}
	if err := validateUpdateSettings(values); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if branch == "devel" && values["update.agent_min_version"] != "" {
		http.Error(w, updatePageText(r, "devel_minimum", "The minimum agent version must be empty for the devel channel."), http.StatusUnprocessableEntity)
		return
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, updatePageText(r, "unavailable", "Update settings cannot be saved."), http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		http.Error(w, updatePageText(r, "save_failed", "Update settings could not be saved."), http.StatusUnprocessableEntity)
		return
	}
	s.settingsMu.Lock()
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	for key, value := range values {
		s.options.ServerSettings[key] = value
	}
	s.settingsMu.Unlock()
	updatePageRedirect(w, r, s.adminPath, "saved")
}

func (s *Server) adminUpdatesCheckPage(w http.ResponseWriter, r *http.Request) {
	if s.options.Updates == nil {
		updatePageRedirect(w, r, s.adminPath, "unavailable")
		return
	}
	if _, err := s.options.Updates.Check(r.Context()); err != nil {
		updatePageRedirect(w, r, s.adminPath, "check_failed")
		return
	}
	updatePageRedirect(w, r, s.adminPath, "checked")
}

func (s *Server) adminUpdatesApplyPage(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("confirm") != "UPDATE" {
		updatePageRedirect(w, r, s.adminPath, "confirm_required")
		return
	}
	if s.options.Updates == nil {
		updatePageRedirect(w, r, s.adminPath, "unavailable")
		return
	}
	if _, err := s.options.Updates.Apply(r.Context()); err != nil {
		if errors.Is(err, ErrUpdateNotElevated) {
			updatePageRedirect(w, r, s.adminPath, "not_elevated")
			return
		}
		updatePageRedirect(w, r, s.adminPath, "apply_failed")
		return
	}
	if err := s.options.Updates.Restart(r.Context()); err != nil {
		updatePageRedirect(w, r, s.adminPath, "restart_failed")
		return
	}
	updatePageRedirect(w, r, s.adminPath, "staged")
}

func (s *Server) adminUpdatesDismissPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if s.options.Updates == nil || strings.TrimSpace(r.FormValue("version")) == "" || s.options.Updates.Dismiss(r.Context(), admin.ID, strings.TrimSpace(r.FormValue("version"))) != nil {
		updatePageRedirect(w, r, s.adminPath, "dismiss_failed")
		return
	}
	updatePageRedirect(w, r, s.adminPath, "dismissed")
}

func (s *Server) adminUpdatesRestartPage(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("confirm") != "RESTART" {
		updatePageRedirect(w, r, s.adminPath, "confirm_required")
		return
	}
	if s.options.Updates == nil || s.options.Updates.Restart(r.Context()) != nil {
		updatePageRedirect(w, r, s.adminPath, "restart_failed")
		return
	}
	updatePageRedirect(w, r, s.adminPath, "restarted")
}

func (s *Server) adminUpdatesRestartAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	var input struct {
		Confirm string `json:"confirm"`
	}
	if decodeErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input); decodeErr != nil || input.Confirm != "RESTART" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("CONFIRMATION_REQUIRED", "Type RESTART to restart the server."))
		return
	}
	if s.options.Updates == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATES_UNAVAILABLE", "Update operations are unavailable."))
		return
	}
	if err := s.options.Updates.Restart(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("RESTART_FAILED", "The server restart could not be requested."))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"restart_requested": true}})
}

func (s *Server) updateSettings() map[string]any {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	settings := make(map[string]any, 5)
	for _, key := range []string{"update.branch", "update.auto_install", "update.defer_days", "update.cli_min_version", "update.agent_min_version"} {
		settings[key] = s.options.ServerSettings[key]
	}
	return settings
}

func updatePageSetting(settings map[string]any, key, fallback string) string {
	value := updatePageValue(settings[key])
	if value == "" {
		return fallback
	}
	return value
}

func updatePageValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case time.Time:
		if !typed.IsZero() {
			return typed.UTC().Format(time.RFC3339)
		}
	case float64:
		return strconv.FormatInt(int64(typed), 10)
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	}
	return ""
}

func hasFormTrue(values []string) bool {
	for _, value := range values {
		if value == "true" {
			return true
		}
	}
	return false
}

func updatePageText(r *http.Request, name, fallback string) string {
	return translateAdminFallback(r, "admin.updates."+name, fallback)
}

func updatePageRedirect(w http.ResponseWriter, r *http.Request, adminPath, status string) {
	http.Redirect(w, r, "/server/"+adminPath+"/updates?status="+status, http.StatusSeeOther)
}

func updatePageFlash(r *http.Request, status string) string {
	messages := map[string][2]string{
		"saved": {"message_saved", "Update settings were saved."}, "checked": {"message_checked", "The update check completed."},
		"check_failed":   {"message_check_failed", "The update check failed. The last successful result was kept."},
		"staged":         {"message_staged", "The verified update was staged. Restart the server to apply it."},
		"dismissed":      {"message_dismissed", "This update was dismissed for your account."},
		"dismiss_failed": {"message_dismiss_failed", "The update could not be dismissed."},
		"not_elevated":   {"message_not_elevated", "This process cannot update the installed binary. Run the documented update command with the required account."},
		"apply_failed":   {"message_apply_failed", "The update could not be staged."}, "unavailable": {"message_unavailable", "Update operations are unavailable."},
		"confirm_required": {"message_confirm_required", "The confirmation text did not match."},
		"restarted":        {"message_restarted", "A server restart was requested."}, "restart_failed": {"message_restart_failed", "The server restart could not be requested."},
	}
	message, ok := messages[status]
	if !ok {
		return ""
	}
	return updatePageText(r, message[0], message[1])
}
