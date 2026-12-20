package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

type announcement struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	Start       string `json:"start"`
	End         string `json:"end"`
	Dismissible bool   `json:"dismissible"`
}

type announcementSettings struct {
	Enabled  bool           `json:"enabled"`
	Messages []announcement `json:"messages"`
}

func (s *Server) adminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings := s.announcementSettings()
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Announcements</h1><p class="page-lead">Schedule public notices for maintenance, service updates, and other operator messages.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Announcements were saved.</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/announcements"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>Announcement display</h2><input type="hidden" name="web.announcements.enabled" value="false"><label class="checkbox-row" for="announcements-enabled"><input id="announcements-enabled" type="checkbox" name="web.announcements.enabled" value="true"%s> Show announcements</label><p class="field-help">Disabling announcements hides all messages without removing them.</p></section>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), checkedBool(settings.Enabled))
	body.WriteString(`<section class="section-card"><h2>Announcement list</h2><div class="table-wrapper"><table class="data-table"><caption>Configured announcements</caption><thead><tr><th scope="col">ID</th><th scope="col">Type</th><th scope="col">Title</th><th scope="col">Starts</th><th scope="col">Ends</th><th scope="col">Dismissible</th></tr></thead><tbody>`)
	for _, item := range settings.Messages {
		fmt.Fprintf(&body, `<tr><th scope="row">%s</th><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`, html.EscapeString(item.ID), html.EscapeString(item.Type), html.EscapeString(item.Title), html.EscapeString(item.Start), html.EscapeString(item.End), strconv.FormatBool(item.Dismissible))
	}
	if len(settings.Messages) == 0 {
		body.WriteString(`<tr><td colspan="6">No announcements are configured.</td></tr>`)
	}
	body.WriteString(`</tbody></table></div><a class="btn btn-secondary" href="#announcement-new">Add announcement</a></section>`)
	for index, item := range append(append([]announcement(nil), settings.Messages...), announcement{}) {
		label := fmt.Sprintf("Announcement %d", index+1)
		if index == len(settings.Messages) {
			label = "New announcement"
		}
		base := "web.announcements.messages." + strconv.Itoa(index) + "."
		if index == len(settings.Messages) {
			body.WriteString(`<section class="section-card" id="announcement-new">`)
		} else {
			body.WriteString(`<section class="section-card">`)
		}
		fmt.Fprintf(&body, `<h2>%s</h2>`, html.EscapeString(label))
		if index < len(settings.Messages) {
			fmt.Fprintf(&body, `<label class="checkbox-row" for="announcement-delete-%d"><input id="announcement-delete-%d" type="checkbox" name="%sdelete" value="true"> Delete this announcement</label>`, index, index, html.EscapeString(base))
		}
		fmt.Fprintf(&body, `<div class="form-field"><label for="announcement-id-%d">ID</label><input class="input" id="announcement-id-%d" name="%sid" value="%s" maxlength="256" autocomplete="off"></div><div class="form-field"><label for="announcement-type-%d">Type</label><select class="input" id="announcement-type-%d" name="%stype">`, index, index, html.EscapeString(base), html.EscapeString(item.ID), index, index, html.EscapeString(base))
		for _, kind := range []string{"warning", "info", "error", "success"} {
			selected := ""
			if item.Type == kind {
				selected = " selected"
			}
			fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, kind, selected, kind)
		}
		fmt.Fprintf(&body, `</select></div><div class="form-field"><label for="announcement-title-%d">Title</label><input class="input" id="announcement-title-%d" name="%stitle" value="%s" maxlength="256"></div><div class="form-field"><label for="announcement-message-%d">Message</label><textarea class="input" id="announcement-message-%d" name="%smessage" rows="4" maxlength="8192">%s</textarea></div><div class="form-field"><label for="announcement-start-%d">Start (ISO 8601, with time zone)</label><input class="input" id="announcement-start-%d" name="%sstart" value="%s" placeholder="2026-12-16T12:00:00Z"></div><div class="form-field"><label for="announcement-end-%d">End (ISO 8601, with time zone)</label><input class="input" id="announcement-end-%d" name="%send" value="%s" placeholder="2026-12-16T14:00:00Z"></div><input type="hidden" name="%sdismissible" value="false"><label class="checkbox-row" for="announcement-dismissible-%d"><input id="announcement-dismissible-%d" type="checkbox" name="%sdismissible" value="true"%s> Allow visitors to dismiss</label></section>`, index, index, html.EscapeString(base), html.EscapeString(item.Title), index, index, html.EscapeString(base), html.EscapeString(item.Message), index, index, html.EscapeString(base), html.EscapeString(item.Start), index, index, html.EscapeString(base), html.EscapeString(item.End), html.EscapeString(base), index, index, html.EscapeString(base), checkedBool(item.Dismissible))
	}
	body.WriteString(`<p class="field-help">Use the empty final card to add one announcement. Dates must include an explicit time zone. Saving replaces the current list.</p><button class="btn btn-primary" type="submit">Save announcements</button></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Announcements", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "announcements", Status: "Status unavailable", Content: template.HTML(body.String())})
}

func (s *Server) saveAdminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The announcements form could not be read.", http.StatusBadRequest)
		return
	}
	if !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	settings, err := parseAnnouncementForm(r.Form)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.saveAnnouncements(r, admin, settings); err != nil {
		http.Error(w, "Announcements could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/announcements?saved=1", http.StatusSeeOther)
}

func (s *Server) adminAnnouncementsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"announcements": s.announcementSettings()}}})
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
		Web struct {
			Announcements *announcementSettings `json:"announcements"`
		} `json:"web"`
	}
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input.Web.Announcements == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide web.announcements settings."))
		return
	}
	if err := validateAnnouncements(input.Web.Announcements.Messages); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if err := s.saveAnnouncements(r, admin, *input.Web.Announcements); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Announcements could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"announcements": s.announcementSettings()}}})
}

func (s *Server) announcementSettings() announcementSettings {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	settings := announcementSettings{Enabled: true, Messages: []announcement{}}
	if value, exists := s.options.ServerSettings["web.announcements.enabled"]; exists {
		if enabled, ok := value.(bool); ok {
			settings.Enabled = enabled
		}
	}
	if value, exists := s.options.ServerSettings["web.announcements.messages"]; exists {
		settings.Messages = coerceAnnouncements(value)
	}
	return settings
}

func (s *Server) activeAnnouncements(r *http.Request) []announcement {
	settings := s.announcementSettings()
	if !settings.Enabled {
		return nil
	}
	now := time.Now()
	active := make([]announcement, 0, len(settings.Messages))
	for _, item := range settings.Messages {
		if item.Dismissible {
			if cookie, err := r.Cookie(announcementDismissalCookie(item.ID)); err == nil && cookie.Value == "1" {
				continue
			}
		}
		start, startErr := parseAnnouncementDate(item.Start)
		end, endErr := parseAnnouncementDate(item.End)
		if startErr != nil || endErr != nil || !start.IsZero() && now.Before(start) || !end.IsZero() && !now.Before(end) {
			continue
		}
		active = append(active, item)
	}
	return active
}

func (s *Server) dismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !sameOriginRequest(r) || !s.csrfSecretReady() {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The request could not be read.", http.StatusBadRequest)
		return
	}
	csrfCookie, err := r.Cookie("csrf_token")
	if err != nil || !s.csrfTokenValid(csrfCookie.Value, r.FormValue("csrf_token")) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	id := r.FormValue("id")
	found := false
	for _, item := range s.announcementSettings().Messages {
		if item.ID == id && item.Dismissible {
			found = true
			break
		}
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: announcementDismissalCookie(id), Value: "1", Path: "/", Expires: time.Now().AddDate(10, 0, 0), MaxAge: 315360000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, safeAnnouncementReturnPath(r.FormValue("return_to")), http.StatusSeeOther)
}

func announcementDismissalCookie(id string) string {
	digest := sha256.Sum256([]byte(id))
	return "casanon_announcement_" + hex.EncodeToString(digest[:])
}

func safeAnnouncementReturnPath(value string) string {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") || strings.ContainsAny(value, "\\\r\n\x00") {
		return "/"
	}
	return parsed.RequestURI()
}

func coerceAnnouncements(value any) []announcement {
	var entries []any
	switch typed := value.(type) {
	case []any:
		entries = typed
	case []map[string]any:
		for _, item := range typed {
			entries = append(entries, item)
		}
	case []announcement:
		return append([]announcement(nil), typed...)
	default:
		return []announcement{}
	}
	result := make([]announcement, 0, len(entries))
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		item := announcement{}
		item.ID, _ = fields["id"].(string)
		item.Type, _ = fields["type"].(string)
		item.Title, _ = fields["title"].(string)
		item.Message, _ = fields["message"].(string)
		item.Start, _ = fields["start"].(string)
		item.End, _ = fields["end"].(string)
		item.Dismissible, _ = fields["dismissible"].(bool)
		result = append(result, item)
	}
	if result == nil {
		return []announcement{}
	}
	return result
}

func parseAnnouncementForm(values map[string][]string) (announcementSettings, error) {
	allowed := map[string]bool{"csrf_token": true, "web.announcements.enabled": true}
	settings := announcementSettings{Messages: []announcement{}}
	enabledValues := values["web.announcements.enabled"]
	if len(enabledValues) == 0 {
		return settings, fmt.Errorf("announcement enabled setting is required")
	}
	for _, value := range enabledValues {
		if value != "true" && value != "false" {
			return settings, fmt.Errorf("announcement enabled must be true or false")
		}
		settings.Enabled = settings.Enabled || value == "true"
	}
	rows := make(map[int]map[string]string)
	for key, entries := range values {
		if allowed[key] {
			continue
		}
		if !strings.HasPrefix(key, "web.announcements.messages.") || len(entries) == 0 {
			return settings, fmt.Errorf("unsupported announcement field")
		}
		parts := strings.Split(strings.TrimPrefix(key, "web.announcements.messages."), ".")
		if len(parts) != 2 {
			return settings, fmt.Errorf("unsupported announcement field")
		}
		index, err := strconv.Atoi(parts[0])
		if err != nil || index < 0 || index > 500 {
			return settings, fmt.Errorf("announcement row is invalid")
		}
		field := parts[1]
		if field != "id" && field != "type" && field != "title" && field != "message" && field != "start" && field != "end" && field != "dismissible" && field != "delete" {
			return settings, fmt.Errorf("unsupported announcement field")
		}
		if rows[index] == nil {
			rows[index] = make(map[string]string)
		}
		if field == "dismissible" {
			checked := false
			for _, value := range entries {
				if value != "true" && value != "false" {
					return settings, fmt.Errorf("announcement dismissible must be true or false")
				}
				checked = checked || value == "true"
			}
			rows[index][field] = strconv.FormatBool(checked)
			continue
		}
		if len(entries) != 1 {
			return settings, fmt.Errorf("announcement field must have one value")
		}
		rows[index][field] = entries[0]
	}
	indices := make([]int, 0, len(rows))
	for index := range rows {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		fields := rows[index]
		for field := range fields {
			if field == "delete" && fields[field] != "true" {
				return settings, fmt.Errorf("announcement delete field is invalid")
			}
		}
		if fields["delete"] == "true" {
			continue
		}
		item := announcement{ID: fields["id"], Type: fields["type"], Title: fields["title"], Message: fields["message"], Start: fields["start"], End: fields["end"]}
		if fields["dismissible"] != "true" && fields["dismissible"] != "false" {
			return settings, fmt.Errorf("announcement dismissible must be true or false")
		}
		item.Dismissible = fields["dismissible"] == "true"
		if item.ID == "" && item.Type == "" && item.Title == "" && item.Message == "" && item.Start == "" && item.End == "" {
			continue
		}
		settings.Messages = append(settings.Messages, item)
	}
	if err := validateAnnouncements(settings.Messages); err != nil {
		return settings, err
	}
	return settings, nil
}

func validateAnnouncements(messages []announcement) error {
	seen := make(map[string]struct{}, len(messages))
	for _, item := range messages {
		if strings.TrimSpace(item.ID) == "" {
			return fmt.Errorf("each announcement needs an ID")
		}
		if _, exists := seen[item.ID]; exists {
			return fmt.Errorf("announcement IDs must be unique")
		}
		seen[item.ID] = struct{}{}
		if item.Type != "warning" && item.Type != "info" && item.Type != "error" && item.Type != "success" {
			return fmt.Errorf("announcement type must be warning, info, error, or success")
		}
		if len(item.ID) > 256 || len(item.Title) > 256 || len(item.Message) > 8192 {
			return fmt.Errorf("announcement content exceeds its size limit")
		}
		start, err := parseAnnouncementDate(item.Start)
		if err != nil {
			return fmt.Errorf("announcement start must be ISO 8601 with a time zone")
		}
		end, err := parseAnnouncementDate(item.End)
		if err != nil {
			return fmt.Errorf("announcement end must be ISO 8601 with a time zone")
		}
		if !start.IsZero() && !end.IsZero() && !end.After(start) {
			return fmt.Errorf("announcement end must be after start")
		}
	}
	return nil
}

func parseAnnouncementDate(value string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, value)
}

func (s *Server) saveAnnouncements(r *http.Request, admin storage.Admin, settings announcementSettings) error {
	if s.options.SaveServerSettings == nil {
		return fmt.Errorf("announcements settings persistence is unavailable")
	}
	messages := make([]any, 0, len(settings.Messages))
	for _, item := range settings.Messages {
		messages = append(messages, map[string]any{"id": item.ID, "type": item.Type, "title": item.Title, "message": item.Message, "start": item.Start, "end": item.End, "dismissible": item.Dismissible})
	}
	values := map[string]any{"web.announcements.enabled": settings.Enabled, "web.announcements.messages": messages}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	if err := s.applySavedSettings(values); err != nil {
		return err
	}
	if s.store != nil {
		keys := []string{"web.announcements.enabled", "web.announcements.messages"}
		details, _ := json.Marshal(map[string]any{"changed_keys": keys})
		if err := s.store.RecordAuditEvent(r.Context(), "config.updated", strconv.FormatInt(admin.ID, 10), clientIP(r), "web.announcements", string(details)); err != nil {
			slog.Error("record announcements settings audit event", "error", err)
		}
	}
	return nil
}
