package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminPreferencesPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForOwnPreferences(w, r)
	if !ok {
		return
	}
	preferences, err := s.store.AdminPreferences(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Administrator preferences are unavailable.", http.StatusServiceUnavailable)
		return
	}
	csrfToken := adminCSRFValue(r)
	content := adminPreferencesForm(r, s.adminPath, admin.Username, csrfToken, preferences, "")
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.preferences.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: "profile-preferences", Status: translateAdmin(r, "admin.preferences.status"), Theme: preferences.Theme, Content: template.HTML(content)})
}

func (s *Server) saveAdminPreferencesPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForOwnPreferences(w, r)
	if !ok {
		return
	}
	preferences := storage.AdminPreferences{
		Theme:        r.FormValue("theme"),
		FontSize:     r.FormValue("font_size"),
		ReduceMotion: slices.Contains(r.Form["reduce_motion"], "true"),
		DateFormat:   r.FormValue("date_format"),
		TimeFormat:   r.FormValue("time_format"),
	}
	if !slices.Contains(r.Form["reduce_motion"], "false") {
		s.renderAdminPreferencesError(w, r, admin, preferences, "Choose whether to reduce motion.")
		return
	}
	if err := validateAdminPreferences(preferences); err != nil {
		s.renderAdminPreferencesError(w, r, admin, preferences, err.Error())
		return
	}
	if err := s.store.SaveAdminPreferences(r.Context(), admin.ID, preferences); err != nil {
		http.Error(w, "Administrator preferences could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+admin.Username+"/preferences", http.StatusSeeOther)
}

func (s *Server) adminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPatch {
		s.updateAdminPreferencesAPI(w, r)
		return
	}
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	username, validPath := s.adminPreferenceAPIUsername(r.URL.Path)
	if !validPath || username != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator account does not exist."))
		return
	}
	preferences, err := s.store.AdminPreferences(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Administrator preferences are unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferences})
}

func (s *Server) updateAdminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	username, validPath := s.adminPreferenceAPIUsername(r.URL.Path)
	if !validPath || username != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator account does not exist."))
		return
	}
	var input struct {
		Theme        *string `json:"theme"`
		FontSize     *string `json:"font_size"`
		ReduceMotion *bool   `json:"reduce_motion"`
		DateFormat   *string `json:"date_format"`
		TimeFormat   *string `json:"time_format"`
	}
	maxBody := s.options.MaxBodySize
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "unknown field") {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, apiError("VALIDATION_FAILED", "Provide valid administrator preference fields."))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide one administrator preference object."))
		return
	}
	if input.Theme == nil && input.FontSize == nil && input.ReduceMotion == nil && input.DateFormat == nil && input.TimeFormat == nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "At least one preference is required."))
		return
	}
	preferences, err := s.store.AdminPreferences(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Administrator preferences are unavailable."))
		return
	}
	if input.Theme != nil {
		preferences.Theme = *input.Theme
	}
	if input.FontSize != nil {
		preferences.FontSize = *input.FontSize
	}
	if input.ReduceMotion != nil {
		preferences.ReduceMotion = *input.ReduceMotion
	}
	if input.DateFormat != nil {
		preferences.DateFormat = *input.DateFormat
	}
	if input.TimeFormat != nil {
		preferences.TimeFormat = *input.TimeFormat
	}
	if err := validateAdminPreferences(preferences); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if err := s.store.SaveAdminPreferences(r.Context(), admin.ID, preferences); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PREFERENCES_UNAVAILABLE", "Administrator preferences could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferences})
}

func (s *Server) adminPreferenceAPIUsername(requestPath string) (string, bool) {
	prefix := "/api/v1/server/" + s.adminPath + "/"
	if !strings.HasPrefix(requestPath, prefix) || !strings.HasSuffix(requestPath, "/preferences") {
		return "", false
	}
	username := strings.TrimSuffix(strings.TrimPrefix(requestPath, prefix), "/preferences")
	return username, username != "" && !strings.Contains(username, "/")
}

func (s *Server) adminForOwnPreferences(w http.ResponseWriter, r *http.Request) (storage.Admin, bool) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return storage.Admin{}, false
	}
	username, validPath := s.adminPreferenceWebUsername(r.URL.Path)
	if !validPath || username != admin.Username {
		http.NotFound(w, r)
		return storage.Admin{}, false
	}
	return admin, true
}

func (s *Server) adminPreferenceWebUsername(requestPath string) (string, bool) {
	prefix := "/server/" + s.adminPath + "/"
	if !strings.HasPrefix(requestPath, prefix) || !strings.HasSuffix(requestPath, "/preferences") {
		return "", false
	}
	username := strings.TrimSuffix(strings.TrimPrefix(requestPath, prefix), "/preferences")
	return username, username != "" && !strings.Contains(username, "/")
}

func (s *Server) renderAdminPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, page AdminPageData) {
	if s.store != nil {
		page.DatabaseFallback = s.store.LocalMirrorStatus(r.Context()).Degraded
	}
	s.settingsMu.RLock()
	page.ProjectName = settingString(s.options.ServerSettings, "branding.title")
	s.settingsMu.RUnlock()
	if page.ProjectName == "" {
		page.ProjectName = "Casanon"
	}
	page.BrandLogo = s.brandingImageSource(settingString(s.brandingSettings(), "branding.logo"))
	page.BrandFavicon = s.brandingImageSource(settingString(s.brandingSettings(), "branding.favicon"))
	if page.Status == "" || page.Status == "Status unavailable" {
		page.Status = s.currentHealth(r.Context()).Status
	}
	if len(page.OnlineAdmins) == 0 && s.store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 300*time.Millisecond)
		defer cancel()
		page.OnlineAdmins, _ = s.store.OnlineAdminUsernames(ctx)
	}
	if s.store != nil {
		if preferences, err := s.store.AdminPreferences(r.Context(), admin.ID); err == nil {
			page.Theme = preferences.Theme
			page.FontSize = preferences.FontSize
			page.ReduceMotion = preferences.ReduceMotion
		}
	}
	page.AssetStamp = buildAssetStamp(s.options.Version, s.options.Commit)
	page.RuntimeAssetStamp = s.runtimeCSSAssetStamp()
	_, page.ToastDuration, page.ToastWarningDuration = s.runtimeCSSValues()
	page.ToastPosition = s.toastPosition()
	status := page.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	s.addOnionLocation(w, r, status)
	RenderAdminPage(w, r, page)
}

func (s *Server) renderAdminPreferencesError(w http.ResponseWriter, r *http.Request, admin storage.Admin, preferences storage.AdminPreferences, message string) {
	content := adminPreferencesForm(r, s.adminPath, admin.Username, adminCSRFValue(r), preferences, translateAdmin(r, adminPreferencesMessageKey(message)))
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: http.StatusUnprocessableEntity, Title: translateAdmin(r, "admin.preferences.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile-preferences", Status: translateAdmin(r, "admin.preferences.status"), Theme: preferences.Theme, Content: template.HTML(content)})
}

func adminPreferencesForm(r *http.Request, adminPath, username, csrf string, preferences storage.AdminPreferences, message string) string {
	var content strings.Builder
	fmt.Fprintf(&content, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(translateAdmin(r, "admin.preferences.title")), html.EscapeString(translateAdmin(r, "admin.preferences.lead")))
	if message != "" {
		fmt.Fprintf(&content, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(message))
	}
	fmt.Fprintf(&content, `<section class="section-card"><form class="stack" method="post" action="/server/%s/%s/preferences"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(adminPath), html.EscapeString(username), html.EscapeString(csrf))
	writePreferenceSelect(&content, r, "theme", translateAdmin(r, "admin.preferences.theme"), preferences.Theme, []string{"dark", "light", "auto"})
	writePreferenceSelect(&content, r, "font_size", translateAdmin(r, "admin.preferences.font_size"), preferences.FontSize, []string{"small", "medium", "large"})
	writePreferenceSelect(&content, r, "date_format", translateAdmin(r, "admin.preferences.date_format"), preferences.DateFormat, []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"})
	writePreferenceSelect(&content, r, "time_format", translateAdmin(r, "admin.preferences.time_format"), preferences.TimeFormat, []string{"auto", "12h", "24h"})
	fmt.Fprintf(&content, `<input type="hidden" name="reduce_motion" value="false"><label class="consent-option"><input type="checkbox" name="reduce_motion" value="true"%s> %s</label><button class="btn btn-secondary" type="submit">%s</button></form></section>`, checkedAttribute(preferences.ReduceMotion), html.EscapeString(translateAdmin(r, "admin.preferences.reduce_motion")), html.EscapeString(translateAdmin(r, "admin.preferences.save")))
	return content.String()
}

func writePreferenceSelect(content *strings.Builder, r *http.Request, name, label, selected string, options []string) {
	fmt.Fprintf(content, `<label for="admin-pref-%s">%s</label><select id="admin-pref-%s" name="%s" required>`, name, html.EscapeString(label), name, name)
	for _, option := range options {
		fmt.Fprintf(content, `<option value="%s"%s>%s</option>`, html.EscapeString(option), selectedAttribute(option == selected), html.EscapeString(adminPreferenceOptionLabel(r, name, option)))
	}
	content.WriteString(`</select>`)
}

func adminPreferenceOptionLabel(r *http.Request, name, value string) string {
	if name == "date_format" && value != "auto" {
		return value
	}
	key := "admin.preferences.option." + value
	if name == "theme" {
		key = "admin.preferences.option.theme_" + value
	}
	return translateAdmin(r, key)
}

func adminPreferencesMessageKey(message string) string {
	if message == "choose valid appearance and date and time options" {
		return "admin.preferences.error.invalid"
	}
	return "admin.preferences.error.generic"
}

func validateAdminPreferences(preferences storage.AdminPreferences) error {
	if !oneOf(preferences.Theme, "dark", "light", "auto") || !oneOf(preferences.FontSize, "small", "medium", "large") || !oneOf(preferences.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") || !oneOf(preferences.TimeFormat, "auto", "12h", "24h") {
		return fmt.Errorf("choose valid appearance and date and time options")
	}
	return nil
}

func adminTimeZone() *time.Location {
	zone := os.Getenv("TZ")
	if zone == "" {
		zone = "America/New_York"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	return location
}

func formatAdminDateTime(value time.Time, preferences storage.AdminPreferences, zone *time.Location) string {
	dateLayout := "01/02/2006"
	switch preferences.DateFormat {
	case "YYYY-MM-DD":
		dateLayout = "2006-01-02"
	case "MM/DD/YYYY":
		dateLayout = "01/02/2006"
	case "DD/MM/YYYY":
		dateLayout = "02/01/2006"
	}
	timeLayout := "3:04 PM"
	if preferences.TimeFormat == "24h" {
		timeLayout = "15:04"
	}
	return value.In(zone).Format(dateLayout + " " + timeLayout)
}

func requestDateTimeZone(r *http.Request, fallback *time.Location) *time.Location {
	if isTorRequest(r) {
		return time.UTC
	}
	return fallback
}

func oneOf(value string, values ...string) bool {
	for _, candidate := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func checkedAttribute(checked bool) string {
	if checked {
		return ` checked`
	}
	return ""
}

func selectedAttribute(selected bool) string {
	if selected {
		return ` selected`
	}
	return ""
}

func adminCSRFValue(r *http.Request) string {
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return ""
	}
	return cookie.Value
}
