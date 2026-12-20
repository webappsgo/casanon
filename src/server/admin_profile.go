package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminProfilePage(w http.ResponseWriter, r *http.Request, admin storage.Admin, token, message string) {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.profile.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.profile.lead")) + `</p></header>`)
	fmt.Fprintf(&body, `<p><a class="btn btn-secondary" href="/server/%s/%s/profile/security">%s</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(translateAdmin(r, "admin.profile.account_security")))
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><form class="stack" method="post" action="/server/%s/%s/profile/password"><input type="hidden" name="csrf_token" value="%s"><label for="profile-current-password">%s</label><input class="input" id="profile-current-password" name="current_password" type="password" autocomplete="current-password" required><label for="profile-new-password">%s</label><input class="input" id="profile-new-password" name="new_password" type="password" autocomplete="new-password" required><label for="profile-confirm-password">%s</label><input class="input" id="profile-confirm-password" name="confirm_password" type="password" autocomplete="new-password" required><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "admin.profile.change_password")), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.profile.current_password")), html.EscapeString(translateAdmin(r, "admin.profile.new_password")), html.EscapeString(translateAdmin(r, "admin.profile.confirm_password")), html.EscapeString(translateAdmin(r, "admin.profile.change_password")))
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(translateAdmin(r, profileMessageKey(message))))
	}
	if token != "" {
		fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p>%s</p><output class="api-token"><code>%s</code></output></section>`, html.EscapeString(translateAdmin(r, "admin.profile.copy_token")), html.EscapeString(translateAdmin(r, "admin.profile.token_one_time")), html.EscapeString(token))
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><form class="stack" method="post" action="/server/%s/%s/profile/token"><input type="hidden" name="csrf_token" value="%s"><label for="profile-token-password">%s</label><input class="input" id="profile-token-password" name="current_password" type="password" autocomplete="current-password" required><label for="profile-token-expiry">%s</label><select class="input" id="profile-token-expiry" name="expiration"><option value="default">%s</option><option value="never">%s</option><option value="7days">%s</option><option value="1month">%s</option><option value="6months">%s</option><option value="1year">%s</option><option value="custom">%s</option></select><label for="profile-token-custom-expiry">%s</label><input class="input" id="profile-token-custom-expiry" name="custom_expiration" type="datetime-local"><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "admin.profile.profile_token")), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.profile.current_password")), html.EscapeString(translateAdmin(r, "admin.profile.expiry_new_token")), html.EscapeString(translateAdmin(r, "admin.profile.expiry_default")), html.EscapeString(translateAdmin(r, "admin.profile.never")), html.EscapeString(translateAdmin(r, "admin.profile.days_7")), html.EscapeString(translateAdmin(r, "admin.profile.month_1")), html.EscapeString(translateAdmin(r, "admin.profile.months_6")), html.EscapeString(translateAdmin(r, "admin.profile.year_1")), html.EscapeString(translateAdmin(r, "admin.profile.custom_datetime_utc")), html.EscapeString(translateAdmin(r, "admin.profile.custom_expiry_utc")), html.EscapeString(translateAdmin(r, "admin.profile.create_regenerate_token")))
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p>%s</p><form class="stack" method="post" action="/server/%s/%s/profile/token/existing"><input type="hidden" name="csrf_token" value="%s"><label for="existing-profile-token">%s</label><input class="input" id="existing-profile-token" name="existing_token" type="password" autocomplete="off" required><label for="existing-token-password">%s</label><input class="input" id="existing-token-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "admin.profile.use_existing_token")), html.EscapeString(translateAdmin(r, "admin.profile.existing_token_help")), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.profile.existing_token")), html.EscapeString(translateAdmin(r, "admin.profile.current_password")), html.EscapeString(translateAdmin(r, "admin.profile.adopt_token")))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.profile.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func profileMessageKey(message string) string {
	keys := map[string]string{
		"The credentials could not be verified.": "admin.profile.error.credentials",
		"Enter a future custom expiry in UTC.": "admin.profile.error.custom_expiry",
		"Choose a supported token expiry.": "admin.profile.error.expiry_choice",
		"The profile token is ready. Its value was not displayed.": "admin.profile.token_ready",
		"The credentials or token could not be verified.": "admin.profile.error.credentials_token",
		"The password change could not be completed.": "admin.profile.error.password_change",
		"The new passwords do not match.": "admin.profile.error.password_mismatch",
		"The credentials could not be verified or the password could not be saved.": "admin.profile.error.password_save",
	}
	if key, ok := keys[message]; ok {
		return key
	}
	return "admin.profile.error.generic"
}

func (s *Server) verifyProfilePassword(r *http.Request, admin storage.Admin) bool {
	locked, lockErr := s.store.AdminLoginLocked(r.Context(), admin.ID)
	if lockErr != nil || locked {
		return false
	}
	_, encoded, err := s.store.AuthenticateAdmin(r.Context(), admin.Username)
	if err != nil {
		return false
	}
	valid, err := auth.VerifyPassword(encoded, r.FormValue("current_password"))
	return err == nil && valid
}

func (s *Server) recordProfileAuthFailure(r *http.Request, admin storage.Admin) {
	_, _ = s.store.RecordLoginFailure(r.Context(), admin.Username)
}

func (s *Server) createProfileToken(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if !s.verifyProfilePassword(r, admin) {
		s.recordProfileAuthFailure(r, admin)
		s.adminProfilePage(w, r, admin, "", "The credentials could not be verified.")
		return
	}
	defaultExpiry := s.options.TokenDefaultExpiry
	switch r.FormValue("expiration") {
	case "", "default":
	case "never":
		defaultExpiry = 0
	case "7days":
		defaultExpiry = 7 * 24 * time.Hour
	case "1month":
		defaultExpiry = 30 * 24 * time.Hour
	case "6months":
		defaultExpiry = 180 * 24 * time.Hour
	case "1year":
		defaultExpiry = 365 * 24 * time.Hour
	case "custom":
		custom, err := time.ParseInLocation("2006-01-02T15:04", r.FormValue("custom_expiration"), time.UTC)
		if err != nil || !custom.After(time.Now().UTC()) {
			s.adminProfilePage(w, r, admin, "", "Enter a future custom expiry in UTC.")
			return
		}
		defaultExpiry = time.Until(custom)
	default:
		s.adminProfilePage(w, r, admin, "", "Choose a supported token expiry.")
		return
	}
	token, metadata, created, err := s.store.CreateOrRotateAdminProfileToken(r.Context(), admin.ID, defaultExpiry, s.options.TokenMaxExpiry)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.profile.error.token_save"), http.StatusServiceUnavailable)
		return
	}
	action := "token.rotated"
	if created {
		action = "token.created"
	}
	s.recordAdminTokenAudit(r, admin, action, metadata)
	s.adminProfilePage(w, r, admin, token, "")
}

func (s *Server) adoptProfileToken(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if !s.verifyProfilePassword(r, admin) {
		s.recordProfileAuthFailure(r, admin)
		s.adminProfilePage(w, r, admin, "", "The credentials or token could not be verified.")
		return
	}
	value := r.FormValue("existing_token")
	ok, err := s.store.AdoptAdminProfileToken(r.Context(), admin.ID, value)
	if err != nil || !ok {
		s.recordProfileAuthFailure(r, admin)
		s.adminProfilePage(w, r, admin, "", "The credentials or token could not be verified.")
		return
	}
	s.adminProfilePage(w, r, admin, "", "The profile token is ready. Its value was not displayed.")
}

func (s *Server) adminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The profile token was not found."))
		return
	}
	if r.Method == http.MethodGet {
		tokens, err := s.store.AdminTokens(r.Context(), admin.ID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "The profile token is unavailable."))
			return
		}
		for _, token := range tokens {
			if token.Name == "profile" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": adminTokenAPIValue(token)}})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The profile token was not found."))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or POST."))
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&input); err != nil {
		http.Error(w, "Invalid request body.", http.StatusBadRequest)
		return
	}
	locked, lockErr := s.store.AdminLoginLocked(r.Context(), admin.ID)
	_, encoded, authErr := s.store.AuthenticateAdmin(r.Context(), admin.Username)
	valid := false
	if lockErr == nil && !locked && authErr == nil {
		valid, authErr = auth.VerifyPassword(encoded, input.CurrentPassword)
	}
	if lockErr != nil || locked || authErr != nil || !valid {
		s.recordProfileAuthFailure(r, admin)
		writeJSON(w, http.StatusUnauthorized, apiError("REAUTHENTICATION_FAILED", "The credentials could not be verified."))
		return
	}
	token, metadata, created, err := s.store.CreateOrRotateAdminProfileToken(r.Context(), admin.ID, s.options.TokenDefaultExpiry, s.options.TokenMaxExpiry)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "The profile token could not be saved."))
		return
	}
	action := "token.rotated"
	status := http.StatusOK
	if created {
		action = "token.created"
		status = http.StatusCreated
	}
	s.recordAdminTokenAudit(r, admin, action, metadata)
	writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"token": token, "metadata": adminTokenAPIValue(metadata)}})
}
