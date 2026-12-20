package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

type adminWebSecuritySettings struct {
	Contact    []string `json:"contact"`
	Expires    string   `json:"expires"`
	Keyservers []string `json:"keyservers"`
}

func (s *Server) adminWebSecuritySettings(r *http.Request) adminWebSecuritySettings {
	torRequest := isTorRequest(r)
	i2pRequest := isI2PRequest(s, r)
	s.settingsMu.RLock()
	reportURL := settingString(s.options.ServerSettings, "web.security.report_url")
	if reportURL == "" {
		reportURL = s.defaultSecurityReportURL()
	}
	keyservers := configuredPGPKeyservers(s.options.ContactSettings["web.security.keyservers"])
	if len(keyservers) == 0 {
		keyservers = configuredPGPKeyservers(s.options.ServerSettings["web.security.keyservers"])
	}
	email, _ := s.options.ContactSettings["contact.security.email"].(string)
	contactEnabled := s.options.ContactEnabled
	s.settingsMu.RUnlock()
	settings := adminWebSecuritySettings{Expires: s.securityTxtExpiry(time.Now()).Format(time.RFC3339), Keyservers: keyservers}
	if reportURL != "" && !torRequest && !i2pRequest {
		settings.Contact = append(settings.Contact, reportURL)
	}
	if contactEnabled {
		settings.Contact = append(settings.Contact, BuildURL(r, "/server/contact?security_id="+s.contactSecurityID(time.Now())))
	}
	if torRequest {
		email = s.options.TorContactEmail
	} else if i2pRequest {
		email = ""
	}
	if validSecurityMailAddress(email) {
		settings.Contact = append(settings.Contact, "mailto:"+email)
	}
	return settings
}

func (s *Server) defaultSecurityReportURL() string {
	org, name := s.options.ProjectOrg, s.options.ProjectName
	if org == "" {
		org = "webappsgo"
	}
	if name == "" {
		name = "casanon"
	}
	return fmt.Sprintf("https://github.com/%s/%s/security/advisories/new", org, name)
}

func (s *Server) securityTxtExpiry(now time.Time) time.Time {
	s.settingsMu.RLock()
	configured := settingString(s.options.ServerSettings, "web.security.expires")
	s.settingsMu.RUnlock()
	if expires, err := time.Parse(time.RFC3339, configured); err == nil && expires.After(now) {
		return expires.UTC()
	}
	return now.UTC().AddDate(1, 0, 0)
}

func (s *Server) adminWebSecurityRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	s.adminWebSecurityPage(w, r, admin)
}

func (s *Server) adminWebSecurityPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	settings := s.adminWebSecuritySettings(r)
	message := ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Security settings are invalid.", http.StatusBadRequest)
			return
		}
		torRequest := isTorRequest(r)
		i2pRequest := isI2PRequest(s, r)
		overlayRequest := torRequest || i2pRequest
		contact := settings.Contact[:0]
		if !overlayRequest {
			if value := strings.TrimSpace(r.FormValue("report_url")); value != "" {
				contact = append(contact, value)
			}
		}
		if s.contactEnabled() {
			contact = append(contact, BuildURL(r, "/server/contact?security_id="+s.contactSecurityID(time.Now())))
		}
		if !overlayRequest {
			contact = append(contact, "mailto:"+strings.TrimSpace(r.FormValue("security_email")))
		}
		keyservers := splitSettingLines(r.FormValue("keyservers"))
		expires, err := time.Parse("2006-01-02", strings.TrimSpace(r.FormValue("expires")))
		if err == nil {
			expires = time.Date(expires.Year(), expires.Month(), expires.Day(), 23, 59, 59, 0, time.UTC)
		}
		var contactErr error
		if !overlayRequest {
			contactErr = validateSecurityContactSettings(contact, settings.Contact)
		}
		if err != nil || !expires.After(time.Now()) {
			message = "Choose a future expiration date."
		} else if contactErr != nil {
			message = contactErr.Error()
		} else if err = validateSecurityKeyservers(keyservers); err != nil {
			message = err.Error()
		} else if s.options.SaveServerSettings == nil {
			message = "Security settings cannot be saved."
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			values := map[string]any{"web.security.expires": expires.Format(time.RFC3339), "web.security.keyservers": keyservers}
			if !overlayRequest {
				if reportURL, exists := securityReportURL(contact); exists {
					values["web.security.report_url"] = reportURL
				}
				if email, exists := securityEmailSetting(contact); exists {
					values["contact.security.email"] = email
				}
			}
			if err = s.options.SaveServerSettings(values); err != nil {
				message = "Security settings could not be saved."
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				s.applyWebSecuritySettings(values)
				if s.store != nil {
					_ = s.store.RecordAuditEvent(r.Context(), "config.updated", fmt.Sprint(admin.ID), clientIP(r), "web.security", "security.txt settings updated")
				}
				http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/web/security?saved=1", http.StatusSeeOther)
				return
			}
		}
		settings.Contact = contact
		settings.Expires = expires.Format(time.RFC3339)
		settings.Keyservers = keyservers
		if message != "" && w.Header().Get("Content-Type") == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
	} else if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("saved") == "1" {
		message = "Security.txt settings saved."
	}
	s.renderAdminWebSecurityPage(w, r, admin, settings, message)
}

func (s *Server) renderAdminWebSecurityPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, settings adminWebSecuritySettings, message string) {
	reportURL, _ := securityReportURL(settings.Contact)
	email, _ := securityEmailSetting(settings.Contact)
	keyservers := strings.Join(settings.Keyservers, "\n")
	date := ""
	if expires, err := time.Parse(time.RFC3339, settings.Expires); err == nil {
		date = expires.UTC().Format("2006-01-02")
	}
	preview, err := s.renderSecurityTxt(r)
	if err != nil {
		preview = "Security contact resource is unavailable."
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Security.txt settings</h1><p class="page-lead">Manage the contact, expiration and keyserver values published by security.txt.</p></header>`)
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner" role="status">%s</p>`, html.EscapeString(message))
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/web/security"><input type="hidden" name="csrf_token" value="%s"><section class="section-card stack"><h2>Published security.txt settings</h2><label for="security-report-url">Report URL</label><input class="input" id="security-report-url" type="url" name="report_url" value="%s" maxlength="2048"><label for="security-email">Security email</label><input class="input" id="security-email" type="email" name="security_email" value="%s" maxlength="320"><p>The generated instance report URL is read-only and appears when the public contact form is enabled.</p><label for="security-keyservers">Keyservers</label><textarea class="input" id="security-keyservers" name="keyservers" rows="5">%s</textarea><label for="security-expires">Expires</label><input class="input" id="security-expires" type="date" name="expires" value="%s" required><button class="btn btn-primary" type="submit">Save security.txt settings</button></section></form><section class="section-card"><h2>Preview</h2><pre><code>%s</code></pre></section>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(reportURL), html.EscapeString(email), html.EscapeString(keyservers), html.EscapeString(date), html.EscapeString(preview))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Security.txt settings", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "web-security", Content: template.HTML(body.String())})
}

func (s *Server) adminWebSecurityAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminWebSecuritySettings(r)})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	var input struct {
		Contact    *[]string `json:"contact"`
		Expires    *string   `json:"expires"`
		Keyservers *[]string `json:"keyservers"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input.Contact == nil && input.Expires == nil && input.Keyservers == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide contact, expires, or keyservers."))
		return
	}
	current := s.adminWebSecuritySettings(r)
	settings := current
	if input.Contact != nil && !isTorRequest(r) && !isI2PRequest(s, r) {
		settings.Contact = mergeSecurityContacts(current.Contact, *input.Contact)
	}
	if input.Expires != nil {
		settings.Expires = *input.Expires
	}
	if input.Keyservers != nil {
		settings.Keyservers = append([]string(nil), (*input.Keyservers)...)
	}
	if err := validateSecurityContactSettings(settings.Contact, current.Contact); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	expires, err := time.Parse(time.RFC3339, settings.Expires)
	if err != nil || !expires.After(time.Now()) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Expires must be a future RFC 3339 timestamp."))
		return
	}
	if err := validateSecurityKeyservers(settings.Keyservers); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	values := map[string]any{}
	if input.Contact != nil {
		if value, exists := securityReportURL(settings.Contact); exists {
			values["web.security.report_url"] = value
		}
		if value, exists := securityEmailSetting(settings.Contact); exists {
			values["contact.security.email"] = value
		}
	}
	if input.Expires != nil {
		values["web.security.expires"] = expires.UTC().Format(time.RFC3339)
	}
	if input.Keyservers != nil {
		values["web.security.keyservers"] = settings.Keyservers
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": current})
		return
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Security settings cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Security settings could not be saved."))
		return
	}
	s.applyWebSecuritySettings(values)
	if s.store != nil {
		_ = s.store.RecordAuditEvent(r.Context(), "config.updated", "api", clientIP(r), "web.security", "security.txt settings updated")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminWebSecuritySettings(r)})
}

func (s *Server) adminWebSecurityPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET."))
		return
	}
	body, err := s.renderSecurityTxt(r)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("PREVIEW_UNAVAILABLE", "The security contact resource could not be previewed."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"body": body}})
}

func (s *Server) applyWebSecuritySettings(values map[string]any) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	for key, value := range values {
		if strings.HasPrefix(key, "contact.") || key == "web.security.keyservers" {
			if s.options.ContactSettings == nil {
				s.options.ContactSettings = make(map[string]any)
			}
			s.options.ContactSettings[key] = value
		}
		if s.options.ServerSettings == nil {
			s.options.ServerSettings = make(map[string]any)
		}
		s.options.ServerSettings[key] = value
	}
}

func validateSecurityContactSettings(contacts, current []string) error {
	seenReport, seenEmail, seenGenerated := false, false, false
	for _, value := range contacts {
		if strings.HasPrefix(value, "mailto:") {
			if seenEmail {
				return fmt.Errorf("contact entries must not contain duplicate email addresses")
			}
			seenEmail = true
			email := strings.TrimPrefix(value, "mailto:")
			if email != "" {
				address, err := mail.ParseAddress(email)
				if err != nil || address.Address != email || strings.ContainsAny(email, "\r\n\x00") {
					return fmt.Errorf("provide a valid security email address")
				}
			}
			continue
		}
		parsed, err := url.Parse(value)
		if err == nil && parsed.Path == "/server/contact" && parsed.Query().Has("security_id") {
			if seenGenerated || !containsString(current, value) {
				return fmt.Errorf("the generated report-form contact is read-only")
			}
			seenGenerated = true
			continue
		}
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("contact entries must be valid HTTP(S) URLs or mailto addresses")
		}
		if parsed.Scheme != "https" && parsed.Scheme != "http" {
			return fmt.Errorf("contact entries must be valid HTTP(S) URLs or mailto addresses")
		}
		if seenReport {
			return fmt.Errorf("provide only one report URL")
		}
		seenReport = true
	}
	if len(contacts) == 0 || !seenReport && !seenGenerated && !seenEmail {
		return fmt.Errorf("at least one security contact must remain configured")
	}
	return nil
}

func securityReportURL(contacts []string) (string, bool) {
	for _, value := range contacts {
		parsed, err := url.Parse(value)
		if err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host != "" && (parsed.Path != "/server/contact" || !parsed.Query().Has("security_id")) {
			return value, true
		}
	}
	return "", false
}

func mergeSecurityContacts(current, patch []string) []string {
	result := append([]string(nil), current...)
	for _, value := range patch {
		if strings.HasPrefix(value, "mailto:") {
			filtered := result[:0]
			for _, existing := range result {
				if !strings.HasPrefix(existing, "mailto:") {
					filtered = append(filtered, existing)
				}
			}
			result = append(filtered, value)
			continue
		}
		parsed, err := url.Parse(value)
		if err == nil && parsed.Path == "/server/contact" && parsed.Query().Has("security_id") {
			if !containsString(current, value) {
				result = append(result, value)
			}
			continue
		}
		filtered := result[:0]
		for _, existing := range result {
			if _, isReport := securityReportURL([]string{existing}); !isReport {
				filtered = append(filtered, existing)
			}
		}
		result = append(filtered, value)
	}
	return result
}

func securityEmailSetting(contacts []string) (string, bool) {
	for _, value := range contacts {
		if strings.HasPrefix(value, "mailto:") {
			return strings.TrimPrefix(value, "mailto:"), true
		}
	}
	return "", false
}

func validateSecurityKeyservers(values []string) error {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		host := strings.TrimSpace(value)
		if !validPGPKeyserverHost(host) {
			return fmt.Errorf("keyservers must be bare valid host names")
		}
		if _, exists := seen[strings.ToLower(host)]; exists {
			return fmt.Errorf("keyservers must not contain duplicates")
		}
		seen[strings.ToLower(host)] = struct{}{}
	}
	return nil
}
