package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

var emailSettingKeys = []string{
	"notify.email.smtp_host", "notify.email.smtp_port", "notify.email.smtp_username",
	"notify.email.smtp_tls", "notify.email.from_name", "notify.email.from_email",
}

func (s *Server) adminEmailPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	settings := s.serverSettings()
	csrf := adminCSRFValue(r)
	available := s.emailAvailable()
	state := "Unavailable"
	if available {
		state = "Available"
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Email</h1><p class="page-lead">Configure the SMTP relay used for administrator and service messages.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Email settings were saved.</p>`)
	}
	if !available {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="status">SMTP is not available. Email features are disabled. <a href="/server/%s/email">Configure SMTP</a></p>`, html.EscapeString(s.adminPath))
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="email-status"><h2 id="email-status">Transport status</h2><dl><dt>Availability</dt><dd>%s</dd><dt>SMTP password</dt><dd>%s</dd></dl><p>Availability reflects the latest SMTP connection check. A delivery can still fail after the check.</p></section>`, state, tokenStatusTranslated(r, s.emailPasswordConfigured()))
	body.WriteString(`<form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/email"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><section class="section-card"><h2>SMTP server</h2>`)
	emailInput(&body, "smtp-host", "smtp.host", "SMTP host", settingString(settings, "notify.email.smtp_host"), "text", "Leave blank to use automatic detection.")
	port := settingDisplay(settings["notify.email.smtp_port"], "587")
	emailInput(&body, "smtp-port", "smtp.port", "SMTP port", port, "number", "Enter a port from 1 to 65535.")
	emailInput(&body, "smtp-username", "smtp.username", "SMTP username", settingString(settings, "notify.email.smtp_username"), "text", "Leave blank when the relay does not require authentication.")
	body.WriteString(`<div class="form-field"><label for="smtp-tls">TLS mode</label><select class="input" id="smtp-tls" name="smtp.tls">`)
	tlsMode := settingString(settings, "notify.email.smtp_tls")
	if tlsMode == "" {
		tlsMode = "auto"
	}
	for _, option := range []struct{ value, label string }{{"auto", "Automatic by port"}, {"starttls", "Require STARTTLS"}, {"tls", "Implicit TLS"}, {"none", "Plain SMTP"}} {
		selected := ""
		if tlsMode == option.value {
			selected = " selected"
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, option.value, selected, option.label)
	}
	body.WriteString(`</select><p class="field-help">Automatic mode uses implicit TLS on port 465 and STARTTLS when offered on other ports.</p></div>`)
	body.WriteString(`<div class="form-field"><label for="smtp-password">SMTP password</label><input class="input" id="smtp-password" name="smtp.password" type="password" autocomplete="new-password"><p class="field-help">Leave blank to keep the stored password. Passwords are kept in the private secrets file and never shown again.</p><label class="checkbox-row"><input type="checkbox" name="smtp.password_clear" value="true"> Clear the stored SMTP password</label></div></section><section class="section-card"><h2>Sender identity</h2>`)
	emailInput(&body, "email-from-name", "from.name", "From name", settingString(settings, "notify.email.from_name"), "text", "Defaults to the application title.")
	emailInput(&body, "email-from-address", "from.email", "From address", settingString(settings, "notify.email.from_email"), "email", "Defaults to no-reply at the server hostname.")
	body.WriteString(`<button class="btn btn-primary" type="submit">Save email settings</button></section></form>`)
	body.WriteString(`<section class="section-card"><h2>Email templates</h2><p>Review the embedded defaults, customize a template, preview its rendered message, or restore its default.</p><a class="btn btn-secondary" href="/server/` + html.EscapeString(s.adminPath) + `/email/templates">Manage templates</a></section>`)
	body.WriteString(`<section class="section-card"><h2>Send a test message</h2><p>The message goes to the address you enter. Leave it blank to use your notification email, then your account email.</p><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/email/test"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><div class="form-field"><label for="email-test-recipient">Recipient address</label><input class="input" id="email-test-recipient" name="recipient" type="email" autocomplete="email"></div><button class="btn btn-secondary" type="submit">Send test email</button></form></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Email", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "email", Status: state, Content: template.HTML(body.String())})
}

func emailInput(body *strings.Builder, id, name, label, value, inputType, help string) {
	fmt.Fprintf(body, `<div class="form-field"><label for="%s">%s</label><input class="input" id="%s" name="%s" type="%s" value="%s"><p class="field-help">%s</p></div>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), html.EscapeString(inputType), html.EscapeString(value), html.EscapeString(help))
}

func settingDisplay(value any, fallback string) string {
	if value == nil {
		return fallback
	}
	return fmt.Sprint(value)
}

func emailPort(value any) int {
	port, err := strconv.Atoi(settingDisplay(value, "587"))
	if err != nil || port < 1 || port > 65535 {
		return 587
	}
	return port
}

func (s *Server) emailAvailable() bool {
	return s.options.EmailAvailable != nil && s.options.EmailAvailable()
}

func (s *Server) emailPasswordConfigured() bool {
	return s.options.EmailPasswordConfigured != nil && s.options.EmailPasswordConfigured()
}

func validateEmailSetting(key string, value any) error {
	text, isText := value.(string)
	switch key {
	case "notify.email.smtp_host":
		if !isText || !validEmailSMTPHost(text) {
			return fmt.Errorf("smtp.host is invalid")
		}
	case "notify.email.smtp_port":
		port, ok := value.(int64)
		if !ok || port < 1 || port > 65535 {
			return fmt.Errorf("smtp.port must be an integer from 1 to 65535")
		}
	case "notify.email.smtp_username":
		if !isText || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
			return fmt.Errorf("smtp.username is invalid")
		}
	case "notify.email.smtp_tls":
		if !isText || (text != "auto" && text != "starttls" && text != "tls" && text != "none") {
			return fmt.Errorf("smtp.tls must be auto, starttls, tls, or none")
		}
	case "notify.email.from_name":
		if !isText || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
			return fmt.Errorf("from.name is invalid")
		}
	case "notify.email.from_email":
		if !isText || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
			return fmt.Errorf("from.email is invalid")
		}
		if text != "" {
			address, err := mail.ParseAddress(text)
			if err != nil || address.Address != text {
				return fmt.Errorf("from.email must be a valid email address")
			}
		}
	default:
		return fmt.Errorf("unknown email setting")
	}
	return nil
}

func (s *Server) saveAdminEmailPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	values := make(map[string]any)
	formKeys := map[string]string{
		"smtp.host": "notify.email.smtp_host", "smtp.port": "notify.email.smtp_port",
		"smtp.username": "notify.email.smtp_username", "smtp.tls": "notify.email.smtp_tls",
		"from.name": "notify.email.from_name", "from.email": "notify.email.from_email",
	}
	for formKey, settingKey := range formKeys {
		_, present := r.Form[formKey]
		if !present {
			continue
		}
		var normalized any = strings.TrimSpace(r.FormValue(formKey))
		if formKey == "smtp.port" {
			port, err := strconv.ParseInt(r.FormValue(formKey), 10, 64)
			if err != nil {
				http.Error(w, "SMTP port must be an integer from 1 to 65535.", http.StatusUnprocessableEntity)
				return
			}
			normalized = port
		}
		if err := validateEmailSetting(settingKey, normalized); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		values[settingKey] = normalized
	}
	password := r.FormValue("smtp.password")
	clearPassword := containsValue(r.Form["smtp.password_clear"], "true")
	if len(password) > 4096 || strings.ContainsAny(password, "\r\n\x00") {
		http.Error(w, "SMTP password is invalid.", http.StatusUnprocessableEntity)
		return
	}
	if clearPassword && password != "" {
		http.Error(w, "Enter a new password or select clear, not both.", http.StatusUnprocessableEntity)
		return
	}
	if len(values) == 0 && password == "" && !clearPassword {
		http.Error(w, "Provide at least one email setting.", http.StatusUnprocessableEntity)
		return
	}
	if len(values) > 0 {
		if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
			http.Error(w, "Email settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
	}
	if password != "" || clearPassword {
		passwordChange := password
		if clearPassword {
			passwordChange = ""
		}
		if s.options.SaveSMTPPassword == nil || s.options.SaveSMTPPassword(&passwordChange) != nil {
			http.Error(w, "SMTP credentials could not be saved.", http.StatusServiceUnavailable)
			return
		}
	}
	if err := s.applySavedSettings(values); err != nil {
		http.Error(w, "Email settings were saved but could not be applied.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/email?saved=1", http.StatusSeeOther)
}

func validEmailSMTPHost(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 253 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n\x00/\\") {
		return false
	}
	if net.ParseIP(strings.Trim(value, "[]")) != nil {
		return true
	}
	return sslDomainPattern.MatchString(value)
}

func (s *Server) emailSettingsResource() map[string]any {
	settings := s.serverSettings()
	return map[string]any{
		"smtp": map[string]any{
			"host":     settingDisplay(settings["notify.email.smtp_host"], ""),
			"port":     emailPort(settings["notify.email.smtp_port"]),
			"username": settingDisplay(settings["notify.email.smtp_username"], ""),
			"tls":      settingDisplay(settings["notify.email.smtp_tls"], "auto"),
		},
		"from": map[string]any{
			"name":  settingDisplay(settings["notify.email.from_name"], ""),
			"email": settingDisplay(settings["notify.email.from_email"], ""),
		},
		"available":           s.emailAvailable(),
		"password_configured": s.emailPasswordConfigured(),
	}
}

func (s *Server) adminEmailAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.emailSettingsResource()})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.UseNumber()
	var input map[string]json.RawMessage
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide valid email settings."))
		return
	}
	values := make(map[string]any)
	var passwordUpdate *string
	passwordProvided := false
	for group, raw := range input {
		if group != "smtp" && group != "from" {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Only smtp and from settings can be updated."))
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Email settings must be objects."))
			return
		}
		for field, fieldRaw := range fields {
			if group == "smtp" && field == "password" {
				passwordProvided = true
				if string(fieldRaw) == "null" {
					passwordUpdate = new(string)
					*passwordUpdate = ""
					continue
				}
				var password string
				if err := json.Unmarshal(fieldRaw, &password); err != nil || len(password) > 4096 || strings.ContainsAny(password, "\r\n\x00") {
					writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "smtp.password must be a string or null."))
					return
				}
				if password != "" {
					passwordUpdate = &password
				}
				continue
			}
			settingKey, ok := emailAPISettingKey(group, field)
			if !ok {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The email setting is not writable."))
				return
			}
			value, err := decodeEmailSetting(settingKey, fieldRaw)
			if err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
				return
			}
			values[settingKey] = value
		}
	}
	if len(values) == 0 && passwordUpdate == nil && !passwordProvided {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one email setting."))
		return
	}
	if len(values) > 0 {
		if s.options.SaveServerSettings == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Email settings cannot be saved in this process."))
			return
		}
		if err := s.options.SaveServerSettings(values); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Email settings could not be saved."))
			return
		}
	}
	if passwordUpdate != nil {
		if s.options.SaveSMTPPassword == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "SMTP credentials cannot be saved in this process."))
			return
		}
		if err := s.options.SaveSMTPPassword(passwordUpdate); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "SMTP credentials could not be saved."))
			return
		}
	}
	if err := s.applySavedSettings(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Email settings were saved but could not be applied."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.emailSettingsResource()})
}

func emailAPISettingKey(group, field string) (string, bool) {
	keys := map[string]map[string]string{
		"smtp": {"host": "notify.email.smtp_host", "port": "notify.email.smtp_port", "username": "notify.email.smtp_username", "tls": "notify.email.smtp_tls"},
		"from": {"name": "notify.email.from_name", "email": "notify.email.from_email"},
	}
	key, ok := keys[group][field]
	return key, ok
}

func decodeEmailSetting(key string, raw json.RawMessage) (any, error) {
	var value any
	switch key {
	case "notify.email.smtp_port":
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return nil, fmt.Errorf("smtp.port must be an integer from 1 to 65535")
		}
		port, err := strconv.ParseInt(number.String(), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("smtp.port must be an integer from 1 to 65535")
		}
		value = port
	default:
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, fmt.Errorf("%s must be a string", strings.TrimPrefix(strings.TrimPrefix(key, "notify.email."), "smtp_"))
		}
		value = text
	}
	if err := validateEmailSetting(key, value); err != nil {
		return nil, err
	}
	return value, nil
}

func (s *Server) adminEmailTestAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	var input struct {
		Recipient string `json:"recipient"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil && err != io.EOF {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid test email request."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one test email request."))
		return
	}
	recipient, err := s.resolveEmailTestRecipient(r.Context(), admin.ID, input.Recipient)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("RECIPIENT_REQUIRED", "Provide a valid recipient email address."))
		return
	}
	if !s.emailAvailable() || s.options.SendTestEmail == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("EMAIL_UNAVAILABLE", "Email delivery is unavailable."))
		return
	}
	if err := s.options.SendTestEmail(r.Context(), recipient); err != nil {
		writeJSON(w, http.StatusBadGateway, apiError("EMAIL_DELIVERY_FAILED", "The SMTP server did not accept the test message."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"sent": true, "recipient": maskEmail(recipient)}})
}

func (s *Server) resolveEmailTestRecipient(ctx context.Context, adminID int64, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		if s.options.AdminEmailAddresses == nil {
			return "", fmt.Errorf("admin email address lookup is unavailable")
		}
		notification, primary, err := s.options.AdminEmailAddresses(ctx, adminID)
		if err != nil {
			return "", err
		}
		requested = notification
		if requested == "" {
			requested = primary
		}
	}
	if !validEmailAddress(requested) {
		return "", fmt.Errorf("recipient email is invalid")
	}
	return requested, nil
}

func validEmailAddress(value string) bool {
	if value == "" || len(value) > 320 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

func maskEmail(value string) string {
	address, err := mail.ParseAddress(value)
	if err != nil {
		return "masked"
	}
	local, domain, found := strings.Cut(address.Address, "@")
	if !found || local == "" || domain == "" {
		return "masked"
	}
	firstLocalCharacter := []rune(local)[0]
	return string(firstLocalCharacter) + "***@" + domain
}

func (s *Server) adminEmailTestPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Provide a valid test email request.", http.StatusBadRequest)
		return
	}
	recipient, err := s.resolveEmailTestRecipient(r.Context(), admin.ID, r.FormValue("recipient"))
	if err != nil {
		s.emailTestResult(w, r, admin, "Enter a valid recipient email address or configure an admin notification email.", http.StatusUnprocessableEntity)
		return
	}
	if !s.emailAvailable() || s.options.SendTestEmail == nil {
		s.emailTestResult(w, r, admin, "Email delivery is unavailable. Check the SMTP settings and try again.", http.StatusServiceUnavailable)
		return
	}
	if err := s.options.SendTestEmail(r.Context(), recipient); err != nil {
		s.emailTestResult(w, r, admin, "The SMTP server did not accept the test message.", http.StatusBadGateway)
		return
	}
	s.emailTestResult(w, r, admin, "Test email accepted for delivery to "+maskEmail(recipient)+".", http.StatusOK)
}

func (s *Server) emailTestResult(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string, status int) {
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	csrf := adminCSRFValue(r)
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Email test</h1><p class="page-lead">` + html.EscapeString(message) + `</p></header><section class="section-card"><a href="/server/` + html.EscapeString(s.adminPath) + `/email">Return to email settings</a></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: status, Title: "Email test", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "email", Status: "Email test", Content: template.HTML(body.String())})
}
