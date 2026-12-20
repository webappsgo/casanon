package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/mail"
	"strings"
)

type adminContactPageSettings struct {
	Enabled        bool   `json:"enabled"`
	RecipientEmail string `json:"recipient_email"`
	Captcha        string `json:"captcha"`
	SuccessMessage string `json:"success_message"`
}

func (s *Server) adminContactSettings() adminContactPageSettings {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return adminContactPageSettings{
		Enabled: s.options.ContactEnabled, RecipientEmail: settingString(s.options.ContactSettings, "contact.general.email"),
		Captcha: s.options.ContactCaptcha, SuccessMessage: s.options.ContactSuccessMessage,
	}
}

func validContactRecipient(value string) bool {
	if value == "" {
		return true
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && !strings.ContainsAny(value, "\r\n\x00")
}

func (s *Server) adminContactPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	settings := s.adminContactSettings()
	csrf := adminCSRFValue(r)
	checked := ""
	if settings.Enabled {
		checked = ` checked`
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Contact page</h1><p class="page-lead">Configure the public contact form and delivery address.</p></header><form class="stack" method="post" action="/server/%s/pages/contact"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="enabled" value="false"><section class="section-card stack"><h2>Contact form settings</h2><label class="checkbox-row"><input type="checkbox" name="enabled" value="true"%s> Enable the contact page</label><label for="recipient-email">Recipient email</label><input class="input" id="recipient-email" type="email" name="recipient_email" maxlength="320" value="%s"><label for="contact-captcha">CAPTCHA provider</label><select class="input" id="contact-captcha" name="captcha">`, html.EscapeString(s.adminPath), html.EscapeString(csrf), checked, html.EscapeString(settings.RecipientEmail))
	for _, choice := range []string{"simple", "recaptcha", "hcaptcha"} {
		selected := ""
		if settings.Captcha == choice {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, choice, selected, choice)
	}
	fmt.Fprintf(&body, `</select><label for="contact-success">Success message</label><textarea class="input" id="contact-success" name="success_message" maxlength="2000" rows="5">%s</textarea><button class="btn btn-primary" type="submit">Save contact settings</button></section></form>`, html.EscapeString(settings.SuccessMessage))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Contact page", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "pages-contact", Content: template.HTML(body.String())})
}

func (s *Server) saveAdminContactPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Contact settings are invalid.", http.StatusBadRequest)
		return
	}
	enabled := false
	for _, value := range r.Form["enabled"] {
		if strings.EqualFold(value, "true") {
			enabled = true
			break
		}
	}
	input := adminContactPageSettings{Enabled: enabled, RecipientEmail: strings.TrimSpace(r.FormValue("recipient_email")), Captcha: strings.TrimSpace(r.FormValue("captcha")), SuccessMessage: r.FormValue("success_message")}
	if !validContactRecipient(input.RecipientEmail) || len(input.SuccessMessage) > 2000 || strings.ContainsRune(input.SuccessMessage, '\x00') || input.Captcha != "simple" && input.Captcha != "recaptcha" && input.Captcha != "hcaptcha" {
		http.Error(w, "Contact settings contain an invalid value.", http.StatusUnprocessableEntity)
		return
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, "Contact settings cannot be saved.", http.StatusServiceUnavailable)
		return
	}
	values := map[string]any{"page.contact.enabled": input.Enabled, "contact.general.email": input.RecipientEmail, "page.contact.captcha": input.Captcha, "page.contact.success_message": input.SuccessMessage}
	if err := s.options.SaveServerSettings(values); err != nil {
		http.Error(w, "Contact settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	s.applyContactAdminSettings(input)
	http.Redirect(w, r, "/server/"+s.adminPath+"/pages/contact?saved=1", http.StatusSeeOther)
}

func (s *Server) adminContactSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, apiEnvelope[adminContactPageSettings]{OK: true, Data: s.adminContactSettings()})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	var input struct {
		Enabled        *bool   `json:"enabled"`
		RecipientEmail *string `json:"recipient_email"`
		Captcha        *string `json:"captcha"`
		SuccessMessage *string `json:"success_message"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input.Enabled == nil && input.RecipientEmail == nil && input.Captcha == nil && input.SuccessMessage == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one or more contact page settings."))
		return
	}
	settings := s.adminContactSettings()
	if input.Enabled != nil {
		settings.Enabled = *input.Enabled
	}
	if input.RecipientEmail != nil {
		settings.RecipientEmail = strings.TrimSpace(*input.RecipientEmail)
	}
	if input.Captcha != nil {
		settings.Captcha = strings.TrimSpace(*input.Captcha)
	}
	if input.SuccessMessage != nil {
		settings.SuccessMessage = *input.SuccessMessage
	}
	if !validContactRecipient(settings.RecipientEmail) || len(settings.SuccessMessage) > 2000 || strings.ContainsRune(settings.SuccessMessage, '\x00') || settings.Captcha != "simple" && settings.Captcha != "recaptcha" && settings.Captcha != "hcaptcha" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Contact settings contain an invalid value."))
		return
	}
	values := make(map[string]any)
	if input.Enabled != nil {
		values["page.contact.enabled"] = settings.Enabled
	}
	if input.RecipientEmail != nil {
		values["contact.general.email"] = settings.RecipientEmail
	}
	if input.Captcha != nil {
		values["page.contact.captcha"] = settings.Captcha
	}
	if input.SuccessMessage != nil {
		values["page.contact.success_message"] = settings.SuccessMessage
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Contact settings cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Contact settings could not be saved."))
		return
	}
	s.applyContactAdminSettings(settings)
	writeJSON(w, http.StatusOK, apiEnvelope[adminContactPageSettings]{OK: true, Data: s.adminContactSettings()})
}

func (s *Server) applyContactAdminSettings(settings adminContactPageSettings) {
	s.settingsMu.Lock()
	s.options.ContactEnabled = settings.Enabled
	s.options.ContactCaptcha = settings.Captcha
	s.options.ContactSuccessMessage = settings.SuccessMessage
	if s.options.ContactSettings == nil {
		s.options.ContactSettings = make(map[string]any)
	}
	s.options.ContactSettings["contact.general.email"] = settings.RecipientEmail
	s.settingsMu.Unlock()
}
