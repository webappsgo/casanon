package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"
)

type adminContentData struct {
	Page    string `json:"page"`
	Body    any    `json:"body"`
	Format  string `json:"format"`
	Preview string `json:"preview"`
}

func validEditablePage(page string) bool {
	return page == "about" || page == "privacy" || page == "terms"
}

func (s *Server) adminContentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		http.NotFound(w, r)
		return
	}
	s.settingsMu.RLock()
	bodyValue := s.options.ServerSettings["branding.content."+page+".body"]
	format, _ := s.options.ServerSettings["branding.content."+page+".format"].(string)
	s.settingsMu.RUnlock()
	if format == "" {
		format = "md"
	}
	body, _ := operatorContentBody(bodyValue, preferredLanguage(r))
	csrf := adminCSRFValue(r)
	var output strings.Builder
	pageTitle := strings.ToUpper(page[:1]) + page[1:]
	fmt.Fprintf(&output, `<header class="page-header"><h1 class="page-title">Edit %s page</h1><p class="page-lead">This content extends the built-in page and is sanitized before display.</p></header>`, html.EscapeString(pageTitle))
	fmt.Fprintf(&output, `<form class="stack" method="post" action="/server/%s/pages/%s"><input type="hidden" name="csrf_token" value="%s"><section class="section-card stack"><div class="form-group"><label for="content-format">Format</label><select class="input" id="content-format" name="format">`, html.EscapeString(s.adminPath), html.EscapeString(page), html.EscapeString(csrf))
	for _, option := range []string{"md", "html", "txt"} {
		selected := ""
		if option == format {
			selected = ` selected`
		}
		fmt.Fprintf(&output, `<option value="%s"%s>%s</option>`, option, selected, option)
	}
	fmt.Fprintf(&output, `</select></div><div class="form-group"><label for="content-body">Page content</label><textarea class="input" id="content-body" name="body" rows="18" maxlength="%d">%s</textarea></div><button class="btn btn-primary" type="submit">Save page</button></section></form>`, maxOperatorPageBody, html.EscapeString(body))
	fmt.Fprintf(&output, `<form class="stack" method="post" action="/server/%s/pages/%s/preview"><input type="hidden" name="csrf_token" value="%s"><label for="preview-format">Preview format</label><select class="input" id="preview-format" name="format"><option value="md">Markdown</option><option value="html">HTML</option><option value="txt">Text</option></select><label for="preview-body">Preview content</label><textarea class="input" id="preview-body" name="body" rows="8" maxlength="%d">%s</textarea><button class="btn btn-secondary" type="submit">Preview without saving</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(page), html.EscapeString(csrf), maxOperatorPageBody, html.EscapeString(body))
	fmt.Fprintf(&output, `<form class="stack" method="post" action="/server/%s/pages/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="reset-confirm">Type %s to reset this page</label><input class="input" id="reset-confirm" name="confirm" required><button class="btn btn-secondary" type="submit">Reset to default</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(page), html.EscapeString(csrf), html.EscapeString(page))
	if r.URL.Query().Get("saved") == "1" {
		output.WriteString(`<p class="status-banner status-success" role="status">Page content was saved.</p>`)
	}
	active := "pages-" + page
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Edit " + page, Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: active, Content: template.HTML(output.String())})
}

func (s *Server) resetAdminContentPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("confirm") != page {
		http.Error(w, "Type the page name to confirm reset.", http.StatusUnprocessableEntity)
		return
	}
	if s.options.DeleteServerSettings == nil {
		http.Error(w, "Page content cannot be reset.", http.StatusServiceUnavailable)
		return
	}
	key := "branding.content." + page
	if err := s.options.DeleteServerSettings([]string{key + ".body", key + ".format"}); err != nil {
		http.Error(w, "Page content could not be reset.", http.StatusServiceUnavailable)
		return
	}
	s.settingsMu.Lock()
	delete(s.options.ServerSettings, key+".body")
	delete(s.options.ServerSettings, key+".format")
	s.settingsMu.Unlock()
	http.Redirect(w, r, "/server/"+s.adminPath+"/pages/"+page+"?reset=1", http.StatusSeeOther)
}

func (s *Server) previewAdminContentPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.FormValue("body")) > maxOperatorPageBody || !validOperatorFormat(page, r.FormValue("format")) {
		http.Error(w, "Page preview content is invalid.", http.StatusUnprocessableEntity)
		return
	}
	body, format := r.FormValue("body"), r.FormValue("format")
	preview := s.renderOperatorBody(page, s.operatorContentVariables(body), format)
	csrf := adminCSRFValue(r)
	content := template.HTML(fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Preview %s page</h1><p class="page-lead">This preview was not saved.</p></header><form class="stack" method="post" action="/server/%s/pages/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="format" value="%s"><label for="content-body">Page content</label><textarea class="input" id="content-body" name="body" rows="18" maxlength="%d">%s</textarea><button class="btn btn-primary" type="submit">Save page</button></form><section class="section-card stack"><h2>Sanitized preview</h2><pre><code>%s</code></pre><h2>Rendered preview</h2><div>%s</div></section>`, html.EscapeString(page), html.EscapeString(s.adminPath), html.EscapeString(page), html.EscapeString(csrf), html.EscapeString(format), maxOperatorPageBody, html.EscapeString(body), html.EscapeString(string(preview)), string(preview)))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Preview " + page, Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "pages-" + page, Content: content})
}

func (s *Server) saveAdminContentPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.FormValue("body")) > maxOperatorPageBody {
		http.Error(w, "Page content is invalid or exceeds 256 KiB.", http.StatusUnprocessableEntity)
		return
	}
	body, format := r.FormValue("body"), strings.TrimSpace(r.FormValue("format"))
	if !validOperatorFormat(page, format) {
		http.Error(w, "Page format is invalid.", http.StatusUnprocessableEntity)
		return
	}
	if err := s.saveOperatorContent(page, body, format); err != nil {
		http.Error(w, "Page content could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/pages/"+page+"?saved=1", http.StatusSeeOther)
}

func validOperatorFormat(page, format string) bool {
	if page == "header" || page == "footer" {
		return format == "html"
	}
	return validEditablePage(page) && (format == "md" || format == "html" || format == "txt")
}

func (s *Server) saveOperatorContent(page, body, format string) error {
	if s.options.SaveServerSettings == nil {
		return fmt.Errorf("settings writer unavailable")
	}
	key := "branding.content." + page
	if err := s.options.SaveServerSettings(map[string]any{key + ".body": body, key + ".format": format}); err != nil {
		return err
	}
	s.settingsMu.Lock()
	s.options.ServerSettings[key+".body"] = body
	s.options.ServerSettings[key+".format"] = format
	s.settingsMu.Unlock()
	return nil
}

func validAdminOperatorBody(value any) bool {
	validText := func(text string) bool { return len(text) <= maxOperatorPageBody }
	switch body := value.(type) {
	case string:
		return validText(body)
	case map[string]any:
		if len(body) == 0 {
			return false
		}
		for language, raw := range body {
			text, ok := raw.(string)
			if strings.TrimSpace(language) == "" || !ok || !validText(text) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (s *Server) adminContentAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Unknown editable page."))
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, apiEnvelope[adminContentData]{OK: true, Data: s.adminContentData(r, page)})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	var input struct {
		Body   json.RawMessage `json:"body"`
		Format *string         `json:"format"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOperatorPageBody+4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || len(input.Body) == 0 || input.Format == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide body and format."))
		return
	}
	var body any
	if err := json.Unmarshal(input.Body, &body); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Page body must be text or a language map."))
		return
	}
	if !validAdminOperatorBody(body) || !validOperatorFormat(page, strings.TrimSpace(*input.Format)) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Page body or format is invalid."))
		return
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Page content cannot be saved."))
		return
	}
	key := "branding.content." + page
	values := map[string]any{key + ".body": body, key + ".format": strings.TrimSpace(*input.Format)}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Page content could not be saved."))
		return
	}
	s.settingsMu.Lock()
	for setting, value := range values {
		s.options.ServerSettings[setting] = value
	}
	s.settingsMu.Unlock()
	writeJSON(w, http.StatusOK, apiEnvelope[adminContentData]{OK: true, Data: s.adminContentData(r, page)})
}

func (s *Server) adminContentData(r *http.Request, page string) adminContentData {
	key := "branding.content." + page
	s.settingsMu.RLock()
	body := s.options.ServerSettings[key+".body"]
	format, _ := s.options.ServerSettings[key+".format"].(string)
	s.settingsMu.RUnlock()
	if format == "" {
		format = "md"
	}
	text, _ := operatorContentBody(body, preferredLanguage(r))
	preview := string(s.renderOperatorBody(page, s.operatorContentVariables(text), format))
	return adminContentData{Page: page, Body: body, Format: format, Preview: preview}
}

func (s *Server) adminContentResetAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Unknown resettable page."))
		return
	}
	if s.options.DeleteServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Page content cannot be reset."))
		return
	}
	key := "branding.content." + page
	if err := s.options.DeleteServerSettings([]string{key + ".body", key + ".format"}); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Page content could not be reset."))
		return
	}
	s.settingsMu.Lock()
	delete(s.options.ServerSettings, key+".body")
	delete(s.options.ServerSettings, key+".format")
	s.settingsMu.Unlock()
	writeJSON(w, http.StatusOK, apiEnvelope[map[string]bool]{OK: true, Data: map[string]bool{"reset": true}})
}

func (s *Server) adminContentPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	page := r.PathValue("page")
	if !validEditablePage(page) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Unknown preview page."))
		return
	}
	var input struct {
		Body   any    `json:"body"`
		Format string `json:"format"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOperatorPageBody+4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || !validAdminOperatorBody(input.Body) || !validOperatorFormat(page, input.Format) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Page body or format is invalid."))
		return
	}
	text, _ := operatorContentBody(input.Body, preferredLanguage(r))
	preview := s.renderOperatorBody(page, s.operatorContentVariables(text), input.Format)
	writeJSON(w, http.StatusOK, apiEnvelope[map[string]string]{OK: true, Data: map[string]string{"preview": string(preview)}})
}

func (s *Server) adminFooterPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.settingsMu.RLock()
	body, _ := s.options.ServerSettings["branding.content.footer.body"].(string)
	s.settingsMu.RUnlock()
	csrf := adminCSRFValue(r)
	preview := s.renderOperatorBody("footer", s.operatorContentVariables(body), "html")
	content := template.HTML(fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Footer</h1><p class="page-lead">Add optional sanitized HTML before the built-in footer rows.</p></header><form class="stack" method="post" action="/server/%s/footer"><input type="hidden" name="csrf_token" value="%s"><section class="section-card stack"><label for="footer-html">Footer HTML</label><textarea class="input" id="footer-html" name="html" rows="14" maxlength="%d">%s</textarea><h2>Sanitized preview</h2><div>%s</div><button class="btn btn-primary" type="submit">Save footer</button></section></form>`, html.EscapeString(s.adminPath), html.EscapeString(csrf), maxOperatorPageBody, html.EscapeString(body), string(preview)))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Footer", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "footer", Content: content})
}

func (s *Server) saveAdminFooterPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || len(r.FormValue("html")) > maxOperatorPageBody {
		http.Error(w, "Footer HTML exceeds 256 KiB.", http.StatusUnprocessableEntity)
		return
	}
	if strings.TrimSpace(r.FormValue("html")) == "" {
		if s.options.DeleteServerSettings == nil || s.options.DeleteServerSettings([]string{"branding.content.footer.body", "branding.content.footer.format"}) != nil {
			http.Error(w, "Footer could not be reset.", http.StatusServiceUnavailable)
			return
		}
		s.settingsMu.Lock()
		delete(s.options.ServerSettings, "branding.content.footer.body")
		delete(s.options.ServerSettings, "branding.content.footer.format")
		s.settingsMu.Unlock()
	} else if err := s.saveOperatorContent("footer", r.FormValue("html"), "html"); err != nil {
		http.Error(w, "Footer could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/footer?saved=1", http.StatusSeeOther)
}

func (s *Server) adminFooterAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	s.settingsMu.RLock()
	body, _ := s.options.ServerSettings["branding.content.footer.body"].(string)
	s.settingsMu.RUnlock()
	if r.Method == http.MethodGet {
		preview := s.renderOperatorBody("footer", s.operatorContentVariables(body), "html")
		writeJSON(w, http.StatusOK, apiEnvelope[map[string]string]{OK: true, Data: map[string]string{"html": body, "preview": string(preview)}})
		return
	}
	var input struct {
		HTML *string `json:"html"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOperatorPageBody+4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input.HTML == nil || len(*input.HTML) > maxOperatorPageBody {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide footer HTML of at most 256 KiB."))
		return
	}
	key := "branding.content.footer"
	if strings.TrimSpace(*input.HTML) == "" {
		if s.options.DeleteServerSettings == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Footer cannot be reset."))
			return
		}
		if err := s.options.DeleteServerSettings([]string{key + ".body", key + ".format"}); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Footer cannot be reset."))
			return
		}
		s.settingsMu.Lock()
		delete(s.options.ServerSettings, key+".body")
		delete(s.options.ServerSettings, key+".format")
		s.settingsMu.Unlock()
		body = ""
	} else if err := s.saveOperatorContent("footer", *input.HTML, "html"); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Footer could not be saved."))
		return
	} else {
		body = *input.HTML
	}
	preview := s.renderOperatorBody("footer", s.operatorContentVariables(body), "html")
	writeJSON(w, http.StatusOK, apiEnvelope[map[string]string]{OK: true, Data: map[string]string{"html": body, "preview": string(preview)}})
}
