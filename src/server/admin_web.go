package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminWebPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	policy := s.currentCORSPolicy()
	rootHealthz := s.rootHealthzEnabled.Load()
	preview := "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Methods: <matched route methods + OPTIONS>\nAccess-Control-Allow-Headers: " + corsAllowHeaders + "\nAccess-Control-Max-Age: 86400"
	if policy == "" {
		preview = "No CORS headers"
	} else if policy != "*" {
		preview = "Access-Control-Allow-Origin: <matching configured or resolved origin>\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: <matched route methods + OPTIONS>\nAccess-Control-Allow-Headers: " + corsAllowHeaders + "\nAccess-Control-Max-Age: 86400"
	}
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Web settings</h1><p class="page-lead">Manage public web metadata and standards resources.</p></header><section class="section-card"><h2>Web configuration</h2><ul><li><a href="/server/%s/web/security">security.txt</a></li><li><a href="/server/%s/web/robots">robots.txt</a></li><li><a href="/server/%s/web/well-known">Well-known entries</a></li></ul></section><form class="stack" method="post" action="/server/%s/web"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="healthz_root_present" value="1"><section class="section-card"><h2>CORS</h2><label for="cors-origins">CORS origins</label><input class="input" id="cors-origins" name="cors" value="%s" autocomplete="off"><label class="checkbox-row"><input type="checkbox" name="allow_all" value="1" %s> Allow all origins</label><p>Use a comma-separated origin list, fqdn, remote, or an empty value to disable CORS.</p></section><section class="section-card"><h2>Health route</h2><label class="checkbox-row"><input type="checkbox" name="healthz_root_enabled" value="1" %s> Enable the root /healthz alias</label><p>When enabled, /healthz serves the same response as /server/healthz.</p></section><button class="btn btn-primary" type="submit">Save web settings</button></form><section class="section-card"><h2>Preview</h2><pre><code>%s</code></pre></section>`, html.EscapeString(s.adminPath), html.EscapeString(s.adminPath), html.EscapeString(s.adminPath), html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(policy), checkedBool(policy == "*"), checkedBool(rootHealthz), html.EscapeString(preview))
	if r.URL.Query().Get("saved") == "1" {
		body = strings.Replace(body, `<section class="section-card"><h2>Web configuration</h2>`, `<p class="status-banner status-healthy" role="status">CORS settings saved.</p><section class="section-card"><h2>Web configuration</h2>`, 1)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Web settings", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "web", Content: template.HTML(body)})
}

func (s *Server) adminWebWellKnownPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	previewRequest := r.Clone(r.Context())
	previewRequest.URL.Path = "/.well-known/llms.txt"
	preview := httptest.NewRecorder()
	s.llms(preview, previewRequest)
	securityText, err := s.renderSecurityTxt(previewRequest)
	if err != nil {
		securityText = "Security contact resource is unavailable."
	}
	var rows strings.Builder
	for _, entry := range s.adminWellKnownEntries(r) {
		path := html.EscapeString(entry["path"])
		fmt.Fprintf(&rows, `<tr><th scope="row"><a href="%s">%s</a></th><td>%s</td><td>%s</td></tr>`, path, path, html.EscapeString(entry["status"]), html.EscapeString(entry["source"]))
	}
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Well-known entries</h1><p class="page-lead">Read-only status and previews for supported well-known resources.</p></header><section class="section-card"><h2>Supported entries</h2><div class="table-wrapper"><table class="data-table"><caption>Implemented well-known resources</caption><thead><tr><th scope="col">Path</th><th scope="col">Status</th><th scope="col">Source</th></tr></thead><tbody>%s</tbody></table></div><p>Unknown /.well-known/ paths return 404; directory listing is disabled.</p></section><section class="section-card"><h2>Preview: /.well-known/security.txt</h2><pre><code>%s</code></pre></section><section class="section-card"><h2>Preview: /.well-known/llms.txt</h2><p>Generated from the current routes and settings.</p><pre><code>%s</code></pre></section>`, rows.String(), html.EscapeString(securityText), html.EscapeString(preview.Body.String()))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Well-known entries", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "web", Content: template.HTML(body)})
}

func checkedBool(value bool) string {
	if value {
		return "checked"
	}
	return ""
}

func checked(value bool) string {
	return checkedBool(value)
}

func (s *Server) saveAdminWebCORS(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	policy := strings.TrimSpace(r.FormValue("cors"))
	if r.FormValue("allow_all") == "1" {
		policy = "*"
	}
	if !validCORSPolicy(policy) {
		s.adminWebPage(w, r, admin)
		return
	}
	values := map[string]any{"web.cors": policy}
	if r.FormValue("healthz_root_present") == "1" {
		values["healthz.root.enabled"] = r.FormValue("healthz_root_enabled") == "1"
	}
	if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
		s.adminWebPage(w, r, admin)
		return
	}
	s.settingsMu.Lock()
	s.options.CORSPolicy = policy
	s.settingsMu.Unlock()
	if enabled, exists := values["healthz.root.enabled"].(bool); exists {
		s.rootHealthzEnabled.Store(enabled)
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/web?saved=1", http.StatusSeeOther)
}

func (s *Server) adminWebAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"web":        map[string]any{"cors": s.currentCORSPolicy()},
			"healthz":    map[string]any{"root": map[string]any{"enabled": s.rootHealthzEnabled.Load()}},
			"well_known": map[string]any{"entries": s.adminWellKnownEntries(r)},
		}})
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var input struct {
		Web *struct {
			CORS *string `json:"cors"`
		} `json:"web"`
		Healthz *struct {
			Root *struct {
				Enabled *bool `json:"enabled"`
			} `json:"root"`
		} `json:"healthz"`
	}
	if decoder.Decode(&input) != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide valid web settings."))
		return
	}
	values := make(map[string]any)
	if input.Web != nil && input.Web.CORS != nil {
		policy := strings.TrimSpace(*input.Web.CORS)
		if !validCORSPolicy(policy) {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide * or a comma-separated list of valid origins, fqdn, or remote."))
			return
		}
		values["web.cors"] = policy
	}
	if input.Healthz != nil && input.Healthz.Root != nil && input.Healthz.Root.Enabled != nil {
		values["healthz.root.enabled"] = *input.Healthz.Root.Enabled
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide web.cors and/or healthz.root.enabled."))
		return
	}
	if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Web settings could not be saved."))
		return
	}
	s.settingsMu.Lock()
	if policy, ok := values["web.cors"].(string); ok {
		s.options.CORSPolicy = policy
	}
	s.settingsMu.Unlock()
	if enabled, ok := values["healthz.root.enabled"].(bool); ok {
		s.rootHealthzEnabled.Store(enabled)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"cors": s.currentCORSPolicy()}, "healthz": map[string]any{"root": map[string]any{"enabled": s.rootHealthzEnabled.Load()}}}})
}

func (s *Server) adminWebWellKnownAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": s.adminWellKnownEntries(r)}})
}

func (s *Server) adminWellKnownEntries(r *http.Request) []map[string]string {
	status, source := s.securityTxtMetadata(r)
	entries := []map[string]string{
		{"path": "/.well-known/security.txt", "status": status, "source": source},
		{"path": "/.well-known/llms.txt", "status": "available", "source": "generated"},
		{"path": "/.well-known/change-password", "status": "available", "source": "dynamic"},
	}
	if _, _, err := s.projectPGPPublicKey(); err == nil {
		entries = append(entries, map[string]string{"path": "/.well-known/pgp-key.asc", "status": "available", "source": "stored"})
	}
	return entries
}

func (s *Server) adminWebWellKnownPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	var body string
	switch name {
	case "security.txt":
		var err error
		body, err = s.renderSecurityTxt(r)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("PREVIEW_UNAVAILABLE", "The security contact resource could not be previewed."))
			return
		}
	case "llms.txt":
		body = s.renderLLMS(r)
	default:
		writeJSON(w, http.StatusNotFound, apiError("RESOURCE_NOT_FOUND", "The well-known resource is not supported."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"name": name, "body": body}})
}

func validCORSPolicy(value string) bool {
	if value == "" || value == "*" {
		return true
	}
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "fqdn" || item == "remote" {
			continue
		}
		origin, err := url.Parse(item)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
			return false
		}
	}
	return true
}

func (s *Server) adminWebRobotsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string) {
	allow, deny := s.robotsRules()
	allowText, denyText := strings.Join(allow, "\n"), strings.Join(deny, "\n")
	var content strings.Builder
	fmt.Fprintf(&content, `<header class="page-header"><h1 class="page-title">robots.txt</h1><p class="page-lead">Set the crawler rules served at the public root.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		message = "robots.txt settings saved."
	}
	if message != "" {
		fmt.Fprintf(&content, `<p class="status-banner status-healthy" role="status">%s</p>`, html.EscapeString(message))
	}
	fmt.Fprintf(&content, `<form class="stack" method="post" action="/server/%s/web/robots"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><label for="robots-allow">Allow paths</label><textarea class="input" id="robots-allow" name="allow" rows="6">%s</textarea><label for="robots-deny">Disallow paths</label><textarea class="input" id="robots-deny" name="deny" rows="6">%s</textarea><button class="btn btn-primary" type="submit">Save robots.txt</button></section></form>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(allowText), html.EscapeString(denyText))
	content.WriteString(`<section class="section-card"><h2>Preview</h2><pre><code>`)
	content.WriteString(html.EscapeString(renderRobots(r, allow, deny)))
	content.WriteString(`</code></pre></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "robots.txt", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "web-robots", Content: template.HTML(content.String())})
}

func (s *Server) saveAdminWebRobotsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	allow := splitSettingLines(r.FormValue("allow"))
	deny := splitSettingLines(r.FormValue("deny"))
	if !validRobotsRules(allow) || !validRobotsRules(deny) {
		s.adminWebRobotsPage(w, r, admin, "Each rule must be a path beginning with /, contain no control characters, and be at most 2048 characters.")
		return
	}
	if err := s.saveRobotsSettings(allow, deny); err != nil {
		s.adminWebRobotsPage(w, r, admin, "robots.txt settings could not be saved.")
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/web/robots?saved=1", http.StatusSeeOther)
}

func (s *Server) adminWebRobotsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		allow, deny := s.robotsRules()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"robots": map[string]any{"allow": allow, "deny": deny}}}})
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var input struct {
		Web *struct {
			Robots *struct {
				Allow *[]string `json:"allow"`
				Deny  *[]string `json:"deny"`
			} `json:"robots"`
		} `json:"web"`
	}
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide web.robots.allow and/or web.robots.deny."))
		return
	}
	if err := decodeExtraJSON(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one robots settings object."))
		return
	}
	if input.Web == nil || input.Web.Robots == nil || input.Web.Robots.Allow == nil && input.Web.Robots.Deny == nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one robots rule list."))
		return
	}
	allow, deny := s.robotsRules()
	if input.Web.Robots.Allow != nil {
		allow = *input.Web.Robots.Allow
	}
	if input.Web.Robots.Deny != nil {
		deny = *input.Web.Robots.Deny
	}
	if !validRobotsRules(allow) || !validRobotsRules(deny) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Each rule must be a path beginning with /, contain no control characters, and be at most 2048 characters."))
		return
	}
	if err := s.saveRobotsSettings(allow, deny); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "robots.txt settings could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"web": map[string]any{"robots": map[string]any{"allow": allow, "deny": deny}}}})
}

func (s *Server) adminWebRobotsPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	allow, deny := s.robotsRules()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, renderRobots(r, allow, deny))
}

func (s *Server) saveRobotsSettings(allow, deny []string) error {
	if s.options.SaveServerSettings == nil {
		return fmt.Errorf("settings cannot be saved")
	}
	values := map[string]any{"web.robots.allow": allow, "web.robots.deny": deny}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	s.updateRobotsRules(allow, deny)
	return nil
}

func validRobotsRules(rules []string) bool {
	for _, rule := range rules {
		if rule == "" || len(rule) > 2048 || !strings.HasPrefix(rule, "/") {
			return false
		}
		for _, character := range rule {
			if character < 0x20 || character == 0x7f {
				return false
			}
		}
	}
	return true
}
