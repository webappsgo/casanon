package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"
)

type adminHelpContent struct {
	Content string `json:"content"`
	MCP     string `json:"mcp"`
}

func (s *Server) adminContentIndexPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	pages := [][2]string{{"About", "about"}, {"Privacy", "privacy"}, {"Contact", "contact"}, {"Help", "help"}, {"Terms", "terms"}}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Content Pages</h1><p class="page-lead">Choose a public page to review or edit its operator content.</p></header><section class="section-card"><h2>Standard public pages</h2><ul class="link-list">`)
	for _, page := range pages {
		fmt.Fprintf(&body, `<li><a href="/server/%s/pages/%s">%s</a></li>`, html.EscapeString(s.adminPath), page[1], page[0])
	}
	body.WriteString(`</ul></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Content Pages", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "pages", Content: template.HTML(body.String())})
}

func (s *Server) adminHelpPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	csrf := adminCSRFValue(r)
	s.settingsMu.RLock()
	content := s.options.HelpContent
	mcp := s.options.MCPProjectHelp
	s.settingsMu.RUnlock()
	if mcp == "" {
		mcp = s.mcpProjectHelp(s.mcpReadHelpTools())
	}
	body := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Help pages</h1><p class="page-lead">Edit the general Help page and the project specific MCP section.</p></header><form class="stack" method="post" action="/server/%s/pages/help"><input type="hidden" name="csrf_token" value="%s"><section class="section-card stack"><h2>General Help content</h2><div class="form-group"><label for="help-content">Help page content</label><textarea class="input" id="help-content" name="content" rows="12" maxlength="65536">%s</textarea></div></section><section class="section-card stack"><h2>MCP project section</h2><p>Write Markdown for Casanon's MCP tools, examples and limits. This content is separate from the general Help page.</p><div class="form-group"><label for="help-mcp">MCP project section</label><textarea class="input" id="help-mcp" name="mcp" rows="20" maxlength="65536" required>%s</textarea></div><button class="btn btn-primary" type="submit">Save help content</button></section></form>`, html.EscapeString(s.adminPath), html.EscapeString(csrf), html.EscapeString(content), html.EscapeString(mcp))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Help pages", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "pages-help", Content: template.HTML(body)})
}

func (s *Server) saveAdminHelpPage(w http.ResponseWriter, r *http.Request) {
	_, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.FormValue("mcp")) > 65536 || strings.TrimSpace(r.FormValue("mcp")) == "" || len(r.FormValue("content")) > 65536 {
		http.Error(w, "Provide a nonempty MCP project section of at most 65536 characters.", http.StatusUnprocessableEntity)
		return
	}
	if s.options.SaveServerSettings == nil {
		http.Error(w, "Help content cannot be saved in this process.", http.StatusServiceUnavailable)
		return
	}
	content := r.FormValue("mcp")
	generalContent := r.FormValue("content")
	if err := s.options.SaveServerSettings(map[string]any{"page.help.content": generalContent, "page.help.mcp": content}); err != nil {
		http.Error(w, "Help content could not be saved.", http.StatusServiceUnavailable)
		return
	}
	s.settingsMu.Lock()
	s.options.MCPProjectHelp = content
	s.options.HelpContent = generalContent
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	s.options.ServerSettings["page.help.mcp"] = content
	s.options.ServerSettings["page.help.content"] = generalContent
	s.settingsMu.Unlock()
	http.Redirect(w, r, "/server/"+s.adminPath+"/pages/help?saved=1", http.StatusSeeOther)
}

func (s *Server) adminHelpContentAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		s.settingsMu.RLock()
		content := s.options.HelpContent
		mcp := s.options.MCPProjectHelp
		s.settingsMu.RUnlock()
		if mcp == "" {
			mcp = s.mcpProjectHelp(s.mcpReadHelpTools())
		}
		writeJSON(w, http.StatusOK, apiEnvelope[adminHelpContent]{OK: true, Data: adminHelpContent{Content: content, MCP: mcp}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	decoder.DisallowUnknownFields()
	var input struct {
		Content *string `json:"content"`
		MCP     *string `json:"mcp"`
	}
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || input.Content == nil && input.MCP == nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide help content or MCP project content."))
		return
	}
	values := make(map[string]any)
	if input.Content != nil {
		if len(*input.Content) > 65536 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Help content exceeds 65536 characters."))
			return
		}
		values["page.help.content"] = *input.Content
	}
	if input.MCP != nil {
		if strings.TrimSpace(*input.MCP) == "" || len(*input.MCP) > 65536 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "MCP project content must be nonempty and at most 65536 characters."))
			return
		}
		values["page.help.mcp"] = *input.MCP
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Help content cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Help content could not be saved."))
		return
	}
	s.settingsMu.Lock()
	if input.Content != nil {
		s.options.HelpContent = *input.Content
	}
	if input.MCP != nil {
		s.options.MCPProjectHelp = *input.MCP
	}
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	for key, value := range values {
		s.options.ServerSettings[key] = value
	}
	s.settingsMu.Unlock()
	s.settingsMu.RLock()
	content := s.options.HelpContent
	mcp := s.options.MCPProjectHelp
	s.settingsMu.RUnlock()
	writeJSON(w, http.StatusOK, apiEnvelope[adminHelpContent]{OK: true, Data: adminHelpContent{Content: content, MCP: mcp}})
}

func (s *Server) mcpReadHelpTools() []mcpHelpTool {
	tools := make([]mcpHelpTool, 0)
	for _, route := range s.registry.Routes() {
		if mcpToolExcluded(route) || !route.Listed || route.Method != http.MethodGet {
			continue
		}
		tools = append(tools, mcpHelpTool{Name: route.OperationID, Description: route.Summary})
	}
	return tools
}
