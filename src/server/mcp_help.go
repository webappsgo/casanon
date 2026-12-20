package server

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strings"
)

type mcpHelpTool struct {
	Name            string        `json:"name"`
	Description     string        `json:"description"`
	DescriptionHTML template.HTML `json:"-"`
}

type mcpHelpAPIResponse struct {
	Enabled bool              `json:"enabled"`
	URL     string            `json:"url"`
	Aliases []string          `json:"aliases"`
	Auth    map[string]string `json:"auth"`
	Tools   []mcpHelpTool     `json:"tools"`
	Project string            `json:"project"`
}

type publicHelpData struct {
	Title   string          `json:"title"`
	Content string          `json:"content"`
	Format  string          `json:"format"`
	Pages   []publicHelpRef `json:"pages"`
}

type publicHelpRef struct {
	Title string `json:"title"`
	Path  string `json:"path"`
}

func (s *Server) mcpHelpPage(w http.ResponseWriter, r *http.Request) {
	tools := s.mcpReadHelpTools()
	for index := range tools {
		tools[index].DescriptionHTML = renderMarkdown(tools[index].Description)
	}
	project := s.mcpProjectHelp(tools)
	page := PublicPage{
		Kind:           "mcp-help",
		Title:          "MCP connection help",
		Description:    "Connect an MCP client to the Casanon API.",
		Lead:           "Connect an AI client using the same Bearer tokens as the API.",
		MCPURL:         BuildURL(r, "/api/v1/server/mcp"),
		MCPAPIURL:      BuildURL(r, "/api/v1/server/help/mcp"),
		MCPAliases:     []string{BuildURL(r, "/api/mcp"), BuildURL(r, "/mcp")},
		MCPTools:       tools,
		MCPProject:     project,
		MCPProjectHTML: renderMarkdown(project),
	}
	s.renderPublicPage(w, r, page)
}

func (s *Server) mcpHelpAPI(w http.ResponseWriter, r *http.Request) {
	tools := s.mcpReadHelpTools()
	project := s.mcpProjectHelp(tools)
	data := mcpHelpAPIResponse{
		Enabled: true,
		URL:     BuildURL(r, "/api/v1/server/mcp"),
		Aliases: []string{BuildURL(r, "/api/mcp"), BuildURL(r, "/mcp")},
		Auth:    map[string]string{"scheme": "Bearer"},
		Tools:   tools,
		Project: project,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(apiEnvelope[mcpHelpAPIResponse]{OK: true, Data: data})
}

func (s *Server) mcpProjectHelp(tools []mcpHelpTool) string {
	s.settingsMu.RLock()
	configured := s.options.MCPProjectHelp
	s.settingsMu.RUnlock()
	if strings.TrimSpace(configured) != "" {
		return configured
	}
	var output strings.Builder
	output.WriteString("Casanon is a self-hosted anonymity gateway. This MCP endpoint exposes the API operations registered by the running server; it does not expose DNS, HTTP proxy, SOCKS5, or overlay listeners as MCP tools. The available tools are generated from the live API route registry.\n\n")
	output.WriteString("Use `tools/list` to see the operations allowed by your token. Read-scoped tokens can inspect read operations; write and administrative operations require a token whose scope permits them.\n\n")
	output.WriteString("Example prompts:\n")
	output.WriteString("- Use `getServerHealthz` to check the current server health and explain any degraded checks.\n")
	output.WriteString("- Use `tools/list` to show the API operations available to this token.\n\n")
	output.WriteString("Read tools currently available to this token:\n")
	for _, tool := range tools {
		output.WriteString("- `")
		output.WriteString(tool.Name)
		output.WriteString("` — ")
		output.WriteString(tool.Description)
		output.WriteByte('\n')
	}
	return output.String()
}
