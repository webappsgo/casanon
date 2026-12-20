package server

import (
	"fmt"
	"net/http"
	"strings"
)

func (s *Server) llms(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = fmt.Fprint(w, s.renderLLMS(r))
}

func (s *Server) renderLLMS(r *http.Request) string {
	var output strings.Builder
	output.WriteString("# Casanon\n")
	output.WriteString("> A public anonymity gateway for Tor, I2P, and clearnet access.\n\n")
	output.WriteString("## API\n")
	fmt.Fprintf(&output, "Base URL: %s\n", BuildURL(r, "/api/v1"))
	output.WriteString("Authentication: Bearer token for protected API operations.\n")
	fmt.Fprintf(&output, "MCP: %s (Streamable HTTP; the same Bearer token is required)\n\n", BuildURL(r, "/mcp"))
	output.WriteString("## Endpoints\n")
	for _, route := range s.registry.Routes() {
		if !route.Listed || route.TokenPurpose == "setup" {
			continue
		}
		authentication := ""
		if route.Auth == "token" || route.Auth == "owner" {
			authentication = " (Bearer token)"
		}
		fmt.Fprintf(&output, "- %s %s - %s%s\n", route.Method, route.Path, route.Summary, authentication)
	}
	output.WriteString("\n## Capabilities\n")
	output.WriteString("- Public web pages and a server API for gateway operation.\n")
	output.WriteString("- MCP tools are generated from callable API operations and follow the token's API permissions.\n")
	return output.String()
}
