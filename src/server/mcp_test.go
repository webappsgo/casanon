package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func TestMCPRequiresBearerTokenAndCurrentProtocol(t *testing.T) {
	handler, _ := newMCPTestHandler(t)
	request := newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" || !strings.Contains(response.Body.String(), `"error"`) {
		t.Fatalf("unauthenticated MCP request = %d %s", response.Code, response.Body.String())
	}

	request = newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2025-03-26"}}`)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	request.Header.Set("MCP-Protocol-Version", "2025-03-26")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), mcpProtocolVersion) {
		t.Fatalf("unsupported MCP protocol response = %d %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"code":-32022`) || !strings.Contains(response.Body.String(), `"supported":["2026-07-28"]`) {
		t.Fatalf("unsupported protocol error omits the MCP contract: %s", response.Body.String())
	}

	request = newMCPTestRequest("/mcp", "initialize", `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32022`) {
		t.Fatalf("current MCP initialize response = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPToolsListAndCallUseRegisteredRoutes(t *testing.T) {
	handler, token := newMCPTestHandler(t)
	request := newMCPTestRequest("/api/v1/server/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("MCP tools/list = %d %s", response.Code, response.Body.String())
	}
	var list struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	var healthName string
	for _, tool := range list.Result.Tools {
		if tool.Name == "getServerHealthz" {
			healthName = tool.Name
		}
		if strings.Contains(strings.ToLower(tool.Name), "token") || tool.Name == "postServerMcp" {
			t.Errorf("tools/list exposed a secret-management or MCP operation: %s", tool.Name)
		}
	}
	if healthName == "" {
		t.Fatalf("tools/list omitted registered health operation: %s", response.Body.String())
	}

	body := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getServerHealthz","arguments":{}},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	request = newMCPTestRequest("/mcp", "tools/call", body)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Name", "=?UTF-8?B?Z2V0U2VydmVySGVhbHRoei==?=")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `\"status\"`) {
		t.Fatalf("MCP tools/call health = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPHelpPageAndAPI(t *testing.T) {
	handler, _ := newMCPTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "https://example.com/server/help/mcp", nil)
	request = withMCPHelpOrigin(request)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, expected := range []string{"id=\"overview\"", "id=\"endpoint\"", "id=\"authentication\"", "id=\"connect\"", "id=\"tools\"", "id=\"limits\"", "id=\"troubleshooting\"", "id=\"project\"", "https://docs.example.test/api/v1/server/mcp"} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Errorf("MCP help page missing %q: status %d", expected, response.Code)
		}
	}

	request = httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/help/mcp", nil)
	request = withMCPHelpOrigin(request)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			Enabled bool              `json:"enabled"`
			URL     string            `json:"url"`
			Aliases []string          `json:"aliases"`
			Auth    map[string]string `json:"auth"`
			Tools   []mcpHelpTool     `json:"tools"`
			Project string            `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !body.OK || !body.Data.Enabled || body.Data.URL != "https://docs.example.test/api/v1/server/mcp" || len(body.Data.Aliases) != 2 || body.Data.Auth["scheme"] != "Bearer" || body.Data.Project == "" {
		t.Fatalf("MCP help API response = %d %+v", response.Code, body)
	}
	var includesHelpTool bool
	for _, tool := range body.Data.Tools {
		if tool.Name == "getServerHelpMcp" {
			includesHelpTool = true
		}
	}
	if !includesHelpTool || !strings.Contains(body.Data.Project, "getServerHealthz") ||
		strings.Contains(body.Data.Project, "Review the current DNS-over-HTTPS endpoint behavior") {
		t.Fatalf("MCP help omitted registry tools or their names from project content: %+v", body.Data)
	}
}

func TestMCPHeaderOriginAndMethodRules(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	handler, token := newMCPTestHandler(t)
	validOriginRequest := newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	validOriginRequest.Header.Set("Authorization", "Bearer "+token)
	validOriginRequest.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	validOriginRequest.Header.Set("Origin", "http://example.com")
	validOriginResponse := httptest.NewRecorder()
	handler.ServeHTTP(validOriginResponse, validOriginRequest)
	if validOriginResponse.Code != http.StatusOK {
		t.Fatalf("configured own-origin MCP request = %d %s", validOriginResponse.Code, validOriginResponse.Body.String())
	}

	request := newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", "tools/call")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "HeaderMismatch") {
		t.Fatalf("mismatched MCP method header = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost || !strings.Contains(response.Body.String(), `"ok":false`) {
		t.Fatalf("MCP GET = %d %s", response.Code, response.Body.String())
	}

	request = newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Host = "attacker.example"
	request.Header.Set("Origin", "https://attacker.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin MCP request = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPDoesNotTrustServerFQDNOrEchoHostAsOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	handler, token := newMCPTestHandler(t)
	request := newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Origin", "http://example.com")
	request.Host = "example.com"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("MCP trusted the recorded FQDN or echoed Host: %d %s", response.Code, response.Body.String())
	}
}

func TestMCPNotificationIsRejectedBeforeRoutingHeaderValidation(t *testing.T) {
	handler, token := newMCPTestHandler(t)
	request := newMCPTestRequest("/mcp", "notifications/cancelled", `{"jsonrpc":"2.0","method":"notifications/cancelled","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32600`) || strings.Contains(response.Body.String(), "HeaderMismatch") {
		t.Fatalf("MCP notification response = %d %s", response.Code, response.Body.String())
	}

	request = newMCPTestRequest("/mcp", "notifications/cancelled", `{"jsonrpc":"2.0","method":"notifications/cancelled"}`)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32022`) {
		t.Fatalf("stale or missing notification protocol version = %d %s", response.Code, response.Body.String())
	}
}

func TestMCPMalformedAndWrongMediaTypeUseParsedErrorShape(t *testing.T) {
	handler, token := newMCPTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{"))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"ok":false`) || strings.Contains(response.Body.String(), `"jsonrpc"`) {
		t.Fatalf("unparsed MCP body error = %d %s", response.Code, response.Body.String())
	}
	for _, id := range []string{"true", `{"value":1}`, "null"} {
		body := `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
		request = newMCPTestRequest("/mcp", "tools/list", body)
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32600`) || !strings.Contains(response.Body.String(), `"id":null`) {
			t.Errorf("invalid MCP id %s response = %d %s", id, response.Code, response.Body.String())
		}
	}

	request = newMCPTestRequest("/mcp", "tools/list", `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Content-Type", "text/plain")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType || !strings.Contains(response.Body.String(), `"id":7`) || !strings.Contains(response.Body.String(), `"code":-32600`) {
		t.Fatalf("parsed MCP media-type error = %d %s", response.Code, response.Body.String())
	}
}

func newMCPTestHandler(t *testing.T) (http.Handler, string) {
	t.Helper()
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	admin, err := store.CreateAdmin(ctx, "operator", "operator@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token := "adm_0123456789abcdefghijklmnopqrstuv"
	return New(Options{
		Store: store, OperatorToken: token, Version: "1.2.3", TrustedProxies: []string{"192.0.2.0/24"},
		ServerSettings: map[string]any{"server.fqdn": "example.com"},
	}), token
}

func withMCPHelpOrigin(request *http.Request) *http.Request {
	request.RemoteAddr = "192.0.2.12:443"
	request.Header.Set("X-Forwarded-Host", "docs.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	return request
}

func newMCPTestRequest(path, method, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Mcp-Method", method)
	return request
}
