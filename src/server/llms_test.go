package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLLMSDiscoveryUsesRegisteredPublicEndpointsAndRequestOrigin(t *testing.T) {
	handler := New(Options{TrustedProxies: []string{"192.0.2.0/24"}})
	var bodies []string
	for _, path := range []string{"/.well-known/llms.txt", "/llms.txt"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Forwarded-Host", "docs.example.test")
		request.Header.Set("X-Forwarded-Proto", "https")
		request.RemoteAddr = "192.0.2.15:443"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("GET %s = %d %q", path, response.Code, response.Header().Get("Content-Type"))
		}
		body := response.Body.String()
		for _, expected := range []string{
			"# Casanon\n", "Base URL: https://docs.example.test/api/v1\n",
			"MCP: https://docs.example.test/mcp", "GET /api/{api_version}/server/healthz",
			"POST /dns-query",
		} {
			if !strings.Contains(body, expected) {
				t.Errorf("GET %s is missing %q", path, expected)
			}
		}
		if strings.Contains(body, "/server/{admin_path}/") || strings.Contains(body, "/api/mcp") {
			t.Errorf("GET %s exposed an operator route or MCP alias: %s", path, body)
		}
		bodies = append(bodies, body)
	}
	if bodies[0] != bodies[1] {
		t.Fatal("well-known and root llms.txt routes returned different documents")
	}

	request := httptest.NewRequest(http.MethodHead, "/llms.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("HEAD /llms.txt = %d body %q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/.well-known/unsupported", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown well-known path = %d, want 404", response.Code)
	}
}
