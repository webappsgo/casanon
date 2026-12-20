package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderMarkdownEscapesHTMLAndUnsafeLinks(t *testing.T) {
	actual := string(renderMarkdown("# Gateway\n\n- Read `getServerHealthz`\n- [Health](/api/v1/server/healthz)\n- [Unsafe](javascript:alert(1))\n\n<script>alert(1)</script>"))
	for _, expected := range []string{"<h2>Gateway</h2>", "<code>getServerHealthz</code>", `href="/api/v1/server/healthz"`} {
		if !strings.Contains(actual, expected) {
			t.Errorf("renderMarkdown() missing %q: %s", expected, actual)
		}
	}
	if strings.Contains(actual, "href=\"javascript:") || strings.Contains(actual, "<script>") || strings.Contains(actual, "alert(1)") {
		t.Fatalf("renderMarkdown() left executable markup: %s", actual)
	}
}

func TestPolicyMarkdownKeepsRelativeLinksAndRemovesExternalLinkTargets(t *testing.T) {
	actual := string(renderPolicyMarkdown("[relative](/server/security) [external](https://research.example.test/policy)"))
	if !strings.Contains(actual, `href="/server/security"`) {
		t.Fatalf("relative policy link was removed: %s", actual)
	}
	if strings.Contains(actual, `href="https://research.example.test/policy"`) || !strings.Contains(actual, "external") {
		t.Fatalf("external policy link was not rendered as text: %s", actual)
	}
}

func TestRenderMarkdownUsesCommonMarkAndSafeHTMLPolicy(t *testing.T) {
	actual := string(renderMarkdown("## Lists and quotes\n\n1. First\n2. Second\n\n> quoted text\n\n```go\nfmt.Println(\"safe\")\n```\n\n[external](https://example.test) [unsafe](data:text/html,boom)"))
	for _, expected := range []string{"<h3>Lists and quotes</h3>", "<ol>", "<blockquote>", "<pre><code class=\"language-go\">", `href="https://example.test"`, "rel=\"noreferrer\""} {
		if !strings.Contains(actual, expected) {
			t.Errorf("renderMarkdown() missing %q: %s", expected, actual)
		}
	}
	if strings.Contains(actual, "href=\"data:") || strings.Contains(actual, "<h1>") {
		t.Fatalf("renderMarkdown() kept unsafe URL or document heading: %s", actual)
	}
}

func TestPublicHelpPageAndAPIUseConfiguredMarkdown(t *testing.T) {
	handler := New(Options{HelpContent: "## Gateway usage\n\nUse [health](/api/v1/server/healthz).\n\n<script>alert(1)</script>"})
	request := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, expected := range []string{"<h3>Gateway usage</h3>", `href="/api/v1/server/healthz"`, `href="/server/help/mcp"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Errorf("help page missing %q: status %d", expected, response.Code)
		}
	}
	if strings.Contains(response.Body.String(), "<script>alert(1)</script>") {
		t.Fatal("help page rendered configured HTML as executable content")
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"format":"markdown"`) || !strings.Contains(response.Body.String(), "Gateway usage") {
		t.Fatalf("help content API = %d %s", response.Code, response.Body.String())
	}
}
