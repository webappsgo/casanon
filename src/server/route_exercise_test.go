package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
	xhtml "golang.org/x/net/html"
)

var routeParameter = regexp.MustCompile(`\{[^}]+\}`)
var postForm = regexp.MustCompile(`(?is)<form\b[^>]*\bmethod\s*=\s*["']?post["']?[^>]*>.*?</form>`)
var csrfFormField = regexp.MustCompile(`(?is)<input\b[^>]*\bname\s*=\s*["']csrf_token["']`)

func assertHTMLFieldsHaveLabels(t *testing.T, body string) {
	t.Helper()
	document, err := xhtml.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	labels := make(map[string]string)
	pageTitleCount := 0
	pageHeaderCount := 0
	mainLandmarkCount := 0
	headerLandmarkCount := 0
	footerLandmarkCount := 0
	mainSkipLinkCount := 0
	var collectLabels func(*xhtml.Node)
	collectLabels = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			attributes := make(map[string]string, len(node.Attr))
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
				if attribute.Key == "style" {
					t.Error("rendered page contains an inline style attribute")
				}
				if strings.HasPrefix(strings.ToLower(attribute.Key), "on") {
					t.Errorf("rendered page contains inline event handler %q", attribute.Key)
				}
			}
			if node.Data == "main" && attributes["id"] == "main-content" && htmlHasClass(attributes["class"], "site-main") {
				mainLandmarkCount++
			}
			if node.Data == "header" {
				headerLandmarkCount++
			}
			if node.Data == "footer" {
				footerLandmarkCount++
			}
			if node.Data == "h1" && htmlHasClass(attributes["class"], "page-title") {
				pageTitleCount++
			}
			if node.Data == "header" && htmlHasClass(attributes["class"], "page-header") {
				pageHeaderCount++
			}
			if node.Data == "a" && attributes["href"] == "#main-content" {
				mainSkipLinkCount++
			}
			if node.Data == "script" && attributes["src"] == "" && attributes["type"] != "application/ld+json" && strings.TrimSpace(htmlNodeText(node)) != "" {
				t.Error("rendered page contains an inline executable script")
			}
		}
		if node.Type == xhtml.ElementNode && node.Data == "label" {
			for _, attribute := range node.Attr {
				if attribute.Key == "for" {
					labels[attribute.Val] = strings.TrimSpace(htmlNodeText(node))
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collectLabels(child)
		}
	}
	collectLabels(document)
	if pageTitleCount != 1 {
		t.Errorf("rendered page has %d h1.page-title elements, want exactly one", pageTitleCount)
	}
	if pageHeaderCount != 1 {
		t.Errorf("rendered page has %d .page-header elements, want exactly one", pageHeaderCount)
	}
	if mainLandmarkCount != 1 || headerLandmarkCount == 0 || footerLandmarkCount == 0 {
		t.Errorf("rendered page landmarks = header:%d main:%d footer:%d, want header/footer and one main-content", headerLandmarkCount, mainLandmarkCount, footerLandmarkCount)
	}
	if mainSkipLinkCount == 0 {
		t.Error("rendered page has no skip-to-main-content link")
	}
	var checkCards func(*xhtml.Node, bool)
	checkCards = func(node *xhtml.Node, insideCard bool) {
		if node.Type == xhtml.ElementNode && htmlHasClass(nodeAttribute(node, "class"), "section-card") {
			if insideCard {
				t.Error("rendered page nests a .section-card inside another .section-card")
			}
			labelledBy := nodeAttribute(node, "aria-labelledby")
			headingCount := cardHeadingCount(node)
			if headingCount != 1 {
				t.Errorf("rendered .section-card has %d h2 headings, want exactly one", headingCount)
			}
			if labelledBy == "" || !cardHasHeading(node, labelledBy) {
				t.Errorf("rendered .section-card is missing a matching aria-labelledby h2 (got %q)", labelledBy)
			}
			insideCard = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			checkCards(child, insideCard)
		}
	}
	checkCards(document, false)
	var checkControls func(*xhtml.Node)
	checkControls = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && (node.Data == "input" || node.Data == "select" || node.Data == "textarea") {
			attributes := make(map[string]string, len(node.Attr))
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
			}
			if htmlHasClass(attributes["class"], "nav-checkbox") {
				if strings.TrimSpace(attributes["aria-label"]) == "" {
					t.Error("navigation checkbox has no accessible name")
				}
			} else if node.Data != "input" || attributes["type"] != "hidden" && attributes["type"] != "submit" && attributes["type"] != "button" && attributes["type"] != "reset" && attributes["type"] != "image" {
				label := labels[attributes["id"]]
				for parent := node.Parent; label == "" && parent != nil; parent = parent.Parent {
					if parent.Type == xhtml.ElementNode && parent.Data == "label" {
						label = strings.TrimSpace(htmlNodeText(parent))
					}
				}
				if label == "" {
					t.Errorf("<%s id=%q name=%q> has no associated label", node.Data, attributes["id"], attributes["name"])
				}
			}
			if node.Data == "select" && !selectHasVisibleDefault(node) {
				t.Errorf("<select id=%q name=%q> has no visible default option", attributes["id"], attributes["name"])
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			checkControls(child)
		}
	}
	checkControls(document)
}

func selectHasVisibleDefault(selectNode *xhtml.Node) bool {
	var options []*xhtml.Node
	var collect func(*xhtml.Node)
	collect = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && child.Data == "select" {
				continue
			}
			if child.Type == xhtml.ElementNode && child.Data == "option" {
				options = append(options, child)
				continue
			}
			collect(child)
		}
	}
	collect(selectNode)
	if len(options) == 0 {
		return false
	}
	for _, option := range options {
		if hasNodeAttribute(option, "selected") {
			return strings.TrimSpace(htmlNodeText(option)) != ""
		}
	}
	return strings.TrimSpace(htmlNodeText(options[0])) != ""
}

func hasNodeAttribute(node *xhtml.Node, name string) bool {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return true
		}
	}
	return false
}

func cardHeadingCount(card *xhtml.Node) int {
	count := 0
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && child.Data == "section" && htmlHasClass(nodeAttribute(child, "class"), "section-card") {
				continue
			}
			if child.Type == xhtml.ElementNode && child.Data == "h2" {
				count++
			}
			visit(child)
		}
	}
	visit(card)
	return count
}

func nodeAttribute(node *xhtml.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

func cardHasHeading(card *xhtml.Node, headingID string) bool {
	var hasHeading bool
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "h2" && nodeAttribute(node, "id") == headingID {
			hasHeading = true
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(card)
	return hasHeading
}

func htmlNodeText(node *xhtml.Node) string {
	if node.Type == xhtml.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(htmlNodeText(child))
	}
	return text.String()
}

func htmlHasClass(value, target string) bool {
	for _, class := range strings.Fields(value) {
		if class == target {
			return true
		}
	}
	return false
}

func TestEveryRegisteredRouteReachesItsHandler(t *testing.T) {
	dataDir := t.TempDir()
	assetDir := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(assetDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetDir, "sample.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		options:    Options{AdminPath: "administration", DataDir: dataDir, RootHealthzEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true, MetricsAllowUnauthenticated: true, ContactEnabled: true, ContactSettings: map[string]any{}, SecurityEncryptionKey: []byte("01234567890123456789012345678901")},
		mux:        http.NewServeMux(),
		adminPath:  "administration",
		csrfSecret: []byte("01234567890123456789012345678901"),
	}
	server.metrics = newMetricsState(server.options)
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()

	for _, route := range server.registry.Routes() {
		route := route
		t.Run(route.Method+" "+route.Path, func(t *testing.T) {
			path := strings.ReplaceAll(route.MountPath, "{admin_path}", "administration")
			path = strings.ReplaceAll(path, "{api_version}", "v1")
			if path == "/{$}" {
				path = "/"
			}
			path = routeParameter.ReplaceAllString(path, "sample")
			switch route.Path {
			case "/server/metrics/{service}", "/api/{api_version}/server/metrics/{service}", "/api/metrics/{service}", "/metrics/{service}":
				path = strings.Replace(path, "/sample", "/prometheus", 1)
			case "/static/icons/{asset}":
				path = "/static/icons/favicon-32.png"
			case "/static/splash/{asset}":
				path = "/static/splash/iphone-1179x2556.png"
			case "/assets/{asset}":
				path = "/assets/sample.svg"
			}
			request := httptest.NewRequest(route.Method, path, nil)
			if route.Path == "/server/healthz" {
				request.Header.Set("Accept", "application/json")
			}
			response := httptest.NewRecorder()
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Errorf("handler panicked: %v", recovered)
				}
			}()
			server.mux.ServeHTTP(response, request)
			if route.MountedWhen != "" && !server.registry.conditions[route.MountedWhen] {
				if response.Code != http.StatusNotFound {
					t.Errorf("disabled optional route returned %d, want 404: %s", response.Code, response.Body.String())
				}
				return
			}
			if route.Path == "/healthz" && response.Code == http.StatusNotFound {
				return
			}
			if route.Path == "/server/security/report/{tracking_id}" && response.Code == http.StatusNotFound {
				return
			}
			if route.Path == "/.well-known/pgp-key.asc" && response.Code == http.StatusNotFound {
				return
			}
			if route.Path == "/server/ccpa" && response.Code == http.StatusNotFound {
				return
			}
			if route.Path == "/server/tracking.js" && response.Code == http.StatusNotFound {
				return
			}
			if route.MountPath == "/server/administration/admins/invite" && route.Method == http.MethodGet && response.Code == http.StatusMethodNotAllowed {
				return
			}
			if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
				t.Errorf("registered route returned %d for %s %s", response.Code, route.Method, path)
			}
			if response.Code >= http.StatusInternalServerError && response.Code != http.StatusServiceUnavailable {
				t.Errorf("registered route returned unexpected server error %d for %s %s: %s", response.Code, route.Method, path, response.Body.String())
			}
			if route.Auth != "none" && response.Code >= http.StatusOK && response.Code < http.StatusMultipleChoices {
				t.Errorf("protected route returned success without credentials for %s %s", route.Method, path)
			}
			if response.Code >= http.StatusBadRequest && strings.TrimSpace(response.Body.String()) == "" {
				t.Errorf("route returned an empty error response for %s %s", route.Method, path)
			}
		})
	}
}

func TestRegisteredFixedHTMLPagesRenderForAuthenticatedAdmin(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "page-steward", "page-steward@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	const session = "registered-page-test-session"
	if err := store.CreateSession(ctx, admin, session, "192.0.2.1", "route-page-test"); err != nil {
		t.Fatal(err)
	}
	app := New(Options{Store: store, AdminPath: "administration", Version: "test", ContactEnabled: true, ContactSettings: map[string]any{}, RootHealthzEnabled: true})

	pages := 0
	for _, route := range app.registry.Routes() {
		if route.Kind != "page" || route.Method != http.MethodGet || !strings.HasPrefix(route.MountPath, "/server/") || route.MountedWhen != "" && !app.registry.conditions[route.MountedWhen] {
			continue
		}
		if route.MountPath == "/server/auth/2fa" || route.MountPath == "/server/preferences/sync/import" || route.MountPath == "/server/tracking.js" {
			continue
		}
		path := strings.ReplaceAll(route.MountPath, "{admin_path}", "administration")
		path = strings.ReplaceAll(path, "{api_version}", "v1")
		path = strings.TrimSuffix(path, "/")
		if path == "/server/administration/admins/invite" {
			continue
		}
		if routeParameter.MatchString(path) {
			continue
		}
		if path == "/{$}" {
			path = "/"
		}
		for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
			language := language
			t.Run(route.Path+"/"+language, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodGet, path, nil)
				request.Header.Set("Accept-Language", language)
				request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: session})
				response := httptest.NewRecorder()
				app.ServeHTTP(response, request)
				if response.Code != http.StatusOK && (path != "/server/healthz" || response.Code != http.StatusServiceUnavailable) {
					t.Fatalf("GET %s (%s) returned %d: %s", path, language, response.Code, response.Body.String())
				}
				if !strings.Contains(strings.ToLower(response.Header().Get("Content-Type")), "text/html") {
					t.Fatalf("GET %s (%s) content type = %q, want HTML", path, language, response.Header().Get("Content-Type"))
				}
				body := response.Body.String()
				direction := "ltr"
				if language == "ar" {
					direction = "rtl"
				}
				htmlTag := regexp.MustCompile(`(?is)<html\b[^>]*>`).FindString(body)
				if !strings.Contains(htmlTag, `lang="`+language+`" dir="`+direction+`"`) ||
					!regexp.MustCompile(`(?is)<title>\s*[^<]+\s*</title>`).MatchString(body) ||
					!strings.Contains(body, "<main") {
					t.Fatalf("GET %s did not render a complete %s page with the expected direction: %s", path, language, htmlTag)
				}
				for _, form := range postForm.FindAllString(body, -1) {
					if !csrfFormField.MatchString(form) {
						t.Errorf("GET %s (%s) rendered a state-changing form without a csrf_token field", path, language)
					}
				}
				assertHTMLFieldsHaveLabels(t, body)
			})
		}
		pages++
	}
	if pages == 0 {
		t.Fatal("no fixed HTML GET pages were exercised")
	}
}
