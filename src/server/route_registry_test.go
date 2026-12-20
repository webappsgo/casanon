package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var ideaRoutePath = regexp.MustCompile("^`(/[^`]*)`$")
var ideaRouteMethod = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE)(?:\s*[,/]\s*(GET|POST|PUT|PATCH|DELETE))*$`)
var templateWebAction = regexp.MustCompile("^`(GET|POST|PUT|PATCH|DELETE)\\s+(/[^`]*)`$")
var template405PostOnlyAction = regexp.MustCompile("`(/server/\\{admin_path\\}/[^`]+)` is the POST-only action and answers a `GET` with `405`")

func TestRegisteredProjectRoutesMatchIDEAInventories(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	routes := make(map[string]Route)
	projectAPIRoutes := make(map[string]struct{})
	server := &Server{options: Options{AdminPath: "administration"}, mux: http.NewServeMux(), adminPath: "administration"}
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()
	for _, route := range server.registry.Routes() {
		key := route.Method + " " + route.Path
		routes[key] = route
		if route.Kind == "api" && !strings.HasPrefix(route.Path, "/api/") && route.Path != "/mcp" {
			projectAPIRoutes[key] = struct{}{}
		}
	}

	section := ""
	seen := 0
	sections := make(map[string]bool)
	declaredAPIRoutes := make(map[string]struct{})
	declaredPageRoutes := make(map[string]struct{})
	header := map[string]int{}
	for lineNumber, line := range strings.Split(string(contents), "\n") {
		if strings.TrimSpace(line) == "### API routes" || strings.TrimSpace(line) == "### Page routes" {
			section = strings.Trim(strings.TrimSpace(line), "# ")
			sections[section] = true
			header = nil
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "### ") {
			section = ""
			header = nil
		}
		if section == "" {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if header == nil {
			candidate := make(map[string]int)
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "path":
					candidate["path"] = index
				case "method", "methods":
					candidate["method"] = index
				case "auth":
					candidate["auth"] = index
				case "purpose":
					candidate["purpose"] = index
				case "page or action":
					candidate["page_or_action"] = index
				case "request / response":
					candidate["request_response"] = index
				}
			}
			if _, hasPath := candidate["path"]; hasPath {
				if _, hasMethod := candidate["method"]; !hasMethod {
					t.Errorf("IDEA.md:%d route inventory has a Path column but no Method column", lineNumber+1)
				}
				for _, requiredColumn := range []string{"auth", "purpose"} {
					if _, exists := candidate[requiredColumn]; !exists {
						t.Errorf("IDEA.md:%d route inventory is missing the %q column", lineNumber+1, requiredColumn)
					}
				}
				if strings.Trim(strings.TrimSpace(line), "| ") == "" {
					continue
				}
				if section == "API routes" {
					if _, exists := candidate["request_response"]; !exists {
						t.Errorf("IDEA.md:%d API route inventory is missing the Request / response column", lineNumber+1)
					}
				}
				if section == "Page routes" {
					if _, exists := candidate["page_or_action"]; !exists {
						t.Errorf("IDEA.md:%d page route inventory is missing the Page or action column", lineNumber+1)
					}
				}
				header = candidate
			}
			continue
		}
		if len(cells) <= header["path"] || len(cells) <= header["method"] || strings.Trim(cells[0], "-:") == "" {
			continue
		}
		pathMatch := ideaRoutePath.FindStringSubmatch(strings.TrimSpace(cells[header["path"]]))
		methodCell := strings.TrimSpace(cells[header["method"]])
		if pathMatch == nil || !ideaRouteMethod.MatchString(methodCell) {
			t.Errorf("IDEA.md:%d malformed route row: Path=%q Method=%q", lineNumber+1, cells[header["path"]], methodCell)
			continue
		}
		path := pathMatch[1]
		methods := regexp.MustCompile(`GET|POST|PUT|PATCH|DELETE`).FindAllString(methodCell, -1)
		if authIndex, ok := header["auth"]; !ok || authIndex >= len(cells) || strings.TrimSpace(cells[authIndex]) == "" {
			t.Errorf("IDEA.md:%d route %q has no authentication contract", lineNumber+1, path)
		}
		if purposeIndex, ok := header["purpose"]; !ok || purposeIndex >= len(cells) || strings.TrimSpace(cells[purposeIndex]) == "" {
			t.Errorf("IDEA.md:%d route %q has no purpose", lineNumber+1, path)
		}
		switch section {
		case "API routes":
			if responseIndex, ok := header["request_response"]; !ok || responseIndex >= len(cells) || strings.TrimSpace(cells[responseIndex]) == "" {
				t.Errorf("IDEA.md:%d API route %q has no request/response summary", lineNumber+1, path)
			}
		case "Page routes":
			if pageIndex, ok := header["page_or_action"]; !ok || pageIndex >= len(cells) || strings.TrimSpace(cells[pageIndex]) == "" {
				t.Errorf("IDEA.md:%d page route %q has no page/action label", lineNumber+1, path)
			}
		}
		for _, method := range methods {
			key := method + " " + path
			route, ok := routes[key]
			if !ok {
				t.Errorf("IDEA.md:%d declares unregistered route %s", lineNumber+1, key)
			} else {
				switch section {
				case "API routes":
					if route.Kind != "api" {
						t.Errorf("IDEA.md:%d declares %s as an API route, but registry kind is %q", lineNumber+1, key, route.Kind)
					}
				case "Page routes":
					if route.Kind != "page" {
						t.Errorf("IDEA.md:%d declares %s as a page/action route, but registry kind is %q", lineNumber+1, key, route.Kind)
					}
				}
			}
			switch section {
			case "API routes":
				if _, duplicate := declaredAPIRoutes[key]; duplicate {
					t.Errorf("IDEA.md:%d duplicates API route %s", lineNumber+1, key)
				}
				declaredAPIRoutes[key] = struct{}{}
			case "Page routes":
				if _, duplicate := declaredPageRoutes[key]; duplicate {
					t.Errorf("IDEA.md:%d duplicates page/action route %s", lineNumber+1, key)
				}
				declaredPageRoutes[key] = struct{}{}
			}
			seen++
		}
	}
	for _, section := range []string{"API routes", "Page routes"} {
		if !sections[section] {
			t.Errorf("IDEA.md is missing required ### %s route inventory", section)
		}
	}
	if seen == 0 {
		t.Fatal("IDEA.md has no parseable project API or page route rows")
	}
	for key := range projectAPIRoutes {
		if _, ok := declaredAPIRoutes[key]; !ok {
			t.Errorf("registered project API route %s is missing from IDEA.md ### API routes", key)
		}
	}
	if len(declaredPageRoutes) == 0 {
		t.Error("IDEA.md ### Page routes has no parseable project page or action rows")
	}
}

func TestRegisteredPageRoutesAreInIDEAOrTemplateInventory(t *testing.T) {
	ideaContents, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	aiContents, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md: %v", err)
	}
	server := &Server{
		options:   Options{AdminPath: "administration", RootHealthzEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true, MetricsAllowUnauthenticated: true, ContactEnabled: true, ContactSettings: map[string]any{}, SecurityEncryptionKey: []byte("01234567890123456789012345678901")},
		mux:       http.NewServeMux(),
		adminPath: "administration",
	}
	server.metrics = newMetricsState(server.options)
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()

	declaredPagePaths := make(map[string]struct{})
	section := ""
	header := map[string]int{}
	for _, line := range strings.Split(string(ideaContents), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### API routes" || trimmed == "### Page routes" {
			section = strings.Trim(trimmed, "# ")
			header = nil
			continue
		}
		if strings.HasPrefix(trimmed, "### ") {
			section = ""
			header = nil
		}
		if section != "Page routes" {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if header == nil {
			candidate := make(map[string]int)
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "path":
					candidate["path"] = index
				case "method", "methods":
					candidate["method"] = index
				}
			}
			if _, hasPath := candidate["path"]; hasPath {
				if _, hasMethod := candidate["method"]; !hasMethod {
					continue
				}
				header = candidate
			}
			continue
		}
		if len(cells) <= header["path"] {
			continue
		}
		match := ideaRoutePath.FindStringSubmatch(strings.TrimSpace(cells[header["path"]]))
		if match != nil {
			declaredPagePaths[match[1]] = struct{}{}
		}
	}

	templatePageRoutes := parseAITemplatePageRoutes(string(aiContents), string(ideaContents))
	staticRoutes, _ := parseRequiredRouteFamilies(string(aiContents))
	staticRoutes["/server/tracking.js"] = struct{}{}
	wellKnownContracts, err := parseWellKnownMountConditions(string(aiContents))
	if err != nil {
		t.Fatalf("parse well-known mount-condition inventory: %v", err)
	}
	for _, contract := range wellKnownContracts {
		staticRoutes[contract.path] = struct{}{}
	}

	for _, route := range server.registry.Routes() {
		if route.Kind != "page" {
			continue
		}
		if _, isStaticFile := staticRoutes[route.Path]; isStaticFile || isTemplateStaticRoute(route.Path) {
			continue
		}
		if _, exists := declaredPagePaths[route.Path]; exists {
			continue
		}
		if templatePageRouteInventoried(templatePageRoutes, route.Method, route.Path) {
			continue
		}
		t.Errorf("registered page/action route %s is missing from IDEA.md ### Page routes and AI.md template route tables", route.Method+" "+route.Path)
	}
}

func isTemplateStaticRoute(path string) bool {
	if strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/.well-known/") {
		return true
	}
	switch path {
	case "/robots.txt", "/manifest.json", "/sw.js", "/llms.txt":
		return true
	default:
		return false
	}
}

func templatePageRouteInventoried(routes map[string]struct{}, method, path string) bool {
	if _, exists := routes[method+" "+path]; exists {
		return true
	}
	for route := range routes {
		registeredMethod, registeredPath, found := strings.Cut(route, " ")
		if found && registeredMethod == method && routePatternMatches(path, registeredPath) {
			return true
		}
	}
	if _, rejectedAs405 := routes["405 "+method+" "+path]; rejectedAs405 {
		return true
	}
	if path != "/server/administration/" {
		return false
	}
	for key := range routes {
		if !strings.HasPrefix(key, "ALL ") {
			continue
		}
		prefix := strings.TrimSuffix(strings.TrimPrefix(key, "ALL "), "*")
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func routePatternMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			if pathParts[index] == "" {
				return false
			}
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

func TestRequiredTemplateStaticAndWellKnownRoutesAreRegistered(t *testing.T) {
	aiContents, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md: %v", err)
	}
	server := &Server{
		options: Options{AdminPath: "administration", RootHealthzEnabled: true, MetricsEnabled: true, MetricsRootEnabled: true, MetricsAllowUnauthenticated: true, ContactEnabled: true, ContactSettings: map[string]any{}, SecurityEncryptionKey: []byte("01234567890123456789012345678901")},
		mux:     http.NewServeMux(), adminPath: "administration",
	}
	server.metrics = newMetricsState(server.options)
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()
	registered := make(map[string]struct{})
	for _, route := range server.registry.Routes() {
		registered[route.Method+" "+route.Path] = struct{}{}
	}

	static, wellKnown := parseRequiredRouteFamilies(string(aiContents))
	if len(static) == 0 || len(wellKnown) == 0 {
		t.Fatalf("template route inventory parser skipped a required family: static=%d well-known=%d", len(static), len(wellKnown))
	}
	for path := range static {
		if path == "/.well-known/*" {
			continue
		}
		key := http.MethodGet + " " + path
		if _, ok := registered[key]; !ok {
			t.Errorf("static-file inventory route %s is absent from RouteRegistry", key)
		}
	}
	for _, key := range []string{http.MethodGet + " /.well-known/security.txt", http.MethodGet + " /.well-known/llms.txt", http.MethodGet + " /llms.txt"} {
		if _, ok := registered[key]; !ok {
			t.Errorf("required template route %s is absent from RouteRegistry", key)
		}
	}
	for path := range wellKnown {
		if path != "/.well-known/security.txt" && path != "/.well-known/llms.txt" {
			continue
		}
		if _, ok := registered[http.MethodGet+" "+path]; !ok {
			t.Errorf("required well-known matrix entry %s is absent from RouteRegistry", path)
		}
	}
}

func TestUnversionedAPIAliasesShareVersionedHandlers(t *testing.T) {
	server := &Server{options: Options{AdminPath: "administration", MetricsEnabled: true, MetricsRootEnabled: true, MetricsAllowUnauthenticated: true}, mux: http.NewServeMux(), adminPath: "administration"}
	server.metrics = newMetricsState(server.options)
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()
	routes := make(map[string]Route)
	for _, route := range server.registry.Routes() {
		routes[route.Method+" "+route.Path] = route
	}
	aliases := []struct{ alias, canonical string }{
		{"GET /api/healthz", "GET /api/{api_version}/server/healthz"},
		{"GET /api/swagger", "GET /api/{api_version}/server/swagger"},
		{"GET /api/graphql", "GET /api/{api_version}/server/graphql"},
		{"POST /api/graphql", "POST /api/{api_version}/server/graphql"},
		{"POST /api/mcp", "POST /api/{api_version}/server/mcp"},
		{"POST /mcp", "POST /api/{api_version}/server/mcp"},
		{"GET /api/metrics", "GET /api/{api_version}/server/metrics"},
		{"GET /api/metrics/{service}", "GET /api/{api_version}/server/metrics/{service}"},
		{"GET /metrics", "GET /api/{api_version}/server/metrics"},
		{"GET /metrics/{service}", "GET /api/{api_version}/server/metrics/{service}"},
	}
	for _, pair := range aliases {
		alias, aliasOK := routes[pair.alias]
		canonical, canonicalOK := routes[pair.canonical]
		if !aliasOK || !canonicalOK {
			t.Errorf("alias parity route missing: alias %q present=%t canonical %q present=%t", pair.alias, aliasOK, pair.canonical, canonicalOK)
			continue
		}
		if reflect.ValueOf(alias.Handler).Pointer() != reflect.ValueOf(canonical.Handler).Pointer() {
			t.Errorf("alias %s does not use canonical handler %s", pair.alias, pair.canonical)
		}
	}
}

func TestTemplateRouteInventoryFamiliesAreParsed(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md: %v", err)
	}
	text := string(contents)
	for _, section := range []string{
		"### Well-Known Protocol Exceptions",
		"### Well-Known Support Matrix",
		"### Static Files",
		"### Scoped Agents API",
	} {
		if !strings.Contains(text, section) {
			t.Errorf("AI.md route inventory family %q is missing", section)
		}
	}
	if !strings.Contains(text, "`{base}` with scope route above") || !strings.Contains(text, "| `{base}/{name}/token` | POST |") {
		t.Error("Scoped Agents API `{base}` expansion format is missing or changed; parser contract needs updating")
	}
	static, wellKnown := parseRequiredRouteFamilies(text)
	if len(static) < 4 {
		t.Errorf("static-file inventory parser recognized %d entries, want at least 4", len(static))
	}
	if _, ok := wellKnown["/.well-known/security.txt"]; !ok {
		t.Error("well-known support-matrix parser missed required security.txt entry")
	}
	if _, ok := wellKnown["/.well-known/llms.txt"]; !ok {
		t.Error("well-known support-matrix parser missed required llms.txt entry")
	}
	if !strings.Contains(text, "GET /.well-known/est/{label}/cacerts") || !strings.Contains(text, "POST /.well-known/est/simpleenroll") {
		t.Error("well-known protocol exception syntax changed; parser contract needs updating")
	}
	idea, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md: %v", err)
	}
	server := &Server{options: Options{AdminPath: "administration", MetricsEnabled: true, MetricsRootEnabled: true, MetricsAllowUnauthenticated: true}, mux: http.NewServeMux(), adminPath: "administration"}
	server.metrics = newMetricsState(server.options)
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()
	registered := make(map[string]struct{})
	registeredRoutes := make(map[string]Route)
	for _, route := range server.registry.Routes() {
		registered[route.Method+" "+route.Path] = struct{}{}
		registeredRoutes[route.Method+" "+route.Path] = route
	}
	declaredWellKnown, parseErr := parseWellKnownProtocolExceptions(text, string(idea))
	if parseErr != nil {
		t.Fatalf("parse well-known protocol exceptions: %v", parseErr)
	}
	for key := range declaredWellKnown {
		if _, ok := registered[key]; !ok {
			t.Errorf("IDEA-enabled well-known protocol exception %s is absent from RouteRegistry", key)
		}
	}
	wellKnownContract, contractErr := parseWellKnownMountConditions(text)
	if contractErr != nil {
		t.Fatalf("parse well-known mount-condition inventory: %v", contractErr)
	}
	if len(wellKnownContract) < 15 {
		t.Fatalf("well-known mount-condition parser recognized %d entries, want at least 15", len(wellKnownContract))
	}
	_, _, pgpKeyErr := server.projectPGPPublicKey()
	for key, contract := range wellKnownContract {
		present := contract.always || wellKnownConditionDeclared(contract, string(idea), registeredRoutes, pgpKeyErr == nil)
		route, exists := registeredRoutes[key]
		if present && !exists {
			t.Errorf("enabled well-known inventory route %s is absent from RouteRegistry", key)
			continue
		}
		if !present && exists {
			t.Errorf("conditional well-known route %s is registered while its feature is not declared", key)
			continue
		}
		if exists && route.MountedWhen != contract.condition {
			t.Errorf("well-known route %s MountedWhen=%q, want %q from AI.md", key, route.MountedWhen, contract.condition)
		}
	}
	spec := string(mustReadSPEC(t))
	enabledScopes, enabled := enabledScopedAgentScopes(string(idea), spec)
	agentRoutes := parseScopedAgentRoutes(text, "administration")
	if len(agentRoutes) < 30 {
		t.Errorf("Scoped Agents API parser expanded only %d routes; expected the three scope families and all endpoint rows", len(agentRoutes))
	}
	for key := range agentRoutes {
		if enabled {
			if strings.Contains(key, "/users/agents") && !enabledScopes["user"] || strings.Contains(key, "/orgs/example/agents") && !enabledScopes["org"] {
				continue
			}
			if _, ok := registered[key]; !ok {
				t.Errorf("enabled scoped-agent route %s is absent from RouteRegistry", key)
			} else if route := registeredRoutes[key]; route.MountedWhen != "PART 33 Agent enabled" {
				t.Errorf("scoped-agent route %s MountedWhen=%q, want %q", key, route.MountedWhen, "PART 33 Agent enabled")
			}
		} else {
			if _, ok := registered[key]; ok {
				t.Errorf("scoped-agent route %s is registered while the IDEA.md agent component is disabled", key)
			}
		}
	}
}

type wellKnownRouteContract struct {
	condition string
	always    bool
	path      string
}

func parseWellKnownMountConditions(ai string) (map[string]wellKnownRouteContract, error) {
	result := make(map[string]wellKnownRouteContract)
	section := false
	headerSeen := false
	for _, line := range strings.Split(ai, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "**Drift-test reading of this matrix.**") {
			section = true
			headerSeen = false
			continue
		}
		if section && strings.HasPrefix(trimmed, "**Optional-entry rule:") {
			break
		}
		if !section {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if strings.EqualFold(cells[0], "Path") {
			if len(cells) != 2 || !strings.Contains(strings.ToLower(cells[1]), "mounted-when") {
				return nil, fmt.Errorf("unsupported well-known mount-condition header %q", line)
			}
			headerSeen = true
			continue
		}
		if strings.Trim(cells[0], "-:") == "" {
			continue
		}
		if !headerSeen || len(cells) != 2 {
			return nil, fmt.Errorf("unsupported well-known mount-condition row %q", line)
		}
		conditionText := strings.TrimSpace(cells[1])
		condition := ""
		always := strings.Contains(strings.ToLower(conditionText), "always mounted")
		if !always {
			condition = strings.TrimSuffix(strings.TrimSpace(conditionText), ".")
		}
		for _, pathText := range strings.Split(cells[0], ",") {
			pathText = strings.Trim(strings.TrimSpace(pathText), "`")
			pathText = strings.TrimSuffix(pathText, " (every EST path)")
			paths := []string{pathText}
			if strings.Contains(pathText, " and ") {
				paths = strings.Split(pathText, " and ")
			}
			for _, path := range paths {
				path = strings.Trim(strings.TrimSpace(path), "`")
				if !strings.HasPrefix(path, "/") {
					path = "/.well-known/" + path
				}
				if path == "/.well-known/est/**" {
					for _, route := range []string{"/.well-known/est/cacerts", "/.well-known/est/{label}/cacerts", "/.well-known/est/simpleenroll", "/.well-known/est/{label}/simpleenroll", "/.well-known/est/simplereenroll", "/.well-known/est/{label}/simplereenroll", "/.well-known/est/csrattrs", "/.well-known/est/{label}/csrattrs"} {
						result[http.MethodGet+" "+route] = wellKnownRouteContract{condition: condition, path: route}
					}
					continue
				}
				method := http.MethodGet
				result[method+" "+path] = wellKnownRouteContract{condition: condition, always: always, path: path}
			}
		}
	}
	if !section || !headerSeen {
		return nil, fmt.Errorf("well-known mount-condition mapping table is missing")
	}
	return result, nil
}

func wellKnownConditionDeclared(contract wellKnownRouteContract, idea string, routes map[string]Route, pgpKeyExists bool) bool {
	if contract.path == "/.well-known/change-password" {
		return true
	}
	if contract.path == "/.well-known/pgp-key.asc" {
		return pgpKeyExists
	}
	return strings.Contains(idea, "`"+contract.path+"`") || strings.Contains(idea, contract.path)
}

func ideaDeclaresRoutePrefix(idea, prefix string) bool {
	section := ""
	var header map[string]int
	for _, line := range strings.Split(idea, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "### API routes" || trimmed == "### Page routes" {
			section = trimmed
			header = nil
			continue
		}
		if strings.HasPrefix(trimmed, "### ") {
			section = ""
			header = nil
		}
		if section == "" {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if header == nil {
			for index, cell := range cells {
				if strings.EqualFold(strings.TrimSpace(cell), "path") {
					header = map[string]int{"path": index}
					break
				}
			}
			continue
		}
		if header["path"] >= len(cells) {
			continue
		}
		match := ideaRoutePath.FindStringSubmatch(strings.TrimSpace(cells[header["path"]]))
		if match != nil && (match[1] == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(match[1], prefix)) {
			return true
		}
	}
	return false
}

func mustReadSPEC(t *testing.T) []byte {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	return contents
}

func parseWellKnownProtocolExceptions(ai, idea string) (map[string]struct{}, error) {
	result := make(map[string]struct{})
	section := false
	foundHeader := false
	for _, line := range strings.Split(ai, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			section = trimmed == "### Well-Known Protocol Exceptions (per-standard route declarations)"
		}
		if !section {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if strings.EqualFold(cells[0], "Standard") {
			foundHeader = len(cells) == 6 && strings.EqualFold(cells[1], "Method and path") && strings.EqualFold(cells[5], "Present when")
			continue
		}
		if strings.Trim(cells[0], "-:") == "" {
			continue
		}
		if len(cells) != 6 || !foundHeader {
			return nil, fmt.Errorf("unrecognized protocol-exception row: %s", line)
		}
		condition := strings.ToLower(cells[5])
		projectText := strings.ToLower(idea)
		if strings.Contains(condition, "est service") && !regexp.MustCompile(`\best\b`).MatchString(projectText) || strings.Contains(condition, "mail autoconfiguration") && !strings.Contains(projectText, "autoconfig") {
			continue
		}
		item := strings.TrimSpace(cells[1])
		matches := regexp.MustCompile(`(GET|POST|PUT|PATCH|DELETE)\s+(/[^\s`+"`"+`;]+)`).FindAllStringSubmatch(item, -1)
		if len(matches) == 0 {
			return nil, fmt.Errorf("unsupported method/path expression %q", item)
		}
		for _, match := range matches {
			result[match[1]+" "+match[2]] = struct{}{}
		}
		if strings.Contains(item, "the same for `simplereenroll`") {
			for _, match := range matches {
				if strings.Contains(match[2], "simpleenroll") {
					result[match[1]+" "+strings.Replace(match[2], "simpleenroll", "simplereenroll", 1)] = struct{}{}
				}
			}
		}
	}
	if !foundHeader {
		return nil, fmt.Errorf("protocol exception inventory header not found or changed")
	}
	return result, nil
}

func parseScopedAgentRoutes(ai, adminPath string) map[string]struct{} {
	result := make(map[string]struct{})
	section := false
	bases := make(map[string]string)
	var columns map[string]int
	mode := ""
	for _, line := range strings.Split(ai, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			section = trimmed == "### Scoped Agents API"
			columns = nil
		}
		if !section {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			columns = nil
			mode = ""
			continue
		}
		if columns == nil {
			candidate := make(map[string]int)
			for i, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "scope":
					candidate["scope"] = i
				case "base route":
					candidate["base"] = i
				case "endpoint":
					candidate["endpoint"] = i
				case "method":
					candidate["method"] = i
				}
			}
			if _, ok := candidate["scope"]; ok {
				if _, baseOK := candidate["base"]; baseOK {
					mode = "scope"
				}
			} else if _, ok := candidate["endpoint"]; ok {
				if _, methodOK := candidate["method"]; methodOK {
					mode = "endpoint"
				}
			}
			if mode != "" {
				columns = candidate
				continue
			}
			columns = nil
			continue
		}
		if strings.Trim(cells[0], "-:") == "" {
			continue
		}
		if mode == "scope" && columns["scope"] < len(cells) && columns["base"] < len(cells) {
			base := strings.Trim(cells[columns["base"]], "` ")
			base = strings.ReplaceAll(base, "{admin_path}", adminPath)
			bases[strings.ToLower(cells[columns["scope"]])] = base
			continue
		}
		if mode == "endpoint" && columns["endpoint"] < len(cells) && columns["method"] < len(cells) {
			endpoint := strings.Trim(cells[columns["endpoint"]], "` ")
			methodCell := strings.TrimSpace(cells[columns["method"]])
			if !ideaRouteMethod.MatchString(methodCell) || !strings.Contains(endpoint, "{base}") {
				panic("unsupported Scoped Agents API route row: " + line)
			}
			for _, method := range regexp.MustCompile(`GET|POST|PUT|PATCH|DELETE`).FindAllString(methodCell, -1) {
				for _, base := range bases {
					path := strings.ReplaceAll(endpoint, "{base}", base)
					path = strings.ReplaceAll(path, "{api_version}", "v1")
					path = strings.ReplaceAll(path, "{slug}", "example")
					path = strings.ReplaceAll(path, "{name}", "example")
					result[method+" "+path] = struct{}{}
				}
			}
		}
	}
	return result
}

func enabledScopedAgentScopes(idea, spec string) (map[string]bool, bool) {
	enabled := strings.Contains(idea, "Component: agent")
	if !enabled {
		return nil, false
	}
	return map[string]bool{"admin": true, "user": strings.Contains(spec, "PART 34"), "org": strings.Contains(spec, "PART 35")}, true
}

func parseRequiredRouteFamilies(contents string) (map[string]struct{}, map[string]struct{}) {
	static := make(map[string]struct{})
	wellKnown := make(map[string]struct{})
	section := ""
	fenced := false
	var header map[string]int
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			fenced = !fenced
			header = nil
			continue
		}
		if fenced {
			continue
		}
		if strings.HasPrefix(trimmed, "### ") || strings.HasPrefix(trimmed, "## ") {
			section = trimmed
			header = nil
		}
		if section != "### Static Files" && section != "### Well-Known Support Matrix" {
			continue
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			continue
		}
		if header == nil {
			candidate := make(map[string]int)
			for i, cell := range cells {
				name := strings.ToLower(strings.TrimSpace(cell))
				if name == "file" || name == "path" {
					candidate["path"] = i
				}
				if name == "present" {
					candidate["present"] = i
				}
			}
			if _, ok := candidate["path"]; ok {
				header = candidate
			}
			continue
		}
		if header["path"] >= len(cells) || strings.Trim(cells[0], "-:") == "" {
			continue
		}
		match := ideaRoutePath.FindStringSubmatch(strings.TrimSpace(cells[header["path"]]))
		if match == nil {
			continue
		}
		path := match[1]
		if section == "### Static Files" {
			static[path] = struct{}{}
		} else if presentIndex, ok := header["present"]; ok && presentIndex < len(cells) && strings.EqualFold(strings.TrimSpace(cells[presentIndex]), "Always") {
			wellKnown[path] = struct{}{}
		}
	}
	return static, wellKnown
}

func parseAITemplatePageRoutes(contents, idea string) map[string]struct{} {
	routes := make(map[string]struct{})
	webRoutes := false
	fenced := false
	part := ""
	subsection := ""
	var header map[string]int
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# PART ") {
			part = strings.SplitN(strings.TrimPrefix(trimmed, "# PART "), ":", 2)[0]
			subsection = ""
			header = nil
			webRoutes = false
		}
		if strings.HasPrefix(trimmed, "### ") {
			subsection = trimmed
			header = nil
		}
		if strings.HasPrefix(trimmed, "```") {
			fenced = !fenced
			header = nil
			continue
		}
		if fenced {
			continue
		}
		if match := template405PostOnlyAction.FindStringSubmatch(line); match != nil {
			routes["405 GET "+strings.ReplaceAll(match[1], "{admin_path}", "administration")] = struct{}{}
		}
		if strings.HasPrefix(trimmed, "## ") {
			webRoutes = trimmed == "## Web Routes"
			subsection = ""
			header = nil
		}
		cells := markdownTableCells(line)
		if len(cells) == 0 {
			header = nil
			continue
		}
		if header == nil {
			candidate := make(map[string]int)
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "endpoint", "path", "route", "api route":
					if _, exists := candidate["path"]; !exists {
						candidate["path"] = index
					}
				case "method", "methods":
					candidate["method"] = index
				case "description":
					candidate["description"] = index
				case "web action":
					candidate["web_action"] = index
				}
			}
			if _, hasPath := candidate["path"]; hasPath {
				if _, hasMethod := candidate["method"]; hasMethod || webRoutes {
					header = candidate
				}
			} else if _, hasAction := candidate["web_action"]; hasAction {
				header = candidate
			}
			continue
		}
		if actionIndex, ok := header["web_action"]; ok && actionIndex < len(cells) {
			value := strings.TrimSpace(cells[actionIndex])
			match := templateWebAction.FindStringSubmatch(value)
			if match != nil {
				method, path := match[1], match[2]
				if templatePageRouteEnabled(part, subsection, path, idea) {
					for _, expandedPath := range expandTemplatePagePath(path, strings.ToLower(strings.Join(cells, " "))) {
						addAITemplatePageRoute(routes, method, expandedPath)
					}
				}
			}
			continue
		}
		if header == nil || header["path"] >= len(cells) {
			continue
		}
		pathMatch := ideaRoutePath.FindStringSubmatch(strings.TrimSpace(cells[header["path"]]))
		if pathMatch == nil {
			continue
		}
		path := pathMatch[1]
		description := ""
		if descriptionIndex, ok := header["description"]; ok && descriptionIndex < len(cells) {
			description = strings.ToLower(cells[descriptionIndex])
		}
		if methodIndex, ok := header["method"]; ok && methodIndex < len(cells) {
			methodCell := strings.TrimSpace(cells[methodIndex])
			if methodCell == "ALL" && strings.HasSuffix(path, "/*") {
				if templatePageRouteEnabled(part, subsection, path, idea) && !strings.HasPrefix(path, "/api/") && !isInternalRoute(path) {
					routes["ALL "+strings.ReplaceAll(path, "{admin_path}", "administration")] = struct{}{}
				}
				continue
			}
			if !ideaRouteMethod.MatchString(methodCell) {
				continue
			}
			for _, method := range regexp.MustCompile(`GET|POST|PUT|PATCH|DELETE`).FindAllString(methodCell, -1) {
				if templatePageRouteEnabled(part, subsection, path, idea) {
					for _, expandedPath := range expandTemplatePagePath(path, description) {
						addAITemplatePageRoute(routes, method, expandedPath)
					}
				}
			}
			continue
		}
		if !webRoutes {
			continue
		}
		if !templatePageRouteEnabled(part, subsection, path, idea) {
			continue
		}
		for _, rejectedMethod := range regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\s+answers\s+405\b`).FindAllStringSubmatch(description, -1) {
			routes["405 "+rejectedMethod[1]+" "+strings.ReplaceAll(path, "{admin_path}", "administration")] = struct{}{}
		}
		methods := []string{http.MethodGet}
		if strings.Contains(description, "post only") {
			methods = []string{http.MethodPost}
		} else if strings.Contains(description, "not a page") {
			methods = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE)\b`).FindAllString(description, -1)
			if len(methods) == 0 {
				continue
			}
		}
		for _, method := range methods {
			for _, expandedPath := range expandTemplatePagePath(path, description) {
				addAITemplatePageRoute(routes, method, expandedPath)
			}
		}
	}
	return routes
}

func expandTemplatePagePath(path, description string) []string {
	if !strings.Contains(path, "{page}") {
		return []string{path}
	}
	pages := []string{"about", "privacy", "contact", "help", "terms"}
	if strings.Contains(description, "contact holds settings") || strings.Contains(description, "contact has no content") || strings.Contains(description, "never `contact`") {
		pages = []string{"about", "privacy", "help", "terms"}
	}
	result := make([]string, 0, len(pages))
	for _, page := range pages {
		result = append(result, strings.ReplaceAll(path, "{page}", page))
	}
	return result
}

func templatePageRouteEnabled(part, subsection, path, idea string) bool {
	if strings.HasPrefix(subsection, "### Users (") || strings.HasPrefix(subsection, "### Admin - User Invites") ||
		strings.HasPrefix(subsection, "### Admin - Moderation Users") ||
		strings.Contains(path, "/moderation/users") || strings.Contains(path, "/server/{admin_path}/users") ||
		part == "34" && (path == "/users" || strings.HasPrefix(path, "/users/")) {
		return ideaDeclaresRoutePrefix(idea, "/users/")
	}
	if strings.HasPrefix(subsection, "### Orgs (") || strings.HasPrefix(subsection, "### Admin - Moderation Orgs") ||
		strings.Contains(path, "/moderation/orgs") || part == "35" && strings.HasPrefix(path, "/orgs/") {
		return ideaDeclaresRoutePrefix(idea, "/orgs/")
	}
	return true
}

func addAITemplatePageRoute(routes map[string]struct{}, method, path string) {
	path = strings.ReplaceAll(path, "{admin_path}", "administration")
	if strings.HasPrefix(path, "/api/") || path == "/mcp" || path == "/dns-query" || isInternalRoute(path) || strings.Contains(path, "/agent") {
		return
	}
	if strings.Contains(path, "[/{") && strings.HasSuffix(path, "]") {
		open := strings.Index(path, "[/")
		base := path[:open]
		optional := path[open+1 : len(path)-1]
		routes[method+" "+base] = struct{}{}
		routes[method+" "+base+optional] = struct{}{}
		return
	}
	if strings.Contains(path, "{kind}") {
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			routes[method+" "+strings.ReplaceAll(path, "{kind}", kind)] = struct{}{}
		}
		return
	}
	routes[method+" "+path] = struct{}{}
}

func markdownTableCells(line string) []string {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "|") || !strings.HasSuffix(trimmed, "|") {
		return nil
	}
	parts := strings.Split(trimmed[1:len(trimmed)-1], "|")
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return parts
}

func TestIDEARouteInventoryUsesColumnNames(t *testing.T) {
	for _, row := range []string{
		"| Method | Path | Purpose |",
		"| Path | Purpose | Methods |",
	} {
		cells := markdownTableCells(row)
		if len(cells) != 3 {
			t.Fatalf("table cells for %q = %#v", row, cells)
		}
		var pathIndex, methodIndex = -1, -1
		for index, cell := range cells {
			switch strings.ToLower(cell) {
			case "path":
				pathIndex = index
			case "method", "methods":
				methodIndex = index
			}
		}
		if pathIndex < 0 || methodIndex < 0 || pathIndex == methodIndex {
			t.Fatalf("column lookup failed for %q: path=%d method=%d", row, pathIndex, methodIndex)
		}
	}
	if !ideaRouteMethod.MatchString("GET, POST") || !ideaRouteMethod.MatchString("GET/POST") || ideaRouteMethod.MatchString("GET and POST") {
		t.Fatal("route method parser does not enforce the supported method-list syntax")
	}
}

func TestRouteRegistryMountsRoutesAndProjectsOpenAPI(t *testing.T) {
	mux := http.NewServeMux()
	registry := newRouteRegistry(mux, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if err := registry.Add(Route{
		Method:      http.MethodGet,
		Kind:        "api",
		Path:        "/api/{api_version}/server/healthz",
		MountPath:   "/api/v1/server/healthz",
		OperationID: "getServerHealthz",
		Summary:     "Read health status",
		Auth:        "none",
		Listed:      true,
		Response: struct {
			Status string `json:"status"`
		}{},
		Handler: handler,
	}); err != nil {
		t.Fatalf("add public API route: %v", err)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("registered route status = %d, want %d", response.Code, http.StatusNoContent)
	}

	document := registry.OpenAPI()
	paths, ok := document["paths"].(map[string]map[string]any)
	if !ok {
		t.Fatalf("OpenAPI paths type = %T", document["paths"])
	}
	pathItem, ok := paths["/api/{api_version}/server/healthz"]
	if !ok {
		t.Fatalf("OpenAPI health path missing: %#v", paths)
	}
	operation, ok := pathItem["get"].(map[string]any)
	if !ok || operation["operationId"] != "getServerHealthz" {
		t.Fatalf("health operation missing operationId: %#v", pathItem["get"])
	}
	responses, ok := operation["responses"].(map[string]any)
	if !ok {
		t.Fatalf("health responses type = %T", operation["responses"])
	}
	encoded, err := json.Marshal(responses["200"])
	if err != nil || string(encoded) == "null" {
		t.Fatalf("health response schema = %s, marshal error = %v", encoded, err)
	}
}

func TestRouteRegistryExcludesOperatorAndInternalRoutesFromOpenAPI(t *testing.T) {
	mux := http.NewServeMux()
	registry := newRouteRegistry(mux, nil)
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, route := range []Route{
		{
			Method: http.MethodGet, Kind: "api",
			Path:        "/api/{api_version}/server/{admin_path}/settings",
			MountPath:   "/api/v1/server/administration/settings",
			OperationID: "getAdminSettings", Summary: "Read admin settings",
			Auth: "operator", Listed: true, Response: map[string]string{}, Handler: handler,
		},
		{
			Method: http.MethodGet, Kind: "internal", Path: "/metrics",
			OperationID: "getMetrics", Summary: "Read metrics", Auth: "service",
			Listed: true, Internal: true, Response: map[string]string{}, Handler: handler,
		},
	} {
		if err := registry.Add(route); err != nil {
			t.Fatalf("add hidden route %q: %v", route.Path, err)
		}
	}
	paths := registry.OpenAPI()["paths"].(map[string]map[string]any)
	if len(paths) != 0 {
		t.Fatalf("OpenAPI unexpectedly contains operator/internal routes: %#v", paths)
	}
}

func TestRouteRegistryRejectsInvalidAndDuplicateAPIContracts(t *testing.T) {
	mux := http.NewServeMux()
	registry := newRouteRegistry(mux, nil)
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	valid := Route{
		Method: http.MethodGet, Kind: "api", Path: "/api/{api_version}/one",
		OperationID: "getOne", Summary: "Read one", Auth: "none", Listed: true,
		Response: struct {
			Value string `json:"value"`
		}{}, Handler: handler,
	}
	if err := registry.Add(valid); err != nil {
		t.Fatalf("add first route: %v", err)
	}
	duplicateID := valid
	duplicateID.Path = "/api/{api_version}/two"
	duplicateID.MountPath = "/api/v1/two"
	if err := registry.Add(duplicateID); err == nil {
		t.Fatal("duplicate operationId was accepted")
	}
	invalidKind := valid
	invalidKind.Path = "/api/{api_version}/three"
	invalidKind.MountPath = "/api/v1/three"
	invalidKind.OperationID = "getThree"
	invalidKind.Kind = "page"
	if err := registry.Add(invalidKind); err == nil {
		t.Fatal("API path with page kind was accepted")
	}
}

func TestRouteRegistryDocumentsEverySupportedRequestMediaType(t *testing.T) {
	registry := newRouteRegistry(http.NewServeMux(), nil)
	if err := registry.Add(Route{
		Method: http.MethodPost, Kind: "api", Path: "/api/{api_version}/server/preferences",
		OperationID: "updatePreferences", Summary: "Update browser preferences",
		Auth: "none", Listed: true,
		Request: struct {
			Theme string `json:"theme,omitempty"`
		}{},
		RequestMediaTypes: []string{"application/json", "application/x-www-form-urlencoded"},
		Response:          map[string]string{},
		Handler:           http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}); err != nil {
		t.Fatalf("add route with multiple request media types: %v", err)
	}
	paths := registry.OpenAPI()["paths"].(map[string]map[string]any)
	pathItem := paths["/api/{api_version}/server/preferences"]
	operation := pathItem["post"].(map[string]any)
	requestBody := operation["requestBody"].(map[string]any)
	content := requestBody["content"].(map[string]any)
	for _, mediaType := range []string{"application/json", "application/x-www-form-urlencoded"} {
		if _, exists := content[mediaType]; !exists {
			t.Errorf("OpenAPI request body omits %q: %#v", mediaType, content)
		}
	}
}

func TestRouteRegistryRecordsEveryServerRegistration(t *testing.T) {
	server := &Server{
		options:   Options{AdminPath: "administration"},
		mux:       http.NewServeMux(),
		adminPath: "administration",
	}
	server.registry = newRouteRegistry(server.mux, nil)
	server.routes()
	server.registerAuthRoutes()
	routes := server.registry.Routes()
	if len(routes) == 0 {
		t.Fatal("server has no registered routes")
	}
	operationIDs := make(map[string]string)
	setupRoutes := make(map[string]Route)
	for _, route := range routes {
		if route.Method == "" || route.Path == "" || route.Handler == nil {
			t.Fatalf("incomplete route metadata: %#v", route)
		}
		if route.Kind == "api" {
			if route.OperationID == "" || route.Summary == "" || route.Auth == "" {
				t.Fatalf("incomplete API metadata: %#v", route)
			}
			if prior, exists := operationIDs[route.OperationID]; exists {
				t.Fatalf("duplicate operationId %q for %q and %q", route.OperationID, prior, route.Method+" "+route.Path)
			}
			operationIDs[route.OperationID] = route.Method + " " + route.Path
		}
		if route.Path == "/api/{api_version}/server/{admin_path}/setup" || route.Path == "/api/{api_version}/server/{admin_path}/setup/verify" {
			setupRoutes[route.Method+" "+route.Path] = route
		}
	}
	for _, key := range []string{
		"GET /api/{api_version}/server/{admin_path}/setup",
		"POST /api/{api_version}/server/{admin_path}/setup/verify",
	} {
		route, exists := setupRoutes[key]
		if !exists || route.Auth != "token" || route.TokenPurpose != "setup" || !route.Listed {
			t.Errorf("setup API route metadata = %#v, exists = %t", route, exists)
		}
	}
}
