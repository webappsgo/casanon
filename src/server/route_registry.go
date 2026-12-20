package server

import (
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

var routePattern = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE) (/.+|/)$`)

// Route describes one registered HTTP operation and its documentation metadata.
type Route struct {
	Method            string
	Kind              string
	Path              string
	MountPath         string
	OperationID       string
	Summary           string
	Auth              string
	TokenPurpose      string
	Listed            bool
	Internal          bool
	MetadataOnly      bool
	MountedWhen       string
	Parameters        []map[string]any
	Request           any
	Response          any
	ResponseVariants  []any
	RequestMediaType  string
	RequestMediaTypes []string
	ResponseMediaType string
	Primary           string
	Message           string
	Binary            string
	Handler           http.HandlerFunc
}

// RouteRegistry is the source of registered routes and their API documentation.
type RouteRegistry struct {
	mu         sync.RWMutex
	mux        *http.ServeMux
	conditions map[string]bool
	routes     []Route
	keys       map[string]struct{}
}

type apiEnvelope[T any] struct {
	OK   bool `json:"ok"`
	Data T    `json:"data"`
}

type apiDiscoveryInfo struct {
	CurrentVersion string `json:"current_version"`
}

type apiDiscoveryData struct {
	API           apiDiscoveryInfo `json:"api"`
	Name          string           `json:"name"`
	Version       string           `json:"version"`
	URLs          []string         `json:"urls"`
	Onion         string           `json:"onion,omitempty"`
	CLIVersions   map[string]any   `json:"cli_versions"`
	CLIMinVersion string           `json:"cli_min_version"`
}

type openAPIDocument struct {
	OpenAPI    string                    `json:"openapi"`
	Info       openAPIInfo               `json:"info"`
	Paths      map[string]map[string]any `json:"paths"`
	Components map[string]any            `json:"components,omitempty"`
}

type openAPIInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type graphQLRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables,omitempty"`
	OperationName string         `json:"operationName,omitempty"`
}

type graphQLHealth struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type graphQLData struct {
	Health graphQLHealth `json:"health"`
}

type graphQLResponse struct {
	Data graphQLData `json:"data"`
}

type graphQLErrorItem struct {
	Message string `json:"message"`
}

type graphQLErrorResponse struct {
	Data   any                `json:"data"`
	Errors []graphQLErrorItem `json:"errors"`
}

func newRouteRegistry(mux *http.ServeMux, conditions map[string]bool) *RouteRegistry {
	if conditions == nil {
		conditions = map[string]bool{
			"oidc_enabled": false, "ldap_enabled": false, "saml_enabled": false,
			"external_auth_enabled": false, "oidc_backchannel_enabled": false,
			"the auth routes are mounted (the project has accounts)": true,
		}
	}
	return &RouteRegistry{
		mux:        mux,
		conditions: conditions,
		keys:       make(map[string]struct{}),
	}
}

func (registry *RouteRegistry) Add(route Route) error {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry == nil || registry.mux == nil {
		return fmt.Errorf("route registry has no HTTP mux")
	}
	if route.Method == "" || route.Path == "" || route.Handler == nil {
		return fmt.Errorf("route method, path, and handler are required")
	}
	if route.Method != http.MethodGet && route.Method != http.MethodPost && route.Method != http.MethodPut && route.Method != http.MethodPatch && route.Method != http.MethodDelete {
		return fmt.Errorf("unsupported route method %q", route.Method)
	}
	if route.Kind != "api" && route.Kind != "page" && route.Kind != "internal" {
		return fmt.Errorf("unsupported route kind %q", route.Kind)
	}
	if !strings.HasPrefix(route.Path, "/") {
		return fmt.Errorf("route path %q must start with /", route.Path)
	}
	if route.MountPath == "" {
		route.MountPath = route.Path
	}
	if (strings.HasPrefix(route.Path, "/api/") || route.Path == "/mcp") && route.Kind != "api" && !isInternalRoute(route.Path) {
		return fmt.Errorf("API path %q cannot be registered as kind %q", route.Path, route.Kind)
	}
	if route.Kind == "internal" && !isInternalRoute(route.Path) {
		return fmt.Errorf("route %q is not an internal route", route.Path)
	}
	if route.Internal != (route.Kind == "internal") {
		return fmt.Errorf("route %q internal marker must match its kind", route.Path)
	}
	if route.Auth == "" {
		return fmt.Errorf("route %q must declare its authentication contract", route.Path)
	}
	if route.Auth != "none" && route.Auth != "owner" && route.Auth != "operator" && route.Auth != "token" && route.Auth != "service" {
		return fmt.Errorf("route %q has unsupported auth contract %q", route.Path, route.Auth)
	}
	if route.Kind == "api" {
		if route.OperationID == "" {
			route.OperationID = routeOperationID(route.Method, route.Path)
		}
		if !validOperationID(route.OperationID) {
			return fmt.Errorf("route %q has invalid operationId %q", route.Path, route.OperationID)
		}
		if route.Summary == "" {
			route.Summary = routeSummary(route.Method, route.Path)
		}
		if route.Summary == "" || strings.ContainsAny(route.Summary, "\r\n") {
			return fmt.Errorf("route %q must have a one-line summary", route.Path)
		}
		if route.Auth == "operator" || route.Auth == "service" || route.Internal {
			route.Listed = false
		}
		if route.Listed && route.Response == nil {
			return fmt.Errorf("listed API route %q must define a response model", route.Path)
		}
		key := route.Method + " " + route.Path
		if _, exists := registry.keys[key]; exists {
			return fmt.Errorf("route %q is already registered", key)
		}
		for _, current := range registry.routes {
			if current.Kind == "api" && current.OperationID == route.OperationID {
				return fmt.Errorf("duplicate API operationId %q", route.OperationID)
			}
		}
		registry.keys[key] = struct{}{}
	}
	if route.MountedWhen != "" {
		enabled, exists := registry.conditions[route.MountedWhen]
		if !exists {
			return fmt.Errorf("route %q references unknown mount condition %q", route.Path, route.MountedWhen)
		}
		if !enabled {
			registry.routes = append(registry.routes, route)
			return nil
		}
	}
	if route.MetadataOnly {
		registry.routes = append(registry.routes, route)
		return nil
	}
	pattern := route.Method + " " + route.MountPath
	if route.Method == http.MethodGet && route.MountPath == "/" {
		pattern = "GET /{$}"
	}
	registry.mux.Handle(pattern, route.Handler)
	registry.routes = append(registry.routes, route)
	return nil
}

func (registry *RouteRegistry) Routes() []Route {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	return append([]Route(nil), registry.routes...)
}

func (registry *RouteRegistry) OpenAPI() map[string]any {
	paths := make(map[string]map[string]any)
	hasBearer := false
	if registry == nil {
		return map[string]any{"openapi": "3.1.0", "info": map[string]any{"title": "Casanon API", "version": "v1"}, "paths": paths}
	}
	for _, route := range registry.Routes() {
		if route.Kind != "api" || route.Internal || !route.Listed || route.Auth == "operator" || route.Auth == "service" {
			continue
		}
		operation := map[string]any{
			"operationId": route.OperationID,
			"summary":     route.Summary,
			"responses":   map[string]any{"200": map[string]any{"description": "Successful response"}},
		}
		parameters := append(pathParameters(route.Path), route.Parameters...)
		if len(parameters) > 0 {
			operation["parameters"] = parameters
		}
		if route.MountedWhen != "" {
			operation["x-mounted-when"] = route.MountedWhen
		}
		if route.Auth == "token" || route.Auth == "owner" {
			hasBearer = true
			operation["security"] = []map[string][]string{{"Bearer": {}}}
		}
		if route.Request != nil {
			requestSchema := schemaFor(route.Request)
			if route.Binary != "" {
				requestSchema = map[string]any{"type": "string", "format": "binary"}
			}
			content := make(map[string]any)
			for _, mediaType := range routeRequestMediaTypes(route) {
				content[mediaType] = map[string]any{"schema": requestSchema}
			}
			operation["requestBody"] = map[string]any{
				"required": true,
				"content":  content,
			}
		}
		if route.Response != nil {
			responses := operation["responses"].(map[string]any)
			mediaType := routeResponseMediaType(route)
			responseSchema := schemaFor(route.Response)
			if len(route.ResponseVariants) > 0 {
				variants := make([]any, 0, len(route.ResponseVariants))
				for _, variant := range route.ResponseVariants {
					variants = append(variants, schemaFor(variant))
				}
				responseSchema = map[string]any{"oneOf": variants}
			}
			if route.Binary != "" {
				responseSchema = map[string]any{"type": "string", "format": "binary"}
			} else if mediaType == "text/plain" || mediaType == "text/plain; charset=utf-8" {
				responseSchema = map[string]any{"type": "string"}
			}
			responses["200"] = map[string]any{
				"description": "Successful response",
				"content":     map[string]any{mediaType: map[string]any{"schema": responseSchema}},
			}
		}
		if paths[route.Path] == nil {
			paths[route.Path] = make(map[string]any)
		}
		paths[route.Path][strings.ToLower(route.Method)] = operation
	}
	document := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "Casanon API", "version": "v1"},
		"paths":   paths,
	}
	if hasBearer {
		document["components"] = map[string]any{"securitySchemes": map[string]any{
			"Bearer": map[string]any{"type": "http", "scheme": "bearer"},
		}}
	}
	return document
}

func pathParameters(routePath string) []map[string]any {
	parameters := make([]map[string]any, 0)
	for _, segment := range strings.Split(routePath, "/") {
		if !strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "}") {
			continue
		}
		name := strings.Trim(segment, "{}")
		parameters = append(parameters, map[string]any{
			"name": name, "in": "path", "required": true,
			"schema": map[string]any{"type": "string"},
		})
	}
	return parameters
}

func schemaFor(value any) map[string]any {
	if value == nil {
		return map[string]any{}
	}
	return schemaForType(reflect.TypeOf(value))
}

func schemaForType(typeOf reflect.Type) map[string]any {
	for typeOf.Kind() == reflect.Pointer {
		typeOf = typeOf.Elem()
	}
	if typeOf == reflect.TypeOf(time.Time{}) {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	switch typeOf.Kind() {
	case reflect.Struct:
		properties := make(map[string]any)
		required := make([]string, 0, typeOf.NumField())
		for index := 0; index < typeOf.NumField(); index++ {
			field := typeOf.Field(index)
			if field.PkgPath != "" {
				continue
			}
			jsonName, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if jsonName == "-" {
				continue
			}
			if jsonName == "" {
				jsonName = field.Name
			}
			properties[jsonName] = schemaForType(field.Type)
			if !strings.Contains(options, "omitempty") {
				required = append(required, jsonName)
			}
		}
		schema := map[string]any{"type": "object", "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	case reflect.Slice, reflect.Array:
		if typeOf.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "contentEncoding": "base64"}
		}
		return map[string]any{"type": "array", "items": schemaForType(typeOf.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": schemaForType(typeOf.Elem())}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return map[string]any{"type": "integer", "format": "int64"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer", "format": "uint64"}
	case reflect.Float32:
		return map[string]any{"type": "number", "format": "float"}
	case reflect.Float64:
		return map[string]any{"type": "number", "format": "double"}
	case reflect.Interface:
		return map[string]any{}
	default:
		return map[string]any{}
	}
}

func routeRequestMediaType(route Route) string {
	if route.Binary != "" {
		return route.Binary
	}
	if route.RequestMediaType != "" {
		return route.RequestMediaType
	}
	return "application/json"
}

func routeRequestMediaTypes(route Route) []string {
	if route.Binary != "" {
		return []string{route.Binary}
	}
	if len(route.RequestMediaTypes) > 0 {
		return append([]string(nil), route.RequestMediaTypes...)
	}
	return []string{routeRequestMediaType(route)}
}

func routeResponseMediaType(route Route) string {
	if route.Binary != "" {
		return route.Binary
	}
	if route.ResponseMediaType != "" {
		return route.ResponseMediaType
	}
	return "application/json"
}

func validOperationID(value string) bool {
	if value == "" || !unicode.IsLower(rune(value[0])) {
		return false
	}
	for _, character := range value {
		if !unicode.IsLetter(character) && !unicode.IsDigit(character) {
			return false
		}
	}
	return true
}

func routeOperationID(method, routePath string) string {
	if strings.HasPrefix(routePath, "/api/{api_version}/") {
		routePath = strings.TrimPrefix(routePath, "/api/{api_version}/")
	} else if routePath == "/api/{api_version}" {
		routePath = "apiRoot"
	}
	parts := strings.Split(strings.Trim(routePath, "/"), "/")
	var builder strings.Builder
	builder.WriteString(strings.ToLower(method))
	for _, part := range parts {
		if part == "" {
			continue
		}
		if part == "{api_version}" {
			part = "apiVersion"
		} else if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			part = "by" + titleIdentifier(strings.Trim(part, "{}"))
		}
		builder.WriteString(titleIdentifier(part))
	}
	return builder.String()
}

func titleIdentifier(value string) string {
	var builder strings.Builder
	uppercase := true
	for _, character := range value {
		if !unicode.IsLetter(character) && !unicode.IsDigit(character) {
			uppercase = true
			continue
		}
		if uppercase {
			builder.WriteRune(unicode.ToUpper(character))
			uppercase = false
		} else {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func routeSummary(method, routePath string) string {
	switch routePath {
	case "/api/{api_version}/server/healthz":
		return "Get server health status"
	case "/dns-query":
		return "Resolve DNS queries over HTTPS"
	case "/api/{api_version}/server/swagger":
		return "Read the OpenAPI document"
	case "/api/{api_version}/server/graphql":
		return "Run a read-only GraphQL query"
	case "/api/{api_version}/server/preferences":
		return "Read or update browser preferences"
	case "/api/{api_version}/server/preferences/sync":
		return "Create or read a browser preference sync code"
	case "/api/{api_version}/server/preferences/sync/import":
		return "Import browser preferences from a sync code"
	case "/api/autodiscover":
		return "Discover public server origins and versions"
	case "/api/{api_version}":
		return "Discover the versioned API"
	default:
		return strings.ToUpper(method) + " " + routePath
	}
}

func isInternalRoute(routePath string) bool {
	return metricRoute(routePath, "/metrics") || metricRoute(routePath, "/server/metrics") ||
		metricRoute(routePath, "/api/metrics") || metricRoute(routePath, "/api/v1/server/metrics") ||
		metricRoute(routePath, "/api/{api_version}/server/metrics") ||
		routePath == "/debug" || strings.HasPrefix(routePath, "/debug/") ||
		strings.HasPrefix(routePath, "/internal/")
}

func metricRoute(routePath, root string) bool {
	return routePath == root || routePath == root+"/{service}"
}

func isMetricsRoute(routePath string) bool {
	return metricRoute(routePath, "/metrics") || metricRoute(routePath, "/server/metrics") || metricRoute(routePath, "/api/metrics") || metricRoute(routePath, "/api/{api_version}/server/metrics")
}

func (s *Server) register(pattern string, handler http.HandlerFunc) {
	parts := routePattern.FindStringSubmatch(pattern)
	if parts == nil {
		panic(fmt.Sprintf("invalid route pattern %q", pattern))
	}
	method, mountPath := parts[1], parts[2]
	routePath := strings.Replace(mountPath, "/api/v1/", "/api/{api_version}/", 1)
	if mountPath == "/api/v1" {
		routePath = "/api/{api_version}"
	}
	if strings.HasPrefix(mountPath, "/api/v1/server/"+s.adminPath) {
		routePath = strings.Replace(routePath, "/server/"+s.adminPath, "/server/{admin_path}", 1)
	}
	kind := "page"
	auth := "none"
	internal := isInternalRoute(routePath)
	if strings.HasPrefix(routePath, "/api/") || routePath == "/mcp" || routePath == "/dns-query" {
		kind = "api"
	}
	if routePath == "/api/{api_version}/server/mcp" || routePath == "/api/mcp" || routePath == "/mcp" {
		auth = "token"
	}
	if internal && isMetricsRoute(routePath) {
		auth = "service"
	}
	if isMetricsRoute(routePath) && s.options.MetricsAllowUnauthenticated {
		auth = "none"
	}
	adminAPIPrefix := "/api/v1/server/" + s.adminPath
	if mountPath == adminAPIPrefix || strings.HasPrefix(mountPath, adminAPIPrefix+"/") {
		auth = "operator"
	}
	if mountPath == adminAPIPrefix+"/setup" || mountPath == adminAPIPrefix+"/setup/verify" {
		auth = "token"
	}
	if internal {
		kind = "internal"
	}
	listed := kind == "api" && auth != "operator" && auth != "service" && !internal && !isUnversionedAlias(routePath)
	if routePath == "/api/{api_version}/server/mcp" || routePath == "/api/mcp" || routePath == "/mcp" {
		listed = false
	}
	route := Route{
		Method: method, Kind: kind, Path: routePath, MountPath: mountPath,
		OperationID: routeOperationID(method, routePath),
		Summary:     routeSummary(method, routePath), Auth: auth,
		Listed: listed, Internal: internal, Handler: handler,
	}
	route.MetadataOnly = personalNotificationRoute(method, routePath, s.adminPath)
	switch {
	case strings.HasPrefix(routePath, "/server/auth/oidc/"):
		route.MountedWhen = "oidc_enabled"
		if strings.HasSuffix(routePath, "/backchannel-logout") {
			route.MountedWhen = "oidc_backchannel_enabled"
		}
	case strings.HasPrefix(routePath, "/server/auth/ldap/"):
		route.MountedWhen = "ldap_enabled"
	case strings.HasPrefix(routePath, "/server/auth/saml/"):
		route.MountedWhen = "saml_enabled"
	case routePath == "/server/auth/external/username":
		route.MountedWhen = "external_auth_enabled"
	case routePath == "/.well-known/change-password":
		route.MountedWhen = "the auth routes are mounted (the project has accounts)"
	}
	if auth == "token" && strings.HasPrefix(mountPath, adminAPIPrefix+"/setup") {
		route.TokenPurpose = "setup"
	}
	if routePath == "/api/{api_version}/server/healthz" {
		route.Response = healthResponse{}
	}
	if routePath == "/api/{api_version}/server/healthz.txt" {
		route.Response = ""
		route.ResponseMediaType = "text/plain; charset=utf-8"
	}
	switch routePath {
	case "/api/{api_version}/server/auth/password/forgot":
		route.Request = map[string]string{"username": "", "email": ""}
		route.Response = apiEnvelope[map[string]string]{}
	case "/api/{api_version}/server/auth/password/reset":
		route.Request = map[string]string{"token": "", "password": ""}
		route.Response = apiEnvelope[map[string]bool]{}
	case "/api/{api_version}/server/auth/login":
		route.Response = apiEnvelope[apiLoginData]{}
		if method == http.MethodPost {
			route.Request = apiLoginRequest{}
		}
	case "/api/{api_version}/server/auth/2fa":
		route.Request = map[string]string{"partial_token": "", "code": "", "recovery_key": ""}
		route.Response = apiEnvelope[apiLoginData]{}
	case "/api/{api_version}/server/auth/recovery/use":
		route.Request = apiRecoveryLoginRequest{}
		route.Response = apiEnvelope[apiLoginData]{}
	case "/api/{api_version}/server/auth/check":
		route.Response = map[string]string{"kind": "owner"}
	case "/api/{api_version}/server/auth/passkey/challenge":
		route.Response = apiEnvelope[map[string]any]{}
	case "/api/{api_version}/server/auth/passkey/verify":
		route.Request = map[string]any{"challenge_id": "", "credential": map[string]any{}}
		route.Response = apiEnvelope[map[string]any]{}
	case "/api/{api_version}/server/{admin_path}/settings/database":
		route.Request = map[string]any{"driver": "", "url": "", "token": nil, "host": "", "port": 0, "name": "", "username": "", "password": nil, "ssl_mode": ""}
		route.Response = apiEnvelope[databaseSettingsSaveResult]{}
	case "/api/{api_version}/server/{admin_path}/settings/database/test":
		route.Request = map[string]any{"driver": "", "url": "", "token": nil, "host": "", "port": 0, "name": "", "username": "", "password": nil, "ssl_mode": ""}
		route.Response = apiEnvelope[databaseConnectionTestResult]{}
	}
	if routePath == "/api/{api_version}/server/help/mcp" {
		route.Response = apiEnvelope[mcpHelpAPIResponse]{}
	}
	if routePath == "/api/{api_version}/server/help" {
		route.Response = apiEnvelope[publicHelpData]{}
	}
	switch routePath {
	case "/api/{api_version}/server/about", "/api/{api_version}/server/terms":
		route.Response = apiEnvelope[publicOperatorContent]{}
	case "/api/{api_version}/server/privacy":
		route.Response = apiEnvelope[publicPrivacyContent]{}
	case "/api/{api_version}/server/{admin_path}/pages/{page}":
		if method == http.MethodDelete {
			route.Response = apiEnvelope[map[string]bool]{}
		} else {
			route.Response = apiEnvelope[adminContentData]{}
		}
	case "/api/{api_version}/server/{admin_path}/pages/contact":
		route.Response = apiEnvelope[adminContactPageSettings]{}
	case "/api/{api_version}/server/{admin_path}/pages/{page}/preview":
		route.Response = apiEnvelope[map[string]string]{}
	case "/api/{api_version}/server/{admin_path}/footer":
		route.Response = apiEnvelope[map[string]string]{}
	}
	if routePath == "/api/{api_version}/server/{admin_path}/pages/help" {
		route.Response = apiEnvelope[adminHelpContent]{}
	}
	if routePath == "/dns-query" {
		route.Binary = "application/dns-message"
		route.Response = []byte{}
		if method == http.MethodGet {
			route.Parameters = []map[string]any{{
				"name": "dns", "in": "query", "required": true,
				"description": "Base64url-encoded DNS wire message.",
				"schema":      map[string]any{"type": "string", "contentEncoding": "base64url"},
			}}
		} else {
			route.Request = []byte{}
		}
	}
	switch routePath {
	case "/api/{api_version}/server/preferences":
		if method == http.MethodPost {
			route.Request = map[string]string{}
			route.RequestMediaTypes = []string{"application/json", "application/x-www-form-urlencoded"}
			route.Response = apiEnvelope[preferenceResult]{}
		} else {
			route.Response = apiEnvelope[preferenceExport]{}
		}
	case "/api/{api_version}/server/preferences/sync":
		route.Response = apiEnvelope[preferenceExport]{}
	case "/api/{api_version}/server/preferences/sync/import":
		route.Response = apiEnvelope[preferenceResult]{}
		route.Parameters = append(route.Parameters, map[string]any{
			"name": "code", "in": "query", "required": false,
			"description": "Base64url-encoded preference sync data.",
			"schema":      map[string]any{"type": "string", "contentEncoding": "base64url"},
		})
	case "/api/{api_version}/server/contact":
		route.Response = apiEnvelope[map[string]any]{}
		if method == http.MethodPost {
			route.Request = map[string]string{}
			route.RequestMediaTypes = []string{"application/json", "application/x-www-form-urlencoded"}
		}
	case "/api/{api_version}/server/security", "/api/{api_version}/server/security/policy", "/api/{api_version}/server/security/thanks":
		route.Response = apiEnvelope[map[string]any]{}
	case "/api/{api_version}/server/swagger":
		route.Response = openAPIDocument{}
	case "/api/{api_version}/server/graphql":
		route.Response = graphQLResponse{}
		route.ResponseVariants = []any{graphQLResponse{}, graphQLErrorResponse{}}
		if method == http.MethodGet {
			route.Parameters = append(route.Parameters,
				map[string]any{"name": "query", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
				map[string]any{"name": "variables", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
				map[string]any{"name": "operationName", "in": "query", "required": false, "schema": map[string]any{"type": "string"}},
			)
		} else {
			route.Request = graphQLRequest{}
		}
	case "/api/autodiscover", "/api/{api_version}":
		route.Response = apiEnvelope[apiDiscoveryData]{}
	case "/api/{api_version}/server/{admin_path}/setup":
		route.Response = apiEnvelope[struct {
			Complete bool `json:"complete"`
		}]{}
	case "/api/{api_version}/server/{admin_path}/setup/verify":
		route.Response = apiEnvelope[struct {
			Valid bool `json:"valid"`
		}]{}
	}
	if routePath == "/api/{api_version}/server/auth/invite/server/{token}" {
		route.Response = map[string]any{"valid": true}
		if method == http.MethodPost {
			route.Request = map[string]string{"username": "", "email": "", "password": ""}
		}
	}
	if strings.HasSuffix(routePath, "/admins/count") {
		route.Response = apiEnvelope[map[string]int64]{}
	}
	if strings.HasSuffix(routePath, "/admins/invites") {
		route.Response = apiEnvelope[map[string]any]{}
		if method == http.MethodPost {
			route.Request = map[string]any{"expires_at": "", "max_uses": 1}
		}
	}
	if strings.HasSuffix(routePath, "/admins/invites/{id}") || strings.HasSuffix(routePath, "/admins/{username}") || strings.HasSuffix(routePath, "/admins/{username}/disable") || strings.HasSuffix(routePath, "/admins/{username}/enable") {
		route.Response = apiEnvelope[map[string]any]{}
		if method == http.MethodPost {
			route.Request = map[string]string{"reason": ""}
		}
	}
	if err := s.registry.Add(route); err != nil {
		panic(fmt.Sprintf("register route %q: %v", pattern, err))
	}
}

func personalNotificationRoute(method, routePath, adminPath string) bool {
	pageBase := "/server/" + adminPath + "/{admin_username}"
	switch routePath {
	case "/api/{api_version}/server/{admin_path}/{admin_username}/notifications",
		"/api/{api_version}/server/{admin_path}/{admin_username}/notifications/preferences",
		"/api/{api_version}/server/{admin_path}/{admin_username}/notifications/read-all",
		"/api/{api_version}/server/{admin_path}/{admin_username}/notifications/{notification_id}/read",
		"/api/{api_version}/server/{admin_path}/{admin_username}/preferences":
		return true
	default:
		return routePath == pageBase+"/notifications" || routePath == pageBase+"/notifications/preferences" || routePath == pageBase+"/notifications/read-all" || routePath == pageBase+"/notifications/clear" || routePath == pageBase+"/notifications/{notification_id}/read" || routePath == pageBase+"/preferences"
	}
}

func isUnversionedAlias(routePath string) bool {
	switch routePath {
	case "/api/healthz", "/api/swagger", "/api/graphql", "/api/mcp":
		return true
	default:
		return false
	}
}

func (registry *RouteRegistry) Paths() []string {
	routes := registry.Routes()
	paths := make([]string, 0, len(routes))
	for _, route := range routes {
		paths = append(paths, route.Method+" "+route.Path)
	}
	sort.Strings(paths)
	return paths
}
