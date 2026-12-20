package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

const mcpProtocolVersion = "2026-07-28"

func mcpMethodMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/mcp", "/api/mcp", "/mcp":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "The MCP endpoint accepts POST requests only."))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Name            string         `json:"name"`
		URI             string         `json:"uri"`
		Arguments       map[string]any `json:"arguments"`
		Meta            map[string]any `json:"_meta"`
	} `json:"params"`
	Meta map[string]any `json:"_meta"`
}

type mcpError struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data,omitempty"`
	} `json:"error"`
}

func (s *Server) mcp(w http.ResponseWriter, r *http.Request) {
	body, bodyReadErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var request mcpRequest
	parseErr := bodyReadErr
	if parseErr == nil {
		parseErr = json.Unmarshal(body, &request)
	}
	requestParsed := parseErr == nil
	if origin := r.Header.Get("Origin"); origin != "" && !s.isOwnMCPOrigin(r, origin) {
		if requestParsed {
			s.writeMCPError(w, http.StatusForbidden, request.ID, -32003, "Forbidden origin")
		} else {
			writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This origin is not allowed."))
		}
		return
	}
	if s.store == nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		if requestParsed {
			s.writeMCPError(w, http.StatusUnauthorized, request.ID, -32001, "A valid Bearer token is required")
		} else {
			writeJSON(w, http.StatusUnauthorized, apiError("UNAUTHORIZED", "A valid Bearer token is required."))
		}
		return
	}
	identity := httptest.NewRecorder()
	admin, ok := s.adminForAPIToken(identity, r)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		status := identity.Code
		if status < 400 {
			status = http.StatusUnauthorized
		}
		if requestParsed {
			s.writeMCPError(w, status, request.ID, -32001, "A valid Bearer token is required")
		} else {
			code, message := "UNAUTHORIZED", "A valid Bearer token is required."
			if status == http.StatusServiceUnavailable {
				code, message = "AUTH_UNAVAILABLE", "Authentication is unavailable."
			}
			writeJSON(w, status, apiError(code, message))
		}
		return
	}
	if bodyReadErr != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, apiError("REQUEST_TOO_LARGE", "The MCP request body is too large."))
		return
	}
	if parseErr != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid JSON-RPC request."))
		return
	}
	contentType, _, contentTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentTypeErr != nil || !strings.EqualFold(contentType, "application/json") {
		s.writeMCPError(w, http.StatusUnsupportedMediaType, request.ID, -32600, "Content-Type must be application/json")
		return
	}
	if request.Method == "initialize" {
		s.writeMCPVersionError(w, request.ID, request.Params.ProtocolVersion)
		return
	}
	if r.Header.Get("MCP-Protocol-Version") != mcpProtocolVersion {
		s.writeMCPVersionError(w, request.ID, r.Header.Get("MCP-Protocol-Version"))
		return
	}
	if !validMCPRequestID(request.ID) {
		s.writeMCPError(w, http.StatusBadRequest, json.RawMessage("null"), -32600, "Invalid Request")
		return
	}
	if request.JSONRPC != "2.0" || request.Method == "" {
		s.writeMCPError(w, http.StatusBadRequest, request.ID, -32600, "Invalid Request")
		return
	}
	if request.Meta["io.modelcontextprotocol/protocolVersion"] != mcpProtocolVersion ||
		r.Header.Get("Mcp-Method") != request.Method {
		s.writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
		return
	}
	if request.Method == "tools/call" || request.Method == "resources/read" || request.Method == "prompts/get" {
		name := request.Params.Name
		if name == "" {
			name = request.Params.URI
		}
		if decodeMCPHeaderName(r.Header.Get("Mcp-Name")) != name {
			s.writeMCPError(w, http.StatusBadRequest, request.ID, -32020, "HeaderMismatch")
			return
		}
	}
	switch request.Method {
	case "ping":
		s.writeMCPResult(w, http.StatusOK, request.ID, map[string]any{})
	case "tools/list":
		s.writeMCPResult(w, http.StatusOK, request.ID, map[string]any{"tools": s.mcpTools(admin)})
	case "tools/call":
		s.mcpToolCall(w, r, request, admin)
	default:
		s.writeMCPError(w, http.StatusNotFound, request.ID, -32601, "Method not found")
	}
}

func validMCPRequestID(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return false
	}
	switch value.(type) {
	case string, json.Number:
		return true
	default:
		return false
	}
}

func (s *Server) isOwnMCPOrigin(r *http.Request, value string) bool {
	origin, err := url.Parse(value)
	if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return false
	}
	normalized := normalizeOrigin(origin)
	if configured, ok := s.options.ServerSettings["server.public_origin"].(string); ok && configured != "" {
		if configuredOrigin, err := url.Parse(configured); err == nil && normalizeOrigin(configuredOrigin) == normalized {
			return true
		}
	}
	for _, allowed := range s.options.CORSAllowedOrigins {
		if allowed == "*" {
			continue
		}
		if allowedOrigin, err := url.Parse(allowed); err == nil && normalizeOrigin(allowedOrigin) == normalized {
			return true
		}
	}
	domains := strings.Split(os.Getenv("DOMAIN"), ",")
	for _, domain := range domains {
		if domain = normalizedDomainHost(domain); domain != "" && strings.EqualFold(origin.Hostname(), domain) && s.ownOriginPort(origin) {
			return true
		}
	}
	if isTorRequest(r) && strings.EqualFold(origin.Hostname(), resolvedRequestHost(r)) && origin.Scheme == "http" {
		return true
	}
	if s.options.TorExpose {
		feature := s.currentTorFeature()
		if feature.Hostname != "" && strings.EqualFold(origin.Hostname(), feature.Hostname) && origin.Scheme == "http" {
			return true
		}
	}
	if publicOrigin, ok := s.options.ServerSettings["server.public_origin"].(string); (!ok || publicOrigin == "") && strings.TrimSpace(os.Getenv("DOMAIN")) == "" {
		if isLoopbackOrigin(origin) && s.ownOriginPort(origin) {
			return true
		}
		hostname, hostnameErr := os.Hostname()
		if hostnameErr == nil && strings.EqualFold(origin.Hostname(), hostname) && s.ownOriginPort(origin) {
			return true
		}
		if systemOwnAddress(origin.Hostname()) && s.ownOriginPort(origin) {
			return true
		}
	}
	return false
}

func normalizedDomainHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return ""
		}
		value = parsed.Hostname()
	} else {
		parsed, err := url.Parse("//" + value)
		if err != nil {
			return ""
		}
		value = parsed.Hostname()
	}
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

func normalizeOrigin(origin *url.URL) string {
	if origin == nil {
		return ""
	}
	scheme := strings.ToLower(origin.Scheme)
	host := strings.ToLower(origin.Hostname())
	port := origin.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

func (s *Server) ownOriginPort(origin *url.URL) bool {
	configuredPort := ""
	if port, ok := s.options.ServerSettings["server.port"].(string); ok {
		configuredPort = port
	}
	if configuredPort == "" {
		_, configuredPort, _ = net.SplitHostPort(s.options.Address)
	}
	port := origin.Port()
	if port == "" {
		if origin.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if configuredPort == "" {
		return true
	}
	if configuredPort == port {
		return true
	}
	number, err := strconv.Atoi(configuredPort)
	if err != nil || number < 1 || number > 65535 {
		return false
	}
	return false
}

func isLoopbackOrigin(origin *url.URL) bool {
	if strings.EqualFold(origin.Hostname(), "localhost") {
		return true
	}
	address, err := netip.ParseAddr(origin.Hostname())
	return err == nil && address.IsLoopback()
}

func systemOwnAddress(host string) bool {
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Unmap() == parsed.Unmap() {
				return true
			}
		}
	}
	return false
}

func (s *Server) mcpTools(admin storage.Admin) []map[string]any {
	global := admin.TokenScope == "global"
	readWrite := admin.TokenScope == "read-write"
	tools := make([]map[string]any, 0)
	for _, route := range s.registry.Routes() {
		if mcpToolExcluded(route) || (!route.Listed && (!global || route.Auth != "operator")) {
			continue
		}
		if admin.TokenScope == "read" && route.Method != http.MethodGet {
			continue
		}
		if readWrite && route.Method == http.MethodDelete {
			continue
		}
		if !global && route.Auth == "operator" {
			continue
		}
		tools = append(tools, map[string]any{
			"name": route.OperationID, "description": route.Summary,
			"inputSchema": mcpInputSchema(route),
			"annotations": map[string]any{
				"readOnlyHint":    route.Method == http.MethodGet,
				"destructiveHint": route.Method == http.MethodDelete,
				"idempotentHint":  route.Method == http.MethodPut || route.Method == http.MethodDelete,
			},
		})
	}
	return tools
}

func mcpInputSchema(route Route) map[string]any {
	properties := make(map[string]any)
	for _, parameter := range pathParameters(route.Path) {
		properties[parameter["name"].(string)] = parameter["schema"]
	}
	for _, parameter := range route.Parameters {
		properties[parameter["name"].(string)] = parameter["schema"]
	}
	if route.Request != nil {
		properties["body"] = schemaFor(route.Request)
	}
	return map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
}

func decodeMCPHeaderName(value string) string {
	if value == "" {
		return ""
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(value)
	if err != nil {
		return value
	}
	return decoded
}

func (s *Server) mcpToolCall(w http.ResponseWriter, r *http.Request, request mcpRequest, admin storage.Admin) {
	var selected *Route
	global := admin.TokenScope == "global"
	for _, route := range s.registry.Routes() {
		if route.OperationID != request.Params.Name || mcpToolExcluded(route) {
			continue
		}
		if route.Listed || (global && route.Auth == "operator") {
			selected = &route
			break
		}
	}
	if selected == nil {
		s.writeMCPError(w, http.StatusNotFound, request.ID, -32602, "Unknown tool")
		return
	}
	if admin.TokenScope == "read" && selected.Method != http.MethodGet {
		s.writeMCPError(w, http.StatusForbidden, request.ID, -32602, "Tool is outside this token's scope")
		return
	}
	if admin.TokenScope == "read-write" && selected.Method == http.MethodDelete {
		s.writeMCPError(w, http.StatusForbidden, request.ID, -32602, "Tool is outside this token's scope")
		return
	}
	if !global && selected.Auth == "operator" {
		s.writeMCPError(w, http.StatusForbidden, request.ID, -32602, "Tool is outside this token's scope")
		return
	}
	arguments := request.Params.Arguments
	if arguments == nil {
		arguments = make(map[string]any)
	}
	path, err := mcpPath(*selected, arguments)
	if err != nil {
		s.writeMCPError(w, http.StatusBadRequest, request.ID, -32602, err.Error())
		return
	}
	if query, ok := arguments["query"].(map[string]any); ok {
		values := url.Values{}
		for key, value := range query {
			values.Set(key, fmt.Sprint(value))
		}
		if encoded := values.Encode(); encoded != "" {
			path += "?" + encoded
		}
	} else {
		values := url.Values{}
		for _, parameter := range selected.Parameters {
			if parameter["in"] != "query" {
				continue
			}
			name, _ := parameter["name"].(string)
			if value, exists := arguments[name]; exists {
				values.Set(name, fmt.Sprint(value))
			}
		}
		if encoded := values.Encode(); encoded != "" {
			path += "?" + encoded
		}
	}
	body, err := mcpRequestBody(arguments)
	if err != nil {
		s.writeMCPError(w, http.StatusBadRequest, request.ID, -32602, "Tool arguments are not valid JSON")
		return
	}
	toolRequest := httptest.NewRequest(selected.Method, path, bytes.NewReader(body)).WithContext(r.Context())
	toolRequest.RemoteAddr = r.RemoteAddr
	toolRequest.Host = r.Host
	toolRequest.Header = r.Header.Clone()
	if len(body) != 0 {
		toolRequest.Header.Set("Content-Type", "application/json")
	}
	toolResponse := httptest.NewRecorder()
	URLNormalizeMiddleware(PathSecurityMiddleware(s.securityHeaders(s.mux))).ServeHTTP(toolResponse, toolRequest)
	responseBody := mcpResponseBody(toolResponse)
	result := map[string]any{"content": []map[string]string{{"type": "text", "text": responseBody}}}
	if toolResponse.Code >= http.StatusBadRequest {
		result["isError"] = true
	}
	s.writeMCPResult(w, http.StatusOK, request.ID, result)
}

func (s *Server) writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	response := mcpError{JSONRPC: "2.0", ID: id}
	response.Error.Code = code
	response.Error.Message = message
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) writeMCPVersionError(w http.ResponseWriter, id json.RawMessage, requested string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	response := mcpError{JSONRPC: "2.0", ID: id}
	response.Error.Code = -32022
	response.Error.Message = "Unsupported protocol version"
	response.Error.Data = map[string]any{"supported": []string{mcpProtocolVersion}, "requested": requested}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(response)
}

func (s *Server) writeMCPResult(w http.ResponseWriter, status int, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func mcpToolExcluded(route Route) bool {
	path := strings.ToLower(route.Path)
	return route.Kind != "api" || route.Internal || path == "/mcp" || path == "/api/mcp" || strings.HasSuffix(path, "/server/mcp") ||
		strings.HasSuffix(path, "/{admin_path}/") ||
		strings.Contains(path, "preferences") || strings.Contains(path, "login") ||
		strings.Contains(path, "logout") || strings.Contains(path, "setup") ||
		strings.Contains(path, "password") || strings.Contains(path, "/tokens") ||
		strings.Contains(path, "token")
}

func mcpPath(route Route, args map[string]any) (string, error) {
	path := route.MountPath
	for _, segment := range strings.Split(route.Path, "/") {
		if !strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "}") {
			continue
		}
		name := strings.Trim(segment, "{}")
		if name == "api_version" || name == "admin_path" {
			continue
		}
		value, ok := args[name].(string)
		if !ok || value == "" || strings.Contains(value, "/") {
			return "", fmt.Errorf("missing or invalid path argument %q", name)
		}
		path = strings.Replace(path, "{"+name+"}", url.PathEscape(value), 1)
	}
	return path, nil
}

func mcpRequestBody(args map[string]any) ([]byte, error) {
	value, exists := args["body"]
	if !exists || value == nil {
		return nil, nil
	}
	return json.Marshal(value)
}

func mcpResponseBody(response *httptest.ResponseRecorder) string {
	body := bytes.TrimSpace(response.Body.Bytes())
	if len(body) == 0 {
		return ""
	}
	return string(body)
}
