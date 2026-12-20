package server

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

const corsAllowHeaders = "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name"

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
		methods := s.corsMethodsForRequest(r)
		if preflight && len(methods) == 0 {
			http.NotFound(w, r)
			return
		}
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		policy := s.currentCORSPolicy()
		if origin != "" && policy != "" {
			w.Header().Add("Vary", "Origin")
			if policy == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else if s.corsOriginAllowed(r, origin) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			if w.Header().Get("Access-Control-Allow-Origin") != "" && len(methods) > 0 {
				w.Header().Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
				w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
		}
		if preflight {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMethodsForRequest(r *http.Request) []string {
	methods := make([]string, 0, 7)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		candidate := r.Clone(r.Context())
		candidate.Method = method
		_, pattern := s.mux.Handler(candidate)
		if pattern == "" {
			continue
		}
		if separator := strings.IndexByte(pattern, ' '); separator >= 0 {
			pattern = pattern[separator+1:]
		}
		if pattern == "/" && r.URL.Path != "/" {
			continue
		}
		methods = append(methods, method)
	}
	if len(methods) > 0 {
		methods = append(methods, http.MethodOptions)
	}
	return methods
}

func (s *Server) corsOriginAllowed(r *http.Request, value string) bool {
	origin, err := url.Parse(value)
	if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return false
	}
	want := normalizeOrigin(origin)
	for _, entry := range strings.Split(s.currentCORSPolicy(), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "fqdn" {
			if fqdnOrigin := s.resolvedFQDNOrigin(r); fqdnOrigin != "" && fqdnOrigin == want {
				return true
			}
		} else if entry != "" && entry != "remote" && entry != "fqdn" {
			if candidate, parseErr := url.Parse(entry); parseErr == nil && normalizeOrigin(candidate) == want {
				return true
			}
		}
	}
	if s.urlResolver != nil && s.urlResolver.originAllowed(value) {
		return true
	}
	return false
}

func (s *Server) resolvedFQDNOrigin(r *http.Request) string {
	proto, host, port := GetURLVars(r)
	if host == "" {
		return ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return (&url.URL{Scheme: proto, Host: host}).String()
}

func (s *Server) currentCORSPolicy() string {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.options.CORSPolicy
}
