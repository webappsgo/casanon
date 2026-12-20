package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/ratelimit"
)

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	if s.options.RateLimiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		address := clientAddress(r)
		if !address.IsValid() {
			http.Error(w, "Request identity is unavailable.", http.StatusServiceUnavailable)
			return
		}
		identity, err := ratelimit.IPIdentity(address.String())
		if err != nil {
			http.Error(w, "Request identity is unavailable.", http.StatusServiceUnavailable)
			return
		}
		classes := requestRateClasses(r)
		for _, class := range classes {
			decision, err := s.options.RateLimiter.Check(r.Context(), identity, class, time.Now())
			if err != nil {
				requestID, _ := r.Context().Value(requestIDContextKey).(string)
				slog.Error("rate limiter backend is unavailable", "error", err, "request_id", requestID)
				http.Error(w, "Request protection is temporarily unavailable.", http.StatusServiceUnavailable)
				return
			}
			if !decision.Allowed {
				s.recordRateLimitedLoginFailure(r)
				if retryAfter := decision.RetryAfterHeader(); retryAfter != "" {
					w.Header().Set("Retry-After", retryAfter)
				}
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
				} else {
					http.Error(w, "Too many requests", http.StatusTooManyRequests)
				}
				return
			}
		}
		if containsRateClass(classes, ratelimit.Login) {
			if account, ok := loginAccountIdentity(r); ok {
				decision, err := s.options.RateLimiter.Check(r.Context(), account, ratelimit.Login, time.Now())
				if err != nil {
					slog.Error("rate limiter backend is unavailable", "error", err)
					http.Error(w, "Request protection is temporarily unavailable.", http.StatusServiceUnavailable)
					return
				}
				if !decision.Allowed {
					s.recordRateLimitedLoginFailure(r)
					w.Header().Set("Retry-After", decision.RetryAfterHeader())
					http.Error(w, "Too many attempts. Try again later.", http.StatusTooManyRequests)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recordRateLimitedLoginFailure(r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/auth/login") {
		return
	}
	username := ""
	if err := r.ParseForm(); err == nil {
		username = r.FormValue("username")
	}
	if _, _, err := s.recordFailedAdminLogin(r, username); err != nil {
		slog.Error("record rate-limited login attempt", "error", err)
	}
}

func requestRateClasses(r *http.Request) []ratelimit.Class {
	path := r.URL.Path
	classes := make([]ratelimit.Class, 0, 3)
	if strings.HasSuffix(path, "/healthz") || path == "/healthz" || path == "/health" {
		classes = append(classes, ratelimit.Health)
	} else if r.Method == http.MethodGet || r.Method == http.MethodHead {
		classes = append(classes, ratelimit.Read)
	} else {
		classes = append(classes, ratelimit.Write)
	}
	classes = append(classes, ratelimit.GlobalBurst)
	if r.Method == http.MethodPost && strings.HasSuffix(path, "/auth/login") {
		classes = append(classes, ratelimit.Login)
	}
	if r.Method == http.MethodPost && passwordResetRoute(path) {
		classes = append(classes, ratelimit.PasswordReset)
	}
	if r.Method == http.MethodPost && strings.Contains(path, "/register") {
		classes = append(classes, ratelimit.Registration)
	}
	if strings.Contains(path, "/tokens") && (r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		classes = append(classes, ratelimit.Strict)
	}
	if strings.Contains(path, "/upload") {
		classes = append(classes, ratelimit.FileUpload)
	}
	return classes
}

func passwordResetRoute(path string) bool {
	if path == "/server/auth/password/forgot" || path == "/api/v1/server/auth/password/forgot" || path == "/api/v1/server/auth/password/reset" {
		return true
	}
	const prefix = "/server/auth/password/reset/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	token := strings.TrimPrefix(path, prefix)
	return token != "" && !strings.Contains(token, "/")
}

func containsRateClass(classes []ratelimit.Class, target ratelimit.Class) bool {
	for _, class := range classes {
		if class == target {
			return true
		}
	}
	return false
}

func loginAccountIdentity(r *http.Request) (ratelimit.Identity, bool) {
	if err := r.ParseForm(); err != nil {
		return ratelimit.Identity{}, false
	}
	identifier := strings.ToLower(strings.TrimSpace(r.Form.Get("username")))
	if identifier == "" {
		identifier = strings.ToLower(strings.TrimSpace(r.Form.Get("email")))
	}
	if identifier == "" {
		return ratelimit.Identity{}, false
	}
	digest := sha256.Sum256([]byte(identifier))
	identity, err := ratelimit.AccountIdentity(hex.EncodeToString(digest[:]))
	return identity, err == nil
}
