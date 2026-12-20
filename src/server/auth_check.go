package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"
)

func (s *Server) authCheckAPI(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	hash := sha256.Sum256([]byte(token))
	if s.loginLimiter != nil {
		allowed, retry := s.loginLimiter.allow(clientIP(r), "auth-check:"+hex.EncodeToString(hash[:]), time.Now())
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(retry)))
			writeJSON(w, http.StatusTooManyRequests, apiError("RATE_LIMITED", "Too many token checks. Try again later."))
			return
		}
	}
	if token == "" || s.store == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.operatorTokenMatches(token) {
		writeJSON(w, http.StatusOK, map[string]string{"kind": "operator"})
		return
	}
	scope, err := s.store.AdminTokenScopeForCheck(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	data := map[string]string{"kind": "owner"}
	if scope == "agent" {
		data["scope"] = "agent"
	}
	writeJSON(w, http.StatusOK, data)
}
