package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

type adminTokenAPIData struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LoginToken bool       `json:"login_token"`
}

func adminTokenAPIValue(token storage.AdminToken) adminTokenAPIData {
	return adminTokenAPIData{ID: token.ID, Name: token.Name, Prefix: token.TokenPrefix, Scopes: []string{token.Scope}, CreatedAt: token.CreatedAt, LastUsedAt: token.LastUsedAt, ExpiresAt: token.ExpiresAt, LoginToken: token.Login}
}

func (s *Server) adminTokensAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET."))
		return
	}
	if admin.TokenScope != "global" && admin.TokenScope != "read" && admin.TokenScope != "read-write" {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This token cannot manage administrator tokens."))
		return
	}
	tokens, err := s.store.AdminTokens(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "Administrator tokens are unavailable."))
		return
	}
	result := make([]adminTokenAPIData, 0, len(tokens))
	for _, token := range tokens {
		result = append(result, adminTokenAPIValue(token))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tokens": result}})
}

func (s *Server) adminTokenRevokeAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if admin.TokenScope != "global" {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This token cannot manage administrator tokens."))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator token does not exist."))
		return
	}
	tokens, err := s.store.AdminTokens(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "The administrator token could not be revoked."))
		return
	}
	var revokedToken storage.AdminToken
	for _, token := range tokens {
		if token.ID == id {
			revokedToken = token
			break
		}
	}
	if revokedToken.ID == 0 {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator token does not exist."))
		return
	}
	deleted, err := s.store.RevokeAdminToken(r.Context(), admin.ID, id)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "The administrator token could not be revoked."))
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator token does not exist."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.revoked", revokedToken)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminTokenRotateAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if admin.TokenScope != "global" {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "This token cannot manage administrator tokens."))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator token does not exist."))
		return
	}
	token, metadata, rotated, err := s.store.RotateAdminToken(r.Context(), admin.ID, id, s.options.TokenMaxExpiry)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("TOKEN_STORE_UNAVAILABLE", "The administrator token could not be rotated."))
		return
	}
	if !rotated {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator token does not exist."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.rotated", metadata)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token, "metadata": adminTokenAPIValue(metadata)}})
}

func (s *Server) recordAdminTokenAudit(r *http.Request, admin storage.Admin, action string, token storage.AdminToken) {
	expiresAt := "never"
	if token.ExpiresAt != nil {
		expiresAt = token.ExpiresAt.UTC().Format(time.RFC3339)
	}
	details, err := json.Marshal(map[string]string{"name": token.Name, "scope": token.Scope, "expires_at": expiresAt})
	if err != nil {
		slog.Error("encode administrator token audit event", "action", action, "error", err)
		return
	}
	if err := s.store.RecordAuditEvent(r.Context(), action, strconv.FormatInt(admin.ID, 10), clientIP(r), strconv.FormatInt(token.ID, 10), string(details)); err != nil {
		slog.Error("record administrator token audit event", "action", action, "error", err)
	}
	if action == "token.rotated" {
		details, _ := json.Marshal(map[string]string{"admin_username": admin.Username})
		if err := s.store.RecordSecurityEvent(r.Context(), "admin.token_regenerated", strconv.FormatInt(admin.ID, 10), clientIP(r), string(details)); err != nil {
			slog.Error("record administrator token regeneration event", "admin_id", admin.ID, "error", err)
		}
		s.notifyAdminTokenRegenerated(r, admin)
	}
}
