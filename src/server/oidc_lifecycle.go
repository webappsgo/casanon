package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) oidcBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.store == nil {
		s.oidcLogoutFailure(w, http.StatusServiceUnavailable, "Authentication storage is unavailable.")
		return
	}
	providerName := r.PathValue("provider")
	if s.externalAuth == nil {
		s.oidcLogoutFailure(w, http.StatusNotFound, "The provider does not exist.")
		return
	}
	provider, found := s.externalAuth.Provider("oidc", providerName)
	if !found || !provider.Enabled || !s.externalAuth.FamilyEnabled("oidc") || !provider.OIDC.BackchannelLogout {
		s.oidcLogoutFailure(w, http.StatusNotFound, "The provider does not exist.")
		return
	}
	if !s.allowExternalLogin(w, r, "oidc-backchannel:"+providerName) {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		s.oidcLogoutFailure(w, http.StatusUnsupportedMediaType, "Content-Type must be application/x-www-form-urlencoded.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.oidcLogoutFailure(w, http.StatusRequestEntityTooLarge, "The logout request is too large.")
		return
	}
	values, err := url.ParseQuery(string(body))
	if err != nil || len(values) != 1 || len(values["logout_token"]) != 1 || len(values.Get("logout_token")) == 0 || len(values.Get("logout_token")) > 4<<10 {
		s.oidcLogoutFailure(w, http.StatusBadRequest, "The logout request is invalid.")
		return
	}
	sid, sub, jti, err := s.externalAuth.ValidateOIDCLogout(r.Context(), providerName, values.Get("logout_token"))
	if err != nil {
		slog.Warn("reject OIDC back-channel logout token", "provider", providerName, "reason", err.Error())
		s.oidcLogoutFailure(w, http.StatusBadRequest, "The logout token is invalid.")
		return
	}
	fresh, err := s.store.RememberOIDCLogoutToken(r.Context(), providerName, jti, time.Now().UTC().Add(10*time.Minute))
	if err != nil {
		s.oidcLogoutFailure(w, http.StatusServiceUnavailable, "The logout request could not be completed.")
		return
	}
	if !fresh {
		s.oidcLogoutFailure(w, http.StatusBadRequest, "The logout token was already used.")
		return
	}
	count, err := s.store.DeleteOIDCSessions(r.Context(), "oidc:"+providerName, sid, sub)
	if err != nil {
		slog.Error("revoke OIDC sessions", "provider", providerName, "error", err)
		s.oidcLogoutFailure(w, http.StatusServiceUnavailable, "The logout request could not be completed.")
		return
	}
	details := fmt.Sprintf("provider=%s sessions_revoked=%d sub=xxxxx", providerName, count)
	_ = s.store.RecordAdminAuditEvent(r.Context(), "oidc.backchannel_logout", "system", clientIP(r), providerName, details)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) encryptOIDCRefreshToken(token string) (string, error) {
	if token == "" {
		return "", nil
	}
	if len(s.options.SecurityEncryptionKey) != 32 {
		return "", fmt.Errorf("OIDC refresh-token encryption key is unavailable")
	}
	ciphertext, err := encryptContactData(s.options.SecurityEncryptionKey, []byte(token))
	if err != nil {
		return "", err
	}
	return "enc:v1:" + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

func (s *Server) decryptOIDCRefreshToken(encoded string) (string, error) {
	if !strings.HasPrefix(encoded, "enc:v1:") || len(s.options.SecurityEncryptionKey) != 32 {
		return "", fmt.Errorf("OIDC refresh-token ciphertext is unavailable")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	plain, err := decryptContactData(s.options.SecurityEncryptionKey, ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Server) refreshAdminOIDCSession(r *http.Request, admin storage.Admin, rawSession string) bool {
	if s.store == nil || rawSession == "" {
		return false
	}
	state, err := s.store.AdminOIDCRefreshState(r.Context(), rawSession)
	if err != nil || !strings.HasPrefix(state.Source, "oidc:") || state.EncryptedToken == "" {
		return err == nil
	}
	if s.externalAuth == nil {
		_ = s.store.DeleteSession(r.Context(), rawSession)
		return false
	}
	providerName := strings.TrimPrefix(state.Source, "oidc:")
	provider, found := s.externalAuth.Provider("oidc", providerName)
	if !found {
		return true
	}
	if !provider.Enabled || !s.externalAuth.FamilyEnabled("oidc") {
		_ = s.store.DeleteSession(r.Context(), rawSession)
		return false
	}
	interval := provider.OIDC.TokenRefreshInterval
	if interval <= 0 || time.Now().Unix() < state.RefreshedAt+int64(interval.Seconds()) {
		return true
	}
	now := time.Now().UTC()
	claimed, err := s.store.ClaimAdminOIDCRefresh(r.Context(), rawSession, now.Unix(), now.Add(-interval).Unix(), now.Add(2*time.Minute).Unix())
	if err != nil {
		_ = s.store.DeleteSession(r.Context(), rawSession)
		return false
	}
	if !claimed {
		return true
	}
	refreshToken, err := s.decryptOIDCRefreshToken(state.EncryptedToken)
	if err == nil {
		refreshToken, err = s.externalAuth.RefreshOIDC(r.Context(), providerName, refreshToken)
	}
	var encrypted string
	if err == nil {
		encrypted, err = s.encryptOIDCRefreshToken(refreshToken)
	}
	if err == nil {
		err = s.store.UpdateAdminOIDCRefresh(r.Context(), rawSession, encrypted, now.Unix())
	}
	if err != nil {
		_ = s.store.DeleteSession(r.Context(), rawSession)
		return false
	}
	_ = s.store.RecordAdminAuditEvent(r.Context(), "oidc.token_refreshed", strconv.FormatInt(admin.ID, 10), clientIP(r), admin.Username, "provider="+providerName)
	return true
}

func (s *Server) oidcLogoutFailure(w http.ResponseWriter, status int, description string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": description})
}

func (s *Server) oidcLogoutRedirect(w http.ResponseWriter, r *http.Request, admin storage.Admin, session storage.AdminSessionIdentity) bool {
	if !strings.HasPrefix(session.Source, "oidc:") || s.externalAuth == nil {
		return false
	}
	provider := strings.TrimPrefix(session.Source, "oidc:")
	logoutURL, err := s.externalAuth.OIDCLogoutURL(r.Context(), provider, s.externalAuthBaseURL+"/server/auth/login")
	if err != nil {
		slog.Warn("resolve OIDC RP-initiated logout endpoint", "provider", provider, "error", err)
		s.recordOIDCLogout(r, admin, provider, false)
		return false
	}
	s.recordOIDCLogout(r, admin, provider, logoutURL != "")
	if logoutURL == "" {
		return false
	}
	http.Redirect(w, r, logoutURL, http.StatusSeeOther)
	return true
}

func (s *Server) recordOIDCLogout(r *http.Request, admin storage.Admin, provider string, initiated bool) {
	if s.store == nil {
		return
	}
	value := "false"
	if initiated {
		value = "true"
	}
	details := "idp_logout=" + value
	if provider != "" {
		details += " provider=" + provider
	}
	_ = s.store.RecordAdminAuditEvent(r.Context(), "oidc.logout", strconv.FormatInt(admin.ID, 10), clientIP(r), admin.Username, details)
}
