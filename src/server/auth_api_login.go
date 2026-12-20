package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

type apiLoginRequest struct {
	Identifier string `json:"identifier"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

type apiRecoveryLoginRequest struct {
	PartialToken string `json:"partial_token"`
	RecoveryKey  string `json:"recovery_key"`
}

type apiLoginData struct {
	Token         string `json:"token,omitempty"`
	Requires2FA   bool   `json:"requires_2fa,omitempty"`
	PartialToken  string `json:"partial_token,omitempty"`
	RemainingKeys int    `json:"remaining_keys,omitempty"`
}

func (s *Server) loginAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input apiLoginRequest
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF || input.Password == "" {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide a username and password."))
		return
	}
	identifier := strings.TrimSpace(input.Identifier)
	username := strings.TrimSpace(input.Username)
	if (identifier == "") == (username == "") {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide exactly one username or identifier and a password."))
		return
	}
	if identifier != "" {
		username = identifier
	}
	allowed, retry := s.loginLimiter.allow(clientIP(r), username, time.Now())
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(retry)))
		writeJSON(w, http.StatusTooManyRequests, apiError("RATE_LIMITED", "Too many attempts. Try again later."))
		return
	}
	admin, passwordHash, err := s.store.AuthenticateAdmin(r.Context(), username)
	valid := false
	if err == nil {
		valid, err = auth.VerifyPassword(passwordHash, input.Password)
	} else if errors.Is(err, sql.ErrNoRows) {
		dummyPasswordHash.Do(func() {
			dummyPasswordHash.value, dummyPasswordHash.err = auth.HashPassword("invalid-account-timing-equalizer")
		})
		if dummyPasswordHash.err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
			return
		}
		_, _ = auth.VerifyPassword(dummyPasswordHash.value, input.Password)
	}
	input.Password = ""
	if err != nil || !valid {
		locked, retryAfter, lockErr := s.recordFailedAdminLogin(r, username)
		if lockErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
			return
		}
		if locked {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(retryAfter)))
			writeJSON(w, http.StatusTooManyRequests, apiError("RATE_LIMITED", "Too many attempts. Try again later."))
			return
		}
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "Invalid username or password."))
		return
	}
	if !IsAllowlisted(r.Context()) {
		locked, lockErr := s.store.AdminLoginLocked(r.Context(), admin.ID)
		if lockErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
			return
		}
		if locked {
			writeJSON(w, http.StatusTooManyRequests, apiError("RATE_LIMITED", "Too many attempts. Try again later."))
			return
		}
	}
	hasMFA, err := s.store.HasAdminMFA(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	if hasMFA {
		_, encrypted, secretErr := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		if secretErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_METHOD_UNAVAILABLE", "This account's second factor is unavailable to this client."))
			return
		}
		if _, decryptErr := s.decryptMFASecret(encrypted); decryptErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Authentication is unavailable."))
			return
		}
		partialToken, tokenErr := randomHex(32)
		if tokenErr != nil || s.store.CreatePartialSession(r.Context(), "admin", admin.ID, partialToken, s.partialSessionTTL()) != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, apiEnvelope[apiLoginData]{OK: true, Data: apiLoginData{Requires2FA: true, PartialToken: partialToken}})
		return
	}
	s.recordAdminLoginNotification(r, admin, "password", boolPointer(false))
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	token, metadata, err := s.store.CreateAdminLoginToken(r.Context(), admin.ID, time.Now())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("LOGIN_TOKEN_UNAVAILABLE", "A login token could not be issued."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.created", metadata)
	writeJSON(w, http.StatusOK, apiEnvelope[apiLoginData]{OK: true, Data: apiLoginData{Token: token}})
}

func (s *Server) loginTwoFactorAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	var input struct {
		PartialToken string `json:"partial_token"`
		Code         string `json:"code"`
		RecoveryKey  string `json:"recovery_key"`
	}
	if !decodeMFAJSON(w, r, &input) || input.PartialToken == "" || (input.Code == "" && input.RecoveryKey == "") || (input.Code != "" && input.RecoveryKey != "") {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide a partial token and exactly one second factor."))
		return
	}
	partial, err := s.store.PartialSession(r.Context(), input.PartialToken)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The two-factor challenge is invalid or expired."))
		return
	}
	admin, err := s.store.AdminForPartialSession(r.Context(), partial)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The two-factor challenge is invalid or expired."))
		return
	}
	if input.Code != "" {
		_, encrypted, secretErr := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		secret, decryptErr := s.decryptMFASecret(encrypted)
		if secretErr != nil || decryptErr != nil || !totp.Validate(input.Code, secret) {
			writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The two-factor code is invalid."))
			return
		}
	} else if err := s.store.ConsumeRecoveryKey(r.Context(), "admin", admin.ID, input.RecoveryKey); err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The recovery key is invalid."))
		return
	}
	if _, err := s.store.ConsumePartialSession(r.Context(), input.PartialToken); err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The two-factor challenge is invalid or expired."))
		return
	}
	authMethod := "totp"
	if input.RecoveryKey != "" {
		authMethod = "recovery_key"
	}
	s.recordAdminLoginNotification(r, admin, authMethod, boolPointer(true))
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	token, metadata, err := s.store.CreateAdminLoginToken(r.Context(), admin.ID, time.Now())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("LOGIN_TOKEN_UNAVAILABLE", "A login token could not be issued."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.created", metadata)
	writeJSON(w, http.StatusOK, apiEnvelope[apiLoginData]{OK: true, Data: apiLoginData{Token: token}})
}

func (s *Server) loginRecoveryAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	var input apiRecoveryLoginRequest
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	if input.PartialToken == "" || strings.TrimSpace(input.RecoveryKey) == "" {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Provide a partial token and recovery key."))
		return
	}
	if _, err := s.store.PartialSession(r.Context(), input.PartialToken); err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The recovery challenge is invalid or expired."))
		return
	}
	_, admin, remaining, err := s.store.ConsumeAdminRecoveryKeyForPartialSession(r.Context(), input.PartialToken, input.RecoveryKey)
	if errors.Is(err, storage.ErrRecoveryKeyInvalid) {
		if partial, partialErr := s.store.PartialSession(r.Context(), input.PartialToken); partialErr == nil {
			if admin, adminErr := s.store.AdminForPartialSession(r.Context(), partial); adminErr == nil {
				_, _, _ = s.recordFailedAdminLogin(r, admin.Username)
			}
		}
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The recovery key is invalid."))
		return
	}
	if errors.Is(err, storage.ErrPartialSessionInvalid) {
		writeJSON(w, http.StatusUnauthorized, apiError("2FA_INVALID", "The recovery challenge is invalid or expired."))
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	s.recordAdminLoginNotification(r, admin, "recovery_key", boolPointer(true))
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	token, metadata, err := s.store.CreateAdminLoginToken(r.Context(), admin.ID, time.Now())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("LOGIN_TOKEN_UNAVAILABLE", "A login token could not be issued."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.created", metadata)
	s.recordMFAAudit(r, admin, "admin.recovery_key_used")
	s.notifyAdminRecoveryKeyUsed(r, admin, remaining)
	writeJSON(w, http.StatusOK, apiEnvelope[apiLoginData]{OK: true, Data: apiLoginData{Token: token, RemainingKeys: remaining}})
}
