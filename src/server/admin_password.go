package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

type adminPasswordPolicy struct {
	minLength    int
	uppercase    bool
	lowercase    bool
	number       bool
	special      bool
	historyCount int
}

func (s *Server) adminPasswordPolicy() adminPasswordPolicy {
	settings := s.options.ServerSettings
	policy := adminPasswordPolicy{minLength: 8}
	if value, err := strconv.Atoi(fmt.Sprint(settings["security.password.min_length"])); err == nil && value > policy.minLength && value <= 1024 {
		policy.minLength = value
	}
	policy.uppercase, _ = settings["security.password.require_uppercase"].(bool)
	policy.lowercase, _ = settings["security.password.require_lowercase"].(bool)
	policy.number, _ = settings["security.password.require_number"].(bool)
	policy.special, _ = settings["security.password.require_special"].(bool)
	if value, err := strconv.Atoi(fmt.Sprint(settings["security.password.history_count"])); err == nil && value > 0 && value <= 100 {
		policy.historyCount = value
	}
	if settings["compliance.hipaa"] == true || settings["compliance.soc2"] == true || settings["compliance.pci_dss"] == true {
		if policy.minLength < 12 {
			policy.minLength = 12
		}
		policy.uppercase = true
		policy.number = true
		policy.special = true
		if policy.historyCount < 12 {
			policy.historyCount = 12
		}
	}
	return policy
}

func (p adminPasswordPolicy) validate(password string) string {
	if password == "" || len(password) > 1024 || strings.TrimSpace(password) != password || utf8.RuneCountInString(password) < p.minLength {
		return fmt.Sprintf("Use a password with at least %d characters and no leading or trailing whitespace.", p.minLength)
	}
	var upper, lower, number, special bool
	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			upper = true
		case unicode.IsLower(char):
			lower = true
		case unicode.IsNumber(char):
			number = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			special = true
		}
	}
	if (p.uppercase && !upper) || (p.lowercase && !lower) || (p.number && !number) || (p.special && !special) {
		return "The new password does not meet the configured complexity requirements."
	}
	return ""
}

func (s *Server) changeAdminPassword(ctx context.Context, admin storage.Admin, currentPassword, newPassword, currentSession string) error {
	locked, err := s.store.AdminLoginLocked(ctx, admin.ID)
	if err != nil || locked {
		return storage.ErrAdminTokenInvalid
	}
	_, oldHash, err := s.store.AuthenticateAdmin(ctx, admin.Username)
	if err != nil {
		return storage.ErrAdminTokenInvalid
	}
	valid, err := auth.VerifyPassword(oldHash, currentPassword)
	if err != nil || !valid {
		return storage.ErrAdminTokenInvalid
	}
	samePassword, err := auth.VerifyPassword(oldHash, newPassword)
	if err != nil {
		return fmt.Errorf("compare new administrator password: %w", err)
	}
	if samePassword {
		return errAdminPasswordPolicy{message: "Choose a password that differs from the current password."}
	}
	policy := s.adminPasswordPolicy()
	if message := policy.validate(newPassword); message != "" {
		return errAdminPasswordPolicy{message: message}
	}
	if policy.historyCount > 0 {
		hashes, err := s.store.AdminPasswordHistory(ctx, admin.ID, policy.historyCount)
		if err != nil {
			return fmt.Errorf("read password history: %w", err)
		}
		for _, previous := range hashes {
			matches, err := auth.VerifyPassword(previous, newPassword)
			if err != nil {
				return fmt.Errorf("verify password history: %w", err)
			}
			if matches {
				return errAdminPasswordPolicy{message: "The new password was used recently."}
			}
		}
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash new administrator password: %w", err)
	}
	if err := s.store.ChangeAdminPassword(ctx, admin.ID, oldHash, newHash, currentSession, policy.historyCount); err != nil {
		return err
	}
	if err := s.rotateCSRFTokenSecret(ctx); err != nil {
		return fmt.Errorf("rotate CSRF token secret: %w", err)
	}
	return nil
}

func (s *Server) rotateCSRFTokenSecret(ctx context.Context) error {
	s.csrfSecretMu.Lock()
	defer s.csrfSecretMu.Unlock()
	next, previousUntil, err := s.store.RotateCSRFTokenSecret(ctx, s.csrfSecret, time.Now().UTC())
	if err != nil {
		return err
	}
	s.csrfPreviousSecret = append([]byte(nil), s.csrfSecret...)
	s.csrfPreviousUntil = previousUntil
	s.csrfSecret = next
	return nil
}

type errAdminPasswordPolicy struct{ message string }

func (e errAdminPasswordPolicy) Error() string { return e.message }

func (s *Server) adminPasswordChangePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if err := r.ParseForm(); err != nil {
		s.adminProfilePage(w, r, admin, "", "The password change could not be completed.")
		return
	}
	if r.FormValue("new_password") != r.FormValue("confirm_password") {
		s.adminProfilePage(w, r, admin, "", "The new passwords do not match.")
		return
	}
	cookie, _ := r.Cookie("casanon_admin_session")
	currentSession := ""
	if cookie != nil {
		currentSession = cookie.Value
	}
	if err := s.changeAdminPassword(r.Context(), admin, r.FormValue("current_password"), r.FormValue("new_password"), currentSession); err != nil {
		if _, ok := err.(errAdminPasswordPolicy); !ok {
			s.recordProfileAuthFailure(r, admin)
			s.adminProfilePage(w, r, admin, "", "The credentials could not be verified or the password could not be saved.")
			return
		}
		s.adminProfilePage(w, r, admin, "", err.Error())
		return
	}
	s.finishAdminPasswordChange(r, admin)
	if s.options.ServerSettings["web.headers.clear_site_data_on_logout"] != false {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+admin.Username+"/profile?password_changed=1", http.StatusSeeOther)
}

func (s *Server) adminPasswordChangeAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&input); err != nil || input.CurrentPassword == "" || input.NewPassword == "" {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", "Provide the current and new passwords."))
		return
	}
	if err := s.changeAdminPassword(r.Context(), admin, input.CurrentPassword, input.NewPassword, ""); err != nil {
		if policy, ok := err.(errAdminPasswordPolicy); ok {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("PASSWORD_POLICY_VIOLATION", policy.Error()))
			return
		}
		if err == storage.ErrAdminTokenInvalid {
			writeJSON(w, http.StatusUnauthorized, apiError("REAUTHENTICATION_FAILED", "The credentials could not be verified."))
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, apiError("PASSWORD_CHANGE_FAILED", "The password could not be changed."))
		return
	}
	s.finishAdminPasswordChange(r, admin)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) finishAdminPasswordChange(r *http.Request, admin storage.Admin) {
	if err := s.store.RecordAuditEvent(r.Context(), "admin.password_changed", fmt.Sprint(admin.ID), clientIP(r), "admin", ""); err != nil {
		slog.Error("record administrator password change", "error", err)
	}
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "password_changed", storage.AdminNotification{
		Type: "security", Title: "Password changed", Message: "Your administrator password was changed.",
		Link: "/server/" + s.adminPath + "/" + admin.Username + "/profile/security",
	}); err != nil {
		slog.Error("store administrator password-change notification", "error", err)
	}
	if !s.emailAvailable() || s.options.SendContactEmail == nil || s.adminNotificationSettings()["notify.email.events_password_changed"] != true {
		return
	}
	_, recipientEmail, err := s.store.AdminEmailAddresses(r.Context(), admin.ID)
	if err != nil {
		slog.Error("read administrator email for password change notification", "error", err)
		return
	}
	if recipientEmail == "" {
		return
	}
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, "password_changed", map[string]string{
		"recipient_email": recipientEmail,
		"fqdn":            s.options.FQDN,
		"app_name":        "Casanon",
		"app_url":         "",
		"method":          "password",
		"ip":              clientIP(r),
		"admin_email":     recipientEmail,
	})
	if err != nil {
		slog.Error("render password change notification", "error", err)
		return
	}
	if err := s.options.SendContactEmail(r.Context(), recipientEmail, "", subject, body); err != nil {
		slog.Error("send password change notification", "error", err)
	}
}
