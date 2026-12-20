package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) notifyAdminRecoveryKeyUsed(r *http.Request, admin storage.Admin, remaining int) {
	securityPath := "/server/" + url.PathEscape(s.adminPath) + "/" + url.PathEscape(admin.Username) + "/profile/security"
	link := BuildURL(r, securityPath)
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "recovery_key_used", storage.AdminNotification{
		Type:    "security",
		Title:   "Recovery key used",
		Message: fmt.Sprintf("An administrator recovery key was used. %d unused recovery keys remain.", remaining),
		Link:    securityPath,
	}); err != nil {
		slog.Error("store administrator recovery-key notification", "error", err)
	}
	s.sendAdminRecoveryNotificationEmail(r, admin, "recovery_key_used", remaining, link)
	if remaining > 3 {
		return
	}
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "recovery_keys_low", storage.AdminNotification{
		Type:    "warning",
		Title:   "Recovery keys running low",
		Message: fmt.Sprintf("Only %d unused administrator recovery keys remain. Generate a new set.", remaining),
		Link:    securityPath,
	}); err != nil {
		slog.Error("store low administrator recovery-key notification", "error", err)
	}
	s.sendAdminRecoveryNotificationEmail(r, admin, "recovery_keys_low", remaining, link)
}

func (s *Server) sendAdminRecoveryNotificationEmail(r *http.Request, admin storage.Admin, templateName string, remaining int, securityLink string) {
	if !s.emailAvailable() || s.options.SendContactEmail == nil {
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		slog.Error("read administrator recovery notification preferences", "error", err)
		return
	}
	event := templateName
	if !preferences.Email[event] {
		return
	}
	notificationEmail, primaryEmail, err := s.store.AdminEmailAddresses(r.Context(), admin.ID)
	if err != nil {
		slog.Error("read administrator email for recovery notification", "error", err)
		return
	}
	if notificationEmail == "" {
		notificationEmail = primaryEmail
	}
	if notificationEmail == "" {
		return
	}
	variables := map[string]string{
		"recipient_email": notificationEmail,
		"admin_email":     notificationEmail,
		"fqdn":            s.options.FQDN,
		"app_name":        "Casanon",
		"app_url":         BuildURL(r, "/"),
		"ip":              clientIP(r),
		"keys_remaining":  strconv.Itoa(remaining),
		"security_link":   securityLink,
	}
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, templateName, variables)
	if err != nil {
		slog.Error("render administrator recovery notification", "template", templateName, "error", err)
		return
	}
	if err := s.options.SendContactEmail(r.Context(), notificationEmail, "", subject, body); err != nil {
		slog.Error("send administrator recovery notification", "template", templateName, "error", err)
	}
}
