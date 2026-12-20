package server

import (
	"log/slog"
	"net/http"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) notifyAdminTwoFactorChanged(r *http.Request, admin storage.Admin, enabled bool, method string) {
	templateName := "2fa_disabled"
	title := "Two-factor authentication disabled"
	message := "Two-factor authentication was removed from your administrator account."
	if enabled {
		templateName = "2fa_enabled"
		title = "Two-factor authentication enabled"
		message = "Two-factor authentication was enabled for your administrator account."
		method = "TOTP"
	}
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "two_factor_changed", storage.AdminNotification{
		Type: "security", Title: title, Message: message,
		Link: "/server/" + s.adminPath + "/" + admin.Username + "/profile/security",
	}); err != nil {
		slog.Error("store administrator two-factor notification", "error", err)
	}
	if !s.emailAvailable() || s.options.SendContactEmail == nil {
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		slog.Error("read administrator two-factor notification preferences", "error", err)
		return
	}
	if !preferences.Email["two_factor_changed"] {
		return
	}
	notificationEmail, primaryEmail, err := s.store.AdminEmailAddresses(r.Context(), admin.ID)
	if err != nil {
		slog.Error("read administrator email for two-factor notification", "error", err)
		return
	}
	if notificationEmail == "" {
		notificationEmail = primaryEmail
	}
	if notificationEmail == "" {
		return
	}
	appName := "Casanon"
	s.settingsMu.RLock()
	if configured, ok := s.options.ServerSettings["branding.title"].(string); ok && configured != "" {
		appName = configured
	}
	s.settingsMu.RUnlock()
	appURL := ""
	if validRequestHost(s.options.FQDN) {
		appURL = requestScheme(r) + "://" + s.options.FQDN + "/"
	} else {
		appURL, _ = BuildAbsoluteURL(r, "/")
	}
	vars := map[string]string{
		"recipient_email": notificationEmail,
		"admin_email":     notificationEmail,
		"fqdn":            s.options.FQDN,
		"app_name":        appName,
		"app_url":         appURL,
		"method":          method,
		"ip":              clientIP(r),
	}
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, templateName, vars)
	if err != nil {
		slog.Error("render administrator two-factor notification", "template", templateName, "error", err)
		return
	}
	if err := s.options.SendContactEmail(r.Context(), notificationEmail, "", subject, body); err != nil {
		slog.Error("send administrator two-factor notification", "template", templateName, "error", err)
	}
}
