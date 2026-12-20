package server

import (
	"log/slog"
	"net/http"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) notifyAdminTokenRegenerated(r *http.Request, admin storage.Admin) {
	securityPath := "/server/" + s.adminPath + "/" + admin.Username + "/security/tokens"
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "token_regenerated", storage.AdminNotification{
		Type: "security", Title: "Administrator API token regenerated",
		Message: "An API token for your administrator account was regenerated.", Link: securityPath,
	}); err != nil {
		slog.Error("store administrator token notification", "admin_id", admin.ID, "error", err)
	}
	if !s.emailAvailable() || s.options.SendContactEmail == nil || s.adminNotificationSettings()["notify.email.events_token_regenerated"] != true {
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		slog.Error("read administrator token notification preferences", "admin_id", admin.ID, "error", err)
		return
	}
	if !preferences.Email["token_regenerated"] {
		return
	}
	notificationEmail, primaryEmail, err := s.store.AdminEmailAddresses(r.Context(), admin.ID)
	if err != nil {
		slog.Error("read administrator email for token notification", "admin_id", admin.ID, "error", err)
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
	securityURL := ""
	if validRequestHost(s.options.FQDN) {
		securityURL = requestScheme(r) + "://" + s.options.FQDN + securityPath
	} else {
		securityURL, _ = BuildAbsoluteURL(r, securityPath)
	}
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, "token_regenerated", map[string]string{
		"recipient_email": notificationEmail,
		"admin_email":     notificationEmail,
		"fqdn":            s.options.FQDN,
		"app_name":        appName,
		"app_url":         securityURL,
		"security_link":   securityURL,
		"ip":              clientIP(r),
	})
	if err != nil {
		slog.Error("render administrator token notification", "admin_id", admin.ID, "error", err)
		return
	}
	if err := s.options.SendContactEmail(r.Context(), notificationEmail, "", subject, body); err != nil {
		slog.Error("send administrator token notification", "admin_id", admin.ID, "error", err)
	}
}
