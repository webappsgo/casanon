package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) recordAdminLoginNotification(r *http.Request, admin storage.Admin, authMethod string, mfaUsed *bool) {
	ipAddress := clientIP(r)
	userAgent := r.UserAgent()
	if runes := []rune(userAgent); len(runes) > 256 {
		userAgent = string(runes[:256])
	}
	auditDetails, _ := json.Marshal(map[string]any{
		"admin_username": admin.Username,
		"auth_method":    authMethod,
		"mfa_used":       mfaUsed,
		"user_agent":     userAgent,
	})
	if err := s.store.RecordSecurityEvent(r.Context(), "admin.login", fmt.Sprint(admin.ID), ipAddress, string(auditDetails)); err != nil {
		slog.Error("record administrator login audit event", "admin_id", admin.ID, "error", err)
	}
	s.notifyOtherAdmins(r.Context(), admin, "admin.login", "Administrator signed in", admin.Username+" signed in from "+ipAddress+".")
	newFingerprint, err := s.store.RecordAdminLoginFingerprint(r.Context(), admin.ID, ipAddress, r.UserAgent())
	if err != nil {
		slog.Error("record administrator login fingerprint", "admin_id", admin.ID, "error", err)
		return
	}
	if !newFingerprint {
		return
	}
	device := strings.TrimSpace(r.UserAgent())
	if device == "" {
		device = "Unknown device"
	} else if runes := []rune(device); len(runes) > 256 {
		device = string(runes[:256])
	}
	location := "Unavailable"
	if s.options.GeoIPManager != nil {
		if country, err := s.options.GeoIPManager.Country(r.Context(), net.ParseIP(ipAddress)); err == nil && country != "" {
			location = country
		}
	}
	details, _ := json.Marshal(map[string]string{"ip": ipAddress, "device": device, "location": location})
	if err := s.store.RecordAuditEvent(r.Context(), "admin.login_alert", fmt.Sprint(admin.ID), ipAddress, "admin", string(details)); err != nil {
		slog.Error("record administrator login alert", "admin_id", admin.ID, "error", err)
	}
	if err := s.createAdminNotificationForAdmin(r.Context(), admin, "login_alert", storage.AdminNotification{
		Type: "security", Title: "New administrator login",
		Message: "A new login was detected from " + ipAddress + " on " + device + ".",
		Link:    "/server/" + s.adminPath + "/" + admin.Username + "/profile/security",
	}); err != nil {
		slog.Error("store administrator login notification", "admin_id", admin.ID, "error", err)
	}
	if !s.emailAvailable() || s.options.SendContactEmail == nil || s.adminNotificationSettings()["notify.email.events_login_alert"] != true {
		return
	}
	preferences, err := s.effectiveAdminNotificationPreferences(r.Context(), admin)
	if err != nil {
		slog.Error("read administrator login notification preferences", "admin_id", admin.ID, "error", err)
		return
	}
	if !preferences.Email["login_alert"] {
		return
	}
	notificationEmail, primaryEmail, err := s.store.AdminEmailAddresses(r.Context(), admin.ID)
	if err != nil {
		slog.Error("read administrator email for login notification", "admin_id", admin.ID, "error", err)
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
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, "login_alert", map[string]string{
		"recipient_email": notificationEmail,
		"admin_email":     notificationEmail,
		"fqdn":            s.options.FQDN,
		"app_name":        appName,
		"app_url":         appURL,
		"ip":              ipAddress,
		"location":        location,
		"device":          device,
		"time":            time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		slog.Error("render administrator login notification", "error", err)
		return
	}
	if err := s.options.SendContactEmail(r.Context(), notificationEmail, "", subject, body); err != nil {
		slog.Error("send administrator login notification", "error", err)
	}
}

func boolPointer(value bool) *bool {
	return &value
}
