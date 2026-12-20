package server

import (
	"context"
	"log/slog"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) notifyOtherAdmins(ctx context.Context, actor storage.Admin, event, title, message string) {
	admins, err := s.store.EnabledAdmins(ctx)
	if err != nil {
		slog.Error("list administrators for activity notifications", "admin_id", actor.ID, "event", event, "error", err)
		return
	}
	for _, recipient := range admins {
		if recipient.ID == actor.ID {
			continue
		}
		admin := storage.Admin{ID: recipient.ID, Username: recipient.Username, Role: recipient.Role}
		if err := s.createAdminNotificationForAdmin(ctx, admin, event, storage.AdminNotification{
			Type: "security", Title: title, Message: message,
			Link: "/server/" + s.adminPath + "/" + recipient.Username + "/notifications",
		}); err != nil {
			slog.Error("store administrator activity notification", "admin_id", recipient.ID, "event", event, "error", err)
		}
	}
}
