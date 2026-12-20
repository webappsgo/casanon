package storage

import (
	"context"
	"errors"
	"strings"
)

func (s *Store) AdminEmailAddresses(ctx context.Context, adminID int64) (string, string, error) {
	var notificationEmail, primaryEmail string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT COALESCE(notification_email, ''), COALESCE(email, '') FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&notificationEmail, &primaryEmail)
	if err != nil {
		return "", "", err
	}
	return strings.TrimSpace(notificationEmail), strings.TrimSpace(primaryEmail), nil
}

func (s *Store) AdminNotificationEmailAddresses(ctx context.Context, adminID int64, event string, defaultEnabled bool) (string, string, error) {
	if event == "" {
		return "", "", errors.New("administrator notification event is required")
	}
	preferences, err := s.AdminNotificationPreferences(ctx, adminID)
	if err != nil {
		return "", "", err
	}
	enabled := defaultEnabled
	if value, exists := preferences.Email[event]; exists {
		enabled = value
	}
	if !enabled {
		return "", "", nil
	}
	return s.AdminEmailAddresses(ctx, adminID)
}
