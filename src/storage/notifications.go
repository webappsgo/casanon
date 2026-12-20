package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultAdminNotificationRetentionDays = 30
	MaxAdminNotifications                 = 100
)

var requiredAdminNotificationPreferenceEvents = map[string]struct{}{
	"login_alert": {}, "password_changed": {}, "two_factor_changed": {}, "recovery_key_used": {}, "recovery_keys_low": {},
}

type AdminNotification struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Link      string    `json:"link,omitempty"`
	Read      bool      `json:"read"`
	CreatedAt time.Time `json:"created_at"`
}

type AdminNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

type AdminNotificationPreferencePatch map[string]map[string]bool

func (s *Store) ensureAdminNotifications(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS admin_notifications (id TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, type TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', read INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC)`,
	}
	for _, statement := range statements {
		if _, err := s.dbHandles().usersWrite.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize administrator notifications: %w", err)
		}
	}
	return nil
}

func (s *Store) CreateAdminNotification(ctx context.Context, adminID int64, notification AdminNotification, retentionDays int) (AdminNotification, error) {
	if adminID <= 0 || strings.TrimSpace(notification.Title) == "" || strings.TrimSpace(notification.Message) == "" {
		return AdminNotification{}, errors.New("administrator notification owner, title and message are required")
	}
	switch notification.Type {
	case "success", "info", "warning", "error", "security":
	default:
		return AdminNotification{}, errors.New("administrator notification type is invalid")
	}
	if strings.ContainsAny(notification.Title+notification.Message+notification.Link, "\r\x00") {
		return AdminNotification{}, errors.New("administrator notification contains invalid text")
	}
	if notification.Link != "" && (!strings.HasPrefix(notification.Link, "/") || strings.HasPrefix(notification.Link, "//") || strings.HasPrefix(notification.Link, "/\\")) {
		return AdminNotification{}, errors.New("administrator notification link must be same-origin")
	}
	if retentionDays < 1 || retentionDays > 3650 {
		retentionDays = DefaultAdminNotificationRetentionDays
	}
	if notification.ID == "" {
		idBytes := make([]byte, 16)
		var timestamp [8]byte
		binary.BigEndian.PutUint64(timestamp[:], uint64(time.Now().UnixMilli()))
		copy(idBytes[:6], timestamp[2:])
		if _, err := rand.Read(idBytes[6:]); err != nil {
			return AdminNotification{}, fmt.Errorf("generate administrator notification id: %w", err)
		}
		encoder := base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)
		notification.ID = "notif_" + encoder.EncodeToString(idBytes)
	}
	notification.Title = strings.TrimSpace(notification.Title)
	notification.Message = strings.TrimSpace(notification.Message)
	notification.CreatedAt = time.Now().UTC()
	if err := s.ensureAdminNotifications(ctx); err != nil {
		return AdminNotification{}, err
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return AdminNotification{}, fmt.Errorf("begin administrator notification write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, `INSERT INTO admin_notifications (id, admin_id, type, title, message, link, read, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`, notification.ID, adminID, notification.Type, notification.Title, notification.Message, notification.Link, notification.CreatedAt.Unix())
	if err != nil {
		return AdminNotification{}, fmt.Errorf("save administrator notification: %w", err)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM admin_notifications WHERE admin_id = ? AND created_at < ?`, adminID, time.Now().AddDate(0, 0, -retentionDays).Unix())
	if err != nil {
		return AdminNotification{}, fmt.Errorf("prune expired administrator notifications: %w", err)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM admin_notifications WHERE admin_id = ? AND id NOT IN (SELECT id FROM admin_notifications WHERE admin_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`, adminID, adminID, MaxAdminNotifications)
	if err != nil {
		return AdminNotification{}, fmt.Errorf("enforce administrator notification limit: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AdminNotification{}, fmt.Errorf("commit administrator notification: %w", err)
	}
	return notification, nil
}

func (s *Store) AdminNotifications(ctx context.Context, adminID int64, unreadOnly bool, retentionDays int) ([]AdminNotification, error) {
	if adminID <= 0 {
		return nil, errors.New("administrator notification owner is required")
	}
	if err := s.ensureAdminNotifications(ctx); err != nil {
		return nil, err
	}
	if retentionDays < 1 || retentionDays > 3650 {
		retentionDays = DefaultAdminNotificationRetentionDays
	}
	if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM admin_notifications WHERE admin_id = ? AND created_at < ?`, adminID, time.Now().AddDate(0, 0, -retentionDays).Unix()); err != nil {
		return nil, fmt.Errorf("prune expired administrator notifications: %w", err)
	}
	query := `SELECT id, type, title, message, link, read, created_at FROM admin_notifications WHERE admin_id = ?`
	if unreadOnly {
		query += ` AND read = 0`
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, query, adminID, MaxAdminNotifications)
	if err != nil {
		return nil, fmt.Errorf("list administrator notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]AdminNotification, 0, MaxAdminNotifications)
	for rows.Next() {
		var item AdminNotification
		var read int
		var created int64
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &created); err != nil {
			return nil, fmt.Errorf("read administrator notification: %w", err)
		}
		item.Read = read != 0
		item.CreatedAt = time.Unix(created, 0).UTC()
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator notifications: %w", err)
	}
	return items, nil
}

func (s *Store) MarkAdminNotificationRead(ctx context.Context, adminID int64, notificationID string) error {
	if adminID <= 0 || notificationID == "" {
		return sql.ErrNoRows
	}
	if err := s.ensureAdminNotifications(ctx); err != nil {
		return err
	}
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admin_notifications SET read = 1 WHERE admin_id = ? AND id = ?`, adminID, notificationID)
	return notificationRowsAffected(result, err)
}

func (s *Store) MarkAllAdminNotificationsRead(ctx context.Context, adminID int64) error {
	if adminID <= 0 {
		return errors.New("administrator notification owner is required")
	}
	if err := s.ensureAdminNotifications(ctx); err != nil {
		return err
	}
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admin_notifications SET read = 1 WHERE admin_id = ? AND read = 0`, adminID)
	return err
}

func (s *Store) ClearAdminNotifications(ctx context.Context, adminID int64) error {
	if adminID <= 0 {
		return errors.New("administrator notification owner is required")
	}
	if err := s.ensureAdminNotifications(ctx); err != nil {
		return err
	}
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM admin_notifications WHERE admin_id = ?`, adminID)
	return err
}

func (s *Store) AdminNotificationPreferences(ctx context.Context, adminID int64) (AdminNotificationPreferences, error) {
	if adminID <= 0 {
		return AdminNotificationPreferences{}, errors.New("administrator preference owner is required")
	}
	if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `INSERT OR IGNORE INTO admin_preferences (admin_id) SELECT id FROM admins WHERE id = ? AND enabled = 1`, adminID); err != nil {
		return AdminNotificationPreferences{}, fmt.Errorf("initialize administrator notification preferences: %w", err)
	}
	var encoded string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT notifications FROM admin_preferences WHERE admin_id = ?`, adminID).Scan(&encoded)
	if err != nil {
		return AdminNotificationPreferences{}, fmt.Errorf("read administrator notification preferences: %w", err)
	}
	var channels map[string]map[string]bool
	if err := json.Unmarshal([]byte(encoded), &channels); err != nil {
		return AdminNotificationPreferences{}, fmt.Errorf("decode administrator notification preferences: %w", err)
	}
	webui, email := cloneNotificationPreferenceMap(channels["webui"]), cloneNotificationPreferenceMap(channels["email"])
	for event := range requiredAdminNotificationPreferenceEvents {
		delete(webui, event)
		delete(email, event)
	}
	return AdminNotificationPreferences{WebUI: webui, Email: email}, nil
}

func (s *Store) SaveAdminNotificationPreferences(ctx context.Context, adminID int64, patch AdminNotificationPreferencePatch) error {
	if adminID <= 0 || len(patch) == 0 {
		return errors.New("administrator notification preference changes are required")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin administrator notification preference update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO admin_preferences (admin_id) SELECT id FROM admins WHERE id = ? AND enabled = 1`, adminID); err != nil {
		return fmt.Errorf("initialize administrator notification preferences: %w", err)
	}
	var encoded string
	err = tx.QueryRowContext(ctx, `SELECT notifications FROM admin_preferences WHERE admin_id = ?`, adminID).Scan(&encoded)
	if err != nil {
		return fmt.Errorf("read administrator notification preferences before update: %w", err)
	}
	var channels map[string]map[string]bool
	if err := json.Unmarshal([]byte(encoded), &channels); err != nil {
		return fmt.Errorf("decode administrator notification preferences before update: %w", err)
	}
	if channels == nil {
		channels = make(map[string]map[string]bool)
	}
	for channel, changes := range patch {
		if channel != "webui" && channel != "email" {
			return errors.New("unsupported administrator notification preference channel")
		}
		if channels[channel] == nil {
			channels[channel] = make(map[string]bool)
		}
		for event, enabled := range changes {
			if _, required := requiredAdminNotificationPreferenceEvents[event]; required {
				if !enabled {
					return fmt.Errorf("required security notification cannot be disabled: %s", event)
				}
				continue
			}
			channels[channel][event] = enabled
		}
	}
	for event := range requiredAdminNotificationPreferenceEvents {
		delete(channels["webui"], event)
		delete(channels["email"], event)
	}
	encodedBytes, err := json.Marshal(channels)
	if err != nil {
		return fmt.Errorf("encode administrator notification preferences: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE admin_preferences SET notifications = ?, updated_at = strftime('%s', 'now') WHERE admin_id = ?`, string(encodedBytes), adminID)
	if err != nil {
		return fmt.Errorf("save administrator notification preferences: %w", err)
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		if err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit administrator notification preferences: %w", err)
	}
	return nil
}

func cloneNotificationPreferenceMap(source map[string]bool) map[string]bool {
	clone := make(map[string]bool, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func notificationRowsAffected(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return sql.ErrNoRows
	}
	return nil
}
