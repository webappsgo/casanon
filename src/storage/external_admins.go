package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func (s *Store) AdminByExternalIdentity(ctx context.Context, source, externalID string) (Admin, error) {
	if source == "" || externalID == "" {
		return Admin{}, errors.New("external identity source and ID are required")
	}
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE source = ? AND external_id = ? AND enabled = 1`, source, externalID).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) AdminUsernameExists(ctx context.Context, username string) (bool, error) {
	var count int
	if err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT COUNT(*) FROM admins WHERE username = ? COLLATE NOCASE`, username).Scan(&count); err != nil {
		return false, err
	}
	return count != 0, nil
}

func (s *Store) CreateExternalAdmin(ctx context.Context, username, email, passwordHash, source, externalID string, groups []string) (Admin, error) {
	if source == "" || externalID == "" || passwordHash == "" || username == "" {
		return Admin{}, errors.New("external administrator identity and credentials are required")
	}
	encodedGroups, err := json.Marshal(groups)
	if err != nil {
		return Admin{}, fmt.Errorf("encode external administrator groups: %w", err)
	}
	now := time.Now().UTC().Unix()
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return Admin{}, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `INSERT INTO admins (username, password, email, email_verified, password_changed_at, role, source, external_id, groups, last_sync, enabled) VALUES (?, ?, NULLIF(?, ''), 0, ?, 'admin', ?, ?, ?, ?, 1)`, username, passwordHash, email, now, source, externalID, string(encodedGroups), now)
	if err != nil {
		return Admin{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return Admin{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_preferences (admin_id) VALUES (?)`, id); err != nil {
		return Admin{}, err
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, err
	}
	return Admin{ID: id, Username: username, Role: "admin"}, nil
}

func (s *Store) SyncExternalAdmin(ctx context.Context, source, externalID string, groups []string) (Admin, error) {
	if source == "" || externalID == "" {
		return Admin{}, errors.New("external identity source and ID are required")
	}
	encodedGroups, err := json.Marshal(groups)
	if err != nil {
		return Admin{}, fmt.Errorf("encode external administrator groups: %w", err)
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return Admin{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var admin Admin
	err = tx.QueryRowContext(ctx, `SELECT id, username, role FROM admins WHERE source = ? AND external_id = ? AND enabled = 1`, source, externalID).Scan(&admin.ID, &admin.Username, &admin.Role)
	if err != nil {
		return Admin{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admins SET groups = ?, last_sync = ?, updated_at = ? WHERE id = ?`, string(encodedGroups), time.Now().UTC().Unix(), time.Now().UTC().Unix(), admin.ID); err != nil {
		return Admin{}, err
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, err
	}
	return admin, nil
}

func (s *Store) DisableExternalAdmin(ctx context.Context, source, externalID string) error {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admins SET enabled = 0, updated_at = ? WHERE source = ? AND external_id = ? AND enabled = 1`, time.Now().UTC().Unix(), source, externalID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteSessionsBySource(ctx context.Context, source string) (int64, error) {
	if source == "" {
		return 0, errors.New("session source is required")
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE source = ?`, source)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) DeleteSessionsByExternalIdentity(ctx context.Context, source, externalID string) (int64, error) {
	if source == "" || externalID == "" {
		return 0, errors.New("session source and external identity are required")
	}
	var adminID int64
	if err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id FROM admins WHERE source = ? AND external_id = ?`, source, externalID).Scan(&adminID); err != nil {
		return 0, err
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE source = ? AND admin_id = ?`, source, adminID)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
