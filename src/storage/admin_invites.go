package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

var ErrInviteUnavailable = errors.New("invite unavailable")

type AdminInvite struct {
	ID        string     `json:"id"`
	Status    string     `json:"status"`
	UseCount  int64      `json:"use_count"`
	MaxUses   int64      `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

func (s *Store) AdminCount(ctx context.Context) (int64, error) {
	var count int64
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT COUNT(*) FROM admins WHERE role IN ('superadmin', 'admin')`).Scan(&count)
	return count, err
}

func (s *Store) CreateAdminInvite(ctx context.Context, adminID, maxUses int64, expiresAt *time.Time) (AdminInvite, string, error) {
	if adminID < 1 || maxUses < 0 || maxUses > 100 {
		return AdminInvite{}, "", errors.New("invalid invite settings")
	}
	code, err := randomBase62(32)
	if err != nil {
		return AdminInvite{}, "", err
	}
	hash := sha256.Sum256([]byte(code))
	var expires any
	if expiresAt != nil {
		expires = expiresAt.UTC().Unix()
	}
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `INSERT INTO invites (kind, code_hash, role, max_uses, status, expires_at, created_by) VALUES ('server_admin', ?, 'admin', ?, 'active', ?, ?)`, hex.EncodeToString(hash[:]), maxUses, expires, adminID)
	if err != nil {
		return AdminInvite{}, "", err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return AdminInvite{}, "", err
	}
	invite := AdminInvite{ID: strconv.FormatInt(id, 10), Status: "active", MaxUses: maxUses, CreatedAt: time.Now().UTC()}
	if expiresAt != nil {
		value := expiresAt.UTC()
		invite.ExpiresAt = &value
	}
	return invite, code, nil
}

func (s *Store) AdminInvites(ctx context.Context, adminID int64) (invites []AdminInvite, err error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, status, use_count, max_uses, expires_at, created_at FROM invites WHERE kind = 'server_admin' AND created_by = ? ORDER BY created_at DESC, id DESC`, adminID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var invite AdminInvite
		var id int64
		var expires sql.NullInt64
		var created int64
		if err := rows.Scan(&id, &invite.Status, &invite.UseCount, &invite.MaxUses, &expires, &created); err != nil {
			return nil, err
		}
		invite.ID = strconv.FormatInt(id, 10)
		invite.CreatedAt = time.Unix(created, 0).UTC()
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			invite.ExpiresAt = &value
		}
		if invite.Status == "active" && invite.ExpiresAt != nil && !invite.ExpiresAt.After(time.Now()) {
			invite.Status = "expired"
			if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE invites SET status = 'expired' WHERE id = ? AND status = 'active' AND expires_at <= ?`, invite.ID, time.Now().Unix()); err != nil {
				return nil, err
			}
		}
		invites = append(invites, invite)
	}
	return invites, rows.Err()
}

func (s *Store) RevokeAdminInvite(ctx context.Context, adminID, inviteID int64) (bool, error) {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE invites SET status = 'revoked', revoked_at = ? WHERE id = ? AND created_by = ? AND kind = 'server_admin' AND status = 'active'`, time.Now().Unix(), inviteID, adminID)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *Store) ValidateAdminInvite(ctx context.Context, code string) (time.Time, error) {
	hash := sha256.Sum256([]byte(code))
	var expires sql.NullInt64
	var maxUses, useCount int64
	var status string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT status, max_uses, use_count, expires_at FROM invites WHERE kind = 'server_admin' AND code_hash = ?`, hex.EncodeToString(hash[:])).Scan(&status, &maxUses, &useCount, &expires)
	if err != nil || status != "active" || (maxUses != 0 && useCount >= maxUses) {
		return time.Time{}, ErrInviteUnavailable
	}
	if expires.Valid && expires.Int64 <= time.Now().Unix() {
		if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE invites SET status = 'expired' WHERE kind = 'server_admin' AND code_hash = ? AND status = 'active' AND expires_at <= ?`, hex.EncodeToString(hash[:]), time.Now().Unix()); err != nil {
			return time.Time{}, err
		}
		return time.Time{}, ErrInviteUnavailable
	}
	if expires.Valid {
		return time.Unix(expires.Int64, 0).UTC(), nil
	}
	return time.Time{}, nil
}

func (s *Store) AdminInviteCreator(ctx context.Context, code string) (Admin, error) {
	hash := sha256.Sum256([]byte(code))
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT a.id, a.username, a.role FROM invites i JOIN admins a ON a.id = i.created_by WHERE i.kind = 'server_admin' AND i.code_hash = ?`, hex.EncodeToString(hash[:])).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) AcceptAdminInvite(ctx context.Context, code, username, email, passwordHash string) error {
	username = strings.TrimSpace(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if len(username) < 3 || len(username) > 64 || ReservedAdminUsername(username) || email == "" || passwordHash == "" {
		return ErrInviteUnavailable
	}
	hash := sha256.Sum256([]byte(code))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().Unix()
	result, err := tx.ExecContext(ctx, `UPDATE invites SET use_count = use_count + 1, status = CASE WHEN max_uses > 0 AND use_count + 1 >= max_uses THEN 'used' ELSE status END WHERE kind = 'server_admin' AND code_hash = ? AND status = 'active' AND (expires_at IS NULL OR expires_at > ?) AND (max_uses = 0 OR use_count < max_uses)`, hex.EncodeToString(hash[:]), now)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return ErrInviteUnavailable
	}
	created, err := tx.ExecContext(ctx, `INSERT INTO admins (username, password, email, password_changed_at, email_verified, role, source, enabled) VALUES (?, ?, ?, ?, 1, 'admin', 'local', 1)`, username, passwordHash, email, now)
	if err != nil {
		return ErrInviteUnavailable
	}
	id, err := created.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_preferences (admin_id) VALUES (?)`, id); err != nil {
		return err
	}
	return tx.Commit()
}

var ErrAdminManageDenied = errors.New("administrator management is not permitted")
var ErrAdminNotFound = errors.New("administrator does not exist")

func (s *Store) SetAdminEnabled(ctx context.Context, actorID int64, username string, enabled bool) (string, int64, bool, error) {
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var targetID int64
	var targetName string
	if err := tx.QueryRowContext(ctx, `SELECT id, username FROM admins WHERE username = ? COLLATE NOCASE AND role IN ('superadmin', 'admin')`, strings.TrimSpace(username)).Scan(&targetID, &targetName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, false, ErrAdminNotFound
		}
		return "", 0, false, err
	}
	if !enabled && targetID == actorID {
		return "", 0, false, ErrAdminManageDenied
	}
	if !enabled {
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE role IN ('superadmin', 'admin') AND enabled = 1`).Scan(&active); err != nil {
			return "", 0, false, err
		}
		var targetEnabled int
		if err := tx.QueryRowContext(ctx, `SELECT enabled FROM admins WHERE id = ?`, targetID).Scan(&targetEnabled); err != nil {
			return "", 0, false, err
		}
		if targetEnabled == 1 && active <= 1 {
			return "", 0, false, ErrAdminManageDenied
		}
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT enabled FROM admins WHERE id = ?`, targetID).Scan(&current); err != nil {
		return "", 0, false, err
	}
	changed := (current == 1) != enabled
	value := 0
	if enabled {
		value = 1
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admins SET enabled = ?, updated_at = ? WHERE id = ?`, value, time.Now().Unix(), targetID); err != nil {
		return "", 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return "", 0, false, err
	}
	var revoked int64
	if !enabled {
		result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, targetID)
		if err != nil {
			return targetName, 0, changed, err
		}
		revoked, err = result.RowsAffected()
		if err != nil {
			return targetName, 0, changed, err
		}
		if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`, targetID); err != nil {
			return targetName, revoked, changed, err
		}
	}
	return targetName, revoked, changed, nil
}

func (s *Store) DeleteManagedAdmin(ctx context.Context, actorID int64, username string) (string, error) {
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var targetID, primaryID int64
	var targetName string
	if err := tx.QueryRowContext(ctx, `SELECT id, username FROM admins WHERE username = ? COLLATE NOCASE AND role IN ('superadmin', 'admin')`, strings.TrimSpace(username)).Scan(&targetID, &targetName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrAdminNotFound
		}
		return "", err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM admins WHERE role = 'superadmin' ORDER BY id LIMIT 1`).Scan(&primaryID); err != nil {
		return "", ErrAdminManageDenied
	}
	if targetID == actorID || targetID == primaryID {
		return "", ErrAdminManageDenied
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins WHERE role IN ('superadmin', 'admin') AND enabled = 1 AND id != ?`, targetID).Scan(&active); err != nil {
		return "", err
	}
	if active == 0 {
		return "", ErrAdminManageDenied
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admins WHERE id = ?`, targetID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_preferences WHERE admin_id = ?`, targetID); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`, targetID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, targetID); err != nil {
		return targetName, err
	}
	return targetName, nil
}

func (s *Store) RecordAdminAuditEvent(ctx context.Context, action, actorID, actorIP, targetUsername, details string) error {
	if action == "" || actorID == "" || targetUsername == "" {
		return errors.New("admin audit event fields are required")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', ?, 'admin', ?, ?, 'admin', ?, ?)`, action, actorID, actorIP, targetUsername, details)
	return err
}
