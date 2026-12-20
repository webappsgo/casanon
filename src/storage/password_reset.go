package storage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

var ErrPasswordResetInvalid = errors.New("password reset token is invalid")

type PasswordResetAdmin struct {
	Admin
	EmailVerified bool
}

// PasswordResetAdmin finds an enabled administrator by username or email.
func (s *Store) PasswordResetAdmin(ctx context.Context, identity string) (PasswordResetAdmin, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, COALESCE(email, ''), role, email_verified FROM admins WHERE enabled = 1 AND (lower(username) = lower(?) OR lower(email) = lower(?)) LIMIT 2`, identity, identity)
	if err != nil {
		return PasswordResetAdmin{}, fmt.Errorf("find administrator for password reset: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var matches []PasswordResetAdmin
	for rows.Next() {
		var result PasswordResetAdmin
		if err := rows.Scan(&result.ID, &result.Username, &result.Email, &result.Role, &result.EmailVerified); err != nil {
			return PasswordResetAdmin{}, fmt.Errorf("scan administrator for password reset: %w", err)
		}
		matches = append(matches, result)
	}
	if err := rows.Err(); err != nil {
		return PasswordResetAdmin{}, fmt.Errorf("iterate administrator password reset matches: %w", err)
	}
	if len(matches) != 1 {
		return PasswordResetAdmin{}, ErrAdminTokenInvalid
	}
	return matches[0], nil
}

func (s *Store) PasswordResetAdminByID(ctx context.Context, adminID int64) (PasswordResetAdmin, error) {
	var result PasswordResetAdmin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, COALESCE(email, ''), role, email_verified FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&result.ID, &result.Username, &result.Email, &result.Role, &result.EmailVerified)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordResetAdmin{}, ErrAdminTokenInvalid
	}
	return result, err
}

// CreatePasswordReset stores only the token digest and invalidates older links.
func (s *Store) CreatePasswordReset(ctx context.Context, adminID int64, token string, expiresAt time.Time) error {
	if adminID <= 0 || token == "" || !expiresAt.After(time.Now()) {
		return errors.New("valid password reset values are required")
	}
	digest := sha256.Sum256([]byte(token))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin password reset request: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM password_resets WHERE user_type = 'admin' AND user_id = ?`, adminID); err != nil {
		return fmt.Errorf("replace prior password reset: %w", err)
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO password_resets (token_hash, user_type, user_id, created_at, expires_at) SELECT ?, 'admin', id, ?, ? FROM admins WHERE id = ? AND enabled = 1 AND email_verified = 1 AND email IS NOT NULL AND email <> ''`, hex.EncodeToString(digest[:]), time.Now().UTC().Unix(), expiresAt.UTC().Unix(), adminID)
	if err != nil {
		return fmt.Errorf("store password reset: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check password reset target: %w", err)
	}
	if inserted != 1 {
		return ErrAdminTokenInvalid
	}
	return tx.Commit()
}

// ValidatePasswordReset performs a non-consuming validity check.
func (s *Store) ValidatePasswordReset(ctx context.Context, token string, now time.Time) (int64, error) {
	if token == "" {
		return 0, ErrPasswordResetInvalid
	}
	digest := sha256.Sum256([]byte(token))
	encoded := hex.EncodeToString(digest[:])
	var stored string
	var adminID int64
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT pr.token_hash, pr.user_id FROM password_resets pr JOIN admins a ON a.id = pr.user_id WHERE pr.token_hash = ? AND pr.user_type = 'admin' AND pr.used_at IS NULL AND pr.expires_at > ? AND a.enabled = 1`, encoded, now.UTC().Unix()).Scan(&stored, &adminID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrPasswordResetInvalid
	}
	if err != nil {
		return 0, fmt.Errorf("validate password reset: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(encoded)) != 1 {
		return 0, ErrPasswordResetInvalid
	}
	return adminID, nil
}

// ConsumePasswordReset atomically updates the password, history and one-shot token.
func (s *Store) ConsumePasswordReset(ctx context.Context, token, newHash string, historyCount int, now time.Time) (int64, error) {
	if token == "" || newHash == "" || historyCount < 0 {
		return 0, ErrPasswordResetInvalid
	}
	digest := sha256.Sum256([]byte(token))
	encoded := hex.EncodeToString(digest[:])
	var adminID int64
	var stored string
	if err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT token_hash, user_id FROM password_resets WHERE token_hash = ? AND user_type = 'admin' AND used_at IS NULL AND expires_at > ?`, encoded, now.UTC().Unix()).Scan(&stored, &adminID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrPasswordResetInvalid
		}
		return 0, fmt.Errorf("read password reset token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(encoded)) != 1 {
		return 0, ErrPasswordResetInvalid
	}
	// Revoke sessions before the password transaction so a successful password update
	// can never leave an existing administrator session usable.
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, adminID); err != nil {
		return 0, fmt.Errorf("revoke administrator sessions for password reset: %w", err)
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin password reset completion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var oldHash string
	if err := tx.QueryRowContext(ctx, `SELECT password FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&oldHash); err != nil {
		return 0, ErrPasswordResetInvalid
	}
	updated, err := tx.ExecContext(ctx, `UPDATE admins SET password = ?, password_changed_at = ?, updated_at = ?, must_change_password = 0, failed_attempts = 0, failed_window_start = 0, locked_until = NULL WHERE id = ? AND enabled = 1`, newHash, now.UTC().Unix(), now.UTC().Unix(), adminID)
	if err != nil {
		return 0, fmt.Errorf("update administrator password: %w", err)
	}
	count, err := updated.RowsAffected()
	if err != nil || count != 1 {
		return 0, ErrPasswordResetInvalid
	}
	used, err := tx.ExecContext(ctx, `UPDATE password_resets SET used_at = ? WHERE token_hash = ? AND user_type = 'admin' AND user_id = ? AND used_at IS NULL AND expires_at > ?`, now.UTC().Unix(), encoded, adminID, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("consume password reset token: %w", err)
	}
	usedCount, err := used.RowsAffected()
	if err != nil || usedCount != 1 {
		return 0, ErrPasswordResetInvalid
	}
	if historyCount > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`, adminID, oldHash, now.UTC().Unix()); err != nil {
			return 0, fmt.Errorf("record password history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`, adminID, adminID, historyCount); err != nil {
			return 0, fmt.Errorf("prune password history: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM password_resets WHERE user_type = 'admin' AND user_id = ?`, adminID); err != nil {
		return 0, fmt.Errorf("clear administrator password resets: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit password reset: %w", err)
	}
	return adminID, nil
}

// DeletePasswordReset removes a pending link when delivery fails.
func (s *Store) DeletePasswordReset(ctx context.Context, token string) error {
	digest := sha256.Sum256([]byte(token))
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM password_resets WHERE token_hash = ? AND user_type = 'admin'`, hex.EncodeToString(digest[:]))
	return err
}
