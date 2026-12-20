package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// AdminPasswordHash returns the active administrator's password verifier for
// a fresh identity check. The caller must compare it with the auth package.
func (s *Store) AdminPasswordHash(ctx context.Context, adminID int64) (string, error) {
	if adminID <= 0 {
		return "", errors.New("administrator ID is required")
	}
	var hash string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT password FROM admins WHERE id = ? AND enabled = 1`, adminID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAdminTokenInvalid
	}
	if err != nil {
		return "", err
	}
	return hash, nil
}

func sessionTokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// ChangeAdminPassword stores the new verifier, records the previous verifier
// when history is enabled, and revokes every other browser session atomically.
func (s *Store) ChangeAdminPassword(ctx context.Context, adminID int64, oldHash, newHash, currentSession string, historyCount int) error {
	if adminID <= 0 || oldHash == "" || newHash == "" || historyCount < 0 {
		return errors.New("valid administrator password change values are required")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin administrator password change: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Unix()
	result, err := tx.ExecContext(ctx, `UPDATE admins SET password = ?, password_changed_at = ?, updated_at = ? WHERE id = ? AND enabled = 1 AND password = ?`, newHash, now, now, adminID, oldHash)
	if err != nil {
		return fmt.Errorf("update administrator password: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		if err != nil {
			return fmt.Errorf("check administrator password update: %w", err)
		}
		return ErrAdminTokenInvalid
	}
	if historyCount > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`, adminID, oldHash, now); err != nil {
			return fmt.Errorf("record administrator password history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`, adminID, adminID, historyCount); err != nil {
			return fmt.Errorf("prune administrator password history: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit administrator password change: %w", err)
	}
	if currentSession == "" {
		_, err = s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ?`, adminID)
	} else {
		_, err = s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM admin_sessions WHERE admin_id = ? AND token_hash <> ?`, adminID, sessionTokenHash(currentSession))
	}
	if err != nil {
		return fmt.Errorf("revoke other administrator sessions: %w", err)
	}
	return nil
}

// AdminPasswordHistory returns recent Argon2id hashes for policy checks.
func (s *Store) AdminPasswordHistory(ctx context.Context, adminID int64, limit int) (hashes []string, resultErr error) {
	if adminID <= 0 || limit < 1 || limit > 100 {
		return nil, errors.New("valid administrator ID and password history limit are required")
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT hash FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, adminID, limit)
	if err != nil {
		return nil, fmt.Errorf("read administrator password history: %w", err)
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close administrator password history rows: %w", closeErr))
		}
	}()
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator password history: %w", err)
	}
	return hashes, nil
}
