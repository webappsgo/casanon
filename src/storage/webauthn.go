package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

type WebAuthnChallenge struct {
	Purpose     string
	UserID      int64
	Binding     string
	RPID        string
	Origin      string
	SessionData string
}

type PasskeyRecord struct {
	ID             string
	CredentialID   string
	Name           string
	PublicKey      string
	CredentialJSON string
	RPID           string
	State          string
	CreatedAt      int64
	LastUsed       sql.NullInt64
}

func (s *Store) WebAuthnUserHandle(ctx context.Context, userType string, userID int64, rpID, proposed string) (string, error) {
	if userType != "admin" || userID <= 0 || rpID == "" {
		return "", errors.New("invalid WebAuthn account")
	}
	var handle string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT user_handle FROM webauthn_users WHERE user_type = ? AND user_id = ? AND rp_id = ?`, userType, userID, rpID).Scan(&handle)
	if err == nil {
		return handle, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if proposed == "" {
		return "", sql.ErrNoRows
	}
	_, err = s.dbHandles().usersWrite.ExecContext(ctx, `INSERT OR IGNORE INTO webauthn_users (user_type, user_id, rp_id, user_handle) VALUES (?, ?, ?, ?)`, userType, userID, rpID, proposed)
	if err != nil {
		return "", err
	}
	err = s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT user_handle FROM webauthn_users WHERE user_type = ? AND user_id = ? AND rp_id = ?`, userType, userID, rpID).Scan(&handle)
	return handle, err
}

func (s *Store) CreateWebAuthnChallenge(ctx context.Context, id, purpose string, userID int64, binding, challenge, rpID, origin, sessionData string, expires time.Time) error {
	if id == "" || challenge == "" || rpID == "" || origin == "" || sessionData == "" || !expires.After(time.Now()) || (purpose != "register" && purpose != "login" && purpose != "reauth") {
		return errors.New("invalid WebAuthn challenge")
	}
	if purpose == "register" {
		if _, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE purpose = 'register' AND user_type = 'admin' AND user_id = ? AND used_at IS NULL`, userID); err != nil {
			return err
		}
	}
	hash := sha256.Sum256([]byte(id))
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `INSERT INTO webauthn_challenges (id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, ?, ?)`, hex.EncodeToString(hash[:]), purpose, userID, binding, challenge, rpID, origin, sessionData, expires.UTC().Unix())
	return err
}

func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, id, purpose string, userID int64, binding string) (WebAuthnChallenge, error) {
	if id == "" {
		return WebAuthnChallenge{}, errors.New("WebAuthn challenge is invalid")
	}
	hash := sha256.Sum256([]byte(id))
	encoded := hex.EncodeToString(hash[:])
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return WebAuthnChallenge{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var result WebAuthnChallenge
	var expires int64
	err = tx.QueryRowContext(ctx, `SELECT purpose, user_id, binding, rp_id, origin, session_data, expires_at FROM webauthn_challenges WHERE id = ? AND used_at IS NULL`, encoded).Scan(&result.Purpose, &result.UserID, &result.Binding, &result.RPID, &result.Origin, &result.SessionData, &expires)
	if err != nil || expires <= time.Now().UTC().Unix() || result.Purpose != purpose || (userID > 0 && result.UserID != userID) || (binding != "" && result.Binding != binding) {
		return WebAuthnChallenge{}, errors.New("WebAuthn challenge is invalid or expired")
	}
	update, err := tx.ExecContext(ctx, `UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`, time.Now().UTC().Unix(), encoded, time.Now().UTC().Unix())
	if err != nil {
		return WebAuthnChallenge{}, err
	}
	changed, err := update.RowsAffected()
	if err != nil || changed != 1 {
		return WebAuthnChallenge{}, errors.New("WebAuthn challenge is invalid or expired")
	}
	if err := tx.Commit(); err != nil {
		return WebAuthnChallenge{}, err
	}
	return result, nil
}

func (s *Store) CreatePendingPasskey(ctx context.Context, record PasskeyRecord, userID int64, expires time.Time) error {
	if record.ID == "" || record.CredentialID == "" || record.Name == "" || record.CredentialJSON == "" || record.RPID == "" || userID <= 0 || !expires.After(time.Now()) {
		return errors.New("invalid pending passkey")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges WHERE purpose = 'register' AND user_type = 'admin' AND user_id = ? AND used_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state != 'active'`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND used_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, userID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, credential_json, rp_id, state, pending_expires_at) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, 'pending_ack', ?)`, record.ID, record.CredentialID, userID, record.Name, record.PublicKey, record.CredentialJSON, record.RPID, expires.UTC().Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AdminPasskeys(ctx context.Context, userID int64, rpID string) ([]PasskeyRecord, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, credential_id, name, public_key, credential_json, rp_id, state, created_at, last_used FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND rp_id = ? AND state = 'active' ORDER BY created_at DESC`, userID, rpID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []PasskeyRecord{}
	for rows.Next() {
		var item PasskeyRecord
		if err := rows.Scan(&item.ID, &item.CredentialID, &item.Name, &item.PublicKey, &item.CredentialJSON, &item.RPID, &item.State, &item.CreatedAt, &item.LastUsed); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) UpdateAdminPasskey(ctx context.Context, userID int64, credentialID, publicKey, credentialJSON string, signCount uint32) error {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE passkeys SET public_key = ?, credential_json = ?, sign_count = ?, last_used = ? WHERE user_type = 'admin' AND user_id = ? AND credential_id = ? AND state = 'active'`, publicKey, credentialJSON, signCount, time.Now().UTC().Unix(), userID, credentialID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RenameAdminPasskey(ctx context.Context, userID int64, id, name string) (string, error) {
	var old string
	if err := s.dbHandles().usersWrite.QueryRowContext(ctx, `SELECT name FROM passkeys WHERE id = ? AND user_type = 'admin' AND user_id = ? AND state = 'active'`, id, userID).Scan(&old); err != nil {
		return "", err
	}
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE passkeys SET name = ? WHERE id = ? AND user_type = 'admin' AND user_id = ? AND state = 'active'`, name, id, userID)
	return old, err
}

func (s *Store) DeleteAdminPasskey(ctx context.Context, userID int64, id string) error {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_type = 'admin' AND user_id = ? AND state = 'active'`, id, userID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) AdminForWebAuthnHandle(ctx context.Context, rpID, handle string) (Admin, error) {
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT a.id, a.username, a.email, a.role FROM webauthn_users w JOIN admins a ON a.id = w.user_id WHERE w.user_type = 'admin' AND w.rp_id = ? AND w.user_handle = ? AND a.enabled = 1`, rpID, handle).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.Role)
	return admin, err
}

func (s *Store) AdminMFAStatus(ctx context.Context, userID int64) (bool, int, error) {
	var totpEnabled bool
	var recoveryKeysRemaining int
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'), (SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active')`, userID, userID).Scan(&totpEnabled, &recoveryKeysRemaining)
	return totpEnabled, recoveryKeysRemaining, err
}
