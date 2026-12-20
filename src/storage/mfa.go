package storage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrRecoveryKeyInvalid = errors.New("recovery key is invalid")
var ErrPartialSessionInvalid = errors.New("partial session is invalid or expired")

type PartialSession struct {
	UserType   string
	UserID     int64
	AuthMethod string
	Source     string
	IDPSID     string
	IDPSub     string
	IDPRefreshToken string
}

func (s *Store) SavePendingTOTP(ctx context.Context, userType string, userID int64, encryptedSecret string, expiresAt time.Time) (int64, error) {
	if userType != "admin" || userID <= 0 || encryptedSecret == "" || !expiresAt.After(time.Now()) {
		return 0, errors.New("invalid pending TOTP enrollment")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, userID).Scan(&active); err != nil {
		return 0, err
	}
	if active > 0 {
		return 0, errors.New("an active TOTP credential cannot be replaced by enrollment")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = ? AND user_id = ? AND used_at IS NULL`, userType, userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`, userType, userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state != 'active'`, userType, userID); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at) VALUES (?, ?, ?, 'pending_setup', ?)`, userType, userID, encryptedSecret, expiresAt.UTC().Unix())
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Store) PendingTOTPSecret(ctx context.Context, userType string, userID int64) (int64, string, error) {
	var id int64
	var secret string
	var expires sql.NullInt64
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, secret, pending_expires_at FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'pending_setup'`, userType, userID).Scan(&id, &secret, &expires)
	if err != nil {
		return 0, "", err
	}
	if !expires.Valid || expires.Int64 <= time.Now().UTC().Unix() {
		return 0, "", sql.ErrNoRows
	}
	return id, secret, nil
}

func (s *Store) ActiveTOTPSecret(ctx context.Context, userType string, userID int64) (int64, string, error) {
	var id int64
	var secret string
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, secret FROM totp_secrets WHERE user_type = ? AND user_id = ? AND state = 'active'`, userType, userID).Scan(&id, &secret)
	return id, secret, err
}

func (s *Store) DisableAdminTOTP(ctx context.Context, userID int64, recoveryKey string) error {
	if userID <= 0 {
		return errors.New("invalid administrator")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, userID).Scan(&active); err != nil {
		return err
	}
	if active != 1 {
		return sql.ErrNoRows
	}
	if recoveryKey != "" {
		hash := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(recoveryKey))))
		wanted := []byte(hex.EncodeToString(hash[:]))
		rows, err := tx.QueryContext(ctx, `SELECT id, key_hash FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL`, userID)
		if err != nil {
			return err
		}
		var matchedID int64
		for rows.Next() {
			var id int64
			var stored string
			if err := rows.Scan(&id, &stored); err != nil {
				_ = rows.Close()
				return err
			}
			if subtle.ConstantTimeCompare([]byte(stored), wanted) == 1 {
				matchedID = id
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if matchedID == 0 {
			return ErrRecoveryKeyInvalid
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at = ? WHERE id = ? AND used_at IS NULL`, time.Now().UTC().Unix(), matchedID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrRecoveryKeyInvalid
		}
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, userID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("active TOTP credential changed during disable")
	}
	var passkeys int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, userID).Scan(&passkeys); err != nil {
		return err
	}
	if passkeys == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) MarkTOTPVerified(ctx context.Context, userType string, userID, credentialID int64) error {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE totp_secrets SET state = 'pending_ack' WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_setup' AND pending_expires_at > ?`, credentialID, userType, userID, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("pending TOTP enrollment is invalid or expired")
	}
	return nil
}

func (s *Store) HasAdminMFA(ctx context.Context, adminID int64) (bool, error) {
	var count int
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT (SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active') + (SELECT COUNT(*) FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active')`, adminID, adminID).Scan(&count)
	return count > 0, err
}

func (s *Store) PrepareRecoveryAcknowledgement(ctx context.Context, userType string, userID int64, kind, credentialID, setID, acknowledgementHash, setDigest string, keyHashes []string, expiresAt time.Time) error {
	if userType != "admin" || userID <= 0 || (kind != "totp" && kind != "passkey") || credentialID == "" || setID == "" || acknowledgementHash == "" || setDigest == "" || len(keyHashes) != 10 {
		return errors.New("invalid recovery-key enrollment")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'pending_ack'`, userType, userID); err != nil {
		return err
	}
	for _, keyHash := range keyHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES (?, ?, ?, ?, 'pending_ack')`, userType, userID, setID, keyHash); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements (id_hash, user_type, user_id, credential_kind, credential_id, set_id, set_digest, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, acknowledgementHash, userType, userID, kind, credentialID, setID, setDigest, expiresAt.UTC().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AcknowledgeRecoveryKeys(ctx context.Context, userType string, userID int64, acknowledgementHash string) error {
	if userType != "admin" || userID <= 0 || acknowledgementHash == "" {
		return errors.New("invalid recovery-key acknowledgement")
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var kind, credentialID, setID, digest string
	var expires int64
	err = tx.QueryRowContext(ctx, `SELECT credential_kind, credential_id, set_id, set_digest, expires_at FROM recovery_acknowledgements WHERE id_hash = ? AND user_type = ? AND user_id = ? AND used_at IS NULL`, acknowledgementHash, userType, userID).Scan(&kind, &credentialID, &setID, &digest, &expires)
	if err != nil || expires <= time.Now().UTC().Unix() {
		return errors.New("recovery-key acknowledgement is invalid or expired")
	}
	rows, err := tx.QueryContext(ctx, `SELECT key_hash FROM recovery_keys WHERE user_type = ? AND user_id = ? AND set_id = ? AND state = 'pending_ack' ORDER BY key_hash`, userType, userID, setID)
	if err != nil {
		return err
	}
	var joined string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			_ = rows.Close()
			return err
		}
		joined += value + "\n"
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	actual := sha256.Sum256([]byte(joined))
	if subtle.ConstantTimeCompare([]byte(digest), []byte(hex.EncodeToString(actual[:]))) != 1 {
		return errors.New("recovery-key acknowledgement no longer matches the pending set")
	}
	result, err := tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at = ? WHERE id_hash = ? AND used_at IS NULL AND expires_at > ?`, time.Now().UTC().Unix(), acknowledgementHash, time.Now().UTC().Unix())
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("recovery-key acknowledgement is invalid or expired")
	}
	if kind == "totp" {
		result, err = tx.ExecContext(ctx, `UPDATE totp_secrets SET state = 'active', pending_expires_at = NULL WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`, credentialID, userType, userID, time.Now().UTC().Unix())
	} else {
		result, err = tx.ExecContext(ctx, `UPDATE passkeys SET state = 'active', pending_expires_at = NULL WHERE id = ? AND user_type = ? AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`, credentialID, userType, userID, time.Now().UTC().Unix())
	}
	if err != nil {
		return err
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("pending MFA credential expired")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET state = 'active' WHERE user_type = ? AND user_id = ? AND set_id = ? AND state = 'pending_ack'`, userType, userID, setID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = ? AND user_id = ? AND set_id <> ?`, userType, userID, setID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreatePartialSession(ctx context.Context, userType string, userID int64, raw string, ttl time.Duration) error {
	return s.CreatePartialSessionWithSource(ctx, userType, userID, raw, ttl, "password", "local")
}

func (s *Store) CreatePartialSessionWithSource(ctx context.Context, userType string, userID int64, raw string, ttl time.Duration, method, source string) error {
	return s.CreatePartialSessionWithIdentity(ctx, userType, userID, raw, ttl, method, source, "", "")
}

func (s *Store) CreatePartialSessionWithIdentity(ctx context.Context, userType string, userID int64, raw string, ttl time.Duration, method, source, idpSID, idpSub string) error {
	return s.CreatePartialSessionWithOIDCIdentity(ctx, userType, userID, raw, ttl, method, source, idpSID, idpSub, "")
}

func (s *Store) CreatePartialSessionWithOIDCIdentity(ctx context.Context, userType string, userID int64, raw string, ttl time.Duration, method, source, idpSID, idpSub, encryptedRefreshToken string) error {
	if userType != "admin" || userID <= 0 || raw == "" || ttl < time.Minute || ttl > 15*time.Minute {
		return errors.New("invalid partial session")
	}
	if source == "" || method == "" {
		return errors.New("partial-session source and method are required")
	}
	if encryptedRefreshToken != "" && !strings.HasPrefix(source, "oidc:") {
		return errors.New("refresh tokens are only valid for OIDC sessions")
	}
	hash := sha256.Sum256([]byte(raw))
	var storedSID, storedSub any
	if idpSID != "" {
		storedSID = idpSID
	}
	if idpSub != "" {
		storedSub = idpSub
	}
	var storedRefresh any
	if encryptedRefreshToken != "" {
		storedRefresh = encryptedRefreshToken
	}
	_, err := s.dbHandles().usersWrite.ExecContext(ctx, `INSERT INTO partial_sessions (token_hash, user_type, user_id, auth_method, source, idp_sid, idp_sub, idp_refresh_token, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, hex.EncodeToString(hash[:]), userType, userID, method, source, storedSID, storedSub, storedRefresh, time.Now().UTC().Add(ttl).Unix())
	return err
}

func (s *Store) PartialSession(ctx context.Context, raw string) (PartialSession, error) {
	var partial PartialSession
	if raw == "" {
		return partial, errors.New("partial token is invalid")
	}
	hash := sha256.Sum256([]byte(raw))
	var sid, sub, refresh sql.NullString
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT user_type, user_id, auth_method, source, idp_sid, idp_sub, idp_refresh_token FROM partial_sessions WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, hex.EncodeToString(hash[:]), time.Now().UTC().Unix()).Scan(&partial.UserType, &partial.UserID, &partial.AuthMethod, &partial.Source, &sid, &sub, &refresh)
	if sid.Valid {
		partial.IDPSID = sid.String
	}
	if sub.Valid {
		partial.IDPSub = sub.String
	}
	if refresh.Valid {
		partial.IDPRefreshToken = refresh.String
	}
	return partial, err
}

func (s *Store) AdminForPartialSession(ctx context.Context, partial PartialSession) (Admin, error) {
	if partial.UserType != "admin" || partial.UserID <= 0 {
		return Admin{}, errors.New("partial session account is invalid")
	}
	var admin Admin
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE id = ? AND enabled = 1`, partial.UserID).Scan(&admin.ID, &admin.Username, &admin.Role)
	return admin, err
}

func (s *Store) ConsumePartialSession(ctx context.Context, raw string) (PartialSession, error) {
	if raw == "" {
		return PartialSession{}, errors.New("partial token is invalid")
	}
	hash := sha256.Sum256([]byte(raw))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return PartialSession{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var partial PartialSession
	var expires int64
	encoded := hex.EncodeToString(hash[:])
	var sid, sub, refresh sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT user_type, user_id, auth_method, source, idp_sid, idp_sub, idp_refresh_token, expires_at FROM partial_sessions WHERE token_hash = ? AND used_at IS NULL`, encoded).Scan(&partial.UserType, &partial.UserID, &partial.AuthMethod, &partial.Source, &sid, &sub, &refresh, &expires); err != nil || expires <= time.Now().UTC().Unix() {
		return PartialSession{}, errors.New("partial token is invalid or expired")
	}
	if sid.Valid {
		partial.IDPSID = sid.String
	}
	if sub.Valid {
		partial.IDPSub = sub.String
	}
	if refresh.Valid {
		partial.IDPRefreshToken = refresh.String
	}
	result, err := tx.ExecContext(ctx, `UPDATE partial_sessions SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, time.Now().UTC().Unix(), encoded, time.Now().UTC().Unix())
	if err != nil {
		return PartialSession{}, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return PartialSession{}, errors.New("partial token is invalid or expired")
	}
	if err := tx.Commit(); err != nil {
		return PartialSession{}, err
	}
	return partial, nil
}

func (s *Store) ConsumeRecoveryKey(ctx context.Context, userType string, userID int64, raw string) error {
	if userType != "admin" || userID <= 0 || raw == "" {
		return ErrRecoveryKeyInvalid
	}
	hash := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(raw))))
	wanted := []byte(hex.EncodeToString(hash[:]))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id, key_hash FROM recovery_keys WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL`, userType, userID)
	if err != nil {
		return err
	}
	var matchedID int64
	for rows.Next() {
		var id int64
		var stored string
		if err := rows.Scan(&id, &stored); err != nil {
			_ = rows.Close()
			return err
		}
		if subtle.ConstantTimeCompare([]byte(stored), wanted) == 1 {
			matchedID = id
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if matchedID == 0 {
		return ErrRecoveryKeyInvalid
	}
	result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at = ? WHERE id = ? AND used_at IS NULL`, time.Now().UTC().Unix(), matchedID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("recovery key is invalid")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("consume recovery key: %w", err)
	}
	return nil
}

// ConsumeAdminRecoveryKeyForPartialSession consumes the second factor and the
// partial login token in one transaction, then returns the issued account and
// the number of unused recovery keys.
func (s *Store) ConsumeAdminRecoveryKeyForPartialSession(ctx context.Context, partialRaw, recoveryRaw string) (PartialSession, Admin, int, error) {
	var partial PartialSession
	if partialRaw == "" || recoveryRaw == "" {
		return partial, Admin{}, 0, ErrRecoveryKeyInvalid
	}
	partialHash := sha256.Sum256([]byte(partialRaw))
	recoveryHash := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(recoveryRaw))))
	wantedRecoveryHash := []byte(hex.EncodeToString(recoveryHash[:]))
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return partial, Admin{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var idpSID, idpSub sql.NullString
	var expiresAt int64
	partialHashText := hex.EncodeToString(partialHash[:])
	if err := tx.QueryRowContext(ctx, `SELECT user_type, user_id, auth_method, source, idp_sid, idp_sub, expires_at FROM partial_sessions WHERE token_hash = ? AND used_at IS NULL`, partialHashText).Scan(&partial.UserType, &partial.UserID, &partial.AuthMethod, &partial.Source, &idpSID, &idpSub, &expiresAt); err != nil || expiresAt <= time.Now().UTC().Unix() || partial.UserType != "admin" || partial.UserID <= 0 {
		return PartialSession{}, Admin{}, 0, ErrPartialSessionInvalid
	}
	if idpSID.Valid {
		partial.IDPSID = idpSID.String
	}
	if idpSub.Valid {
		partial.IDPSub = idpSub.String
	}
	var admin Admin
	if err := tx.QueryRowContext(ctx, `SELECT id, username, role FROM admins WHERE id = ? AND enabled = 1`, partial.UserID).Scan(&admin.ID, &admin.Username, &admin.Role); err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, key_hash FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL`, admin.ID)
	if err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	var matchedID int64
	for rows.Next() {
		var id int64
		var stored string
		if err := rows.Scan(&id, &stored); err != nil {
			_ = rows.Close()
			return PartialSession{}, Admin{}, 0, err
		}
		if subtle.ConstantTimeCompare([]byte(stored), wantedRecoveryHash) == 1 {
			matchedID = id
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return PartialSession{}, Admin{}, 0, err
	}
	if err := rows.Close(); err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	if matchedID == 0 {
		return PartialSession{}, Admin{}, 0, ErrRecoveryKeyInvalid
	}
	now := time.Now().UTC().Unix()
	result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at = ? WHERE id = ? AND used_at IS NULL`, now, matchedID)
	if err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return PartialSession{}, Admin{}, 0, ErrRecoveryKeyInvalid
	}
	result, err = tx.ExecContext(ctx, `UPDATE partial_sessions SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, now, partialHashText, now)
	if err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	changed, err = result.RowsAffected()
	if err != nil || changed != 1 {
		return PartialSession{}, Admin{}, 0, ErrPartialSessionInvalid
	}
	var remaining int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL`, admin.ID).Scan(&remaining); err != nil {
		return PartialSession{}, Admin{}, 0, err
	}
	if err := tx.Commit(); err != nil {
		return PartialSession{}, Admin{}, 0, fmt.Errorf("consume recovery login: %w", err)
	}
	return partial, admin, remaining, nil
}

func (s *Store) HasAdminPasskey(ctx context.Context, userID int64) (bool, error) {
	var exists bool
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_type = 'admin' AND user_id = ? AND state = 'active')`, userID).Scan(&exists)
	return exists, err
}

func (s *Store) ReplaceAdminRecoveryKeys(ctx context.Context, userID int64, setID string, keyHashes []string) error {
	if userID <= 0 || setID == "" || len(keyHashes) != 10 {
		return errors.New("invalid recovery-key replacement")
	}
	for _, keyHash := range keyHashes {
		if len(keyHash) != 64 {
			return errors.New("invalid recovery-key hash")
		}
		if _, err := hex.DecodeString(keyHash); err != nil {
			return errors.New("invalid recovery-key hash")
		}
	}
	tx, err := s.dbHandles().usersWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND used_at IS NULL`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, userID); err != nil {
		return err
	}
	for _, keyHash := range keyHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('admin', ?, ?, ?, 'active')`, userID, setID, keyHash); err != nil {
			return err
		}
	}
	return tx.Commit()
}
