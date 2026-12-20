package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const encryptedDataBatchSize = 200

// ReencryptEncryptedData moves encrypted application records readable only by
// previousKey to currentKey. Each SQLite database is updated in one transaction;
// rerunning safely continues any database committed before a later failure.
func (s *Store) ReencryptEncryptedData(ctx context.Context, currentKey, previousKey []byte) error {
	if len(currentKey) != 32 || len(previousKey) != 32 {
		return errors.New("encryption keys must be 32 bytes")
	}
	if err := reencryptTOTPDatabase(ctx, s.dbHandles().usersWrite, currentKey, previousKey); err != nil {
		return err
	}
	if err := reencryptSecurityReports(ctx, s.dbHandles().serverWrite, currentKey, previousKey); err != nil {
		return err
	}
	return nil
}

func reencryptTOTPDatabase(ctx context.Context, db *sql.DB, currentKey, previousKey []byte) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin TOTP re-encryption: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	lastID := int64(0)
	for {
		rows, err := tx.QueryContext(ctx, `SELECT id, secret FROM totp_secrets WHERE id > ? ORDER BY id LIMIT ?`, lastID, encryptedDataBatchSize)
		if err != nil {
			return fmt.Errorf("read totp_secrets rows: %w", err)
		}
		batch := make([]struct { id int64; secret string }, 0, encryptedDataBatchSize)
		for rows.Next() {
			var row struct { id int64; secret string }
			if err := rows.Scan(&row.id, &row.secret); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read totp_secrets rows: %w", err)
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read totp_secrets rows: %w", err)
		}
		_ = rows.Close()
		if len(batch) == 0 { break }
		for _, row := range batch {
			lastID = row.id
			if !strings.HasPrefix(row.secret, "enc:v1:") {
				return fmt.Errorf("totp_secrets row %d: invalid encrypted value", row.id)
			}
			ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(row.secret, "enc:v1:"))
			if err != nil { return fmt.Errorf("totp_secrets row %d: invalid encrypted value", row.id) }
			plain, needsRekey, err := decryptForRekey(ciphertext, currentKey, previousKey)
			if err != nil { return fmt.Errorf("totp_secrets row %d: cannot decrypt", row.id) }
			if needsRekey {
				reencrypted, err := encryptForRekey(plain, currentKey)
				if err != nil { return fmt.Errorf("totp_secrets row %d: encryption failed", row.id) }
				if _, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET secret = ? WHERE id = ?`, "enc:v1:"+base64.StdEncoding.EncodeToString(reencrypted), row.id); err != nil {
					return fmt.Errorf("totp_secrets row %d: update failed", row.id)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit TOTP re-encryption: %w", err) }
	return nil
}

func reencryptSecurityReports(ctx context.Context, db *sql.DB, currentKey, previousKey []byte) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil { return fmt.Errorf("begin security report re-encryption: %w", err) }
	defer func() { _ = tx.Rollback() }()
	lastID := ""
	for {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc, body_alg, contact_enc FROM security_reports WHERE tracking_id > ? ORDER BY tracking_id LIMIT ?`, lastID, encryptedDataBatchSize)
		if err != nil { return fmt.Errorf("read security_reports rows: %w", err) }
		type reportRow struct { id string; body, contact []byte; algorithm string; contactNull bool }
		batch := make([]reportRow, 0, encryptedDataBatchSize)
		for rows.Next() {
			var row reportRow
			var contact []byte
			if err := rows.Scan(&row.id, &row.body, &row.algorithm, &contact); err != nil { _ = rows.Close(); return fmt.Errorf("read security_reports rows: %w", err) }
			row.contactNull = contact == nil
			row.contact = contact
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil { _ = rows.Close(); return fmt.Errorf("read security_reports rows: %w", err) }
		_ = rows.Close()
		if len(batch) == 0 { break }
		for _, row := range batch {
			lastID = row.id
			if row.algorithm != "aes-256-gcm" && row.algorithm != "pgp" {
				return fmt.Errorf("security_reports row %s: unsupported body algorithm", row.id)
			}
			var body, contact any
			if row.algorithm == "aes-256-gcm" {
				plain, rekey, err := decryptForRekey(row.body, currentKey, previousKey)
				if err != nil { return fmt.Errorf("security_reports row %s: body cannot be decrypted", row.id) }
				body = row.body
				if rekey {
					body, err = encryptForRekey(plain, currentKey)
					if err != nil { return fmt.Errorf("security_reports row %s: body encryption failed", row.id) }
				}
			} else { body = row.body }
			if !row.contactNull {
				plain, rekey, err := decryptForRekey(row.contact, currentKey, previousKey)
				if err != nil { return fmt.Errorf("security_reports row %s: contact cannot be decrypted", row.id) }
				contact = row.contact
				if rekey {
					contact, err = encryptForRekey(plain, currentKey)
					if err != nil { return fmt.Errorf("security_reports row %s: contact encryption failed", row.id) }
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ?, contact_enc = ? WHERE tracking_id = ?`, body, contact, row.id); err != nil { return fmt.Errorf("security_reports row %s: update failed", row.id) }
		}
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit security report re-encryption: %w", err) }
	return nil
}

func decryptForRekey(ciphertext, currentKey, previousKey []byte) ([]byte, bool, error) {
	plain, err := decryptAESGCM(currentKey, ciphertext)
	if err == nil { return plain, false, nil }
	plain, err = decryptAESGCM(previousKey, ciphertext)
	if err == nil { return plain, true, nil }
	return nil, false, errors.New("ciphertext is not readable")
}

func decryptAESGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil { return nil, err }
	aead, err := cipher.NewGCM(block)
	if err != nil { return nil, err }
	if len(ciphertext) < aead.NonceSize() { return nil, errors.New("ciphertext is truncated") }
	return aead.Open(nil, ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():], nil)
}

func encryptForRekey(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil { return nil, err }
	aead, err := cipher.NewGCM(block)
	if err != nil { return nil, err }
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil { return nil, err }
	return aead.Seal(nonce, nonce, plain, nil), nil
}
