package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type PGPKeyMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished string
	Revoked             bool
}

func (s *Store) ensurePGPKeyTables(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS security_key_metadata (id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_rotated_at INTEGER, keyservers_published TEXT NOT NULL DEFAULT '[]', revoked INTEGER NOT NULL DEFAULT 0)`)
	if err != nil {
		return fmt.Errorf("create security key metadata table: %w", err)
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS sensitive_action_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL, action TEXT NOT NULL, attempted_at INTEGER NOT NULL)`)
	if err != nil {
		return fmt.Errorf("create sensitive action attempts table: %w", err)
	}
	_, err = db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_sensitive_action_attempts_actor_time ON sensitive_action_attempts(actor_id, attempted_at)`)
	if err != nil {
		return fmt.Errorf("index sensitive action attempts: %w", err)
	}
	return nil
}

func (s *Store) PGPKeyMetadata(ctx context.Context) (PGPKeyMetadata, error) {
	if err := s.ensurePGPKeyTables(ctx, s.dbHandles().serverRead); err != nil {
		return PGPKeyMetadata{}, err
	}
	var metadata PGPKeyMetadata
	var created, expires int64
	var rotated sql.NullInt64
	var revoked int
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked FROM security_key_metadata WHERE id = 1`).Scan(&metadata.Fingerprint, &created, &expires, &rotated, &metadata.KeyserversPublished, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return PGPKeyMetadata{}, nil
	}
	if err != nil {
		return PGPKeyMetadata{}, err
	}
	metadata.CreatedAt, metadata.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	if rotated.Valid {
		value := time.Unix(rotated.Int64, 0).UTC()
		metadata.LastRotatedAt = &value
	}
	metadata.Revoked = revoked != 0
	return metadata, nil
}

func (s *Store) StorePGPKeyMetadata(ctx context.Context, metadata PGPKeyMetadata) error {
	if metadata.Fingerprint == "" || metadata.CreatedAt.IsZero() || metadata.ExpiresAt.IsZero() || metadata.KeyserversPublished == "" {
		return errors.New("security key metadata is incomplete")
	}
	if err := s.ensurePGPKeyTables(ctx, s.dbHandles().serverWrite); err != nil {
		return err
	}
	var rotated any
	if metadata.LastRotatedAt != nil {
		rotated = metadata.LastRotatedAt.UTC().Unix()
	}
	revoked := 0
	if metadata.Revoked {
		revoked = 1
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO security_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint, created_at=excluded.created_at, expires_at=excluded.expires_at, last_rotated_at=excluded.last_rotated_at, keyservers_published=excluded.keyservers_published, revoked=excluded.revoked`, metadata.Fingerprint, metadata.CreatedAt.UTC().Unix(), metadata.ExpiresAt.UTC().Unix(), rotated, metadata.KeyserversPublished, revoked)
	if err != nil {
		return fmt.Errorf("store security key metadata: %w", err)
	}
	return nil
}

func (s *Store) RotatePGPReports(ctx context.Context, metadata PGPKeyMetadata, reencrypt func([]byte) ([]byte, error)) error {
	if metadata.Fingerprint == "" || reencrypt == nil {
		return errors.New("security key rotation is incomplete")
	}
	if err := s.ensurePGPKeyTables(ctx, s.dbHandles().serverWrite); err != nil {
		return err
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'pgp'`)
	if err != nil {
		return fmt.Errorf("list PGP-encrypted reports: %w", err)
	}
	type encryptedReport struct {
		id   string
		body []byte
	}
	reports := make([]encryptedReport, 0)
	for rows.Next() {
		var report encryptedReport
		if err := rows.Scan(&report.id, &report.body); err != nil {
			_ = rows.Close()
			return err
		}
		reports = append(reports, report)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, report := range reports {
		updated, err := reencrypt(report.body)
		if err != nil {
			return fmt.Errorf("reencrypt security report %s: %w", report.id, err)
		}
		if len(updated) == 0 {
			return fmt.Errorf("reencrypted security report %s is empty", report.id)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ?, updated_at = ? WHERE tracking_id = ? AND body_alg = 'pgp'`, updated, time.Now().UTC().Unix(), report.id); err != nil {
			return fmt.Errorf("update reencrypted security report %s: %w", report.id, err)
		}
	}
	var rotated any
	if metadata.LastRotatedAt != nil {
		rotated = metadata.LastRotatedAt.UTC().Unix()
	}
	revoked := 0
	if metadata.Revoked {
		revoked = 1
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO security_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint, created_at=excluded.created_at, expires_at=excluded.expires_at, last_rotated_at=excluded.last_rotated_at, keyservers_published=excluded.keyservers_published, revoked=excluded.revoked`, metadata.Fingerprint, metadata.CreatedAt.UTC().Unix(), metadata.ExpiresAt.UTC().Unix(), rotated, metadata.KeyserversPublished, revoked); err != nil {
		return fmt.Errorf("store rotated security key metadata: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit security key rotation: %w", err)
	}
	return nil
}

func (s *Store) RecordSensitiveActionAttempt(ctx context.Context, actorID, action string, now time.Time, limit int, window time.Duration) (bool, error) {
	if actorID == "" || action == "" || limit < 1 || window <= 0 {
		return false, errors.New("sensitive action attempt is invalid")
	}
	if err := s.ensurePGPKeyTables(ctx, s.dbHandles().serverWrite); err != nil {
		return false, err
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	cutoff := now.UTC().Add(-window).Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM sensitive_action_attempts WHERE attempted_at < ?`, now.UTC().Add(-30*24*time.Hour).Unix()); err != nil {
		return false, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensitive_action_attempts WHERE actor_id = ? AND action GLOB 'pgp_*' AND attempted_at >= ?`, actorID, cutoff).Scan(&count); err != nil {
		return false, err
	}
	allowed := count < 5
	if action == "pgp_export" {
		var exports int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensitive_action_attempts WHERE actor_id = ? AND action = ? AND attempted_at >= ?`, actorID, action, cutoff).Scan(&exports); err != nil {
			return false, err
		}
		allowed = allowed && exports < 1
	} else {
		allowed = allowed && count < limit
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sensitive_action_attempts(actor_id, action, attempted_at) VALUES (?, ?, ?)`, actorID, action, now.UTC().Unix()); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return allowed, nil
}
