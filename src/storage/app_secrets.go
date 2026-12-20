package storage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RotateCSRFTokenSecret replaces the active secret and retains the previous
// value for one hour so already-rendered forms can finish safely.
func (s *Store) RotateCSRFTokenSecret(ctx context.Context, current []byte, now time.Time) ([]byte, time.Time, error) {
	if len(current) != 32 {
		return nil, time.Time{}, errors.New("current CSRF token secret must be 32 bytes")
	}
	next := make([]byte, 32)
	if _, err := rand.Read(next); err != nil {
		return nil, time.Time{}, fmt.Errorf("generate CSRF token secret: %w", err)
	}
	previousUntil := now.UTC().Add(time.Hour)
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("begin CSRF token secret rotation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	updated := now.UTC().Format(time.RFC3339)
	for name, value := range map[string]string{
		"csrf_token_secret":                base64.StdEncoding.EncodeToString(next),
		"csrf_token_secret_previous":       base64.StdEncoding.EncodeToString(current),
		"csrf_token_secret_previous_until": previousUntil.Format(time.RFC3339),
	} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, version = app_secrets.version + 1, updated_at = excluded.updated_at`, name, value, updated); err != nil {
			return nil, time.Time{}, fmt.Errorf("save CSRF token secret rotation: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, time.Time{}, fmt.Errorf("commit CSRF token secret rotation: %w", err)
	}
	return next, previousUntil, nil
}

func (s *Store) SetAppSecret(ctx context.Context, name, value string) error {
	if ctx == nil || name == "" || strings.ContainsAny(name, "\r\n\x00") || len(value) > 1<<20 {
		return errors.New("application secret name or value is invalid")
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin application secret update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339)
	statement := `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, version = app_secrets.version + 1, updated_at = excluded.updated_at`
	switch strings.ToLower(s.driver) {
	case "mysql", "mariadb":
		statement = `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON DUPLICATE KEY UPDATE value = VALUES(value), version = version + 1, updated_at = VALUES(updated_at)`
	case "mssql", "sqlserver":
		statement = `MERGE app_secrets AS target USING (SELECT ? AS name, ? AS value, ? AS updated_at) AS source ON target.name = source.name WHEN MATCHED THEN UPDATE SET value = source.value, version = target.version + 1, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT (name, value, version, updated_at) VALUES (source.name, source.value, 1, source.updated_at);`
	}
	if _, err := tx.ExecContext(ctx, statement, name, value, now); err != nil {
		return fmt.Errorf("write application secret %q: %w", name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit application secret %q: %w", name, err)
	}
	return nil
}

func (s *Store) DeleteAppSecret(ctx context.Context, name string) error {
	if ctx == nil || name == "" || strings.ContainsAny(name, "\r\n\x00") {
		return errors.New("application secret name is invalid")
	}
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM app_secrets WHERE name = ?`, name); err != nil {
		return fmt.Errorf("delete application secret %q: %w", name, err)
	}
	return nil
}

// ExportAppSecrets returns every logical app_secrets row for backup archives.
func (s *Store) ExportAppSecrets(ctx context.Context) (map[string]string, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT name, value FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("query application secrets for backup: %w", err)
	}
	defer func() { _ = rows.Close() }()
	values := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, fmt.Errorf("scan application secret for backup: %w", err)
		}
		if s.IsDegraded() {
			value, err = s.decodeMirrorSecret(value)
			if err != nil {
				return nil, fmt.Errorf("decode mirrored application secret for backup: %w", err)
			}
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate application secrets for backup: %w", err)
	}
	return values, nil
}

// RestoreAppSecrets atomically replaces local SQLite app_secrets rows.
func (s *Store) RestoreAppSecrets(ctx context.Context, values map[string]string) error {
	for key, value := range values {
		if key == "" || len(key) > 255 || len(value) > 1<<20 {
			return errors.New("application secret backup contains an invalid row")
		}
	}
	if s.remote {
		return s.restoreRemoteAppSecrets(ctx, values)
	}
	columns, err := sqliteTableColumns(ctx, s.dbHandles().serverWrite, "app_secrets")
	if err != nil {
		return fmt.Errorf("inspect application secret schema for restore: %w", err)
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin application secret restore: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets`); err != nil {
		return fmt.Errorf("clear application secrets for restore: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for key, value := range values {
		var err error
		if columns["key"] {
			_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets (key, name, value, version, updated_at) VALUES (?, ?, ?, 1, ?)`, key, key, value, now)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?)`, key, value, now)
		}
		if err != nil {
			return fmt.Errorf("restore application secret %q: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit application secret restore: %w", err)
	}
	return nil
}

func (s *Store) restoreRemoteAppSecrets(ctx context.Context, values map[string]string) error {
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin remote application secret restore: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
		return fmt.Errorf("count remote application secrets: %w", err)
	}
	if count > 0 {
		return tx.Commit()
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for key, value := range values {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?)`, key, value, now); err != nil {
			return fmt.Errorf("restore remote application secret %q: %w", key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit remote application secrets: %w", err)
	}
	return nil
}

// RecordBackupEvent writes a system-owned backup audit event without claiming
// that an administrator identity was supplied by the backup adapter.
func (s *Store) RecordBackupEvent(ctx context.Context, action, details string) error {
	if !strings.HasPrefix(action, "backup.") || strings.ContainsAny(action, "\r\n\x00") {
		return errors.New("invalid backup audit action")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, details) VALUES ('operations', ?, 'system', ?)`, action, details)
	return err
}
