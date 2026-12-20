package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrManagedSecretRotationInProgress reports that grace-period state prevents
// starting another managed secret rotation.
var ErrManagedSecretRotationInProgress = errors.New("managed secret rotation is already in progress")

// ManagedSecretRotationIntent preserves the audit details needed to recover a
// secret rotation after interruption.
type ManagedSecretRotationIntent struct {
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	StartedAt time.Time `json:"started_at"`
}

func validManagedSecretName(name string) bool {
	return name == "installation_secret" || name == "encryption_key"
}

func validateManagedSecretRotationIntent(intent ManagedSecretRotationIntent) error {
	if strings.TrimSpace(intent.Actor) == "" || strings.TrimSpace(intent.Source) == "" {
		return errors.New("secret rotation actor and source are required")
	}
	reasonLength := len([]rune(strings.TrimSpace(intent.Reason)))
	if reasonLength < 10 || reasonLength > 500 {
		return errors.New("secret rotation reason must contain 10 to 500 characters")
	}
	if intent.StartedAt.IsZero() {
		return errors.New("secret rotation start time is required")
	}
	for _, value := range []string{intent.Actor, intent.Source, intent.Reason} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("secret rotation intent contains invalid text")
		}
	}
	return nil
}

// BeginManagedSecretRotation records the previous value and recovery intent
// atomically before the caller promotes the new active secret. For encryption_key,
// previousValue must already be wrapped under the new key.
func (s *Store) BeginManagedSecretRotation(ctx context.Context, name, previousValue string, previousUntil time.Time, intent ManagedSecretRotationIntent) error {
	if !validManagedSecretName(name) || strings.TrimSpace(previousValue) == "" {
		return errors.New("invalid managed secret rotation input")
	}
	if previousUntil.IsZero() || !previousUntil.After(intent.StartedAt) {
		return errors.New("secret rotation expiry must follow its start time")
	}
	if err := validateManagedSecretRotationIntent(intent); err != nil {
		return err
	}
	encodedIntent, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode secret rotation audit intent: %w", err)
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin managed secret rotation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	previousName := name + "_previous"
	previousUntilName := name + "_previous_until"
	intentName := name + "_rotation_audit"
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN (?, ?, ?)`, previousName, previousUntilName, intentName).Scan(&existing); err != nil {
		return fmt.Errorf("check managed secret rotation state: %w", err)
	}
	if existing != 0 {
		return ErrManagedSecretRotationInProgress
	}
	now := intent.StartedAt.UTC().Format(time.RFC3339Nano)
	values := []struct {
		name  string
		value string
	}{
		{name: previousName, value: previousValue},
		{name: previousUntilName, value: previousUntil.UTC().Format(time.RFC3339Nano)},
		{name: intentName, value: string(encodedIntent)},
	}
	for _, item := range values {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?)`, item.name, item.value, now); err != nil {
			return fmt.Errorf("persist managed secret rotation state: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit managed secret rotation state: %w", err)
	}
	return nil
}

// ReadManagedSecretRotationIntent reads the durable recovery/audit intent.
func (s *Store) ReadManagedSecretRotationIntent(ctx context.Context, name string) (ManagedSecretRotationIntent, bool, error) {
	if !validManagedSecretName(name) {
		return ManagedSecretRotationIntent{}, false, errors.New("invalid managed secret name")
	}
	var encoded string
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT value FROM app_secrets WHERE name = ?`, name+"_rotation_audit").Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return ManagedSecretRotationIntent{}, false, nil
	}
	if err != nil {
		return ManagedSecretRotationIntent{}, false, fmt.Errorf("read managed secret rotation intent: %w", err)
	}
	if s.IsDegraded() {
		encoded, err = s.decodeMirrorSecret(encoded)
		if err != nil {
			return ManagedSecretRotationIntent{}, false, fmt.Errorf("decode mirrored managed secret rotation intent: %w", err)
		}
	}
	var intent ManagedSecretRotationIntent
	if err := json.Unmarshal([]byte(encoded), &intent); err != nil {
		return ManagedSecretRotationIntent{}, false, errors.New("stored managed secret rotation intent is invalid")
	}
	if err := validateManagedSecretRotationIntent(intent); err != nil {
		return ManagedSecretRotationIntent{}, false, errors.New("stored managed secret rotation intent is invalid")
	}
	return intent, true, nil
}

// CompleteManagedSecretRotation removes only the audit/recovery intent after
// dependent data has been migrated. Previous-value rows remain through grace.
func (s *Store) CompleteManagedSecretRotation(ctx context.Context, name string) error {
	if !validManagedSecretName(name) {
		return errors.New("invalid managed secret name")
	}
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM app_secrets WHERE name = ?`, name+"_rotation_audit"); err != nil {
		return fmt.Errorf("clear managed secret rotation intent: %w", err)
	}
	return nil
}

// PruneExpiredManagedSecretPrevious removes previous-value and expiry rows
// whose grace period has elapsed, after migration intent has been cleared.
func (s *Store) PruneExpiredManagedSecretPrevious(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		return 0, errors.New("managed secret pruning time is required")
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin managed secret cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT name, value FROM app_secrets WHERE name IN (?, ?, ?, ?)`, "installation_secret_previous_until", "encryption_key_previous_until", "installation_secret_rotation_audit", "encryption_key_rotation_audit")
	if err != nil {
		return 0, fmt.Errorf("list managed secret grace periods: %w", err)
	}
	values := make(map[string]string)
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("read managed secret grace period: %w", err)
		}
		values[name] = value
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("iterate managed secret grace periods: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close managed secret grace period rows: %w", err)
	}
	removed := 0
	for _, name := range []string{"installation_secret", "encryption_key"} {
		intentName := name + "_rotation_audit"
		if _, hasIntent := values[intentName]; hasIntent {
			continue
		}
		until, ok := values[name+"_previous_until"]
		if !ok {
			continue
		}
		deadline, err := time.Parse(time.RFC3339Nano, until)
		if err != nil {
			deadline, err = time.Parse(time.RFC3339, until)
		}
		if err != nil || now.Before(deadline) {
			continue
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN (?, ?)`, name+"_previous", name+"_previous_until")
		if err != nil {
			return 0, fmt.Errorf("remove expired managed secret previous value: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("count expired managed secret rows: %w", err)
		}
		if count > 0 {
			removed++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit managed secret cleanup: %w", err)
	}
	return removed, nil
}
