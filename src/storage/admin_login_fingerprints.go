package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// RecordAdminLoginFingerprint reports whether the login used a new IP or
// device for the administrator. Device identifiers are stored as SHA-256.
func (s *Store) RecordAdminLoginFingerprint(ctx context.Context, adminID int64, ipAddress, userAgent string) (bool, error) {
	if adminID <= 0 {
		return false, errors.New("administrator ID is required")
	}
	entries := make([]struct{ kind, value string }, 0, 2)
	if ipAddress = strings.TrimSpace(ipAddress); ipAddress != "" {
		entries = append(entries, struct{ kind, value string }{"ip", ipAddress})
	}
	if userAgent = strings.TrimSpace(userAgent); userAgent != "" {
		hash := sha256.Sum256([]byte(userAgent))
		entries = append(entries, struct{ kind, value string }{"device", hex.EncodeToString(hash[:])})
	}
	if len(entries) == 0 {
		return false, nil
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	newFingerprint := false
	now := time.Now().UTC().Unix()
	for _, entry := range entries {
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO admin_login_fingerprints (admin_id, kind, fingerprint, first_seen) VALUES (?, ?, ?, ?)`, adminID, entry.kind, entry.value, now)
		if err != nil {
			return false, err
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		newFingerprint = newFingerprint || inserted == 1
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return newFingerprint, nil
}
