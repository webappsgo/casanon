package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

func (s *Store) RememberOIDCLogoutToken(ctx context.Context, provider, jti string, expiresAt time.Time) (bool, error) {
	if provider == "" || jti == "" || !expiresAt.After(time.Now()) {
		return false, errors.New("invalid OIDC logout replay record")
	}
	hash := sha256.Sum256([]byte(jti))
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_logout_replays WHERE expires_at <= ?`, time.Now().UTC().Unix()); err != nil {
		return false, err
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO oidc_logout_replays (provider, jti_hash, expires_at) VALUES (?, ?, ?)`, provider, hex.EncodeToString(hash[:]), expiresAt.UTC().Unix())
	if err != nil {
		return false, err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return inserted == 1, nil
}
