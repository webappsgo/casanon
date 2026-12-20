package storage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"
)

func (s *Store) AdminTokenScopeForCheck(ctx context.Context, token string) (string, error) {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return "", ErrAdminTokenInvalid
	}
	hash := sha256.Sum256([]byte(token))
	want := []byte(hex.EncodeToString(hash[:]))
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT t.token_hash, t.expires_at, t.scope
		FROM tokens t JOIN admins a ON a.id = t.owner_id
		WHERE t.owner_type = 'admin' AND t.token_prefix = ? AND a.enabled = 1`, token[:8])
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	var matched string
	for rows.Next() {
		var storedHash, scope string
		var expires sql.NullInt64
		if err := rows.Scan(&storedHash, &expires, &scope); err != nil {
			return "", err
		}
		validScope := scope == "global" || scope == "read-write" || scope == "read" || scope == "agent"
		validExpiry := !expires.Valid || expires.Int64 > time.Now().UTC().Unix()
		if subtle.ConstantTimeCompare([]byte(storedHash), want) == 1 && validScope && validExpiry {
			matched = scope
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if matched == "" {
		return "", ErrAdminTokenInvalid
	}
	return matched, nil
}
