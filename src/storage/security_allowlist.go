package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
)

var ErrSecurityAllowlistDuplicate = errors.New("allowlist entry already exists")

type SecurityAllowlistEntry struct {
	CIDR        string    `json:"cidr"`
	Description string    `json:"description"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

func (s *Store) ListSecurityAllowlist(ctx context.Context) ([]SecurityAllowlistEntry, error) {
	if s == nil || s.dbHandles().serverRead == nil {
		return nil, errors.New("server database is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT cidr, description, added_at, added_by FROM security_allowlist ORDER BY cidr`)
	if err != nil {
		return nil, fmt.Errorf("list security allowlist: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]SecurityAllowlistEntry, 0)
	for rows.Next() {
		var entry SecurityAllowlistEntry
		var addedAt int64
		if err := rows.Scan(&entry.CIDR, &entry.Description, &addedAt, &entry.AddedBy); err != nil {
			return nil, fmt.Errorf("scan security allowlist entry: %w", err)
		}
		entry.AddedAt = time.Unix(addedAt, 0).UTC()
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate security allowlist entries: %w", err)
	}
	return entries, nil
}

func (s *Store) AddSecurityAllowlist(ctx context.Context, cidr, description, addedBy, actorID, actorIP string, now time.Time) (SecurityAllowlistEntry, error) {
	if s == nil || s.dbHandles().serverWrite == nil {
		return SecurityAllowlistEntry{}, errors.New("server database is unavailable")
	}
	normalized, err := allowlist.NormalizeCIDR(cidr)
	if err != nil {
		return SecurityAllowlistEntry{}, err
	}
	if allowlist.IsBroadRange(normalized) {
		return SecurityAllowlistEntry{}, allowlist.ErrBroadRange
	}
	description = strings.TrimSpace(description)
	if description == "" {
		description = allowlist.NoDescription
	}
	addedBy = strings.TrimSpace(addedBy)
	if addedBy == "" || strings.EqualFold(addedBy, "config") {
		return SecurityAllowlistEntry{}, errors.New("administrator identity is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	details, err := json.Marshal(map[string]string{"cidr": normalized, "description": description, "added_by": addedBy})
	if err != nil {
		return SecurityAllowlistEntry{}, fmt.Errorf("encode allowlist audit details: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return SecurityAllowlistEntry{}, fmt.Errorf("begin allowlist insert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO security_allowlist (cidr, description, added_at, added_by) VALUES (?, ?, ?, ?)`, normalized, description, now.Unix(), addedBy); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") || strings.Contains(strings.ToLower(err.Error()), "primary key") {
			return SecurityAllowlistEntry{}, ErrSecurityAllowlistDuplicate
		}
		return SecurityAllowlistEntry{}, fmt.Errorf("insert security allowlist entry: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', 'security.ip_allowlisted', 'admin', ?, ?, 'ip', ?, ?)`, actorID, actorIP, normalized, string(details)); err != nil {
		return SecurityAllowlistEntry{}, fmt.Errorf("audit security allowlist insert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return SecurityAllowlistEntry{}, fmt.Errorf("commit security allowlist insert: %w", err)
	}
	return SecurityAllowlistEntry{CIDR: normalized, Description: description, AddedAt: now, AddedBy: addedBy}, nil
}

func (s *Store) DeleteSecurityAllowlist(ctx context.Context, cidr, removedBy, actorID, actorIP string) (bool, error) {
	if s == nil || s.dbHandles().serverWrite == nil {
		return false, errors.New("server database is unavailable")
	}
	normalized, err := allowlist.NormalizeCIDR(cidr)
	if err != nil || normalized != cidr {
		return false, allowlist.ErrInvalidIP
	}
	removedBy = strings.TrimSpace(removedBy)
	if removedBy == "" {
		return false, errors.New("administrator identity is required")
	}
	details, err := json.Marshal(map[string]string{"cidr": normalized, "removed_by": removedBy})
	if err != nil {
		return false, fmt.Errorf("encode allowlist audit details: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin allowlist removal: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `DELETE FROM security_allowlist WHERE cidr = ?`, normalized)
	if err != nil {
		return false, fmt.Errorf("delete security allowlist entry: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil || deleted == 0 {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', 'security.ip_allowlist_removed', 'admin', ?, ?, 'ip', ?, ?)`, actorID, actorIP, normalized, string(details)); err != nil {
		return false, fmt.Errorf("audit security allowlist removal: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit security allowlist removal: %w", err)
	}
	return true, nil
}
