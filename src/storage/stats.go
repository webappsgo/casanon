package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ConnectionStats returns aggregate connection-pool counts across the server
// and user database handles.
func (s *Store) ConnectionStats() (open, inUse int) {
	if s == nil {
		return 0, 0
	}
	for _, db := range []*sql.DB{s.dbHandles().serverRead, s.dbHandles().serverWrite, s.dbHandles().usersRead, s.dbHandles().usersWrite} {
		if db == nil {
			continue
		}
		stats := db.Stats()
		open += stats.OpenConnections
		inUse += stats.InUse
	}
	return open, inUse
}

// ActiveAdminSessions returns the number of unexpired administrator sessions.
func (s *Store) ActiveAdminSessions(ctx context.Context) (int64, error) {
	if s == nil || s.dbHandles().serverRead == nil {
		return 0, nil
	}
	var count int64
	if err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT COUNT(*) FROM admin_sessions WHERE expires_at > ?`, time.Now().Unix()).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// OnlineAdminUsernames returns only the enabled administrator names with a
// valid, recently active session.
func (s *Store) OnlineAdminUsernames(ctx context.Context) ([]string, error) {
	if s == nil || s.dbHandles().serverRead == nil || s.dbHandles().usersRead == nil {
		return nil, nil
	}
	now := time.Now().Unix()
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT DISTINCT admin_id FROM admin_sessions WHERE expires_at > ? AND last_active > ?`, now, now-24*60*60)
	if err != nil {
		return nil, fmt.Errorf("query online administrator sessions: %w", err)
	}
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read online administrator session: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate online administrator sessions: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close online administrator sessions: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}
	query := `SELECT username FROM admins WHERE enabled = 1 AND id IN (` + placeholders + `) ORDER BY username COLLATE NOCASE`
	admins, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query online administrator names: %w", err)
	}
	names := make([]string, 0, len(ids))
	for admins.Next() {
		var username string
		if err := admins.Scan(&username); err != nil {
			_ = admins.Close()
			return nil, fmt.Errorf("read online administrator name: %w", err)
		}
		names = append(names, username)
	}
	if err := admins.Err(); err != nil {
		_ = admins.Close()
		return nil, fmt.Errorf("iterate online administrator names: %w", err)
	}
	if err := admins.Close(); err != nil {
		return nil, fmt.Errorf("close online administrator names: %w", err)
	}
	return names, nil
}
