package storage

import (
	"context"
	"fmt"
)

type AdminSummary struct {
	ID       int64
	Username string
	Role     string
}

func (s *Store) EnabledAdmins(ctx context.Context) ([]AdminSummary, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, username, role FROM admins WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list enabled administrators: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var admins []AdminSummary
	for rows.Next() {
		var admin AdminSummary
		if err := rows.Scan(&admin.ID, &admin.Username, &admin.Role); err != nil {
			return nil, fmt.Errorf("scan enabled administrator: %w", err)
		}
		admins = append(admins, admin)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate enabled administrators: %w", err)
	}
	return admins, nil
}
