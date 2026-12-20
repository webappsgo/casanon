package storage

import (
	"context"
	"database/sql"
	"fmt"
)

func (s *Store) AdminPreferences(ctx context.Context, adminID int64) (AdminPreferences, error) {
	var preferences AdminPreferences
	var reduceMotion int
	err := s.queryRowForQuery(ctx, s.dbHandles().usersRead, `SELECT theme, font_size, reduce_motion, date_format, time_format FROM admin_preferences WHERE admin_id = ?`, adminID).Scan(
		&preferences.Theme, &preferences.FontSize, &reduceMotion, &preferences.DateFormat, &preferences.TimeFormat,
	)
	if err != nil {
		return AdminPreferences{}, fmt.Errorf("read administrator preferences: %w", err)
	}
	preferences.ReduceMotion = reduceMotion != 0
	return preferences, nil
}

func (s *Store) SaveAdminPreferences(ctx context.Context, adminID int64, preferences AdminPreferences) error {
	reduceMotion := 0
	if preferences.ReduceMotion {
		reduceMotion = 1
	}
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admin_preferences SET theme = ?, font_size = ?, reduce_motion = ?, date_format = ?, time_format = ?, updated_at = strftime('%s', 'now') WHERE admin_id = ?`,
		preferences.Theme, preferences.FontSize, reduceMotion, preferences.DateFormat, preferences.TimeFormat, adminID,
	)
	if err != nil {
		return fmt.Errorf("save administrator preferences: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check administrator preference update: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}
