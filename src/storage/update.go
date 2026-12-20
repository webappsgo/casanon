package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type UpdateCheckState struct {
	ID             string
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

func (s *Store) SaveUpdateCheck(ctx context.Context, state UpdateCheckState) error {
	if state.ID != "server" || state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return fmt.Errorf("invalid update check state")
	}
	available := 0
	if state.Available {
		available = 1
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO update_check_state (id, channel, current_version, latest_version, available, checked_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET channel = excluded.channel, current_version = excluded.current_version,
		latest_version = excluded.latest_version, available = excluded.available, checked_at = excluded.checked_at`,
		state.ID, state.Channel, state.CurrentVersion, state.LatestVersion, available, state.CheckedAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("save update check state: %w", err)
	}
	return nil
}

func (s *Store) UpdateCheck(ctx context.Context) (UpdateCheckState, error) {
	var state UpdateCheckState
	var available int
	var checkedAt int64
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT id, channel, current_version, latest_version, available, checked_at FROM update_check_state WHERE id = 'server'`).Scan(
		&state.ID, &state.Channel, &state.CurrentVersion, &state.LatestVersion, &available, &checkedAt)
	if err != nil {
		return UpdateCheckState{}, err
	}
	state.Available = available != 0
	state.CheckedAt = time.Unix(checkedAt, 0).UTC()
	return state, nil
}

func (s *Store) DismissUpdate(ctx context.Context, adminID int64, version string) error {
	if adminID < 1 || version == "" {
		return fmt.Errorf("administrator and update version are required")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO update_dismissals (admin_id, version, dismissed_at) VALUES (?, ?, ?)
		ON CONFLICT(admin_id) DO UPDATE SET version = excluded.version, dismissed_at = excluded.dismissed_at`, adminID, version, time.Now().UTC().Unix())
	if err != nil {
		return fmt.Errorf("save update dismissal: %w", err)
	}
	return nil
}

func (s *Store) UpdateDismissed(ctx context.Context, adminID int64, version string) (bool, error) {
	var dismissed string
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT version FROM update_dismissals WHERE admin_id = ?`, adminID).Scan(&dismissed)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read update dismissal: %w", err)
	}
	return dismissed == version, nil
}
