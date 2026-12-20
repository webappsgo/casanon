package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type SecurityThanksAdminEntry struct {
	TrackingID  string
	Credit      string
	Visible     bool
	Severity    string
	DisclosedOn string
}

type SecurityThanksAdminUpdate struct {
	TrackingID string
	Credit     string
	Handle     string
	Visible    bool
}

func (s *Store) ListSecurityThanksAdmin(ctx context.Context, sortBy string) (entries []SecurityThanksAdminEntry, err error) {
	order := "disclosed_on"
	if sortBy == "severity" {
		order = "severity"
	}
	query := `SELECT tracking_id, credit, visible, severity, disclosed_on FROM security_thanks ORDER BY ` + order + ` DESC, tracking_id DESC`
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, query)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	entries = make([]SecurityThanksAdminEntry, 0)
	for rows.Next() {
		var entry SecurityThanksAdminEntry
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Visible, &entry.Severity, &entry.DisclosedOn); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *Store) UpdateSecurityThanks(ctx context.Context, updates []SecurityThanksAdminUpdate) error {
	if len(updates) == 0 || len(updates) > 500 {
		return errors.New("security acknowledgments update count is invalid")
	}
	seen := make(map[string]struct{}, len(updates))
	for index := range updates {
		update := &updates[index]
		update.TrackingID = strings.TrimSpace(update.TrackingID)
		update.Credit = strings.TrimSpace(update.Credit)
		update.Handle = strings.TrimSpace(update.Handle)
		if update.TrackingID == "" || len(update.TrackingID) > 32 {
			return errors.New("security acknowledgment identifier is invalid")
		}
		if _, exists := seen[update.TrackingID]; exists {
			return errors.New("security acknowledgment identifier is duplicated")
		}
		seen[update.TrackingID] = struct{}{}
		label := update.Credit
		if update.Handle != "" {
			label = update.Handle
		}
		if label == "" || len([]rune(label)) > 120 {
			return errors.New("security acknowledgment credit must be between 1 and 120 characters")
		}
		update.Credit = label
	}

	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, update := range updates {
		result, err := tx.ExecContext(ctx, `UPDATE security_thanks SET credit = ?, visible = ? WHERE tracking_id = ?`, update.Credit, update.Visible, update.TrackingID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("security acknowledgment %q: %w", update.TrackingID, sql.ErrNoRows)
		}
	}
	return tx.Commit()
}

func (s *Store) RecordSecurityThanksAdminEvent(ctx context.Context, actorID, actorIP string, count int) error {
	if count < 1 || count > 500 {
		return errors.New("security acknowledgment audit count is invalid")
	}
	return s.RecordSecurityEvent(ctx, "security.thanks_updated", actorID, actorIP, fmt.Sprintf("entries=%d at=%s", count, time.Now().UTC().Format(time.RFC3339)))
}
