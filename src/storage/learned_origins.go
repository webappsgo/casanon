package storage

import (
	"context"
	"database/sql"
	"time"
)

type LearnedOrigin struct {
	Host       string
	Scheme     string
	FirstSeen  time.Time
	ObservedAt time.Time
	Source     string
}

func (s *Store) SaveLearnedOrigin(ctx context.Context, host, scheme string, observedAt time.Time) error {
	var storedScheme any
	if scheme == "http" || scheme == "https" {
		storedScheme = scheme
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO learned_origins(host, scheme, first_seen, observed_at, source) VALUES(?, ?, ?, ?, 'trusted_proxy') ON CONFLICT(host) DO UPDATE SET scheme=COALESCE(excluded.scheme, learned_origins.scheme), observed_at=excluded.observed_at WHERE learned_origins.observed_at <= ?`, host, storedScheme, observedAt.Unix(), observedAt.Unix(), observedAt.Add(-time.Minute).Unix())
	if err != nil {
		return err
	}
	return s.PruneLearnedOrigins(ctx, observedAt)
}

func (s *Store) PruneLearnedOrigins(ctx context.Context, now time.Time) error {
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM learned_origins WHERE observed_at < ?`, now.Add(-30*24*time.Hour).Unix()); err != nil {
		return err
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM learned_origins WHERE host IN (SELECT host FROM learned_origins ORDER BY observed_at DESC, host ASC LIMIT -1 OFFSET 1000)`)
	return err
}

func (s *Store) ListLearnedOrigins(ctx context.Context) (result []LearnedOrigin, err error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT host, scheme, first_seen, observed_at, source FROM learned_origins ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rows.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var item LearnedOrigin
		var scheme sql.NullString
		var firstSeen, observedAt int64
		if err := rows.Scan(&item.Host, &scheme, &firstSeen, &observedAt, &item.Source); err != nil {
			return nil, err
		}
		item.Scheme = scheme.String
		item.FirstSeen = time.Unix(firstSeen, 0).UTC()
		item.ObservedAt = time.Unix(observedAt, 0).UTC()
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) LatestLearnedOriginScheme(ctx context.Context) (string, error) {
	var scheme sql.NullString
	err := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT scheme FROM learned_origins WHERE scheme IS NOT NULL ORDER BY observed_at DESC LIMIT 1`).Scan(&scheme)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return scheme.String, err
}
