package storage

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"time"

	"github.com/webappsgo/casanon/src/ratelimit"
)

var rateLimitOperations atomic.Uint64

type persistedRateLimit struct {
	count       int
	previous    int
	windowStart time.Time
}

func (s *Store) CheckAndIncrement(ctx context.Context, key string, now time.Time, limit ratelimit.Limit, retention time.Duration) (ratelimit.Decision, error) {
	if ctx == nil || s == nil || s.dbHandles().serverWrite == nil || key == "" || limit.Validate() != nil || retention < 2*limit.Window {
		return ratelimit.Decision{}, errors.New("invalid persistent rate limit request")
	}
	if err := ctx.Err(); err != nil {
		return ratelimit.Decision{}, err
	}
	now = time.Unix(now.Unix(), 0).UTC()
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return ratelimit.Decision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	entry := persistedRateLimit{}
	var windowStart int64
	err = tx.QueryRowContext(ctx, `SELECT count, prev_count, window_start FROM rate_limits WHERE key = ?`, key).Scan(&entry.count, &entry.previous, &windowStart)
	if errors.Is(err, sql.ErrNoRows) {
		entry.windowStart = now
	} else if err != nil {
		return ratelimit.Decision{}, err
	} else {
		entry.windowStart = time.Unix(windowStart, 0).UTC()
	}
	if !entry.windowStart.IsZero() && !entry.windowStart.Add(retention).After(now) {
		entry = persistedRateLimit{windowStart: now}
	}
	entry = advanceRateLimit(entry, now, limit.Window)
	entry.count++
	weight := float64(entry.previous)*(1-float64(now.Sub(entry.windowStart))/float64(limit.Window)) + float64(entry.count)
	decision := ratelimit.Decision{Allowed: weight <= float64(limit.Requests)}
	if !decision.Allowed {
		decision.RetryAfter = retryRateLimit(entry, now, limit)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO rate_limits (key, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET count = excluded.count, prev_count = excluded.prev_count, window_start = excluded.window_start, updated_at = excluded.updated_at`, key, entry.count, entry.previous, entry.windowStart.Unix(), now.Unix())
	if err != nil {
		return ratelimit.Decision{}, err
	}
	if rateLimitOperations.Add(1)%1024 == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM rate_limits WHERE window_start <= ?`, now.Add(-retention).Unix()); err != nil {
			return ratelimit.Decision{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return ratelimit.Decision{}, err
	}
	return decision, nil
}

func advanceRateLimit(entry persistedRateLimit, now time.Time, window time.Duration) persistedRateLimit {
	if entry.windowStart.IsZero() {
		entry.windowStart = now
	}
	if now.Before(entry.windowStart) {
		return entry
	}
	windows := int64(now.Sub(entry.windowStart) / window)
	if windows == 0 {
		return entry
	}
	if windows == 1 {
		entry.previous = entry.count
	} else {
		entry.previous = 0
	}
	entry.count = 0
	entry.windowStart = entry.windowStart.Add(time.Duration(windows) * window)
	return entry
}

func retryRateLimit(entry persistedRateLimit, now time.Time, limit ratelimit.Limit) time.Duration {
	if now.Before(entry.windowStart) {
		return time.Second
	}
	elapsed := now.Sub(entry.windowStart)
	if elapsed >= limit.Window {
		return time.Second
	}
	remaining := limit.Window - elapsed
	if entry.count > limit.Requests {
		return remaining + time.Duration(float64(limit.Window)*float64(entry.count-limit.Requests)/float64(entry.count))
	}
	if entry.previous == 0 {
		return remaining
	}
	weight := float64(entry.previous)*(1-float64(elapsed)/float64(limit.Window)) + float64(entry.count)
	wait := time.Duration(float64(limit.Window) * (weight - float64(limit.Requests)) / float64(entry.previous))
	if wait > 0 && wait < remaining {
		return wait
	}
	return remaining
}
