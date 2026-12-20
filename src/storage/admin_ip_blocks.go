package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var ErrIPBlockExists = errors.New("an active block already exists")
var ErrIPBlockNotFound = errors.New("IP block does not exist")
var ErrInvalidIPBlock = errors.New("IP block is invalid")

type ipBlockSchemaState struct {
	mu    sync.Mutex
	ready bool
}

var ipBlockSchemas sync.Map

type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
}

type IPBlockHistoryEntry struct {
	IPBlock
	ReleasedAt *time.Time `json:"released_at,omitempty"`
	Active     bool       `json:"active"`
}

type IPBlockAuditEvent struct {
	Action    string    `json:"action"`
	ActorID   string    `json:"actor_id"`
	Timestamp time.Time `json:"timestamp"`
	Details   string    `json:"details"`
}

func NormalizeIPBlock(value string) (key, ip, cidr string, err error) {
	value = strings.TrimSpace(value)
	if address, parseErr := netip.ParseAddr(value); parseErr == nil {
		if address.Zone() != "" {
			return "", "", "", ErrInvalidIPBlock
		}
		address = address.Unmap()
		bits := 128
		if address.Is4() {
			bits = 32
		}
		prefix := netip.PrefixFrom(address, bits)
		return prefix.String(), address.String(), "", nil
	}
	prefix, parseErr := netip.ParsePrefix(value)
	if parseErr != nil || prefix.Addr().Zone() != "" {
		return "", "", "", ErrInvalidIPBlock
	}
	prefix = prefix.Masked()
	address := prefix.Addr().Unmap()
	if address.Is4() && prefix.Bits() > 32 {
		return "", "", "", ErrInvalidIPBlock
	}
	if address.Is4() {
		prefix = netip.PrefixFrom(address, prefix.Bits())
	} else {
		prefix = netip.PrefixFrom(address, prefix.Bits())
	}
	key = prefix.String()
	if prefix.Bits() == prefix.Addr().BitLen() {
		return key, address.String(), "", nil
	}
	return key, address.String(), key, nil
}

func (s *Store) ensureIPBlocks(ctx context.Context) error {
	stateValue, _ := ipBlockSchemas.LoadOrStore(s, &ipBlockSchemaState{})
	state := stateValue.(*ipBlockSchemaState)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.ready {
		return nil
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS ip_blocks (id INTEGER PRIMARY KEY AUTOINCREMENT, network TEXT NOT NULL, ip TEXT NOT NULL, cidr TEXT, type TEXT NOT NULL CHECK(type IN ('temporary', 'extended', 'permanent')), reason TEXT NOT NULL, blocked_at INTEGER NOT NULL, expires_at INTEGER, offense_count INTEGER NOT NULL DEFAULT 1, auto_blocked INTEGER NOT NULL DEFAULT 0, blocked_by TEXT, released_at INTEGER)`)
	if err != nil {
		return fmt.Errorf("create IP block table: %w", err)
	}
	activeIndex := `CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_active_network ON ip_blocks(network) WHERE released_at IS NULL`
	if s.remote && s.driver == "mysql" {
		activeIndex = `CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_blocks_active_network ON ip_blocks(active_network)`
	}
	_, err = s.dbHandles().serverWrite.ExecContext(ctx, activeIndex)
	if err != nil {
		return fmt.Errorf("index active IP blocks: %w", err)
	}
	_, err = s.dbHandles().serverWrite.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ip_blocks_history ON ip_blocks(blocked_at, released_at, expires_at)`)
	if err != nil {
		return fmt.Errorf("index IP block history: %w", err)
	}
	state.ready = true
	return nil
}

func (s *Store) ListIPBlocks(ctx context.Context, now time.Time) ([]IPBlock, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return nil, err
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT ip, COALESCE(cidr, ''), type, reason, blocked_at, expires_at, offense_count, auto_blocked, COALESCE(blocked_by, '') FROM ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY blocked_at DESC, id DESC`, now.UTC().Unix())
	if err != nil {
		return nil, fmt.Errorf("list IP blocks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	blocks := make([]IPBlock, 0)
	for rows.Next() {
		block, scanErr := scanIPBlock(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		blocks = append(blocks, block)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate IP blocks: %w", err)
	}
	return blocks, nil
}

func (s *Store) CreateIPBlock(ctx context.Context, block IPBlock, network string) error {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return err
	}
	if network == "" || block.Reason == "" || block.BlockedAt.IsZero() {
		return ErrInvalidIPBlock
	}
	if _, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET released_at = ? WHERE network = ? AND released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?`, block.BlockedAt.UTC().Unix(), network, block.BlockedAt.UTC().Unix()); err != nil {
		return fmt.Errorf("release expired IP block before replacement: %w", err)
	}
	var expiry any
	if block.ExpiresAt != nil {
		expiry = block.ExpiresAt.UTC().Unix()
	}
	var cidr any
	if block.CIDR != "" {
		cidr = block.CIDR
	}
	var blockedBy any
	if block.BlockedBy != "" {
		blockedBy = block.BlockedBy
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO ip_blocks (network, ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked, blocked_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, network, block.IP, cidr, block.Type, block.Reason, block.BlockedAt.UTC().Unix(), expiry, block.OffenseCount, block.AutoBlocked, blockedBy)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique constraint") {
			return ErrIPBlockExists
		}
		return fmt.Errorf("create IP block: %w", err)
	}
	return nil
}

func (s *Store) IPBlock(ctx context.Context, value string, now time.Time) (IPBlock, bool, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return IPBlock{}, false, err
	}
	key, _, _, err := NormalizeIPBlock(value)
	if err != nil {
		return IPBlock{}, false, err
	}
	row := s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT ip, COALESCE(cidr, ''), type, reason, blocked_at, expires_at, offense_count, auto_blocked, COALESCE(blocked_by, '') FROM ip_blocks WHERE network = ? AND released_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC LIMIT 1`, key, now.UTC().Unix())
	block, err := scanIPBlock(row)
	if errors.Is(err, sql.ErrNoRows) {
		return IPBlock{}, false, nil
	}
	if err != nil {
		return IPBlock{}, false, fmt.Errorf("get IP block: %w", err)
	}
	return block, true, nil
}

func (s *Store) IPBlockHistory(ctx context.Context, value string, now time.Time) ([]IPBlockHistoryEntry, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return nil, err
	}
	key, _, _, err := NormalizeIPBlock(value)
	if err != nil {
		return nil, err
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT ip, COALESCE(cidr, ''), type, reason, blocked_at, expires_at, offense_count, auto_blocked, COALESCE(blocked_by, ''), released_at FROM ip_blocks WHERE network = ? ORDER BY blocked_at DESC, id DESC LIMIT 100`, key)
	if err != nil {
		return nil, fmt.Errorf("list IP block history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]IPBlockHistoryEntry, 0)
	for rows.Next() {
		var entry IPBlockHistoryEntry
		var blockedAt int64
		var expires, released sql.NullInt64
		var autoBlocked int
		if err := rows.Scan(&entry.IP, &entry.CIDR, &entry.Type, &entry.Reason, &blockedAt, &expires, &entry.OffenseCount, &autoBlocked, &entry.BlockedBy, &released); err != nil {
			return nil, err
		}
		entry.BlockedAt = time.Unix(blockedAt, 0).UTC()
		entry.AutoBlocked = autoBlocked != 0
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			entry.ExpiresAt = &value
		}
		if released.Valid {
			value := time.Unix(released.Int64, 0).UTC()
			entry.ReleasedAt = &value
		}
		entry.Active = entry.ReleasedAt == nil && (entry.ExpiresAt == nil || entry.ExpiresAt.After(now))
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate IP block history: %w", err)
	}
	return entries, nil
}

func (s *Store) IPBlockAuditEvents(ctx context.Context, value string, limit int) ([]IPBlockAuditEvent, error) {
	if limit < 1 || limit > 500 {
		return nil, ErrInvalidIPBlock
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT action, COALESCE(actor_id, ''), timestamp, COALESCE(details, '') FROM audit_log WHERE category = 'security' AND target_type = 'ip' AND target_id = ? AND action IN ('security.ip_blocked', 'security.ip_unblocked', 'security.ip_block_extended') ORDER BY timestamp DESC, id DESC LIMIT ?`, value, limit)
	if err != nil {
		return nil, fmt.Errorf("list IP block audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	events := make([]IPBlockAuditEvent, 0)
	for rows.Next() {
		var event IPBlockAuditEvent
		var timestamp int64
		if err := rows.Scan(&event.Action, &event.ActorID, &timestamp, &event.Details); err != nil {
			return nil, err
		}
		event.Timestamp = time.Unix(timestamp, 0).UTC()
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate IP block audit events: %w", err)
	}
	return events, nil
}

func (s *Store) RecordIPBlockAuditEvent(ctx context.Context, action, actorID, actorIP, network, details string) error {
	if action == "" || actorID == "" || network == "" {
		return errors.New("IP block audit event fields are required")
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO audit_log (category, action, actor_type, actor_id, actor_ip, target_type, target_id, details) VALUES ('security', ?, 'admin', ?, ?, 'ip', ?, ?)`, action, actorID, actorIP, network, details)
	if err != nil {
		return fmt.Errorf("record IP block audit event %s: %w", action, err)
	}
	return nil
}

func (s *Store) RecentIPBlockHistory(ctx context.Context, since, now time.Time, limit int) ([]IPBlockHistoryEntry, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 500 {
		return nil, ErrInvalidIPBlock
	}
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT ip, COALESCE(cidr, ''), type, reason, blocked_at, expires_at, offense_count, auto_blocked, COALESCE(blocked_by, ''), released_at FROM ip_blocks WHERE blocked_at >= ? AND (released_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)) ORDER BY blocked_at DESC, id DESC LIMIT ?`, since.UTC().Unix(), now.UTC().Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("list recent IP block history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]IPBlockHistoryEntry, 0)
	for rows.Next() {
		var entry IPBlockHistoryEntry
		var blockedAt int64
		var expires, released sql.NullInt64
		var autoBlocked int
		if err := rows.Scan(&entry.IP, &entry.CIDR, &entry.Type, &entry.Reason, &blockedAt, &expires, &entry.OffenseCount, &autoBlocked, &entry.BlockedBy, &released); err != nil {
			return nil, err
		}
		entry.BlockedAt = time.Unix(blockedAt, 0).UTC()
		entry.AutoBlocked = autoBlocked != 0
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			entry.ExpiresAt = &value
		}
		if released.Valid {
			value := time.Unix(released.Int64, 0).UTC()
			entry.ReleasedAt = &value
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate recent IP block history: %w", err)
	}
	return entries, nil
}

func (s *Store) UnblockIP(ctx context.Context, value string, now time.Time) (bool, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return false, err
	}
	key, _, _, err := NormalizeIPBlock(value)
	if err != nil {
		return false, err
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET released_at = ? WHERE network = ? AND released_at IS NULL`, now.UTC().Unix(), key)
	if err != nil {
		return false, fmt.Errorf("unblock IP: %w", err)
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

func (s *Store) ExtendIPBlock(ctx context.Context, value string, duration time.Duration, permanent bool, now time.Time) (IPBlock, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return IPBlock{}, err
	}
	key, _, _, err := NormalizeIPBlock(value)
	if err != nil {
		return IPBlock{}, err
	}
	var result sql.Result
	if permanent {
		result, err = s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET type = 'permanent', expires_at = NULL WHERE network = ? AND released_at IS NULL`, key)
	} else {
		result, err = s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET type = 'extended', expires_at = CASE WHEN expires_at IS NULL OR expires_at < ? THEN ? ELSE expires_at + ? END WHERE network = ? AND released_at IS NULL`, now.UTC().Unix(), now.UTC().Unix()+int64(duration.Seconds()), int64(duration.Seconds()), key)
	}
	if err != nil {
		return IPBlock{}, fmt.Errorf("update IP block: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return IPBlock{}, err
	}
	if changed == 0 {
		return IPBlock{}, ErrIPBlockNotFound
	}
	block, found, err := s.IPBlock(ctx, key, now)
	if err != nil {
		return IPBlock{}, err
	}
	if !found {
		return IPBlock{}, ErrIPBlockNotFound
	}
	return block, nil
}

func (s *Store) DeleteExpiredTemporaryIPBlocks(ctx context.Context, now time.Time) (int64, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return 0, err
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM ip_blocks WHERE released_at IS NULL AND type = 'temporary' AND expires_at IS NOT NULL AND expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("delete expired IP blocks: %w", err)
	}
	return result.RowsAffected()
}

func (s *Store) ReleaseExpiredIPBlocks(ctx context.Context, now time.Time) (int64, error) {
	if err := s.ensureIPBlocks(ctx); err != nil {
		return 0, err
	}
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `UPDATE ip_blocks SET released_at = expires_at WHERE released_at IS NULL AND type IN ('temporary', 'extended') AND expires_at IS NOT NULL AND expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("release expired IP blocks: %w", err)
	}
	return result.RowsAffected()
}

func (s *Store) LockedAdmins(ctx context.Context, now time.Time) ([]LockedAccount, error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().usersRead, `SELECT id, COALESCE(locked_until, 0) FROM admins WHERE enabled = 1 AND locked_until > ? ORDER BY locked_until, id`, now.UTC().Unix())
	if err != nil {
		return nil, fmt.Errorf("list locked administrators: %w", err)
	}
	defer func() { _ = rows.Close() }()
	accounts := make([]LockedAccount, 0)
	for rows.Next() {
		var account LockedAccount
		var expiry int64
		if err := rows.Scan(&account.ID, &expiry); err != nil {
			return nil, err
		}
		account.Kind = "admin"
		account.LockedUntil = time.Unix(expiry, 0).UTC()
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return accounts, nil
}

type LockedAccount struct {
	Kind        string    `json:"kind"`
	ID          int64     `json:"id"`
	LockedUntil time.Time `json:"locked_until"`
}

func (s *Store) UnlockAdmin(ctx context.Context, id int64) (bool, error) {
	result, err := s.dbHandles().usersWrite.ExecContext(ctx, `UPDATE admins SET locked_until = NULL, failed_attempts = 0, failed_window_start = 0, updated_at = ? WHERE id = ? AND locked_until IS NOT NULL`, time.Now().UTC().Unix(), id)
	if err != nil {
		return false, fmt.Errorf("unlock administrator: %w", err)
	}
	changed, err := result.RowsAffected()
	return changed > 0, err
}

type ipBlockScanner interface {
	Scan(dest ...any) error
}

func scanIPBlock(scanner ipBlockScanner) (IPBlock, error) {
	var block IPBlock
	var blockedAt int64
	var expires sql.NullInt64
	var autoBlocked int
	if err := scanner.Scan(&block.IP, &block.CIDR, &block.Type, &block.Reason, &blockedAt, &expires, &block.OffenseCount, &autoBlocked, &block.BlockedBy); err != nil {
		return IPBlock{}, err
	}
	block.BlockedAt = time.Unix(blockedAt, 0).UTC()
	block.AutoBlocked = autoBlocked != 0
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		block.ExpiresAt = &value
	}
	return block, nil
}
