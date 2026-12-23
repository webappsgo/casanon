package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var mirrorIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var mirrorReadTable = regexp.MustCompile(`(?i)\b(?:from|join)\s+([a-z_][a-z0-9_]*)`)

type mirrorJournalColumn struct {
	name         string
	declaredType string
	primaryOrder int
}

func ensureMirrorJournal(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_journal (
		seq INTEGER PRIMARY KEY AUTOINCREMENT,
		table_name TEXT NOT NULL,
		row_key TEXT NOT NULL,
		op TEXT NOT NULL CHECK (op IN ('insert', 'update', 'delete')),
		row_data TEXT,
		base_updated_at TEXT,
		new_updated_at TEXT,
		base_row TEXT,
		written_at TEXT NOT NULL
	)`)
	return err
}

func ensureMirrorStateColumn(ctx context.Context, db *sql.DB, name, definition string) error {
	if !mirrorIdentifier.MatchString(name) {
		return errors.New("invalid mirror state column name")
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("mirror_state")`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var ordinal, notNull, primary int
		var column, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &column, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			return err
		}
		found = found || column == name
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE mirror_state ADD COLUMN "`+name+`" `+definition)
	return err
}

func installMirrorJournalTriggers(ctx context.Context, db *sql.DB, table string) error {
	if !mirrorIdentifier.MatchString(table) || strings.HasPrefix(table, "sqlite_") {
		return errors.New("invalid mirror journal table name")
	}
	if table == "app_secrets" {
		return installAppSecretsMutationGuard(ctx, db)
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return err
	}
	var columns []mirrorJournalColumn
	for rows.Next() {
		var ordinal, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			return err
		}
		if !mirrorIdentifier.MatchString(name) {
			_ = rows.Close()
			return errors.New("invalid mirror journal column name")
		}
		columns = append(columns, mirrorJournalColumn{name: name, declaredType: strings.ToUpper(kind), primaryOrder: primary})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("mirror table %s has no columns", table)
	}
	primaryKey := make([]mirrorJournalColumn, 0)
	for _, column := range columns {
		if column.primaryOrder > 0 {
			primaryKey = append(primaryKey, column)
		}
	}
	sort.Slice(primaryKey, func(left, right int) bool { return primaryKey[left].primaryOrder < primaryKey[right].primaryOrder })
	if len(primaryKey) == 0 {
		return fmt.Errorf("mirror table %s has no primary key", table)
	}
	for _, operation := range []string{"insert", "update", "delete"} {
		triggerName := "mirror_journal_" + table + "_" + operation
		if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+triggerName+`"`); err != nil {
			return err
		}
		trigger, err := mirrorJournalTriggerSQL(table, triggerName, operation, columns, primaryKey)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, trigger); err != nil {
			return err
		}
	}
	return nil
}

func installAppSecretsMutationGuard(ctx context.Context, db *sql.DB) error {
	for _, operation := range []string{"INSERT", "UPDATE", "DELETE"} {
		name := "mirror_guard_app_secrets_" + strings.ToLower(operation)
		if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+name+`"`); err != nil {
			return err
		}
		statement := `CREATE TRIGGER "` + name + `" BEFORE ` + operation + ` ON "app_secrets"
WHEN COALESCE((SELECT degraded FROM mirror_state WHERE id = 1), 0) = 1
 AND COALESCE((SELECT syncing FROM mirror_state WHERE id = 1), 0) = 0
BEGIN
  SELECT RAISE(ABORT, 'application secret mutation is unavailable while database is degraded');
END`
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func mirrorJournalTriggerSQL(table, triggerName, operation string, columns, primaryKey []mirrorJournalColumn) (string, error) {
	if !mirrorIdentifier.MatchString(table) || !mirrorIdentifier.MatchString(triggerName) || (operation != "insert" && operation != "update" && operation != "delete") {
		return "", errors.New("invalid mirror journal trigger identifier")
	}
	image := func(alias string) string {
		parts := make([]string, 0, len(columns)*2)
		for _, column := range columns {
			parts = append(parts, "'"+column.name+"'")
			reference := alias + `."` + column.name + `"`
			if strings.Contains(column.declaredType, "BLOB") {
				reference = `CASE WHEN ` + reference + ` IS NULL THEN NULL ELSE 'hex:' || hex(` + alias + `."` + column.name + `") END`
			}
			parts = append(parts, reference)
		}
		return `json_object(` + strings.Join(parts, ",") + `)`
	}
	keyImage := func(alias string) string {
		parts := make([]string, 0, len(primaryKey)*2)
		for _, column := range primaryKey {
			parts = append(parts, "'"+column.name+"'", alias+`."`+column.name+`"`)
		}
		return `json_object(` + strings.Join(parts, ",") + `)`
	}
	updatedAt := "NULL"
	for _, column := range columns {
		if column.name == "updated_at" {
			updatedAt = `NEW."updated_at"`
			break
		}
	}
	baseUpdatedAt := "NULL"
	if updatedAt != "NULL" {
		baseUpdatedAt = `OLD."updated_at"`
	}
	rowData, baseRow := "NULL", "NULL"
	keyAlias := "NEW"
	if operation == "insert" {
		rowData = image("NEW")
	} else {
		keyAlias = "OLD"
		baseRow = image("OLD")
		if operation == "update" {
			rowData = image("NEW")
		}
	}
	if operation == "insert" {
		baseUpdatedAt = "NULL"
	}
	if operation == "delete" {
		updatedAt = "NULL"
	}
	return `CREATE TRIGGER "` + triggerName + `" AFTER ` + strings.ToUpper(operation) + ` ON "` + table + `"
WHEN COALESCE((SELECT syncing FROM mirror_state WHERE id = 1), 0) = 0
BEGIN
  INSERT INTO mirror_journal (table_name, row_key, op, row_data, base_updated_at, new_updated_at, base_row, written_at)
  VALUES ('` + table + `', ` + keyImage(keyAlias) + `, '` + operation + `', ` + rowData + `, ` + baseUpdatedAt + `, ` + updatedAt + `, ` + baseRow + `, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
END`, nil
}

type localMirror struct {
	db                    *sql.DB
	readDB                *sql.DB
	path                  string
	key                   []byte
	interval              time.Duration
	maxAge                time.Duration
	mu                    sync.Mutex
	replayMu              sync.Mutex
	lastSync              time.Time
	lastDegradedLog       time.Time
	degradedEventRecorded bool
	dirty                 bool
	stop                  context.CancelFunc
	done                  chan struct{}
}

type MirrorStatus struct {
	Enabled        bool
	Ready          bool
	Dirty          bool
	Degraded       bool
	Syncing        bool
	Recovering     bool
	JournalEntries int
	Path           string
	SyncedAt       time.Time
}

func (s *Store) LocalMirrorStatus(ctx context.Context) MirrorStatus {
	if s == nil || !s.remote || s.mirror == nil {
		return MirrorStatus{}
	}
	status := MirrorStatus{Enabled: true, Path: s.mirror.path}
	s.mirror.mu.Lock()
	status.Dirty = s.mirror.dirty
	status.SyncedAt = s.mirror.lastSync
	s.mirror.mu.Unlock()
	var ready, dirty, degraded, syncing int
	var syncedAt string
	if err := s.mirror.db.QueryRowContext(ctx, `SELECT ready, synced_at, dirty, degraded, syncing FROM mirror_state WHERE id = 1`).Scan(&ready, &syncedAt, &dirty, &degraded, &syncing); err == nil {
		if status.SyncedAt.IsZero() {
			status.SyncedAt, _ = time.Parse(time.RFC3339Nano, syncedAt)
		}
		status.Dirty = status.Dirty || dirty != 0
		status.Degraded = degraded != 0
		status.Syncing = syncing != 0
		status.Recovering = status.Degraded && status.Syncing
		status.Ready = ready == 1 && !status.Dirty
	}
	_ = s.mirror.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&status.JournalEntries)
	return status
}

// MirrorTableFresh reports whether a mirrored table has a complete snapshot
// newer than the configured maximum age and has no pending dirty mark.
func (s *Store) MirrorTableFresh(ctx context.Context, table string) bool {
	if s == nil || s.mirror == nil || !mirrorIdentifier.MatchString(table) {
		return false
	}
	if !s.LocalMirrorStatus(ctx).Ready {
		return false
	}
	var syncedAt string
	var dirty int
	if err := s.mirror.db.QueryRowContext(ctx, `SELECT synced_at, dirty FROM cache_meta WHERE table_name = ?`, table).Scan(&syncedAt, &dirty); err != nil || dirty != 0 {
		return false
	}
	stamp, err := time.Parse(time.RFC3339Nano, syncedAt)
	return err == nil && time.Since(stamp) <= s.mirror.maxAge
}

func (s *Store) decodeMirrorSecret(value string) (string, error) {
	if s == nil || s.mirror == nil || !strings.HasPrefix(value, "enc:v1:") {
		return value, nil
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", errors.New("local mirror application secret is malformed")
	}
	plaintext, err := decryptAESGCM(s.mirror.key, ciphertext)
	if err != nil {
		return "", errors.New("local mirror application secret cannot be decrypted")
	}
	return string(plaintext), nil
}

func (s *Store) readDBForQuery(ctx context.Context, remoteDB *sql.DB, query string) *sql.DB {
	if s == nil || s.mirror == nil || !s.remote || s.IsDegraded() {
		return remoteDB
	}
	matches := mirrorReadTable.FindAllStringSubmatch(query, -1)
	if len(matches) == 0 {
		return remoteDB
	}
	for _, match := range matches {
		table := strings.Trim(match[1], `"`)
		if table == "app_secrets" || table == "rate_limits" || !s.MirrorTableFresh(ctx, table) {
			return remoteDB
		}
	}
	return s.mirror.readDB
}

type mirrorFallbackRow struct {
	row             *sql.Row
	store           *Store
	ctx             context.Context
	remoteDB        *sql.DB
	query           string
	args            []any
	retryRemote     bool
	switchOnFailure bool
}

func (row *mirrorFallbackRow) Scan(dest ...any) error {
	err := row.row.Scan(dest...)
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if row.retryRemote {
		return row.remoteDB.QueryRowContext(row.ctx, row.query, row.args...).Scan(dest...)
	}
	if row.switchOnFailure && isDatabaseConnectionFailure(err) {
		if switchErr := row.store.switchToMirror(row.ctx, err); switchErr != nil {
			return errors.Join(err, switchErr)
		}
		return row.store.mirror.readDB.QueryRowContext(row.ctx, row.query, row.args...).Scan(dest...)
	}
	return err
}

func (s *Store) queryRowForQuery(ctx context.Context, remoteDB *sql.DB, query string, args ...any) *mirrorFallbackRow {
	selected := s.readDBForQuery(ctx, remoteDB, query)
	return &mirrorFallbackRow{
		row: selected.QueryRowContext(ctx, query, args...), store: s, ctx: ctx, remoteDB: remoteDB,
		query: query, args: args, retryRemote: selected != remoteDB && !s.IsDegraded(),
		switchOnFailure: selected == remoteDB && s.remote && !s.IsDegraded(),
	}
}

func (s *Store) queryRowsForQuery(ctx context.Context, remoteDB *sql.DB, query string, args ...any) (*sql.Rows, error) {
	selected := s.readDBForQuery(ctx, remoteDB, query)
	rows, err := selected.QueryContext(ctx, query, args...)
	if err != nil && selected != remoteDB && !s.IsDegraded() {
		return remoteDB.QueryContext(ctx, query, args...)
	}
	if err != nil && selected == remoteDB && s.remote && !s.IsDegraded() && isDatabaseConnectionFailure(err) {
		if switchErr := s.switchToMirror(ctx, err); switchErr != nil {
			return nil, errors.Join(err, switchErr)
		}
		return s.mirror.readDB.QueryContext(ctx, query, args...)
	}
	return rows, err
}

func (s *Store) switchToMirror(ctx context.Context, cause error) error {
	if s == nil || !s.remote || s.mirror == nil {
		return errors.New("no local SQLite mirror is available")
	}
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	if s.IsDegraded() {
		return nil
	}
	if err := s.activateMirror(ctx); err != nil {
		return err
	}
	s.reportMirrorDegraded(ctx, cause)
	return nil
}

func isDatabaseConnectionFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"connection refused", "connection reset", "connection closed", "server closed the connection",
		"broken pipe", "network is unreachable", "no connection", "server has gone away",
		"server lost", "transport-level error", "i/o timeout", "dial tcp", "connection timed out", "database is closed",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (m *localMirror) handles() databaseHandles {
	return databaseHandles{serverRead: m.readDB, serverWrite: m.db, usersRead: m.readDB, usersWrite: m.db}
}

func (s *Store) IsDegraded() bool {
	if s == nil || !s.remote || s.mirror == nil {
		return false
	}
	var degraded int
	if err := s.mirror.db.QueryRow(`SELECT degraded FROM mirror_state WHERE id = 1`).Scan(&degraded); err != nil {
		return false
	}
	return degraded == 1
}

func (s *Store) activateMirror(ctx context.Context) error {
	status := s.LocalMirrorStatus(ctx)
	if !status.Ready {
		return errors.New("local SQLite mirror has no complete clean snapshot")
	}
	if _, err := s.mirror.db.ExecContext(ctx, `UPDATE mirror_state SET degraded = 1 WHERE id = 1`); err != nil {
		return err
	}
	s.setActiveHandles(s.mirror.handles())
	return nil
}

func (s *Store) reportMirrorDegraded(ctx context.Context, cause error) {
	if s == nil || s.mirror == nil {
		return
	}
	now := time.Now().UTC()
	s.mirror.mu.Lock()
	if !s.mirror.lastDegradedLog.IsZero() && now.Sub(s.mirror.lastDegradedLog) < 15*time.Minute {
		s.mirror.mu.Unlock()
		return
	}
	s.mirror.lastDegradedLog = now
	recordEvent := !s.mirror.degradedEventRecorded
	s.mirror.degradedEventRecorded = true
	s.mirror.mu.Unlock()
	slog.Error("Database degraded: the remote database is unreachable; running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", "error", cause)
	if recordEvent {
		if err := s.RecordSystemEvent(ctx, "db.degraded", `{"reason":"remote_unreachable"}`); err != nil {
			slog.Error("record database degraded audit event", "error", err)
		}
	}
}

func (s *Store) activatePrimary(ctx context.Context) error {
	if s.serverRead == nil || s.serverWrite == nil || s.usersRead == nil || s.usersWrite == nil {
		return errors.New("remote database handles are unavailable")
	}
	if _, err := s.replayMirrorJournal(ctx); err != nil {
		return err
	}
	if err := s.syncLocalMirror(ctx); err != nil {
		return err
	}
	if _, err := s.mirror.db.ExecContext(ctx, `UPDATE mirror_state SET degraded = 0 WHERE id = 1`); err != nil {
		return err
	}
	s.setActiveHandles(databaseHandles{serverRead: s.serverRead, serverWrite: s.serverWrite, usersRead: s.usersRead, usersWrite: s.usersWrite})
	s.mirror.mu.Lock()
	s.mirror.degradedEventRecorded = false
	s.mirror.lastDegradedLog = time.Time{}
	s.mirror.mu.Unlock()
	if err := s.RecordSystemEvent(ctx, "db.recovered", `{"source":"remote_database"}`); err != nil {
		slog.Error("record database recovered audit event", "error", err)
	}
	return nil
}

type mirrorJournalEntry struct {
	seq           int64
	table         string
	op            string
	rowKey        map[string]any
	rowData       map[string]any
	baseRow       map[string]any
	baseUpdatedAt sql.NullString
}

func (s *Store) replayMirrorJournal(ctx context.Context) (int, error) {
	if s == nil || !s.remote || s.mirror == nil {
		return 0, nil
	}
	s.mirror.replayMu.Lock()
	defer s.mirror.replayMu.Unlock()
	conflicts := 0
	for {
		entry, err := s.firstMirrorJournalEntry(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return conflicts, nil
		}
		if err != nil {
			return conflicts, err
		}
		remote, err := s.remoteForMirrorTable(ctx, entry.table)
		if err != nil {
			return conflicts, err
		}
		tx, err := remote.BeginTx(ctx, nil)
		if err != nil {
			return conflicts, err
		}
		current, exists, err := s.readMirrorRemoteRow(ctx, tx, entry.table, entry.rowKey)
		if err != nil {
			_ = tx.Rollback()
			return conflicts, fmt.Errorf("read remote row for mirror journal seq %d: %w", entry.seq, err)
		}
		if exists {
			current, err = s.normalizeMirrorRow(ctx, entry.table, current)
			if err != nil {
				_ = tx.Rollback()
				return conflicts, err
			}
		}
		applied := entry.op == "delete" && !exists || entry.op != "delete" && exists && mirrorRowsEqual(current, entry.rowData)
		apply := applied
		conflict := false
		if !applied {
			if entry.op == "insert" {
				apply = !exists
			} else if exists {
				if entry.baseUpdatedAt.Valid {
					apply = mirrorValueString(current["updated_at"]) == entry.baseUpdatedAt.String
				} else {
					apply = mirrorRowsEqual(current, entry.baseRow)
				}
			}
			conflict = !apply
		}
		if apply && !applied {
			if err := s.applyMirrorJournalEntry(ctx, tx, entry, current, exists); err != nil {
				_ = tx.Rollback()
				return conflicts, fmt.Errorf("apply mirror journal seq %d to remote: %w", entry.seq, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return conflicts, fmt.Errorf("commit mirror journal seq %d: %w", entry.seq, err)
		}
		if _, err := s.mirror.db.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq = ?`, entry.seq); err != nil {
			return conflicts, fmt.Errorf("remove committed mirror journal seq %d: %w", entry.seq, err)
		}
		if conflict {
			conflicts++
			slog.Warn("remote row kept after local mirror conflict", "table", entry.table, "seq", entry.seq)
			localUpdatedAt := mirrorValueString(entry.rowData["updated_at"])
			remoteUpdatedAt := mirrorValueString(current["updated_at"])
			details, marshalErr := json.Marshal(map[string]string{
				"table":             entry.table,
				"row_key":           mirrorJournalRowKeyString(entry.rowKey),
				"local_updated_at":  localUpdatedAt,
				"remote_updated_at": remoteUpdatedAt,
			})
			if marshalErr != nil {
				return conflicts, fmt.Errorf("encode mirror conflict audit details: %w", marshalErr)
			}
			if auditErr := s.RecordSystemEvent(ctx, "db.sync_conflict", string(details)); auditErr != nil {
				return conflicts, fmt.Errorf("record mirror conflict audit event: %w", auditErr)
			}
		}
	}
}

func mirrorJournalRowKeyString(rowKey map[string]any) string {
	encoded, err := json.Marshal(rowKey)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func (s *Store) firstMirrorJournalEntry(ctx context.Context) (mirrorJournalEntry, error) {
	var entry mirrorJournalEntry
	var rowKey string
	var rowData, baseRow sql.NullString
	err := s.mirror.db.QueryRowContext(ctx, `SELECT seq, table_name, op, row_key, row_data, base_updated_at, base_row FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(
		&entry.seq, &entry.table, &entry.op, &rowKey, &rowData, &entry.baseUpdatedAt, &baseRow)
	if err != nil {
		return mirrorJournalEntry{}, err
	}
	if !mirrorIdentifier.MatchString(entry.table) || (entry.op != "insert" && entry.op != "update" && entry.op != "delete") {
		return mirrorJournalEntry{}, errors.New("mirror journal contains an invalid table or operation")
	}
	if err := decodeMirrorJSON(rowKey, &entry.rowKey); err != nil || len(entry.rowKey) == 0 {
		return mirrorJournalEntry{}, errors.New("mirror journal contains an invalid row key")
	}
	if rowData.Valid {
		if err := decodeMirrorJSON(rowData.String, &entry.rowData); err != nil {
			return mirrorJournalEntry{}, errors.New("mirror journal contains invalid row data")
		}
	}
	if baseRow.Valid {
		if err := decodeMirrorJSON(baseRow.String, &entry.baseRow); err != nil {
			return mirrorJournalEntry{}, errors.New("mirror journal contains an invalid base row")
		}
	}
	return entry, nil
}

func decodeMirrorJSON(encoded string, destination *map[string]any) error {
	decoder := json.NewDecoder(strings.NewReader(encoded))
	decoder.UseNumber()
	return decoder.Decode(destination)
}

func (s *Store) remoteForMirrorTable(ctx context.Context, table string) (*sql.DB, error) {
	for _, candidate := range []struct {
		db     *sql.DB
		prefix string
	}{{s.serverRead, "srv_"}, {s.usersRead, "usr_"}} {
		query, err := remoteMirrorTableQuery(s.driver, candidate.prefix)
		if err != nil {
			return nil, err
		}
		rows, err := candidate.db.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		found := false
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if name == candidate.prefix+table {
				found = true
			}
		}
		rowsErr := rows.Err()
		closeErr := rows.Close()
		if rowsErr != nil {
			return nil, rowsErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if found {
			if candidate.prefix == "srv_" {
				return s.serverWrite, nil
			}
			return s.usersWrite, nil
		}
	}
	return nil, fmt.Errorf("mirror journal table %s is not present in either remote namespace", table)
}

func (s *Store) readMirrorRemoteRow(ctx context.Context, tx *sql.Tx, table string, key map[string]any) (map[string]any, bool, error) {
	columnTypes, err := s.mirrorColumnTypes(ctx, table)
	if err != nil {
		return nil, false, err
	}
	keys := sortedMirrorKeys(key)
	conditions := make([]string, len(keys))
	arguments := make([]any, len(keys))
	for index, column := range keys {
		if !mirrorIdentifier.MatchString(column) {
			return nil, false, errors.New("mirror journal contains an invalid key column")
		}
		conditions[index] = column + " = ?"
		arguments[index] = databaseMirrorValue(key[column], strings.Contains(columnTypes[column], "BLOB"))
	}
	rows, err := tx.QueryContext(ctx, `SELECT * FROM `+table+` WHERE `+strings.Join(conditions, " AND "), arguments...)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	columns, err := rows.Columns()
	if err != nil {
		return nil, false, err
	}
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for index := range values {
		destinations[index] = &values[index]
	}
	if err := rows.Scan(destinations...); err != nil {
		return nil, false, err
	}
	if rows.Next() {
		return nil, false, errors.New("mirror journal key returned more than one remote row")
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	row := make(map[string]any, len(columns))
	for index, column := range columns {
		row[column] = values[index]
	}
	return row, true, nil
}

func (s *Store) applyMirrorJournalEntry(ctx context.Context, tx *sql.Tx, entry mirrorJournalEntry, current map[string]any, exists bool) error {
	columnTypes, err := s.mirrorColumnTypes(ctx, entry.table)
	if err != nil {
		return err
	}
	if entry.op == "delete" {
		keys := sortedMirrorKeys(entry.rowKey)
		conditions := make([]string, len(keys))
		arguments := make([]any, len(keys))
		for index, column := range keys {
			conditions[index] = column + " = ?"
			arguments[index] = databaseMirrorValue(entry.rowKey[column], strings.Contains(columnTypes[column], "BLOB"))
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM `+entry.table+` WHERE `+strings.Join(conditions, " AND "), arguments...)
		return err
	}
	columns := sortedMirrorKeys(entry.rowData)
	if len(columns) == 0 {
		return errors.New("mirror journal upsert has no row data")
	}
	for _, column := range columns {
		if !mirrorIdentifier.MatchString(column) {
			return errors.New("mirror journal contains an invalid row column")
		}
	}
	if exists {
		keys := sortedMirrorKeys(entry.rowKey)
		set := make([]string, len(columns))
		arguments := make([]any, 0, len(columns)+len(keys))
		for index, column := range columns {
			set[index] = column + " = ?"
			arguments = append(arguments, databaseMirrorValue(entry.rowData[column], strings.Contains(columnTypes[column], "BLOB")))
		}
		conditions := make([]string, len(keys))
		for index, column := range keys {
			conditions[index] = column + " = ?"
			arguments = append(arguments, databaseMirrorValue(entry.rowKey[column], strings.Contains(columnTypes[column], "BLOB")))
		}
		_, err := tx.ExecContext(ctx, `UPDATE `+entry.table+` SET `+strings.Join(set, ", ")+` WHERE `+strings.Join(conditions, " AND "), arguments...)
		return err
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	arguments := make([]any, len(columns))
	for index, column := range columns {
		if !mirrorIdentifier.MatchString(column) {
			return errors.New("mirror journal contains an invalid row column")
		}
		quoted[index], placeholders[index] = column, "?"
		arguments[index] = databaseMirrorValue(entry.rowData[column], strings.Contains(columnTypes[column], "BLOB"))
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO `+entry.table+` (`+strings.Join(quoted, ", ")+`) VALUES (`+strings.Join(placeholders, ", ")+`)`, arguments...)
	return err
}

func mirrorRowsEqual(left, right map[string]any) bool {
	if len(left) != len(right) {
		return false
	}
	for key, leftValue := range left {
		rightValue, ok := right[key]
		if !ok || mirrorValueString(leftValue) != mirrorValueString(rightValue) {
			return false
		}
	}
	return true
}

func (s *Store) normalizeMirrorRow(ctx context.Context, table string, row map[string]any) (map[string]any, error) {
	columnTypes, err := s.mirrorColumnTypes(ctx, table)
	if err != nil {
		return nil, err
	}
	for column, value := range row {
		if bytes, ok := value.([]byte); ok {
			if strings.Contains(columnTypes[column], "BLOB") {
				row[column] = "hex:" + hex.EncodeToString(bytes)
			} else {
				row[column] = string(bytes)
			}
		}
	}
	return row, nil
}

func (s *Store) mirrorColumnTypes(ctx context.Context, table string) (map[string]string, error) {
	if !mirrorIdentifier.MatchString(table) {
		return nil, errors.New("invalid mirror table name")
	}
	rows, err := s.mirror.db.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	types := make(map[string]string)
	for rows.Next() {
		var ordinal, notNull, primary int
		var column, kind string
		var defaultValue any
		if err := rows.Scan(&ordinal, &column, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		types[column] = strings.ToUpper(kind)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return types, nil
}

func mirrorValueString(value any) string {
	switch typed := value.(type) {
	case nil:
		return "<null>"
	case []byte:
		return "hex:" + fmt.Sprintf("%x", typed)
	case time.Time:
		return typed.UTC().Format(time.RFC3339Nano)
	case json.Number:
		return typed.String()
	case int64:
		return strconv.FormatInt(typed, 10)
	case int:
		return strconv.Itoa(typed)
	case float64:
		return strconv.FormatFloat(typed, 'g', -1, 64)
	default:
		return fmt.Sprint(value)
	}
}

func databaseMirrorValue(value any, binary bool) any {
	switch typed := value.(type) {
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return integer
		}
		if decimal, err := typed.Float64(); err == nil {
			return decimal
		}
		return typed.String()
	case string:
		if binary {
			if strings.HasPrefix(typed, "hex:") {
				if decoded, err := hex.DecodeString(strings.TrimPrefix(typed, "hex:")); err == nil {
					return decoded
				}
			}
		}
	}
	return value
}

func sortedMirrorKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// openLocalMirror creates the single-file SQLite cache for a remote primary.
func (s *Store) openLocalMirror(ctx context.Context, path string, options DatabaseOptions) error {
	if s == nil || !s.remote {
		return nil
	}
	if options.CachePath != "" {
		path = options.CachePath
	}
	if !filepath.IsAbs(path) {
		return errors.New("local SQLite mirror path must be absolute")
	}
	if len(options.EncryptionKey) != 32 {
		return errors.New("local SQLite mirror requires a 32-byte security encryption key")
	}
	interval := options.CacheSyncInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	maxAge := options.CacheMaxAge
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	if err := prepareLocalMirrorPath(path); err != nil {
		return err
	}
	read, write, err := openPair(path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("secure local mirror file: %w", err)
	}
	var hasMirrorState int
	if err := read.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'mirror_state'`).Scan(&hasMirrorState); err != nil {
		_ = read.Close()
		_ = write.Close()
		return err
	}
	if hasMirrorState > 0 {
		if err := ensureMirrorStateColumn(ctx, write, "syncing", `INTEGER NOT NULL DEFAULT 0`); err != nil {
			_ = read.Close()
			_ = write.Close()
			return fmt.Errorf("upgrade local mirror synchronization guard: %w", err)
		}
		if _, err := write.ExecContext(ctx, `UPDATE mirror_state SET syncing = 1 WHERE id = 1`); err != nil {
			_ = read.Close()
			_ = write.Close()
			return fmt.Errorf("suppress journal during local mirror schema check: %w", err)
		}
	}
	cacheStore := &Store{serverRead: read, serverWrite: write, usersRead: read, usersWrite: write, driver: "sqlite"}
	if err := cacheStore.migrate(ctx); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("migrate local mirror schema: %w", err)
	}
	if _, err := write.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("create local mirror metadata: %w", err)
	}
	if _, err := write.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_state (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL DEFAULT 0, synced_at TEXT NOT NULL DEFAULT '', dirty INTEGER NOT NULL DEFAULT 0)`); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("create local mirror state: %w", err)
	}
	for _, column := range []struct{ name, definition string }{
		{"syncing", `INTEGER NOT NULL DEFAULT 0`},
		{"degraded", `INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := ensureMirrorStateColumn(ctx, write, column.name, column.definition); err != nil {
			_ = read.Close()
			_ = write.Close()
			return fmt.Errorf("upgrade local mirror state: %w", err)
		}
	}
	if err := ensureMirrorJournal(ctx, write); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("initialize local mirror journal: %w", err)
	}
	if _, err := write.ExecContext(ctx, `INSERT INTO mirror_state (id, ready, synced_at, dirty) VALUES (1, 0, '', 0) ON CONFLICT(id) DO NOTHING`); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("initialize local mirror state: %w", err)
	}
	if _, err := write.ExecContext(ctx, `UPDATE mirror_state SET syncing = 0 WHERE id = 1`); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("reset local mirror synchronization state: %w", err)
	}
	if err := installExistingMirrorTriggers(ctx, write); err != nil {
		_ = read.Close()
		_ = write.Close()
		return fmt.Errorf("install local mirror journal triggers: %w", err)
	}
	s.mirror = &localMirror{db: write, readDB: read, path: path, key: append([]byte(nil), options.EncryptionKey...), interval: interval, maxAge: maxAge, done: make(chan struct{})}
	if !s.primaryUnavailable && s.serverRead != nil && s.serverWrite != nil && s.usersRead != nil && s.usersWrite != nil {
		if err := s.syncLocalMirror(ctx); err != nil {
			s.mirror.mu.Lock()
			s.mirror.dirty = true
			s.mirror.mu.Unlock()
		}
	} else if status := s.LocalMirrorStatus(ctx); status.Ready {
		if err := s.activateMirror(ctx); err != nil {
			_ = read.Close()
			_ = write.Close()
			return err
		}
	} else {
		_ = read.Close()
		_ = write.Close()
		return errors.New("no complete local SQLite mirror is available")
	}
	background, cancel := context.WithCancel(context.Background())
	s.mirror.stop = cancel
	go s.runMirrorSync(background)
	return nil
}

func prepareLocalMirrorPath(path string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create local mirror directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure local mirror directory: %w", err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect local mirror file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("local mirror path must be a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure local mirror file: %w", err)
	}
	return nil
}

func installExistingMirrorTriggers(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, table := range tables {
		switch table {
		case "cache_meta", "mirror_state", "mirror_journal", "rate_limits":
			continue
		}
		if err := installMirrorJournalTriggers(ctx, db, table); err != nil {
			return fmt.Errorf("install triggers for %s: %w", table, err)
		}
	}
	return nil
}

func (s *Store) runMirrorSync(ctx context.Context) {
	defer close(s.mirror.done)
	ticker := time.NewTicker(s.mirror.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			operation, cancel := context.WithTimeout(ctx, 20*time.Second)
			if err := s.CheckDatabase(operation); err != nil && !s.IsDegraded() && !errors.Is(err, ErrDatabaseDegraded) && !errors.Is(err, ErrMirrorJournalPending) {
				s.mirror.mu.Lock()
				s.mirror.dirty = true
				cleanup, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = s.mirror.db.ExecContext(cleanup, `UPDATE mirror_state SET ready = 0, dirty = 1 WHERE id = 1`)
				cleanupCancel()
				s.mirror.mu.Unlock()
			}
			cancel()
		}
	}
}

func (s *Store) syncLocalMirror(ctx context.Context) error {
	if s == nil || !s.remote || s.mirror == nil {
		return nil
	}
	s.mirror.mu.Lock()
	defer s.mirror.mu.Unlock()
	if _, err := s.mirror.db.ExecContext(ctx, `UPDATE mirror_state SET ready = 0, syncing = 1 WHERE id = 1`); err != nil {
		return err
	}
	syncComplete := false
	defer func() {
		if !syncComplete {
			cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = s.mirror.db.ExecContext(cleanup, `UPDATE mirror_state SET ready = 0, dirty = 1, syncing = 0 WHERE id = 1`)
			cancel()
		}
	}()
	completed := make(map[string]bool)
	if err := s.syncMirrorNamespace(ctx, s.serverRead, "srv_", completed); err != nil {
		return err
	}
	if err := s.syncMirrorNamespace(ctx, s.usersRead, "usr_", completed); err != nil {
		return err
	}
	if err := s.pruneAbsentMirrorTables(ctx, completed); err != nil {
		return err
	}
	if err := s.ensureMirrorTablesComplete(ctx, completed); err != nil {
		return err
	}
	syncedAt := time.Now().UTC()
	if _, err := s.mirror.db.ExecContext(ctx, `UPDATE mirror_state SET ready = 1, synced_at = ?, dirty = 0, syncing = 0 WHERE id = 1`, syncedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	syncComplete = true
	s.mirror.lastSync = syncedAt
	s.mirror.dirty = false
	return nil
}

func (s *Store) syncMirrorNamespace(ctx context.Context, remote *sql.DB, prefix string, completed map[string]bool) error {
	tableQuery, err := remoteMirrorTableQuery(s.driver, prefix)
	if err != nil {
		return err
	}
	rows, err := remote.QueryContext(ctx, tableQuery)
	if err != nil {
		return fmt.Errorf("list %s mirror tables: %w", prefix, err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		if !strings.HasPrefix(table, prefix) || !mirrorIdentifier.MatchString(table) {
			_ = rows.Close()
			return errors.New("remote database returned an invalid mirror table name")
		}
		tables = append(tables, strings.TrimPrefix(table, prefix))
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	requiredTable := "app_secrets"
	if prefix == "usr_" {
		requiredTable = "admins"
	}
	foundRequired := false
	for _, table := range tables {
		if strings.TrimPrefix(table, prefix) == requiredTable {
			foundRequired = true
			break
		}
	}
	if !foundRequired {
		return fmt.Errorf("remote %s namespace is missing required table %s%s", prefix, prefix, requiredTable)
	}
	for _, table := range tables {
		if table == "rate_limits" {
			continue
		}
		if err := s.replaceMirrorTable(ctx, remote, prefix, table); err != nil {
			return err
		}
		completed[table] = true
	}
	return nil
}

func (s *Store) pruneAbsentMirrorTables(ctx context.Context, completed map[string]bool) error {
	rows, err := s.mirror.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return err
	}
	var localTables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			_ = rows.Close()
			return err
		}
		localTables = append(localTables, table)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var candidates []string
	for _, table := range localTables {
		if !mirrorIdentifier.MatchString(table) || completed[table] {
			continue
		}
		switch table {
		case "rate_limits", "cache_meta", "mirror_state", "mirror_journal":
			continue
		}
		var tracked int
		if err := s.mirror.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cache_meta WHERE table_name = ?`, table).Scan(&tracked); err != nil {
			return err
		}
		if tracked > 0 {
			candidates = append(candidates, table)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	tx, err := s.mirror.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, table := range candidates {
		if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS "`+table+`"`); err != nil {
			return fmt.Errorf("remove stale mirror table %s: %w", table, err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cache_meta WHERE table_name = ?`, table); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func (s *Store) ensureMirrorTablesComplete(ctx context.Context, completed map[string]bool) error {
	rows, err := s.mirror.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return fmt.Errorf("list required local mirror tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return err
		}
		switch table {
		case "rate_limits", "cache_meta", "mirror_state", "mirror_journal":
			continue
		}
		if !completed[table] {
			return fmt.Errorf("required local mirror table %s has not completed sync", table)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return nil
}

func remoteMirrorTableQuery(driverName, prefix string) (string, error) {
	switch driverName {
	case "postgres":
		return `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' AND left(table_name, 4) = '` + prefix + `' ORDER BY table_name`, nil
	case "mysql":
		return `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' AND left(table_name, 4) = '` + prefix + `' ORDER BY table_name`, nil
	case "mssql":
		return `SELECT name FROM sys.tables WHERE left(name, 4) = '` + prefix + `' ORDER BY name`, nil
	case "libsql":
		return `SELECT name FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 4) = '` + prefix + `' ORDER BY name`, nil
	default:
		return "", fmt.Errorf("unsupported remote database driver %q", driverName)
	}
}

func (s *Store) replaceMirrorTable(ctx context.Context, remote *sql.DB, prefix, table string) error {
	if !mirrorIdentifier.MatchString(table) {
		return errors.New("invalid local mirror table name")
	}
	rows, err := remote.QueryContext(ctx, `SELECT * FROM `+table)
	if err != nil {
		return fmt.Errorf("read remote mirror table %s: %w", prefix+table, err)
	}
	columns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return err
	}
	if len(columns) == 0 {
		_ = rows.Close()
		return nil
	}
	for _, column := range columns {
		if !mirrorIdentifier.MatchString(column) {
			_ = rows.Close()
			return errors.New("remote database returned an invalid mirror column name")
		}
	}
	localRows, err := s.mirror.db.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		_ = rows.Close()
		return err
	}
	localColumns := make(map[string]string)
	for localRows.Next() {
		var ordinal, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := localRows.Scan(&ordinal, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = localRows.Close()
			_ = rows.Close()
			return err
		}
		localColumns[name] = strings.ToUpper(kind)
	}
	if err := localRows.Close(); err != nil {
		_ = rows.Close()
		return err
	}
	if len(localColumns) == 0 {
		_ = rows.Close()
		return fmt.Errorf("local mirror is missing schema table %s", table)
	}
	for _, column := range columns {
		if _, ok := localColumns[column]; !ok {
			_ = rows.Close()
			return fmt.Errorf("local mirror schema for %s is missing column %s", table, column)
		}
	}
	tx, err := s.mirror.db.BeginTx(ctx, nil)
	if err != nil {
		_ = rows.Close()
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, `DELETE FROM "`+table+`"`); err != nil {
		_ = rows.Close()
		return fmt.Errorf("clear local mirror table %s: %w", table, err)
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for index, column := range columns {
		quoted[index] = `"` + column + `"`
		placeholders[index] = "?"
	}
	insert := `INSERT INTO "` + table + `" (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
	values := make([]any, len(columns))
	destinations := make([]any, len(columns))
	for index := range values {
		destinations[index] = &values[index]
	}
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan remote mirror table %s: %w", table, err)
		}
		for index, column := range columns {
			if table == "app_secrets" && column == "value" {
				plain, ok := values[index].([]byte)
				if !ok {
					plain = []byte(fmt.Sprint(values[index]))
				}
				ciphertext, err := encryptForRekey(plain, s.mirror.key)
				if err != nil {
					_ = rows.Close()
					return fmt.Errorf("encrypt mirrored application secret: %w", err)
				}
				values[index] = "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
				continue
			}
			if bytes, ok := values[index].([]byte); ok && !strings.Contains(localColumns[column], "BLOB") {
				values[index] = string(bytes)
			}
		}
		if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("copy remote mirror table %s: %w", table, err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	watermark := ""
	if _, exists := localColumns["updated_at"]; exists {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(updated_at), '') FROM "`+table+`"`).Scan(&watermark); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta (table_name, synced_at, watermark, dirty) VALUES (?, ?, ?, 0) ON CONFLICT(table_name) DO UPDATE SET synced_at = excluded.synced_at, watermark = excluded.watermark, dirty = 0`, table, time.Now().UTC().Format(time.RFC3339Nano), watermark); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	if err := installMirrorJournalTriggers(ctx, s.mirror.db, table); err != nil {
		return fmt.Errorf("install mirror journal triggers for %s: %w", table, err)
	}
	return nil
}

func (m *localMirror) close() error {
	if m.stop != nil {
		m.stop()
		<-m.done
	}
	var failures []error
	if m.db != nil {
		failures = append(failures, m.db.Close())
	}
	if m.readDB != nil {
		failures = append(failures, m.readDB.Close())
	}
	return errors.Join(failures...)
}
