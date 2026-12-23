package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/backup"
	"github.com/webappsgo/casanon/src/server"
)

const backupAdminMaxArchiveSize = int64(20 << 30)

// BackupAdminAdapterOptions contains the live runtime dependencies which are
// not owned by the archive format package. Password callbacks must use the
// project's encrypted-at-rest secret storage. Restore must enter maintenance,
// stop writers, restore databases/secrets, restart the server, and disclose no
// credentials. The adapter verifies archives before invoking it.
type BackupAdminAdapterOptions struct {
	ProjectOrg           string
	InternalName         string
	ProjectName          string
	AppVersion           string
	SourceDriver         string
	CreatedBy            string
	ConfigDir            string
	DataDir              string
	DatabaseDir          string
	BackupDir            string
	ReadSettings         func(context.Context) (map[string]any, error)
	SaveSettings         func(map[string]any) error
	ReadBackupPassword   func(context.Context) (string, error)
	SaveBackupPassword   func(context.Context, string, string) error
	RemoveBackupPassword func(context.Context, string) error
	VerifyAdminPassword  func(context.Context, int64, string) error
	ComplianceEnabled    func(context.Context) (bool, error)
	ExportAppSecrets     func(context.Context) (map[string]string, error)
	RestoreAppSecrets    func(context.Context, map[string]string) error
	ReferencedTLSFiles   func(context.Context) ([]backup.File, error)
	BeforeRestore        func(context.Context) error
	AfterRestore         func(context.Context, backup.Manifest) error
	RunRestore           func(context.Context, func(context.Context) error) error
	OnRestoreFilesStart  func()
	Audit                func(context.Context, string, map[string]any) error
	BackupVolumeBytes    func(context.Context) (int64, error)
	Now                  func() time.Time
}

type BackupAdminAdapter struct {
	options BackupAdminAdapterOptions
}

type backupRestoreStepError struct {
	Step string
	Err  error
}

func (e *backupRestoreStepError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *backupRestoreStepError) Unwrap() error { return e.Err }

// NewBackupAdminAdapter constructs the filesystem-backed administrator
// operations. It refuses incomplete paths and does not create directories
// outside the configured backup and application data roots.
func NewBackupAdminAdapter(options BackupAdminAdapterOptions) (*BackupAdminAdapter, error) {
	missing := make([]string, 0)
	for name, value := range map[string]string{"project_name": options.ProjectName, "project_org": options.ProjectOrg, "internal_name": options.InternalName, "config_dir": options.ConfigDir, "data_dir": options.DataDir, "backup_dir": options.BackupDir} {
		if value == "" {
			missing = append(missing, name)
		}
	}
	for name, value := range map[string]any{"read_settings": options.ReadSettings, "save_settings": options.SaveSettings, "read_backup_password": options.ReadBackupPassword, "save_backup_password": options.SaveBackupPassword, "remove_backup_password": options.RemoveBackupPassword, "verify_admin_password": options.VerifyAdminPassword, "compliance_enabled": options.ComplianceEnabled, "export_app_secrets": options.ExportAppSecrets, "restore_app_secrets": options.RestoreAppSecrets, "referenced_tls_files": options.ReferencedTLSFiles, "after_restore": options.AfterRestore, "run_restore": options.RunRestore, "audit": options.Audit} {
		if value == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("backup admin adapter is missing required configuration: %s", strings.Join(missing, ", "))
	}
	if options.DatabaseDir == "" {
		options.DatabaseDir = filepath.Join(options.DataDir, "db")
	}
	if options.Now == nil {
		options.Now = func() time.Time { return time.Now().UTC() }
	}
	return &BackupAdminAdapter{options: options}, nil
}

var _ server.BackupAdminOperations = (*BackupAdminAdapter)(nil)

func (a *BackupAdminAdapter) List(ctx context.Context) ([]server.BackupAdminRecord, error) {
	entries, err := os.ReadDir(a.options.BackupDir)
	if errors.Is(err, os.ErrNotExist) {
		return []server.BackupAdminRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	records := make([]server.BackupAdminRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !a.isArchiveName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		record := server.BackupAdminRecord{ID: entry.Name(), Filename: entry.Name(), Type: "full", Size: info.Size(), CreatedAt: info.ModTime().UTC().Format(time.RFC3339), Status: "unknown"}
		if strings.Contains(entry.Name(), "-daily.") || strings.Contains(entry.Name(), "-hourly.") {
			record.Type = "incremental"
		}
		record.Encrypted = strings.HasSuffix(entry.Name(), ".enc")
		if record.Type == "incremental" {
			record.Status = "incremental"
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].CreatedAt > records[j].CreatedAt })
	return records, nil
}

func (a *BackupAdminAdapter) Detail(ctx context.Context, id string) (server.BackupAdminRecord, error) {
	records, err := a.List(ctx)
	if err != nil {
		return server.BackupAdminRecord{}, err
	}
	for _, record := range records {
		if record.ID == id {
			return record, nil
		}
	}
	return server.BackupAdminRecord{}, server.ErrBackupNotFound
}

func (a *BackupAdminAdapter) Create(ctx context.Context, suppliedPassword string) (server.BackupAdminRecord, error) {
	password, err := a.password(ctx, suppliedPassword)
	if err != nil {
		return server.BackupAdminRecord{}, err
	}
	if compliance, err := a.options.ComplianceEnabled(ctx); err != nil {
		return server.BackupAdminRecord{}, err
	} else if compliance && password == "" {
		return server.BackupAdminRecord{}, errors.New("compliance requires an encryption password")
	}
	files, err := a.snapshotFiles(ctx)
	if err != nil {
		return server.BackupAdminRecord{}, err
	}
	if sourceDriver := normalizedBackupDriver(a.options.SourceDriver); sourceDriver != "sqlite" {
		slog.Info("remote database is excluded from backup archive", "driver", sourceDriver)
	}
	now := a.options.Now().UTC()
	filename := fmt.Sprintf("%s_backup_%s.tar.gz", a.options.ProjectName, now.Format("2006-01-02_150405"))
	if password != "" {
		filename += ".enc"
	}
	archive, _, err := backup.Create(files, backup.Options{Version: "1.0.0", CreatedAt: now, SnapshotAt: now, CreatedBy: a.options.CreatedBy, AppVersion: a.options.AppVersion, SourceDriver: normalizedBackupDriver(a.options.SourceDriver), Type: "full", Password: password})
	if err != nil {
		return server.BackupAdminRecord{}, err
	}
	if _, err := a.verifyCreatedArchive(archive, password); err != nil {
		return server.BackupAdminRecord{}, fmt.Errorf("verify created backup: %w", err)
	}
	if err := a.writeArchive(filename, archive); err != nil {
		return server.BackupAdminRecord{}, err
	}
	diskArchive, err := os.ReadFile(filepath.Join(a.options.BackupDir, filename))
	if err == nil {
		_, err = a.verifyCreatedArchive(diskArchive, password)
	}
	if err != nil {
		if removeErr := os.Remove(filepath.Join(a.options.BackupDir, filename)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return server.BackupAdminRecord{}, fmt.Errorf("backup verification failed (%v) and failed archive removal failed: %w", err, removeErr)
		}
		_ = a.audit(ctx, "backup.verification_failed", map[string]any{"filename": filename, "check": "readback"})
		return server.BackupAdminRecord{}, fmt.Errorf("verify written backup: %w", err)
	}
	if err := a.audit(ctx, "backup.created", map[string]any{"filename": filename, "size": len(archive), "encrypted": password != "", "verification_status": "passed", "created_by": a.options.CreatedBy}); err != nil {
		return server.BackupAdminRecord{}, err
	}
	return a.Detail(ctx, filename)
}

func (a *BackupAdminAdapter) verifyCreatedArchive(data []byte, password string) (*backup.Archive, error) {
	if len(data) == 0 {
		return nil, errors.New("archive is empty")
	}
	archive, err := backup.Read(data, password, backup.Limits{MaxArchiveSize: backupAdminMaxArchiveSize})
	if err != nil {
		return nil, err
	}
	if err := a.extractVerificationTemp(archive); err != nil {
		return nil, err
	}
	for name, file := range archive.Files {
		if name != "server.db" && name != "users.db" {
			continue
		}
		if err := verifySQLiteBackup(a, name, file.Data); err != nil {
			return nil, err
		}
	}
	return archive, nil
}

func verifySQLiteBackup(a *BackupAdminAdapter, name string, data []byte) error {
	tempDir, err := a.tempRunDir()
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	if err := os.Chmod(tempDir, 0700); err != nil {
		return err
	}
	path := filepath.Join(tempDir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	database, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer func() { _ = database.Close() }()
	rows, err := database.Query(`PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("check %s integrity: %w", name, err)
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		count++
		if result != "ok" {
			return fmt.Errorf("%s integrity check failed", name)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("%s integrity check returned no result", name)
	}
	return nil
}

func (a *BackupAdminAdapter) Delete(ctx context.Context, id string) ([]string, error) {
	path, err := a.archivePath(id)
	if err != nil {
		return nil, server.ErrBackupNotFound
	}
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, server.ErrBackupNotFound
		}
		return nil, err
	}
	dependents, err := a.incrementalDependents(id)
	if err != nil {
		return nil, err
	}
	if len(dependents) > 0 {
		_ = a.audit(ctx, "backup.delete_rejected", map[string]any{"filename": id, "dependents": dependents})
		return dependents, server.ErrBackupBaseInUse
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	if err := a.audit(ctx, "backup.deleted", map[string]any{"filename": id}); err != nil {
		return nil, err
	}
	return nil, nil
}

func (a *BackupAdminAdapter) Download(_ context.Context, id string) (io.ReadCloser, string, int64, error) {
	path, err := a.archivePath(id)
	if err != nil {
		return nil, "", 0, server.ErrBackupNotFound
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", 0, server.ErrBackupNotFound
	}
	if err != nil {
		return nil, "", 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, "", 0, errors.New("backup is not a regular file")
	}
	file, err := os.Open(path)
	return file, id, info.Size(), err
}

func (a *BackupAdminAdapter) Test(ctx context.Context, request server.BackupAdminTestRequest) (server.BackupAdminTestResult, error) {
	password := request.Password
	if password == "" {
		var err error
		password, err = a.options.ReadBackupPassword(ctx)
		if err != nil {
			return server.BackupAdminTestResult{}, err
		}
	}
	var selected []string
	if request.BackupFile != "" {
		selected = []string{request.BackupFile}
	} else {
		files, err := a.defaultRestoreSet()
		if err != nil {
			return server.BackupAdminTestResult{}, err
		}
		selected = files
	}
	result := server.BackupAdminTestResult{Passed: true, Results: make([]map[string]any, 0, len(selected))}
	for _, filename := range selected {
		item := map[string]any{"backup_file": filename, "passed": false}
		archive, err := a.readArchive(filename, password)
		if err == nil && archive.Manifest.Type == "incremental" {
			base, baseErr := a.readArchive(archive.Manifest.BaseBackup, password)
			if baseErr != nil {
				err = fmt.Errorf("base verification failed: %w", baseErr)
			} else if base.Manifest.SHA256 != archive.Manifest.BaseSHA256 {
				err = errors.New("ERR_BASE_CORRUPT")
			} else {
				archive, err = backup.ApplyIncremental(base, archive)
			}
		}
		if err == nil {
			warnings := restoreVersionWarnings(archive.Manifest.AppVersion, a.options.AppVersion)
			result.Warnings = append(result.Warnings, warnings...)
			err = a.extractVerificationTemp(archive)
		}
		if err != nil {
			item["reason"] = "invalid_archive"
			if errors.Is(err, backup.ErrPassword) {
				item["reason"] = "password_mismatch"
			}
			item["message"] = err.Error()
			result.Passed = false
		} else {
			item["passed"] = true
		}
		result.Results = append(result.Results, item)
	}
	if len(selected) == 0 {
		return result, errors.New("no restorable backups exist")
	}
	return result, nil
}

func (a *BackupAdminAdapter) Restore(ctx context.Context, request server.BackupAdminRestoreRequest) (server.BackupAdminRestoreResult, error) {
	archive, err := a.readArchive(request.BackupFile, request.Password)
	if err != nil {
		return server.BackupAdminRestoreResult{}, err
	}
	if archive.Manifest.Type == "incremental" {
		base, err := a.readArchive(archive.Manifest.BaseBackup, request.Password)
		if err != nil {
			return server.BackupAdminRestoreResult{}, fmt.Errorf("ERR_BASE_MISSING: %w", err)
		}
		if base.Manifest.SHA256 != archive.Manifest.BaseSHA256 {
			return server.BackupAdminRestoreResult{}, errors.New("ERR_BASE_CORRUPT")
		}
		archive, err = backup.ApplyIncremental(base, archive)
		if err != nil {
			return server.BackupAdminRestoreResult{}, err
		}
	}
	versionOrder, comparable := compareBackupVersions(archive.Manifest.AppVersion, a.options.AppVersion)
	if comparable && versionOrder > 0 {
		return server.BackupAdminRestoreResult{}, errors.New("backup is from a newer application version; update the server first")
	}
	warnings := restoreVersionWarnings(archive.Manifest.AppVersion, a.options.AppVersion)
	acknowledgedVersion := restoreVersionAcknowledgement(archive.Manifest.AppVersion)
	if len(warnings) > 0 && request.AcknowledgeVersion != acknowledgedVersion {
		return server.BackupAdminRestoreResult{Warnings: warnings}, &server.BackupVersionAcknowledgementError{Warnings: warnings, ArchiveVersion: acknowledgedVersion}
	}
	if err := a.options.RunRestore(ctx, func(restoreContext context.Context) error {
		if a.options.BeforeRestore != nil {
			if err := a.options.BeforeRestore(restoreContext); err != nil {
				return &backupRestoreStepError{Step: "close database for restore", Err: err}
			}
		}
		if a.options.OnRestoreFilesStart != nil {
			a.options.OnRestoreFilesStart()
		}
		if err := a.restoreFiles(archive); err != nil {
			return &backupRestoreStepError{Step: "replace live files", Err: err}
		}
		if raw, ok := archive.Files["app_secrets.json"]; ok {
			var values map[string]string
			if err := json.Unmarshal(raw.Data, &values); err != nil {
				return &backupRestoreStepError{Step: "decode restored application secrets", Err: err}
			}
			if err := a.options.RestoreAppSecrets(restoreContext, values); err != nil {
				return &backupRestoreStepError{Step: "restore application secrets", Err: err}
			}
		}
		if err := a.options.AfterRestore(restoreContext, archive.Manifest); err != nil {
			return &backupRestoreStepError{Step: "reopen database and restore runtime settings", Err: err}
		}
		if request.ScheduledBackupPassword != "" {
			if err := a.options.SaveBackupPassword(restoreContext, request.ScheduledBackupPassword, ""); err != nil {
				return &backupRestoreStepError{Step: "restore scheduled backup password", Err: err}
			}
		}
		if err := a.audit(restoreContext, "backup.restored", map[string]any{"filename": request.BackupFile}); err != nil {
			return &backupRestoreStepError{Step: "record restore audit event", Err: err}
		}
		return nil
	}); err != nil {
		return server.BackupAdminRestoreResult{}, err
	}
	if comparable && versionOrder < 0 {
		warnings = append(warnings, fmt.Sprintf("Backup version %s is older than running version %s; schema updates may apply.", archive.Manifest.AppVersion, a.options.AppVersion))
	}
	return server.BackupAdminRestoreResult{Warnings: warnings}, nil
}

func (a *BackupAdminAdapter) Settings(ctx context.Context) (map[string]any, error) {
	settings, err := a.options.ReadSettings(ctx)
	if err != nil {
		return nil, err
	}
	password, err := a.options.ReadBackupPassword(ctx)
	if err != nil {
		return nil, err
	}
	return settingsWithBackupPasswordState(settings, password != ""), nil
}

func (a *BackupAdminAdapter) SaveSettings(_ context.Context, values map[string]any) (map[string]any, error) {
	flat, err := flattenBackupSettings(values)
	if err != nil {
		return nil, err
	}
	if err := a.options.SaveSettings(flat); err != nil {
		return nil, err
	}
	return a.Settings(context.Background())
}

func (a *BackupAdminAdapter) SetPassword(ctx context.Context, adminID int64, password, current string) error {
	if err := a.options.VerifyAdminPassword(ctx, adminID, current); err != nil {
		return err
	}
	if len(password) < 12 || len(password) > 4096 {
		return errors.New("backup password length is invalid")
	}
	return a.options.SaveBackupPassword(ctx, password, current)
}

func (a *BackupAdminAdapter) RemovePassword(ctx context.Context, adminID int64, current string) error {
	if err := a.options.VerifyAdminPassword(ctx, adminID, current); err != nil {
		return err
	}
	required, err := a.options.ComplianceEnabled(ctx)
	if err != nil {
		return err
	}
	if required {
		return errors.New("COMPLIANCE_REQUIRES_ENCRYPTION")
	}
	return a.options.RemoveBackupPassword(ctx, current)
}

func (a *BackupAdminAdapter) ApplyRetention(ctx context.Context) error {
	settings, err := a.Settings(ctx)
	if err != nil {
		return err
	}
	retention := nestedMap(settings, "backup", "retention")
	maxBackups := intSetting(retention["max_backups"], 1)
	weekly := intSetting(retention["keep_weekly"], 0)
	monthly := intSetting(retention["keep_monthly"], 0)
	yearly := intSetting(retention["keep_yearly"], 0)
	records, err := a.List(ctx)
	if err != nil {
		return err
	}
	fulls := make([]server.BackupAdminRecord, 0)
	incrementals := make([]server.BackupAdminRecord, 0)
	for _, record := range records {
		if record.Type == "incremental" {
			incrementals = append(incrementals, record)
		} else {
			fulls = append(fulls, record)
		}
	}
	keep := make(map[string]bool)
	for i, record := range fulls {
		if i < maxBackups {
			keep[record.ID] = true
		}
	}
	weeklyDates, monthlyDates, yearlyDates := 0, 0, 0
	for _, record := range fulls {
		date := backupDate(record.Filename)
		if date.IsZero() {
			continue
		}
		if weeklyDates < weekly && date.Weekday() == time.Sunday {
			keep[record.ID] = true
			weeklyDates++
		}
		if monthlyDates < monthly && date.Day() == 1 {
			keep[record.ID] = true
			monthlyDates++
		}
		if yearlyDates < yearly && date.Month() == time.January && date.Day() == 1 {
			keep[record.ID] = true
			yearlyDates++
		}
	}
	for _, record := range incrementals {
		keep[record.ID] = true
		base, err := a.incrementalBase(record.ID)
		if err == nil && base != "" {
			keep[base] = true
		}
	}
	for _, record := range fulls {
		if !keep[record.ID] {
			if _, err := a.Delete(ctx, record.ID); err != nil && !errors.Is(err, server.ErrBackupBaseInUse) {
				return err
			}
		}
	}
	if capValue, ok := retention["max_total_size"].(string); ok && !disabledRetentionValue(capValue) {
		capBytes, err := a.retentionCap(ctx, capValue)
		if err != nil {
			return err
		}
		if capBytes > 0 {
			records, err = a.List(ctx)
			if err != nil {
				return err
			}
			total := int64(0)
			for _, record := range records {
				total += record.Size
			}
			for index := len(records) - 1; total > capBytes && index >= 0; index-- {
				record := records[index]
				if _, err := a.Delete(ctx, record.ID); err == nil {
					total -= record.Size
				} else if !errors.Is(err, server.ErrBackupBaseInUse) {
					return err
				}
			}
			if total > capBytes {
				return errors.New("backup retention cap cannot be met while preserving incremental bases")
			}
		}
	}
	if err := a.audit(ctx, "backup.retention_applied", map[string]any{"kept": len(keep), "full_backups": len(fulls), "incrementals": len(incrementals)}); err != nil {
		return err
	}
	return nil
}

func (a *BackupAdminAdapter) snapshotFiles(ctx context.Context) ([]backup.File, error) {
	now := a.options.Now().UTC()
	files := []backup.File{}
	add := func(name, path string, sensitive bool) error {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		files = append(files, backup.File{Path: name, Data: data, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Sensitive: sensitive})
		return nil
	}
	if err := add("server.yml", filepath.Join(a.options.ConfigDir, "server.yml"), false); err != nil {
		return nil, err
	}
	if err := add("secrets.yml", filepath.Join(a.options.ConfigDir, "secrets.yml"), true); err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name      string
		sensitive bool
	}{{"security/pgp.pub.asc", false}, {"security/pgp.priv.asc.enc", true}, {"security/keyservers.state", false}} {
		if err := add(item.name, filepath.Join(a.options.ConfigDir, filepath.FromSlash(item.name)), item.sensitive); err != nil {
			return nil, err
		}
	}
	for _, dir := range []struct{ source, archive string }{{filepath.Join(a.options.ConfigDir, "server.d"), "server.d"}, {filepath.Join(a.options.ConfigDir, "template"), "template"}, {filepath.Join(a.options.DataDir, "assets"), "assets"}} {
		if err := a.addTree(&files, dir.source, dir.archive); err != nil {
			return nil, err
		}
	}
	if normalizedBackupDriver(a.options.SourceDriver) == "sqlite" {
		for _, item := range []struct{ source, archive string }{{filepath.Join(a.options.DatabaseDir, "server.db"), "server.db"}, {filepath.Join(a.options.DatabaseDir, "users.db"), "users.db"}} {
			data, err := a.sqliteSnapshot(item.source)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			files = append(files, backup.File{Path: item.archive, Data: data, Mode: 0600, ModTime: now, Sensitive: true})
		}
	}
	secrets, err := a.options.ExportAppSecrets(ctx)
	if err != nil {
		return nil, err
	}
	secretData, err := json.Marshal(secrets)
	if err != nil {
		return nil, err
	}
	files = append(files, backup.File{Path: "app_secrets.json", Data: secretData, Mode: 0600, ModTime: now, Sensitive: true})
	tlsFiles, err := a.options.ReferencedTLSFiles(ctx)
	if err != nil {
		return nil, err
	}
	files = append(files, tlsFiles...)
	return files, nil
}

func (a *BackupAdminAdapter) addTree(files *[]backup.File, root, archiveRoot string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("backup source contains a symlink")
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("backup source contains a non-regular file")
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Join(archiveRoot, rel))
		sensitive := strings.Contains(name, "/ssl/") || strings.HasSuffix(name, ".key")
		*files = append(*files, backup.File{Path: name, Data: data, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Sensitive: sensitive})
		return nil
	})
}

func (a *BackupAdminAdapter) sqliteSnapshot(source string) (snapshot []byte, retErr error) {
	if _, err := os.Stat(source); err != nil {
		return nil, err
	}
	tempDir, err := a.tempRunDir()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary backup snapshot: %w", err))
		}
	}()
	if err := os.Chmod(tempDir, 0700); err != nil {
		return nil, err
	}
	target := filepath.Join(tempDir, "snapshot.db")
	db, err := sql.Open("sqlite", source+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := db.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close backup snapshot database: %w", err))
		}
	}()
	if _, err := db.Exec(`VACUUM INTO ?`, target); err != nil {
		return nil, err
	}
	return os.ReadFile(target)
}

func (a *BackupAdminAdapter) writeArchive(name string, data []byte) (retErr error) {
	if err := os.MkdirAll(a.options.BackupDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(a.options.BackupDir, 0700); err != nil {
		return err
	}
	target, err := a.archivePath(name)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(a.options.BackupDir, ".backup-partial-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer func() {
		if err := os.Remove(tempName); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove partial backup archive: %w", err))
		}
	}()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return errors.New("backup already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(tempName, target)
}

func (a *BackupAdminAdapter) readArchive(name, password string) (*backup.Archive, error) {
	path, err := a.archivePath(name)
	if err != nil {
		return nil, server.ErrBackupNotFound
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, server.ErrBackupNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > backupAdminMaxArchiveSize {
		return nil, backup.ErrRestoreLimit
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return backup.Read(data, password, backup.Limits{MaxArchiveSize: backupAdminMaxArchiveSize})
}

func (a *BackupAdminAdapter) defaultRestoreSet() ([]string, error) {
	records, err := a.List(context.Background())
	if err != nil {
		return nil, err
	}
	files := []string{}
	fulls := make([]server.BackupAdminRecord, 0, len(records))
	for _, record := range records {
		if record.Type == "full" {
			fulls = append(fulls, record)
		}
	}
	sort.SliceStable(fulls, func(i, j int) bool {
		left, right := backupDate(fulls[i].Filename), backupDate(fulls[j].Filename)
		if !left.Equal(right) {
			return left.After(right)
		}
		return fulls[i].CreatedAt > fulls[j].CreatedAt
	})
	if len(fulls) > 0 {
		files = append(files, fulls[0].ID)
	}
	for _, suffix := range []string{"-daily", "-hourly"} {
		for _, extension := range []string{".tar.gz.enc", ".tar.gz"} {
			name := a.options.ProjectName + suffix + extension
			if _, err := os.Lstat(filepath.Join(a.options.BackupDir, name)); err == nil {
				files = append(files, name)
				break
			}
		}
	}
	return files, nil
}

func (a *BackupAdminAdapter) incrementalDependents(base string) ([]string, error) {
	records, err := a.List(context.Background())
	if err != nil {
		return nil, err
	}
	dependents := []string{}
	for _, record := range records {
		if record.Type != "incremental" {
			continue
		}
		name, err := a.incrementalBase(record.ID)
		if err != nil {
			continue
		}
		if name == base {
			dependents = append(dependents, record.ID)
		}
	}
	return dependents, nil
}

func (a *BackupAdminAdapter) incrementalBase(name string) (string, error) {
	path, err := a.archivePath(name)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if header, err := backup.InspectHeader(data); err == nil && header.Encrypted {
		return header.BaseName, nil
	}
	archive, err := backup.Read(data, "", backup.Limits{MaxArchiveSize: backupAdminMaxArchiveSize})
	if err != nil {
		return "", err
	}
	return archive.Manifest.BaseBackup, nil
}

func (a *BackupAdminAdapter) extractVerificationTemp(archive *backup.Archive) (retErr error) {
	temp, err := a.tempRunDir()
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(temp); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary backup verification tree: %w", err))
		}
	}()
	if err := os.Chmod(temp, 0700); err != nil {
		return err
	}
	for name, file := range archive.Files {
		if strings.Contains(name, "..") || filepath.IsAbs(name) {
			return backup.ErrInvalidArchive
		}
		target := filepath.Join(temp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		mode := verificationFileMode(name, file)
		if err := os.WriteFile(target, file.Data, mode); err != nil {
			return err
		}
	}
	return nil
}

func (a *BackupAdminAdapter) restoreFiles(archive *backup.Archive) error {
	for name, file := range archive.Files {
		target, err := a.restoreTarget(name)
		if err != nil {
			return err
		}
		privateMode := file.Mode&0777 == 0600
		if err := atomicRestoreFile(target, file.Data, sensitiveBackupPath(name) || privateMode); err != nil {
			return err
		}
	}
	return nil
}

func (a *BackupAdminAdapter) restoreTarget(name string) (string, error) {
	if filepath.IsAbs(name) || strings.Contains(name, "\\") {
		return "", backup.ErrInvalidArchive
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == ".." || segment == "." || segment == "" {
			return "", backup.ErrInvalidArchive
		}
	}
	switch {
	case name == "server.yml" || name == "secrets.yml" || name == "security/pgp.pub.asc" || name == "security/pgp.priv.asc.enc" || name == "security/keyservers.state" || strings.HasPrefix(name, "server.d/") || strings.HasPrefix(name, "template/") || strings.HasPrefix(name, "ssl/"):
		return filepath.Join(a.options.ConfigDir, filepath.FromSlash(name)), nil
	case name == "server.db":
		return filepath.Join(a.options.DatabaseDir, "server.db"), nil
	case name == "users.db":
		return filepath.Join(a.options.DatabaseDir, "users.db"), nil
	case strings.HasPrefix(name, "assets/"):
		return filepath.Join(a.options.DataDir, filepath.FromSlash(name)), nil
	case name == "ssl-external/cert.pem":
		return filepath.Join(a.options.ConfigDir, "ssl", "backup-restored-cert.pem"), nil
	case name == "ssl-external/key.pem":
		return filepath.Join(a.options.ConfigDir, "ssl", "backup-restored-key.pem"), nil
	case name == "app_secrets.json":
		return "", nil
	default:
		return "", fmt.Errorf("unsupported restore path %q", name)
	}
}

func atomicRestoreFile(target string, data []byte, sensitive bool) (retErr error) {
	if target == "" {
		return nil
	}
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	if existing, err := os.Lstat(target); err == nil && !existing.Mode().IsRegular() {
		return errors.New("restore target is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temp, err := os.CreateTemp(parent, ".restore-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary restore file: %w", err))
		}
	}()
	mode := os.FileMode(0644)
	if sensitive {
		mode = 0600
	}
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, target)
}

func (a *BackupAdminAdapter) archivePath(name string) (string, error) {
	if !a.isArchiveName(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return "", errors.New("invalid backup filename")
	}
	return filepath.Join(a.options.BackupDir, name), nil
}

func (a *BackupAdminAdapter) tempRunDir() (string, error) {
	root := os.Getenv("TMPDIR")
	if root == "" {
		home := os.Getenv("HOME")
		if home == "" {
			return "", errors.New("HOME or TMPDIR is required for backup temporary storage")
		}
		root = filepath.Join(home, ".local", "tmp")
	}
	runs := filepath.Join(root, a.options.ProjectOrg, a.options.InternalName, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(runs, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(runs, a.options.InternalName+"-")
}

func (a *BackupAdminAdapter) retentionCap(ctx context.Context, value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	if strings.HasSuffix(value, "%") {
		percentage, err := strconv.ParseFloat(strings.TrimSuffix(value, "%"), 64)
		if err != nil || percentage <= 0 || percentage > 100 {
			return 0, errors.New("backup total-size percentage is invalid")
		}
		if a.options.BackupVolumeBytes == nil {
			return 0, errors.New("backup volume capacity callback is required for percentage retention")
		}
		capacity, err := a.options.BackupVolumeBytes(ctx)
		if err != nil {
			return 0, err
		}
		if capacity <= 0 {
			return 0, errors.New("backup volume capacity is invalid")
		}
		return int64(float64(capacity) * percentage / 100), nil
	}
	unit := int64(1)
	number := value
	for _, suffix := range []struct {
		name       string
		multiplier int64
	}{{"TB", 1 << 40}, {"T", 1 << 40}, {"GB", 1 << 30}, {"G", 1 << 30}, {"MB", 1 << 20}, {"M", 1 << 20}, {"KB", 1 << 10}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(value, suffix.name) {
			unit = suffix.multiplier
			number = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			break
		}
	}
	n, err := strconv.ParseInt(number, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("backup total-size limit is invalid")
	}
	if n == 0 {
		return 0, nil
	}
	if n > int64(^uint64(0)>>1)/unit {
		return 0, errors.New("backup total-size limit overflows")
	}
	return n * unit, nil
}

func (a *BackupAdminAdapter) isArchiveName(name string) bool {
	return strings.HasPrefix(name, a.options.ProjectName+"_backup_") && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc")) || name == a.options.ProjectName+"-daily.tar.gz" || name == a.options.ProjectName+"-daily.tar.gz.enc" || name == a.options.ProjectName+"-hourly.tar.gz" || name == a.options.ProjectName+"-hourly.tar.gz.enc"
}

func (a *BackupAdminAdapter) audit(ctx context.Context, event string, fields map[string]any) error {
	if a.options.Audit == nil {
		return nil
	}
	return a.options.Audit(ctx, event, fields)
}
func (a *BackupAdminAdapter) password(ctx context.Context, supplied string) (string, error) {
	if supplied != "" {
		return supplied, nil
	}
	return a.options.ReadBackupPassword(ctx)
}
func normalizedBackupDriver(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "mariadb" {
		return "mysql"
	}
	if value == "" {
		return "sqlite"
	}
	return value
}
func sensitiveBackupPath(name string) bool {
	return name == "secrets.yml" || name == "app_secrets.json" || name == "server.db" || name == "users.db" || strings.HasSuffix(name, ".key") || strings.Contains(name, "private")
}

func verificationFileMode(name string, file backup.File) os.FileMode {
	if sensitiveBackupPath(name) || file.Sensitive || file.Mode&0777 == 0600 {
		return 0600
	}
	return 0644
}

func disabledRetentionValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false", "no", "disable", "disabled", "off", "none":
		return true
	default:
		return false
	}
}

func backupDate(name string) time.Time {
	base := strings.TrimSuffix(strings.TrimSuffix(name, ".enc"), ".tar.gz")
	index := strings.LastIndex(base, "_backup_")
	if index < 0 {
		return time.Time{}
	}
	value := strings.TrimPrefix(base[index:], "_backup_")
	date := value[:min(len(value), 10)]
	parsed, _ := time.Parse("2006-01-02", date)
	return parsed
}
func nestedMap(values map[string]any, keys ...string) map[string]any {
	var current any = values
	for _, key := range keys {
		next, ok := current.(map[string]any)
		if !ok {
			return map[string]any{}
		}
		current = next[key]
	}
	result, _ := current.(map[string]any)
	if result == nil {
		return map[string]any{}
	}
	return result
}
func intSetting(value any, fallback int) int {
	switch number := value.(type) {
	case int:
		return number
	case int64:
		return int(number)
	case float64:
		return int(number)
	case string:
		n, err := strconv.Atoi(number)
		if err == nil {
			return n
		}
	}
	return fallback
}
func compareBackupVersions(left, right string) (int, bool) {
	type version struct {
		parts      [3]int
		prerelease string
	}
	parse := func(value string) (version, bool) {
		result := version{}
		if strings.HasPrefix(value, "v") || strings.HasPrefix(value, "V") {
			value = value[1:]
		}
		if strings.Count(value, "+") > 1 {
			return result, false
		}
		partsWithMetadata := strings.SplitN(value, "+", 2)
		if len(partsWithMetadata) == 2 && !validSemverIdentifiers(partsWithMetadata[1], false) {
			return version{}, false
		}
		value = partsWithMetadata[0]
		if index := strings.IndexByte(value, '-'); index >= 0 {
			result.prerelease = value[index+1:]
			value = value[:index]
			if !validSemverIdentifiers(result.prerelease, true) {
				return version{}, false
			}
		}
		parts := strings.Split(value, ".")
		if len(parts) != 3 {
			return version{}, false
		}
		for index, part := range parts {
			if !semverNumericIdentifier(part) {
				return version{}, false
			}
			number, err := strconv.Atoi(part)
			if err != nil || number < 0 || (len(part) > 1 && part[0] == '0') {
				return version{}, false
			}
			result.parts[index] = number
		}
		return result, true
	}
	a, okA := parse(left)
	b, okB := parse(right)
	if !okA || !okB {
		return 0, false
	}
	for index := range a.parts {
		if a.parts[index] < b.parts[index] {
			return -1, true
		}
		if a.parts[index] > b.parts[index] {
			return 1, true
		}
	}
	if a.prerelease == "" && b.prerelease != "" {
		return 1, true
	}
	if a.prerelease != "" && b.prerelease == "" {
		return -1, true
	}
	leftIdentifiers := strings.Split(a.prerelease, ".")
	rightIdentifiers := strings.Split(b.prerelease, ".")
	for index := 0; index < min(len(leftIdentifiers), len(rightIdentifiers)); index++ {
		leftID, rightID := leftIdentifiers[index], rightIdentifiers[index]
		leftNumeric, rightNumeric := semverNumericIdentifier(leftID), semverNumericIdentifier(rightID)
		switch {
		case leftNumeric && rightNumeric:
			if len(leftID) < len(rightID) {
				return -1, true
			}
			if len(leftID) > len(rightID) {
				return 1, true
			}
			if leftID < rightID {
				return -1, true
			}
			if leftID > rightID {
				return 1, true
			}
		case leftNumeric:
			return -1, true
		case rightNumeric:
			return 1, true
		case leftID < rightID:
			return -1, true
		case leftID > rightID:
			return 1, true
		}
	}
	if len(leftIdentifiers) < len(rightIdentifiers) {
		return -1, true
	}
	if len(leftIdentifiers) > len(rightIdentifiers) {
		return 1, true
	}
	return 0, true
}

func validSemverIdentifiers(value string, rejectNumericLeadingZero bool) bool {
	if value == "" {
		return false
	}
	for _, identifier := range strings.Split(value, ".") {
		if identifier == "" {
			return false
		}
		for _, character := range identifier {
			if character != '-' && (character < '0' || character > '9') && (character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
				return false
			}
		}
		if rejectNumericLeadingZero && semverNumericIdentifier(identifier) && len(identifier) > 1 && identifier[0] == '0' {
			return false
		}
	}
	return true
}

func semverNumericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}
func flattenBackupSettings(settings map[string]any) (map[string]any, error) {
	backupSettings, ok := settings["backup"].(map[string]any)
	if !ok {
		return nil, errors.New("backup settings object is missing")
	}
	flat := make(map[string]any)
	for key, value := range backupSettings {
		switch key {
		case "enabled":
			flat["scheduler.backup_daily.enabled"] = value
		case "hourly_enabled":
			flat["scheduler.backup_hourly.enabled"] = value
		case "schedule":
			flat["scheduler.backup_daily.schedule"] = value
		case "retention":
			retention, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("invalid retention object")
			}
			for name, item := range retention {
				if name != "max_backups" && name != "keep_weekly" && name != "keep_monthly" && name != "keep_yearly" && name != "max_total_size" {
					return nil, errors.New("unknown retention setting")
				}
				flat["backup.retention."+name] = item
			}
		default:
			return nil, errors.New("unknown backup setting")
		}
	}
	return flat, nil
}
func settingsWithBackupPasswordState(settings map[string]any, enabled bool) map[string]any {
	result := cloneBackupSettings(settings).(map[string]any)
	backupSettings, _ := result["backup"].(map[string]any)
	if backupSettings == nil {
		backupSettings = map[string]any{}
		result["backup"] = backupSettings
	}
	encryption, _ := backupSettings["encryption"].(map[string]any)
	if encryption == nil {
		encryption = map[string]any{}
		backupSettings["encryption"] = encryption
	}
	encryption["enabled"] = enabled
	delete(encryption, "password")
	return result
}

func cloneBackupSettings(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		clone := make(map[string]any, len(typed))
		for key, item := range typed {
			clone[key] = cloneBackupSettings(item)
		}
		return clone
	case []any:
		clone := make([]any, len(typed))
		for index, item := range typed {
			clone[index] = cloneBackupSettings(item)
		}
		return clone
	default:
		return value
	}
}
