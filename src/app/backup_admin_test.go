package app

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/backup"
	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/server"
)

func newBackupAdminTestAdapter(t *testing.T) *BackupAdminAdapter {
	t.Helper()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"backup": map[string]any{"retention": map[string]any{"max_backups": 3}}}
	adapter, err := NewBackupAdminAdapter(BackupAdminAdapterOptions{
		ProjectOrg: "webappsgo", InternalName: "casanon", ProjectName: "casanon", AppVersion: "1.0.0",
		ConfigDir: configDir, DataDir: dataDir, BackupDir: backupDir,
		ReadSettings:         func(context.Context) (map[string]any, error) { return settings, nil },
		SaveSettings:         func(values map[string]any) error { settings = values; return nil },
		ReadBackupPassword:   func(context.Context) (string, error) { return "", nil },
		SaveBackupPassword:   func(context.Context, string, string) error { return nil },
		RemoveBackupPassword: func(context.Context, string) error { return nil },
		VerifyAdminPassword:  func(context.Context, int64, string) error { return nil },
		ComplianceEnabled:    func(context.Context) (bool, error) { return false, nil },
		ExportAppSecrets: func(context.Context) (map[string]string, error) {
			return map[string]string{"server.token": "masked"}, nil
		},
		RestoreAppSecrets:  func(context.Context, map[string]string) error { return nil },
		ReferencedTLSFiles: func(context.Context) ([]backup.File, error) { return nil, nil },
		AfterRestore:       func(context.Context, backup.Manifest) error { return nil },
		RunRestore:         func(ctx context.Context, restore func(context.Context) error) error { return restore(ctx) },
		Audit:              func(context.Context, string, map[string]any) error { return nil },
		Now:                func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

func TestBackupAdapterCreateVerifyDownloadAndDeleteFlow(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	created, err := adapter.Create(ctx, "")
	if err != nil {
		t.Fatalf("Create(): %v", err)
	}
	if created.Status != "unknown" || created.Encrypted || created.Size <= 0 {
		t.Fatalf("created backup metadata = %+v", created)
	}
	records, err := adapter.List(ctx)
	if err != nil || len(records) != 1 || records[0].ID != created.ID {
		t.Fatalf("List() = %+v, %v", records, err)
	}
	if _, err := adapter.Detail(ctx, "missing.tar.gz"); err != server.ErrBackupNotFound {
		t.Fatalf("Detail(missing) error = %v", err)
	}
	reader, filename, size, err := adapter.Download(ctx, created.ID)
	if err != nil {
		t.Fatalf("Download(): %v", err)
	}
	data, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil || filename != created.Filename || int64(len(data)) != size {
		t.Fatalf("download metadata = %q/%d/%d, read %v close %v", filename, size, len(data), readErr, closeErr)
	}
	verified, err := adapter.Test(ctx, server.BackupAdminTestRequest{BackupFile: created.ID})
	if err != nil || !verified.Passed || len(verified.Results) != 1 || verified.Results[0]["passed"] != true {
		t.Fatalf("Test() = %+v, %v", verified, err)
	}
	if _, err := adapter.Delete(ctx, created.ID); err != nil {
		t.Fatalf("Delete(): %v", err)
	}
	if _, err := adapter.Detail(ctx, created.ID); err != server.ErrBackupNotFound {
		t.Fatalf("Detail(deleted) error = %v", err)
	}
}

func TestBackupAdapterRequiresExactVersionAcknowledgement(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	created, err := adapter.Create(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	adapter.options.AppVersion = "2.0.0"
	verified, err := adapter.Test(ctx, server.BackupAdminTestRequest{BackupFile: created.Filename})
	if err != nil || len(verified.Warnings) == 0 {
		t.Fatalf("Test warnings = %v, err = %v; want version warning", verified.Warnings, err)
	}
	request := server.BackupAdminRestoreRequest{BackupFile: created.Filename, Confirm: "RESTORE"}
	result, err := adapter.Restore(ctx, request)
	var acknowledgementErr *server.BackupVersionAcknowledgementError
	if !errors.As(err, &acknowledgementErr) || len(result.Warnings) == 0 {
		t.Fatalf("Restore without acknowledgement = (%+v, %v), want version validation error", result, err)
	}
	request.AcknowledgeVersion = "1.0.0"
	if _, err := adapter.Restore(ctx, request); err != nil {
		t.Fatalf("Restore with exact acknowledgement: %v", err)
	}
	request.AcknowledgeVersion = "v1.0.0"
	if _, err := adapter.Restore(ctx, request); !errors.As(err, &acknowledgementErr) {
		t.Fatalf("Restore with non-exact acknowledgement error = %v", err)
	}
}

func TestBackupAdapterRequiresAcknowledgementForUnknownVersion(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	adapter.options.AppVersion = ""
	created, err := adapter.Create(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	adapter.options.AppVersion = "2.0.0"
	request := server.BackupAdminRestoreRequest{BackupFile: created.Filename, Confirm: "RESTORE"}
	result, err := adapter.Restore(ctx, request)
	var acknowledgementErr *server.BackupVersionAcknowledgementError
	if !errors.As(err, &acknowledgementErr) || acknowledgementErr.ArchiveVersion != "unknown" || len(result.Warnings) == 0 {
		t.Fatalf("Restore without unknown-version acknowledgement = (%+v, %v)", result, err)
	}
	request.AcknowledgeVersion = "unknown"
	if _, err := adapter.Restore(ctx, request); err != nil {
		t.Fatalf("Restore with explicit unknown-version acknowledgement: %v", err)
	}
}

func TestBackupAdapterSettingsPasswordAndRestoreFlow(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	created, err := adapter.Create(ctx, "backup-secret-123")
	if err != nil {
		t.Fatalf("Create(encrypted): %v", err)
	}
	if !created.Encrypted {
		t.Fatal("password-protected archive is not marked encrypted")
	}
	tested, err := adapter.Test(ctx, server.BackupAdminTestRequest{BackupFile: created.ID, Password: "backup-secret-123"})
	if err != nil || !tested.Passed {
		t.Fatalf("Test(encrypted): %+v, %v", tested, err)
	}
	failed, err := adapter.Test(ctx, server.BackupAdminTestRequest{BackupFile: created.ID, Password: "wrong-password"})
	if err != nil || failed.Passed || failed.Results[0]["reason"] != "password_mismatch" {
		t.Fatalf("Test(wrong password): %+v, %v", failed, err)
	}
	settings, err := adapter.Settings(ctx)
	if err != nil || settings["backup"].(map[string]any)["encryption"].(map[string]any)["enabled"] != false {
		t.Fatalf("Settings() = %#v, %v", settings, err)
	}
	settings, err = adapter.SaveSettings(ctx, map[string]any{"backup": map[string]any{"enabled": true, "retention": map[string]any{"max_backups": 5}}})
	if err != nil || settings["scheduler.backup_daily.enabled"] != true {
		t.Fatalf("SaveSettings() = %#v, %v", settings, err)
	}
	if err := adapter.SetPassword(ctx, 7, "new-scheduled-password", "current-admin-password"); err != nil {
		t.Fatalf("SetPassword(): %v", err)
	}
	if err := adapter.RemovePassword(ctx, 7, "current-admin-password"); err != nil {
		t.Fatalf("RemovePassword(): %v", err)
	}
	result, err := adapter.Restore(ctx, server.BackupAdminRestoreRequest{BackupFile: created.ID, Password: "backup-secret-123", ScheduledBackupPassword: "next-backup-password"})
	if err != nil || len(result.Warnings) != 0 {
		t.Fatalf("Restore() = %+v, %v", result, err)
	}
}

func TestBackupRetentionCapParsesBytesAndCapacityPercentages(t *testing.T) {
	adapter := newBackupAdminTestAdapter(t)
	for _, test := range []struct {
		value string
		want  int64
	}{
		{"2GB", 2 << 30},
		{"5 MB", 5 << 20},
		{"4096", 4096},
		{"0", 0},
	} {
		got, err := adapter.retentionCap(context.Background(), test.value)
		if err != nil || got != test.want {
			t.Errorf("retentionCap(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	adapter.options.BackupVolumeBytes = func(context.Context) (int64, error) { return 1000, nil }
	if got, err := adapter.retentionCap(context.Background(), "25%"); err != nil || got != 250 {
		t.Fatalf("percentage retention cap = %d, %v", got, err)
	}
	for _, invalid := range []string{"-1", "101%", "invalid", "9223372036854775808B"} {
		if _, err := adapter.retentionCap(context.Background(), invalid); err == nil {
			t.Errorf("retentionCap(%q) accepted an invalid limit", invalid)
		}
	}
	adapter.options.BackupVolumeBytes = nil
	if _, err := adapter.retentionCap(context.Background(), "20%"); err == nil {
		t.Fatal("percentage retention cap succeeded without a capacity callback")
	}
	adapter.options.BackupVolumeBytes = func(context.Context) (int64, error) { return 0, nil }
	if _, err := adapter.retentionCap(context.Background(), "20%"); err == nil {
		t.Fatal("percentage retention cap accepted an empty volume")
	}
	adapter.options.BackupVolumeBytes = func(context.Context) (int64, error) { return 0, errors.New("capacity unavailable") }
	if _, err := adapter.retentionCap(context.Background(), "20%"); err == nil {
		t.Fatal("percentage retention cap ignored capacity errors")
	}
}

func TestBackupRetentionKeepsRecentAndCalendarSnapshots(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	adapter.options.ReadSettings = func(context.Context) (map[string]any, error) {
		return map[string]any{"backup": map[string]any{"retention": map[string]any{"max_backups": 1, "keep_weekly": 1, "keep_monthly": 1, "keep_yearly": 1}}}, nil
	}
	records := []struct {
		name string
		at   time.Time
	}{
		{"casanon_backup_2026-12-16.tar.gz", time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)},
		{"casanon_backup_2026-12-13.tar.gz", time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)},
		{"casanon_backup_2026-12-01.tar.gz", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{"casanon_backup_2026-01-01.tar.gz", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
		{"casanon_backup_2026-11-30.tar.gz", time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)},
	}
	for _, record := range records {
		path := filepath.Join(adapter.options.BackupDir, record.name)
		if err := os.MkdirAll(adapter.options.BackupDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(record.name), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, record.at, record.at); err != nil {
			t.Fatal(err)
		}
	}
	if err := adapter.ApplyRetention(ctx); err != nil {
		t.Fatal(err)
	}
	remaining, err := adapter.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 4 {
		t.Fatalf("retained backups = %+v, want newest, weekly, monthly, and yearly snapshots", remaining)
	}
	for _, name := range []string{"casanon_backup_2026-12-16.tar.gz", "casanon_backup_2026-12-13.tar.gz", "casanon_backup_2026-12-01.tar.gz", "casanon_backup_2026-01-01.tar.gz"} {
		if _, err := os.Stat(filepath.Join(adapter.options.BackupDir, name)); err != nil {
			t.Errorf("retained snapshot %q: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(adapter.options.BackupDir, "casanon_backup_2026-11-30.tar.gz")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unselected backup remains: %v", err)
	}
}

func TestBackupRestoreDefaultsAndIncrementalBase(t *testing.T) {
	adapter := newBackupAdminTestAdapter(t)
	if err := os.MkdirAll(adapter.options.BackupDir, 0700); err != nil {
		t.Fatal(err)
	}
	baseName := "casanon_backup_2026-12-16.tar.gz"
	baseData, _, err := backup.Create([]backup.File{{Path: "config/server.yml", Data: []byte("server:\n"), Mode: 0600, ModTime: time.Now()}}, backup.Options{Version: "1.0.0", CreatedAt: time.Now(), AppVersion: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	baseArchive, err := backup.Read(baseData, "", backup.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(adapter.options.BackupDir, baseName), baseData, 0600); err != nil {
		t.Fatal(err)
	}
	newestFull := "casanon_backup_2026-12-17.tar.gz"
	if err := os.WriteFile(filepath.Join(adapter.options.BackupDir, newestFull), baseData, 0600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(filepath.Join(adapter.options.BackupDir, newestFull), oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	incremental, _, err := backup.CreateIncremental(baseArchive, []backup.File{{Path: "config/server.yml", Data: []byte("server:\nport: 80\n"), Mode: 0600, ModTime: time.Now().Add(time.Minute)}}, backup.Options{Version: "1.0.0", CreatedAt: time.Now(), AppVersion: "1.0.0", BaseBackup: baseName})
	if err != nil {
		t.Fatal(err)
	}
	incrementalName := "casanon-daily.tar.gz"
	if err := os.WriteFile(filepath.Join(adapter.options.BackupDir, incrementalName), incremental, 0600); err != nil {
		t.Fatal(err)
	}
	defaults, err := adapter.defaultRestoreSet()
	if err != nil || !reflect.DeepEqual(defaults, []string{newestFull, incrementalName}) {
		t.Fatalf("default restore set = %#v, err=%v", defaults, err)
	}
	gotBase, err := adapter.incrementalBase(incrementalName)
	if err != nil || gotBase != baseName {
		t.Fatalf("incremental base = %q, err=%v", gotBase, err)
	}
	verified, err := adapter.Test(context.Background(), server.BackupAdminTestRequest{BackupFile: incrementalName})
	if err != nil || !verified.Passed {
		t.Fatalf("test incremental restore set = %#v, err=%v", verified, err)
	}
	if _, err := adapter.incrementalBase("../outside.tar.gz"); err == nil {
		t.Fatal("incrementalBase accepted a path traversal")
	}
}

func TestReferencedExternalTLSFilesSkipsInternalAndDeduplicates(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	sslDir := filepath.Join(configDir, "ssl")
	externalDir := filepath.Join(root, "shared")
	for _, dir := range []string{sslDir, externalDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sslDir, "internal.pem"), []byte("internal"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(externalDir, "shared.pem"), []byte("external"), 0640); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(externalDir, "shared.pem")
	files, err := referencedExternalTLSFiles(config.ServerConfig{ConfigDir: configDir, SSLCert: "internal.pem", SSLKey: shared})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "ssl-external/key.pem" || string(files[0].Data) != "external" || files[0].Mode != 0640 || !files[0].Sensitive {
		t.Fatalf("external TLS backup files = %+v", files)
	}
	files, err = referencedExternalTLSFiles(config.ServerConfig{ConfigDir: configDir, SSLCert: shared, SSLKey: shared})
	if err != nil || len(files) != 1 || files[0].Path != "ssl-external/cert.pem" {
		t.Fatalf("duplicate TLS paths = %+v, %v", files, err)
	}
	if _, err := referencedExternalTLSFiles(config.ServerConfig{ConfigDir: configDir, SSLCert: filepath.Join(externalDir, "missing.pem")}); err == nil {
		t.Fatal("missing external TLS file was silently omitted")
	}
}

func TestReferencedSyslogTLSFilesAreBackedUpAtConfiguredPaths(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	sslDir := filepath.Join(configDir, "ssl", "syslog")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"ca.pem": 0644, "client.pem": 0644, "client-key.pem": 0600, "unused.pem": 0600} {
		if err := os.WriteFile(filepath.Join(sslDir, name), []byte(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	files, err := referencedExternalTLSFiles(config.ServerConfig{
		ConfigDir: configDir, SyslogTLSCAFile: "syslog/ca.pem",
		SyslogTLSClientCertFile: "syslog/client.pem", SyslogTLSClientKeyFile: "syslog/client-key.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("referenced syslog TLS backup files = %+v", files)
	}
	byPath := make(map[string]backup.File, len(files))
	for _, file := range files {
		byPath[file.Path] = file
	}
	for _, name := range []string{"ssl/syslog/ca.pem", "ssl/syslog/client.pem"} {
		if file, ok := byPath[name]; !ok || file.Sensitive {
			t.Errorf("non-secret syslog TLS file %q = %+v, present=%t", name, file, ok)
		}
	}
	key, ok := byPath["ssl/syslog/client-key.pem"]
	if !ok || !key.Sensitive || key.Mode != 0600 {
		t.Fatalf("syslog client-key backup = %+v, present=%t", key, ok)
	}
}

func TestReferencedSyslogTLSClientKeyRequiresPrivateMode(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(sslDir, "client-key.pem")
	if err := os.WriteFile(key, []byte("private"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := referencedExternalTLSFiles(config.ServerConfig{ConfigDir: configDir, SyslogTLSClientKeyFile: "client-key.pem"}); err == nil {
		t.Fatal("syslog backup accepted a client key without mode 0600")
	}
}

func TestRestoreSyslogTLSClientKeyKeepsConfiguredPathAndPrivateMode(t *testing.T) {
	configDir := t.TempDir()
	adapter := &BackupAdminAdapter{options: BackupAdminAdapterOptions{ConfigDir: configDir}}
	archive := &backup.Archive{Files: map[string]backup.File{
		"ssl/syslog/client-key.pem": {Path: "ssl/syslog/client-key.pem", Data: []byte("private key"), Mode: 0600},
	}}
	if err := adapter.restoreFiles(archive); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "ssl", "syslog", "client-key.pem")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("restored syslog client-key mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestVerificationTempKeepsSensitivePEMKeysPrivate(t *testing.T) {
	name := "ssl/syslog/client-key.pem"
	file := backup.File{Path: name, Data: []byte("private key"), Mode: 0600, Sensitive: true}
	if mode := verificationFileMode(name, file); mode != 0600 {
		t.Fatalf("verification temp mode = %04o, want 0600", mode)
	}
}

func TestVerifySQLiteBackupRejectsCorruptDatabase(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	databasePath := filepath.Join(root, "snapshot.db")
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE sample (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &BackupAdminAdapter{options: BackupAdminAdapterOptions{ProjectOrg: "webappsgo", InternalName: "casanon"}}
	if err := verifySQLiteBackup(adapter, "server.db", data); err != nil {
		t.Fatalf("valid SQLite backup rejected: %v", err)
	}
	if err := verifySQLiteBackup(adapter, "users.db", []byte("not a SQLite database")); err == nil {
		t.Fatal("corrupt SQLite backup passed its integrity check")
	}
}

func TestBackupIncludesPGPKeyMaterialAndKeyserverState(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	for name, value := range map[string]string{
		"security/pgp.pub.asc":      "public key",
		"security/pgp.priv.asc.enc": "encrypted private key",
		"security/keyservers.state": "publication state",
	} {
		path := filepath.Join(configDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	adapter := &BackupAdminAdapter{options: BackupAdminAdapterOptions{
		ConfigDir: configDir,
		DataDir:   dataDir,
		Now:       func() time.Time { return time.Unix(1, 0).UTC() },
		ExportAppSecrets: func(context.Context) (map[string]string, error) {
			return map[string]string{}, nil
		},
		ReferencedTLSFiles: func(context.Context) ([]backup.File, error) { return nil, nil },
	}}
	files, err := adapter.snapshotFiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]backup.File, len(files))
	for _, file := range files {
		found[file.Path] = file
	}
	for name, wantSensitive := range map[string]bool{
		"security/pgp.pub.asc":      false,
		"security/pgp.priv.asc.enc": true,
		"security/keyservers.state": false,
	} {
		file, ok := found[name]
		if !ok {
			t.Errorf("backup omitted %q", name)
			continue
		}
		if file.Sensitive != wantSensitive {
			t.Errorf("backup sensitivity for %q = %v, want %v", name, file.Sensitive, wantSensitive)
		}
		if file.Mode != 0600 {
			t.Errorf("backup mode for %q = %04o, want 0600", name, file.Mode)
		}
	}
}

func TestBackupRestoreAllowsOnlyPGPSecurityFiles(t *testing.T) {
	adapter := &BackupAdminAdapter{options: BackupAdminAdapterOptions{ConfigDir: t.TempDir()}}
	for _, name := range []string{"security/pgp.pub.asc", "security/pgp.priv.asc.enc", "security/keyservers.state"} {
		if _, err := adapter.restoreTarget(name); err != nil {
			t.Errorf("restoreTarget(%q): %v", name, err)
		}
	}
	if _, err := adapter.restoreTarget("security/other.txt"); err == nil {
		t.Fatal("restoreTarget accepted an unlisted security path")
	}
}

func TestAtomicRestoreFileWritesWithRequestedPermissions(t *testing.T) {
	target := filepath.Join(t.TempDir(), "nested", "restored.pem")
	content := []byte("restored certificate")

	if err := atomicRestoreFile(target, content, true); err != nil {
		t.Fatalf("atomicRestoreFile() error = %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("restored content = %q, want %q", got, content)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if gotMode := info.Mode().Perm(); gotMode != 0600 {
		t.Fatalf("restored mode = %#o, want %#o", gotMode, 0600)
	}
}

func TestBackupConfigurationAndMetadataHelpers(t *testing.T) {
	for input, expected := range map[string]string{" MariaDB ": "mysql", "": "sqlite", "PostgreSQL": "postgresql"} {
		if got := normalizedBackupDriver(input); got != expected {
			t.Errorf("normalizedBackupDriver(%q) = %q, want %q", input, got, expected)
		}
	}
	for name, expected := range map[string]bool{"secrets.yml": true, "app_secrets.json": true, "server.db": true, "users.db": true, "tls.key": true, "ssl-private.pem": true, "server.yml": false} {
		if got := sensitiveBackupPath(name); got != expected {
			t.Errorf("sensitiveBackupPath(%q) = %v, want %v", name, got, expected)
		}
	}
	for _, input := range []string{"", "0", " false ", "NO", "disable", "disabled", "off", "none"} {
		if !disabledRetentionValue(input) {
			t.Errorf("disabledRetentionValue(%q) = false", input)
		}
	}
	if disabledRetentionValue("weekly") {
		t.Fatal("enabled retention value was treated as disabled")
	}
	date := backupDate("casanon_backup_2026-12-16.tar.gz.enc")
	if date.Format("2006-01-02") != "2026-12-16" || !backupDate("unexpected.tar.gz").IsZero() || !backupDate("casanon_backup_bad.tar.gz").IsZero() {
		t.Fatal("backupDate did not handle dated and invalid archive names")
	}
	values := map[string]any{"server": map[string]any{"port": 53}}
	if got := nestedMap(values, "server"); !reflect.DeepEqual(got, map[string]any{"port": 53}) {
		t.Fatalf("nestedMap() = %#v", got)
	}
	if len(nestedMap(values, "server", "port")) != 0 || len(nestedMap(values, "missing")) != 0 {
		t.Fatal("nestedMap returned a non-map value")
	}
	for value, expected := range map[any]int{"8": 8, 7: 7, int64(6): 6, float64(5.8): 5} {
		if got := intSetting(value, -1); got != expected {
			t.Errorf("intSetting(%#v) = %d, want %d", value, got, expected)
		}
	}
	if got := intSetting("invalid", 42); got != 42 {
		t.Fatalf("intSetting fallback = %d", got)
	}
}

func TestBackupVersionAndSettingsHelpers(t *testing.T) {
	if result, valid := compareBackupVersions("v1.2.3-rc.1+build", "1.2.2"); !valid || result != 1 {
		t.Fatalf("backup version comparison = %d, %v", result, valid)
	}
	if result, valid := compareBackupVersions("1.2.3", "1.2.3"); !valid || result != 0 {
		t.Fatalf("equal backup versions = %d, %v", result, valid)
	}
	if _, valid := compareBackupVersions("1.2", "1.2.3"); valid {
		t.Fatal("invalid backup version was accepted")
	}
	settings := map[string]any{"backup": map[string]any{"enabled": true, "hourly_enabled": false, "schedule": "0 2 * * *", "retention": map[string]any{"max_backups": 8, "keep_weekly": 4}}}
	flat, err := flattenBackupSettings(settings)
	if err != nil || len(flat) != 5 || flat["scheduler.backup_daily.enabled"] != true || flat["backup.retention.keep_weekly"] != 4 {
		t.Fatalf("flattenBackupSettings() = %#v, %v", flat, err)
	}
	for _, invalid := range []map[string]any{
		{}, {"backup": map[string]any{"retention": "invalid"}},
		{"backup": map[string]any{"retention": map[string]any{"unknown": 1}}},
		{"backup": map[string]any{"unknown": true}},
	} {
		if _, err := flattenBackupSettings(invalid); err == nil {
			t.Errorf("flattenBackupSettings(%#v) accepted invalid settings", invalid)
		}
	}
	original := map[string]any{"backup": map[string]any{"encryption": map[string]any{"enabled": false, "password": "private"}}}
	updated := settingsWithBackupPasswordState(original, true)
	backupSettings := updated["backup"].(map[string]any)
	encryption := backupSettings["encryption"].(map[string]any)
	if encryption["enabled"] != true || encryption["password"] != nil || original["backup"].(map[string]any)["encryption"].(map[string]any)["password"] != "private" {
		t.Fatal("backup password state was exposed or mutated the source settings")
	}
	if !backupDate("casanon_backup_2026-12-16.tar.gz").Equal(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("backup date was not normalized to UTC midnight")
	}
}

func TestAtomicRestoreFileRejectsNonRegularTarget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "directory")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}

	if err := atomicRestoreFile(target, []byte("data"), false); err == nil {
		t.Fatal("atomicRestoreFile() accepted a directory target")
	}
}
