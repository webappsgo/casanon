package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/backup"
	"github.com/webappsgo/casanon/src/config"
	appssl "github.com/webappsgo/casanon/src/ssl"
	"github.com/webappsgo/casanon/src/storage"
)

type backupRestoreStore struct {
	mu    sync.RWMutex
	store *storage.Store
}

func (s *backupRestoreStore) current() *storage.Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.store
}

func (s *backupRestoreStore) replace(store *storage.Store) {
	s.mu.Lock()
	s.store = store
	s.mu.Unlock()
}

type onlineRestoreHooks struct {
	Start        func(context.Context, func(context.Context) error) error
	BeforeFiles  func(context.Context) error
	AfterFiles   func(context.Context, backup.Manifest) error
	FilesStarted func()
}

func newBackupAdminAdapter(cfg config.ServerConfig, storeRef *backupRestoreStore, hooks onlineRestoreHooks) (*BackupAdminAdapter, error) {
	store := storeRef.current()
	if cfg.ProjectName == "" {
		cfg.ProjectName = "casanon"
	}
	if cfg.ProjectOrg == "" {
		cfg.ProjectOrg = "webappsgo"
	}
	if cfg.InternalName == "" {
		cfg.InternalName = "casanon"
	}
	if cfg.BackupDir == "" && cfg.DataDir != "" {
		cfg.BackupDir = filepath.Join(cfg.DataDir, "backup")
	}
	if cfg.DatabaseDir == "" && cfg.DataDir != "" {
		cfg.DatabaseDir = filepath.Join(cfg.DataDir, "db")
	}
	return NewBackupAdminAdapter(BackupAdminAdapterOptions{
		ProjectOrg: cfg.ProjectOrg, InternalName: cfg.InternalName, ProjectName: cfg.ProjectName,
		AppVersion: cfg.Version, SourceDriver: store.Driver(), CreatedBy: "server",
		ConfigDir: cfg.ConfigDir, DataDir: cfg.DataDir, DatabaseDir: cfg.DatabaseDir, BackupDir: cfg.BackupDir,
		ReadSettings: func(context.Context) (map[string]any, error) {
			return config.ReadBackupSettings(cfg.ConfigDir)
		},
		SaveSettings: func(values map[string]any) error {
			return config.WriteBackupSettings(cfg.ConfigDir, cfg.SettingsArgs, values)
		},
		ReadBackupPassword: func(stringContext context.Context) (string, error) {
			return config.ReadBackupPassword(cfg.ConfigDir)
		},
		SaveBackupPassword: func(_ context.Context, password, _ string) error {
			return config.SaveBackupPassword(cfg.ConfigDir, password)
		},
		RemoveBackupPassword: func(_ context.Context, _ string) error {
			return config.SaveBackupPassword(cfg.ConfigDir, "")
		},
		VerifyAdminPassword: func(ctx context.Context, adminID int64, password string) error {
			hash, err := storeRef.current().AdminPasswordHash(ctx, adminID)
			if err != nil {
				return err
			}
			valid, err := auth.VerifyPassword(hash, password)
			if err != nil {
				return err
			}
			if !valid {
				return errors.New("administrator password is invalid")
			}
			return nil
		},
		ComplianceEnabled: func(context.Context) (bool, error) {
			return config.ComplianceEnabled(cfg.ConfigDir)
		},
		ExportAppSecrets: func(ctx context.Context) (map[string]string, error) {
			return storeRef.current().ExportAppSecrets(ctx)
		},
		RestoreAppSecrets: func(ctx context.Context, values map[string]string) error {
			if storeRef.current() == nil {
				store, err := openBackupRestoreStore(ctx, cfg)
				if err != nil {
					return err
				}
				storeRef.replace(store)
			}
			return storeRef.current().RestoreAppSecrets(ctx, values)
		},
		ReferencedTLSFiles: func(context.Context) ([]backup.File, error) {
			return referencedExternalTLSFiles(cfg)
		},
		BeforeRestore: func(ctx context.Context) error {
			if hooks.BeforeFiles != nil {
				return hooks.BeforeFiles(ctx)
			}
			return nil
		},
		AfterRestore: func(ctx context.Context, manifest backup.Manifest) error {
			if storeRef.current() == nil {
				store, err := openBackupRestoreStore(ctx, cfg)
				if err != nil {
					return err
				}
				storeRef.replace(store)
			}
			if storeRef.current().Driver() != "sqlite" && sqliteBackupSource(manifest) {
				databaseDir := cfg.DatabaseDir
				if databaseDir == "" {
					databaseDir = filepath.Join(cfg.DataDir, "db")
				}
				serverPath := filepath.Join(databaseDir, "server.db")
				usersPath := filepath.Join(databaseDir, "users.db")
				if err := storeRef.current().SeedRemoteFromSQLite(ctx, serverPath, usersPath); err != nil {
					return err
				}
			}
			values := map[string]any{}
			for _, file := range manifest.Files {
				switch file.Path {
				case "ssl-external/cert.pem":
					values["ssl.cert"] = "backup-restored-cert.pem"
				case "ssl-external/key.pem":
					values["ssl.key"] = "backup-restored-key.pem"
				}
			}
			if len(values) != 0 {
				if err := config.WriteServerSettings(cfg.ConfigDir, cfg.SettingsArgs, values); err != nil {
					return err
				}
			}
			if hooks.AfterFiles != nil {
				return hooks.AfterFiles(ctx, manifest)
			}
			return nil
		},
		OnRestoreFilesStart: hooks.FilesStarted,
		RunRestore: func(ctx context.Context, restore func(context.Context) error) error {
			if hooks.Start == nil {
				return errors.New("online restore controller is unavailable; no live files were changed")
			}
			return hooks.Start(ctx, func(restoreContext context.Context) error {
				return restore(restoreContext)
			})
		},
		Audit: func(ctx context.Context, action string, details map[string]any) error {
			data, err := json.Marshal(details)
			if err != nil {
				return err
			}
			return storeRef.current().RecordBackupEvent(ctx, action, string(data))
		},
		BackupVolumeBytes: func(context.Context) (int64, error) {
			return backupVolumeBytes(cfg.BackupDir)
		},
	})
}

type backupRestoreOperation struct {
	State     string    `json:"state"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func writeBackupRestoreOperation(dataDir, state, failure string, updated time.Time) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("restore operation data directory is empty")
	}
	path := filepath.Join(dataDir, "backup-restore-operation.json")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(backupRestoreOperation{State: state, Error: failure, UpdatedAt: updated.UTC()})
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dataDir, ".backup-restore-operation-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(data, '\n')); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	directory, err := os.Open(dataDir)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func readBackupRestoreOperation(dataDir string) (map[string]any, error) {
	path := filepath.Join(dataDir, "backup-restore-operation.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"state": "idle"}, nil
	}
	if err != nil {
		return nil, err
	}
	var operation backupRestoreOperation
	if err := json.Unmarshal(data, &operation); err != nil {
		return nil, fmt.Errorf("read restore operation state: %w", err)
	}
	result := map[string]any{"state": operation.State, "updated_at": operation.UpdatedAt.UTC().Format(time.RFC3339)}
	if operation.Error != "" {
		result["error"] = operation.Error
	}
	return result, nil
}

func recoverBackupRestoreOperation(dataDir string) (map[string]any, error) {
	status, err := readBackupRestoreOperation(dataDir)
	if err != nil {
		return nil, err
	}
	state, _ := status["state"].(string)
	if state == "quiescing" || state == "restoring" {
		failure := "previous process stopped during restore; inspect live files and run --maintenance restore offline"
		if err := writeBackupRestoreOperation(dataDir, "interrupted", failure, time.Now().UTC()); err != nil {
			return nil, err
		}
		return readBackupRestoreOperation(dataDir)
	}
	return status, nil
}

func backupRestoreRequiresMaintenance(operation map[string]any) bool {
	state, _ := operation["state"].(string)
	if state == "interrupted" {
		return true
	}
	errorText, _ := operation["error"].(string)
	return state == "failed" && strings.Contains(errorText, "after live files were touched")
}

func openBackupRestoreStore(ctx context.Context, cfg config.ServerConfig) (*storage.Store, error) {
	settings, err := config.ReadDatabaseSettings(cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	options, err := databaseOptionsFromSettings(settings, cfg.ConfigDir)
	if err != nil {
		return nil, err
	}
	options.EncryptionKey = append([]byte(nil), cfg.SecurityEncryptionKey...)
	return storage.OpenWithOptions(ctx, cfg.DataDir, cfg.DatabaseDir, options)
}

func sqliteBackupSource(manifest backup.Manifest) bool {
	source := strings.ToLower(strings.TrimSpace(manifest.SourceDriver))
	if source != "" {
		return source == "sqlite" || source == "sqlite3"
	}
	contents := make(map[string]bool, len(manifest.Contents))
	for _, name := range manifest.Contents {
		contents[name] = true
	}
	return contents["server.db"] && contents["users.db"]
}

func referencedExternalTLSFiles(cfg config.ServerConfig) ([]backup.File, error) {
	result := make([]backup.File, 0, 2)
	seen := make(map[string]int)
	for _, item := range []struct {
		configured string
		name       string
	}{{cfg.SSLCert, "ssl-external/cert.pem"}, {cfg.SSLKey, "ssl-external/key.pem"}} {
		if item.configured == "" {
			continue
		}
		path, err := appssl.ResolveConfiguredPath(cfg.ConfigDir, item.configured)
		if err != nil {
			return nil, err
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		sslDir, err := filepath.Abs(filepath.Join(cfg.ConfigDir, "ssl"))
		if err != nil {
			return nil, err
		}
		if absolute == sslDir || strings.HasPrefix(absolute, sslDir+string(os.PathSeparator)) {
			continue
		}
		if _, exists := seen[absolute]; exists {
			continue
		}
		seen[absolute] = len(result)
		data, err := os.ReadFile(absolute)
		if err != nil {
			return nil, fmt.Errorf("read referenced TLS file: %w", err)
		}
		info, err := os.Stat(absolute)
		if err != nil {
			return nil, err
		}
		result = append(result, backup.File{Path: item.name, Data: data, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Sensitive: item.name == "ssl-external/key.pem"})
	}
	for _, item := range []struct {
		configured string
		sensitive  bool
	}{{cfg.SyslogTLSCAFile, false}, {cfg.SyslogTLSClientCertFile, false}, {cfg.SyslogTLSClientKeyFile, true}} {
		if item.configured == "" {
			continue
		}
		path, archiveName, err := resolveSyslogTLSBackupFile(cfg.ConfigDir, item.configured)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("stat referenced syslog TLS file: %w", err)
		}
		if item.sensitive && (!info.Mode().IsRegular() || info.Mode().Perm() != 0600) {
			return nil, errors.New("referenced syslog TLS client key must be a regular file with mode 0600")
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		if index, exists := seen[absolute]; exists {
			if item.sensitive {
				result[index].Sensitive = true
				result[index].Mode = 0600
			}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read referenced syslog TLS file: %w", err)
		}
		mode := int64(info.Mode().Perm())
		if item.sensitive {
			mode = 0600
		}
		seen[absolute] = len(result)
		result = append(result, backup.File{Path: archiveName, Data: data, Mode: mode, ModTime: info.ModTime(), Sensitive: item.sensitive})
	}
	return result, nil
}

func resolveSyslogTLSBackupFile(configDir, configured string) (string, string, error) {
	if strings.ContainsAny(configured, "\\\x00") || filepath.IsAbs(configured) || filepath.VolumeName(configured) != "" || filepath.Clean(configured) != configured || configured == "." || configured == ".." || strings.HasPrefix(configured, ".."+string(filepath.Separator)) {
		return "", "", errors.New("invalid log.syslog TLS file path")
	}
	root := filepath.Join(configDir, "ssl")
	path := filepath.Join(root, configured)
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", fmt.Errorf("stat referenced syslog TLS file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", "", errors.New("referenced syslog TLS file is not regular")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", "", err
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", "", errors.New("referenced syslog TLS file escapes config ssl directory")
	}
	return path, filepath.ToSlash(filepath.Join("ssl", configured)), nil
}
