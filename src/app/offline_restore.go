package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/backup"
	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/server"
	"github.com/webappsgo/casanon/src/service"
	"github.com/webappsgo/casanon/src/storage"
	"golang.org/x/term"
)

// RestoreCommand implements the offline, authorized backup restore flow.
func RestoreCommand(cfg config.ServerConfig, filename, confirmation string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil || stdout == nil || stderr == nil {
		return restoreCommandError(stderr, "restore command streams are unavailable", 1)
	}
	root := processStartedElevated()
	current, err := user.Current()
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("identify current user: %v", err), 1)
	}
	serviceUser := current.Username == cfg.InternalName
	if err := service.PrepareStartup(cfg); err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("prepare service identity: %v", err), 1)
	}
	if err := service.FinalizeStartup(cfg); err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("finalize service ownership: %v", err), 1)
	}
	releasePID, err := acquirePIDFile(cfg.PIDFile, cfg.PIDEnabled, config.IsContainer())
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("cannot verify that the server is stopped: %v", err), 1)
	}
	defer func() { _ = releasePID() }()
	if err := service.DropStartupPrivileges(cfg); err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("drop service privileges: %v", err), 1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	store, err := openBackupRestoreStore(ctx, cfg)
	if err != nil {
		if store != nil {
			_ = store.Close()
		}
		return restoreCommandError(stderr, fmt.Sprintf("open database for restore authorization: %v", err), 1)
	}
	storeRef := &backupRestoreStore{store: store}
	defer func() {
		if current := storeRef.current(); current != nil {
			_ = current.Close()
		}
	}()
	adminCount, err := store.AdminCount(ctx)
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("check restore authorization: %v", err), 1)
	}
	requiresAdmin, authorizationErr := restoreRequiresAdministrator(root, serviceUser, adminCount)
	if authorizationErr != nil {
		return restoreCommandError(stderr, authorizationErr.Error(), 77)
	}
	if requiresAdmin {
		if err := authenticateRestoreAdmin(store, ctx, stdin, stdout); err != nil {
			return restoreCommandError(stderr, err.Error(), 77)
		}
	}

	adapter, err := newBackupAdminAdapter(cfg, storeRef, onlineRestoreHooks{
		Start: func(runContext context.Context, restore func(context.Context) error) error {
			return restore(runContext)
		},
		BeforeFiles: func(context.Context) error {
			if current := storeRef.current(); current != nil {
				if err := current.Close(); err != nil {
					return fmt.Errorf("close database before restore: %w", err)
				}
				storeRef.replace(nil)
			}
			return nil
		},
	})
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("initialize restore: %v", err), 1)
	}
	password := os.Getenv(backupPasswordEnvironment(cfg.ProjectName))
	if strings.HasSuffix(filename, ".enc") && password == "" {
		password, err = readRestoreSecret(stdin, stdout, "Enter backup password: ")
		if err != nil {
			return restoreCommandError(stderr, err.Error(), 1)
		}
	}
	preflight, err := prepareOfflineRestore(ctx, adapter, filename, password, cfg.Version)
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("verify backup: %v", err), 1)
	}
	filename = preflight.Filename
	for _, warning := range preflight.Warnings {
		_, _ = fmt.Fprintf(stdout, "Warning: %s\n", warning)
	}
	if _, err := fmt.Fprintf(stdout, "Verified backup %s.\n", filename); err != nil {
		return 1
	}
	if confirmation == "" {
		if !restoreInteractive() {
			return restoreCommandError(stderr, "non-interactive restore requires --confirm RESTORE", 2)
		}
		confirmation, err = readRestoreLine(stdin, stdout, "Type RESTORE to confirm: ")
		if err != nil {
			return restoreCommandError(stderr, err.Error(), 1)
		}
	}
	if confirmation != "RESTORE" {
		return restoreCommandError(stderr, "restore confirmation must be exactly RESTORE", 2)
	}
	acknowledgement := ""
	if len(preflight.Warnings) > 0 {
		acknowledgement = restoreVersionAcknowledgement(preflight.Archive.Manifest.AppVersion)
		if _, err := fmt.Fprintf(stdout, "Acknowledging archive version %s.\n", acknowledgement); err != nil {
			return 1
		}
	}
	scheduledPassword := ""
	if strings.HasSuffix(filename, ".enc") {
		scheduledPassword = os.Getenv(backupNewPasswordEnvironment(cfg.ProjectName))
		if scheduledPassword == "" {
			scheduledPassword, err = readRestorePasswordPair(stdin, stdout)
			if err != nil {
				return restoreCommandError(stderr, err.Error(), 1)
			}
		}
		if len(scheduledPassword) < 12 || len(scheduledPassword) > 4096 {
			return restoreCommandError(stderr, "scheduled backup password must be between 12 and 4096 bytes", 2)
		}
	}
	_, _ = fmt.Fprintln(stdout, "Restoring...")
	result, err := adapter.Restore(ctx, server.BackupAdminRestoreRequest{
		BackupFile: filename, Password: password, ScheduledBackupPassword: scheduledPassword, Confirm: confirmation, AcknowledgeVersion: acknowledgement,
	})
	if err != nil {
		return restoreCommandError(stderr, fmt.Sprintf("restore failed: %v", err), 1)
	}
	for _, warning := range result.Warnings {
		_, _ = fmt.Fprintf(stdout, "Warning: %s\n", warning)
	}
	_, _ = fmt.Fprintln(stdout, "Restore completed.")
	return 0
}

type offlineRestorePreflight struct {
	Filename string
	Archive  *backup.Archive
	Warnings []string
}

func prepareOfflineRestore(ctx context.Context, adapter *BackupAdminAdapter, filename, password, runningVersion string) (offlineRestorePreflight, error) {
	if filename == "" {
		files, err := adapter.defaultRestoreSet()
		if err != nil {
			return offlineRestorePreflight{}, err
		}
		if len(files) == 0 {
			return offlineRestorePreflight{}, errors.New("no restorable full backup exists")
		}
		filename = files[0]
	}
	verified, err := adapter.Test(ctx, server.BackupAdminTestRequest{BackupFile: filename, Password: password})
	if err != nil {
		return offlineRestorePreflight{}, err
	}
	if !verified.Passed {
		return offlineRestorePreflight{}, errors.New("backup verification failed")
	}
	archive, err := adapter.readArchive(filename, password)
	if err != nil {
		return offlineRestorePreflight{}, err
	}
	if archive.Manifest.Type == "incremental" {
		base, baseErr := adapter.readArchive(archive.Manifest.BaseBackup, password)
		if baseErr != nil || base.Manifest.SHA256 != archive.Manifest.BaseSHA256 {
			return offlineRestorePreflight{}, errors.New("incremental backup base is missing or corrupt")
		}
		archive, err = backup.ApplyIncremental(base, archive)
		if err != nil {
			return offlineRestorePreflight{}, fmt.Errorf("assemble incremental backup: %w", err)
		}
	}
	if order, comparable := compareBackupVersions(archive.Manifest.AppVersion, runningVersion); comparable && order > 0 {
		return offlineRestorePreflight{}, errors.New("backup is from a newer application version; update the server first")
	}
	return offlineRestorePreflight{Filename: filename, Archive: archive, Warnings: restoreVersionWarnings(archive.Manifest.AppVersion, runningVersion)}, nil
}

func restoreRequiresAdministrator(root, serviceUser bool, adminCount int64) (bool, error) {
	if adminCount <= 0 || root {
		return false, nil
	}
	if !serviceUser {
		return false, errors.New("restore requires administrator authorization; run as root or the service user")
	}
	return true, nil
}

func authenticateRestoreAdmin(store *storage.Store, ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if !restoreInteractive() {
		return errors.New("administrator credentials are required on an interactive terminal")
	}
	username, err := readRestoreLine(stdin, stdout, "Administrator username or email: ")
	if err != nil {
		return err
	}
	password, err := readRestoreSecret(stdin, stdout, "Administrator password: ")
	if err != nil {
		return err
	}
	admin, encoded, err := store.AuthenticateAdmin(ctx, username)
	if err != nil || (admin.Role != "admin" && admin.Role != "superadmin") {
		return errors.New("administrator authentication failed")
	}
	valid, err := auth.VerifyPassword(encoded, password)
	if err != nil || !valid {
		return errors.New("administrator authentication failed")
	}
	return nil
}

func readRestorePasswordPair(stdin io.Reader, stdout io.Writer) (string, error) {
	password, err := readRestoreSecret(stdin, stdout, "New scheduled backup password: ")
	if err != nil {
		return "", err
	}
	confirmation, err := readRestoreSecret(stdin, stdout, "Confirm scheduled backup password: ")
	if err != nil {
		return "", err
	}
	if password != confirmation || len(password) < 12 || len(password) > 4096 {
		return "", errors.New("scheduled backup password confirmation or length is invalid")
	}
	return password, nil
}

func readRestoreSecret(stdin io.Reader, stdout io.Writer, prompt string) (string, error) {
	inputFile, ok := stdin.(*os.File)
	if !ok || inputFile != os.Stdin || !restoreInteractive() {
		return "", errors.New("password input requires an interactive terminal")
	}
	if _, err := io.WriteString(stdout, prompt); err != nil {
		return "", err
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(stdout)
	return string(value), err
}

func readRestoreLine(stdin io.Reader, stdout io.Writer, prompt string) (string, error) {
	if _, err := io.WriteString(stdout, prompt); err != nil {
		return "", err
	}
	var line strings.Builder
	buffer := []byte{0}
	for line.Len() <= 4096 {
		if _, err := io.ReadFull(stdin, buffer); err != nil {
			return "", err
		}
		if buffer[0] == '\n' {
			return strings.TrimSpace(line.String()), nil
		}
		if buffer[0] != '\r' {
			line.WriteByte(buffer[0])
		}
	}
	return "", errors.New("restore prompt input is too long")
}

func restoreInteractive() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func restoreVersionWarnings(backupVersion, runningVersion string) []string {
	if order, comparable := compareBackupVersions(backupVersion, runningVersion); comparable {
		if order < 0 {
			return []string{fmt.Sprintf("Backup version %s is older than running version %s; schema updates may apply.", backupVersion, runningVersion)}
		}
		return nil
	}
	backupVersion = strings.TrimSpace(backupVersion)
	if backupVersion == "" {
		backupVersion = "unknown"
	}
	runningVersion = strings.TrimSpace(runningVersion)
	if runningVersion == "" {
		runningVersion = "unknown"
	}
	return []string{fmt.Sprintf("Backup version %s and running version %s cannot be compared.", backupVersion, runningVersion)}
}

func restoreVersionAcknowledgement(backupVersion string) string {
	if strings.TrimSpace(backupVersion) == "" {
		return "unknown"
	}
	return backupVersion
}

func backupPasswordEnvironment(projectName string) string {
	return strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(projectName)) + "_BACKUP_PASSWORD"
}

func backupNewPasswordEnvironment(projectName string) string {
	return strings.TrimSuffix(backupPasswordEnvironment(projectName), "_BACKUP_PASSWORD") + "_BACKUP_PASSWORD_NEW"
}

func restoreCommandError(stderr io.Writer, message string, code int) int {
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, message)
	}
	return code
}
