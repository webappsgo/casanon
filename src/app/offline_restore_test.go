package app

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestPrepareOfflineRestoreVerifiesArchiveAndVersion(t *testing.T) {
	ctx := context.Background()
	adapter := newBackupAdminTestAdapter(t)
	created, err := adapter.Create(ctx, "")
	if err != nil {
		t.Fatal(err)
	}

	prepared, err := prepareOfflineRestore(ctx, adapter, "", "", "1.0.0")
	if err != nil || prepared.Filename != created.Filename || prepared.Archive == nil || len(prepared.Warnings) != 0 {
		t.Fatalf("prepareOfflineRestore(default) = (%q, archive=%t, warnings=%v), %v", prepared.Filename, prepared.Archive != nil, prepared.Warnings, err)
	}
	older, err := prepareOfflineRestore(ctx, adapter, created.Filename, "", "2.0.0")
	if err != nil || len(older.Warnings) != 1 || !strings.Contains(older.Warnings[0], "older than running version") {
		t.Fatalf("prepareOfflineRestore(older archive) warnings = %v, err=%v", older.Warnings, err)
	}

	adapter.options.AppVersion = "0.9.0"
	if _, err := prepareOfflineRestore(ctx, adapter, created.Filename, "", "0.9.0"); err == nil || !strings.Contains(err.Error(), "newer application version") {
		t.Fatalf("prepareOfflineRestore(newer archive) error = %v", err)
	}
	if _, err := prepareOfflineRestore(ctx, adapter, "missing.tar.gz", "", "1.0.0"); err == nil {
		t.Fatal("prepareOfflineRestore accepted a missing archive")
	}

	corrupt := filepath.Join(adapter.options.BackupDir, "corrupt.tar.gz")
	if err := os.WriteFile(corrupt, []byte("not an archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareOfflineRestore(ctx, adapter, filepath.Base(corrupt), "", "1.0.0"); err == nil {
		t.Fatal("prepareOfflineRestore accepted a corrupt archive")
	}
	if err := os.Remove(filepath.Join(adapter.options.BackupDir, created.Filename)); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareOfflineRestore(ctx, adapter, "", "", "1.0.0"); err == nil || !strings.Contains(err.Error(), "no restorable full backup") {
		t.Fatalf("prepareOfflineRestore(empty default) error = %v", err)
	}
}

func TestOfflineRestoreRejectsMissingStreamsAndNoninteractiveSecrets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := RestoreCommand(config.ServerConfig{}, "", "", nil, &stdout, &stderr); code != 1 || stderr.String() != "restore command streams are unavailable\n" {
		t.Fatalf("RestoreCommand() = (%d, %q), want an unavailable stream error", code, stderr.String())
	}
	for _, streams := range []struct {
		stdin  io.Reader
		stdout io.Writer
		stderr io.Writer
	}{{strings.NewReader(""), nil, &stderr}, {strings.NewReader(""), &stdout, nil}} {
		if code := RestoreCommand(config.ServerConfig{}, "", "", streams.stdin, streams.stdout, streams.stderr); code != 1 {
			t.Errorf("RestoreCommand() with a missing stream returned %d, want 1", code)
		}
	}
	if _, err := readRestoreSecret(strings.NewReader("secret\n"), &stdout, "Password: "); err == nil {
		t.Fatal("readRestoreSecret accepted a non-terminal reader")
	}
	if _, err := readRestorePasswordPair(strings.NewReader("password\n"), &stdout); err == nil {
		t.Fatal("readRestorePasswordPair accepted non-terminal input")
	}
	if err := authenticateRestoreAdmin(nil, nil, strings.NewReader(""), &stdout); err == nil {
		t.Fatal("authenticateRestoreAdmin accepted non-interactive input")
	}
}

func TestOfflineRestoreTypedConfirmationReader(t *testing.T) {
	var output bytes.Buffer
	confirmation, err := readRestoreLine(strings.NewReader("RESTORE\r\n"), &output, "Type RESTORE: ")
	if err != nil || confirmation != "RESTORE" || output.String() != "Type RESTORE: " {
		t.Fatalf("readRestoreLine() = (%q, %v), prompt %q", confirmation, err, output.String())
	}
	if _, err := readRestoreLine(strings.NewReader("RESTORE"), io.Discard, ""); err == nil {
		t.Fatal("readRestoreLine accepted input without a newline")
	}
	if _, err := readRestoreLine(strings.NewReader(strings.Repeat("x", 4097)), io.Discard, ""); err == nil {
		t.Fatal("readRestoreLine accepted confirmation longer than 4096 bytes")
	}
}

func TestOfflineRestoreAuthorizationMatchesOperatorAndDatabaseState(t *testing.T) {
	for _, test := range []struct {
		name        string
		root        bool
		serviceUser bool
		adminCount  int64
		needsAdmin  bool
		denied      bool
	}{
		{name: "empty database", adminCount: 0},
		{name: "root operator", root: true, adminCount: 2},
		{name: "service user needs credentials", serviceUser: true, adminCount: 2, needsAdmin: true},
		{name: "random user denied", adminCount: 2, denied: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			needsAdmin, err := restoreRequiresAdministrator(test.root, test.serviceUser, test.adminCount)
			if (err != nil) != test.denied || needsAdmin != test.needsAdmin {
				t.Fatalf("restoreRequiresAdministrator() = (%t, %v), want (%t, denied=%t)", needsAdmin, err, test.needsAdmin, test.denied)
			}
		})
	}
}

func TestRestoreVersionWarningsCoverOlderAndUnknownVersions(t *testing.T) {
	if warnings := restoreVersionWarnings("1.2.4", "1.2.3"); len(warnings) != 0 {
		t.Fatalf("newer backup version warning = %#v, want none", warnings)
	}
	for _, test := range []struct {
		name    string
		backup  string
		running string
		want    string
	}{
		{name: "older", backup: "1.2.3", running: "1.2.4", want: "older than running version"},
		{name: "unknown archive", backup: "", running: "devel", want: "unknown and running version devel cannot be compared"},
		{name: "unknown running", backup: "1.2.3", running: "abc1234", want: "Backup version 1.2.3 and running version abc1234 cannot be compared"},
	} {
		t.Run(test.name, func(t *testing.T) {
			warnings := restoreVersionWarnings(test.backup, test.running)
			if len(warnings) != 1 || !strings.Contains(warnings[0], test.want) {
				t.Fatalf("restoreVersionWarnings() = %#v, want one warning containing %q", warnings, test.want)
			}
		})
	}
}

func TestBackupPasswordEnvironmentNames(t *testing.T) {
	if got := backupPasswordEnvironment("casanon-web"); got != "CASANON_WEB_BACKUP_PASSWORD" {
		t.Fatalf("backupPasswordEnvironment() = %q", got)
	}
	if got := backupNewPasswordEnvironment("casanon-web"); got != "CASANON_WEB_BACKUP_PASSWORD_NEW" {
		t.Fatalf("backupNewPasswordEnvironment() = %q", got)
	}
}

func TestCompareBackupVersionsHonorsPrefixesAndPrereleases(t *testing.T) {
	for _, test := range []struct {
		left, right string
		want        int
		comparable  bool
	}{
		{left: "v1.2.3-beta", right: "V1.2.3", want: -1, comparable: true},
		{left: "1.2.3-beta.2", right: "1.2.3-beta.10", want: -1, comparable: true},
		{left: "1.2.4", right: "1.2.3", want: 1, comparable: true},
		{left: "1.2.03", right: "1.2.3", comparable: false},
		{left: "1.2.3+bad/value", right: "1.2.3", comparable: false},
		{left: "devel", right: "1.2.3", comparable: false},
		{left: "2.0.0", right: "1.99.99", want: 1, comparable: true},
		{left: "1.1.99", right: "1.2.0", want: -1, comparable: true},
		{left: "1.2.3-rc.10", right: "1.2.3-rc.2", want: 1, comparable: true},
		{left: "1.2.3-rc", right: "1.2.3-rc.1", want: -1, comparable: true},
		{left: "1.2.3+build.1", right: "1.2.3+build.2", want: 0, comparable: true},
		{left: "1.2.3-alpha", right: "1.2.3-beta", want: -1, comparable: true},
		{left: "1.2.3-beta", right: "1.2.3-alpha", want: 1, comparable: true},
		{left: "1.2.3-alpha.1", right: "1.2.3-alpha.beta", want: -1, comparable: true},
		{left: "1.2.3-alpha.01", right: "1.2.3-alpha.1", comparable: false},
		{left: "1.2.3-", right: "1.2.3", comparable: false},
		{left: "1.2.3+", right: "1.2.3", comparable: false},
		{left: "1.2.3+one+two", right: "1.2.3", comparable: false},
	} {
		got, comparable := compareBackupVersions(test.left, test.right)
		if got != test.want || comparable != test.comparable {
			t.Errorf("compareBackupVersions(%q, %q) = (%d, %t), want (%d, %t)", test.left, test.right, got, comparable, test.want, test.comparable)
		}
	}
}
