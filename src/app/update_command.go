package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
	updatepkg "github.com/webappsgo/casanon/src/update"
)

func UpdateCommand(cfg config.ServerConfig, stdout, stderr io.Writer) int {
	command := strings.TrimSpace(cfg.Update)
	if command == "" || command == "yes" {
		command = "yes"
	}
	if strings.HasPrefix(command, "branch ") {
		branch, err := updatepkg.NormalizeChannel(strings.TrimSpace(strings.TrimPrefix(command, "branch ")))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		if branch == "devel" {
			settings, readErr := config.ReadUpdateSettings(cfg.ConfigDir)
			if readErr != nil {
				_, _ = fmt.Fprintf(stderr, "cannot read update settings: %v\n", readErr)
				return 1
			}
			if minimum, _ := settings["update.agent_min_version"].(string); minimum != "" {
				_, _ = fmt.Fprintln(stderr, "update.agent_min_version must be empty on the devel channel")
				return 1
			}
		}
		if err := config.WriteServerSettings(cfg.ConfigDir, cfg.SettingsArgs, map[string]any{"update.branch": branch}); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Update channel set to %s\n", branch)
		return 0
	}
	if command != "yes" && command != "check" {
		_, _ = fmt.Fprintf(stderr, "invalid update command %q\n", command)
		return 2
	}
	client := updatepkg.Client{HTTP: &http.Client{Timeout: 20 * time.Second}, Owner: cfg.ProjectOrg, Repository: cfg.ProjectName, UserAgent: cfg.ProjectName + "/" + cfg.Version}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := client.Check(ctx, cfg.Version, cfg.UpdateBranch, cfg.BuildEpoch, 0, false)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "update check failed: %v\n", err)
		return 1
	}
	store, storeErr := storage.OpenWithDatabaseDirAndBackupDir(ctx, cfg.DataDir, cfg.DatabaseDir, cfg.BackupDir)
	if storeErr != nil {
		_, _ = fmt.Fprintf(stderr, "cannot persist update check: %v\n", storeErr)
		return 1
	}
	defer func() { _ = store.Close() }()
	if err := store.SaveUpdateCheck(ctx, storage.UpdateCheckState{ID: "server", Channel: result.Channel, CurrentVersion: cfg.Version, LatestVersion: result.Latest, Available: result.Available, CheckedAt: time.Now().UTC()}); err != nil {
		_, _ = fmt.Fprintf(stderr, "cannot persist update check: %v\n", err)
		return 1
	}
	if result.Available {
		_, _ = fmt.Fprintf(stdout, "Update available: %s\n", result.Latest)
	} else {
		_, _ = fmt.Fprintf(stdout, "No update available (%s)\n", result.Current)
	}
	if command == "check" || !result.Available {
		return 0
	}
	if !processStartedElevated() && !userInstallPathAllowed() {
		_, _ = fmt.Fprintln(stderr, "update installation requires an elevated system install or an owned per-user install")
		return 77
	}
	if _, err := client.DownloadVerified(ctx, *result.Release, cfg.ProjectName, filepath.Join(cfg.DataDir, "update")); err != nil {
		_, _ = fmt.Fprintf(stderr, "update staging failed: %v\n", err)
		return 1
	}
	if runtime.GOOS == "windows" {
		if err := startWindowsUpdater(cfg, os.Args[1:]); err != nil {
			_, _ = fmt.Fprintf(stderr, "cannot start Windows update helper: %v\n", err)
			return 1
		}
		return 0
	}
	if _, err := prepareStartupUpdate(&cfg, processStartedElevated()); err != nil {
		_, _ = fmt.Fprintf(stderr, "update installation failed: %v\n", err)
		return 1
	}
	return 75
}
