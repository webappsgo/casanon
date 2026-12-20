package app

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/server"
	"github.com/webappsgo/casanon/src/storage"
	updatepkg "github.com/webappsgo/casanon/src/update"
)

type updateCheckFunc func(context.Context, bool) (updatepkg.Result, error)

type updateAdminOperations struct {
	cfg             *config.ServerConfig
	store           *storage.Store
	client          updatepkg.Client
	check           updateCheckFunc
	startedElevated bool
	configMu        *sync.RWMutex
	restart         func()
}

func newUpdateAdminOperations(cfg *config.ServerConfig, store *storage.Store, client updatepkg.Client, check updateCheckFunc, startedElevated bool, configMu *sync.RWMutex, restart func()) *updateAdminOperations {
	return &updateAdminOperations{cfg: cfg, store: store, client: client, check: check, startedElevated: startedElevated, configMu: configMu, restart: restart}
}

func (u *updateAdminOperations) Snapshot(ctx context.Context, adminID int64) (map[string]any, error) {
	if u.configMu != nil {
		u.configMu.RLock()
		defer u.configMu.RUnlock()
	}
	data := map[string]any{
		"current": u.cfg.Version, "channel": u.cfg.UpdateBranch, "staged": nil, "update_pending": false,
		"settings": map[string]any{"update": map[string]any{"branch": u.cfg.UpdateBranch, "auto_install": u.cfg.UpdateAutoInstall,
			"defer_days": u.cfg.UpdateDeferDays, "cli_min_version": u.cfg.UpdateCLIMinVersion, "agent_min_version": u.cfg.UpdateAgentMinVersion}},
	}
	if u.store == nil {
		return data, nil
	}
	state, err := u.store.UpdateCheck(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		age := time.Since(state.CheckedAt)
		fresh := age >= 0 && age <= 48*time.Hour && state.CurrentVersion == u.cfg.Version
		data["latest"] = state.LatestVersion
		data["update_available"] = fresh && state.Available
		data["checked_at"] = state.CheckedAt
		if !fresh {
			data["status"] = "unknown"
		} else if state.Available {
			data["status"] = "available"
		} else {
			data["status"] = "current"
		}
		if staged, statErr := os.Stat(filepath.Join(u.cfg.DataDir, "update", u.cfg.ProjectName+".new")); statErr == nil && staged.Mode().IsRegular() {
			data["staged"] = state.LatestVersion
		}
		if _, statErr := os.Stat(executablePath() + ".update-pending.json"); statErr == nil {
			data["update_pending"] = true
		}
	}
	if version := stringValue(data["latest"]); version != "" {
		if dismissed, dismissErr := u.store.UpdateDismissed(ctx, adminID, version); dismissErr != nil {
			return nil, dismissErr
		} else {
			data["dismissed"] = dismissed
		}
	}
	return data, nil
}

func (u *updateAdminOperations) Check(ctx context.Context) (map[string]any, error) {
	if u.check == nil {
		return nil, errors.New("update checker is unavailable")
	}
	result, err := u.check(ctx, false)
	if err != nil {
		return nil, err
	}
	return map[string]any{"current": result.Current, "latest": result.Latest, "channel": result.Channel, "update_available": result.Available}, nil
}

func (u *updateAdminOperations) Apply(ctx context.Context) (map[string]any, error) {
	if !u.startedElevated && !userInstallPathAllowed() {
		return nil, server.ErrUpdateNotElevated
	}
	if u.check == nil {
		return nil, errors.New("update checker is unavailable")
	}
	result, err := u.check(ctx, false)
	if err != nil {
		return nil, err
	}
	if !result.Available {
		return map[string]any{"state": "current", "current": u.cfg.Version}, nil
	}
	_, err = u.client.DownloadVerified(ctx, *result.Release, u.cfg.ProjectName, filepath.Join(u.cfg.DataDir, "update"))
	if err != nil {
		return nil, err
	}
	return map[string]any{"state": "staged", "version": result.Latest, "restart_required": true}, nil
}

func (u *updateAdminOperations) Dismiss(ctx context.Context, adminID int64, version string) error {
	if u.store == nil {
		return errors.New("update dismissals require administrator storage")
	}
	return u.store.DismissUpdate(ctx, adminID, version)
}

func (u *updateAdminOperations) Restart(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if u.restart == nil {
		return errors.New("server restart is unavailable")
	}
	u.restart()
	return nil
}

func stringValue(value any) string { text, _ := value.(string); return text }

func executablePath() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = resolved
	}
	absolute, err := filepath.Abs(path)
	if err == nil {
		return absolute
	}
	return path
}
