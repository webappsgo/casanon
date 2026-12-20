package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

type statusResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Uptime  string `json:"uptime"`
	Mode    string `json:"mode"`
}

func Status(cfg config.ServerConfig, stdout, stderr io.Writer) int {
	address := strings.Trim(cfg.Address, "[]")
	if ip := net.ParseIP(address); ip == nil || ip.IsUnspecified() {
		address = "127.0.0.1"
	}
	basePath := strings.TrimSuffix(cfg.BaseURL, "/")
	if basePath == "/" {
		basePath = ""
	}
	httpPort, httpsPort, _, portErr := listenerPorts(cfg.Port, cfg.SSLEnabled)
	if portErr != nil {
		return statusFailure(stderr, "resolve server listener", portErr)
	}
	statusPort := httpPort
	statusScheme := "http"
	if statusPort == "" {
		statusPort = httpsPort
		statusScheme = "https"
	}
	endpoint := url.URL{Scheme: statusScheme, Host: net.JoinHostPort(address, statusPort), Path: basePath + "/api/v1/server/healthz"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return statusFailure(stderr, "build health request", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "casanon-status/"+cfg.Version)
	response, err := (&http.Client{Timeout: 2 * time.Second}).Do(request)
	if err != nil {
		return statusFailure(stderr, "server health check failed", err)
	}
	defer func() { _ = response.Body.Close() }()
	var health statusResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health); err != nil {
		return statusFailure(stderr, "read server health response", err)
	}
	if health.Status != "healthy" && health.Status != "restart_required" {
		return statusFailure(stderr, "server health check failed", errors.New("reported status "+health.Status))
	}
	if _, err := fmt.Fprintf(stdout, "Casanon is %s\nVersion: %s\nUptime: %s\nMode: %s\n", health.Status, health.Version, health.Uptime, health.Mode); err != nil {
		return statusFailure(stderr, "write status output", err)
	}
	updateCtx, updateCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer updateCancel()
	store, storeErr := storage.OpenWithDatabaseDirAndBackupDir(updateCtx, cfg.DataDir, cfg.DatabaseDir, cfg.BackupDir)
	if storeErr != nil {
		_, _ = fmt.Fprintln(stdout, "Update: unknown")
		return 0
	}
	defer func() { _ = store.Close() }()
	state, stateErr := store.UpdateCheck(updateCtx)
	if stateErr != nil {
		_, _ = fmt.Fprintln(stdout, "Update: unknown")
		return 0
	}
	updateStatus := "unknown"
	age := time.Since(state.CheckedAt)
	if age >= 0 && age <= 48*time.Hour && state.CurrentVersion == cfg.Version {
		if state.Available {
			updateStatus = "available"
		} else {
			updateStatus = "current"
		}
	}
	if _, err := fmt.Fprintf(stdout, "Update: %s (latest %s, checked %s)\n", updateStatus, state.LatestVersion, state.CheckedAt.Format(time.RFC3339)); err != nil {
		return statusFailure(stderr, "write update status", err)
	}
	if tasks, taskErr := store.SchedulerTasks(updateCtx); taskErr == nil {
		for _, task := range tasks {
			if task.ID == "update_check" && task.LastStatus == "failed" {
				_, _ = fmt.Fprintln(stdout, "Update check task: failed (showing last successful check)")
				break
			}
		}
	}
	return 0
}

func statusFailure(stderr io.Writer, message string, cause error) int {
	_, _ = fmt.Fprintf(stderr, "Error: %s: %v\n", message, cause)
	return 1
}
