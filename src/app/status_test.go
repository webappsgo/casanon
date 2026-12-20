package app

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func TestStatusReportsHealthyEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		if got := r.Header.Get("User-Agent"); got != "casanon-status/1.2.3" {
			t.Errorf("User-Agent = %q", got)
		}
		_, _ = w.Write([]byte(`{"status":"healthy","version":"1.2.3","uptime":"1m","mode":"production"}`))
	}))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(address.Host)
	if err != nil {
		t.Fatal(err)
	}
	var stdout strings.Builder
	var stderr strings.Builder
	cfg := config.ServerConfig{Address: host, Port: port, BaseURL: "/", Version: "1.2.3"}
	if code := Status(cfg, &stdout, &stderr); code != 0 {
		t.Fatalf("Status() = %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Casanon is healthy") || stderr.Len() != 0 {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestStatusReturnsOneForDegradedHealth(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(address.Host)
	if err != nil {
		t.Fatal(err)
	}
	var stdout strings.Builder
	var stderr strings.Builder
	cfg := config.ServerConfig{Address: host, Port: port, BaseURL: "/"}
	if code := Status(cfg, &stdout, &stderr); code != 1 {
		t.Fatalf("Status() = %d, want 1", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "reported status degraded") {
		t.Fatalf("stdout = %q, stderr = %q", stdout.String(), stderr.String())
	}
}

func TestStatusReportsFreshPersistedUpdateAndFailedTask(t *testing.T) {
	dataDir := t.TempDir()
	store, err := storage.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	checkedAt := time.Now().UTC().Add(-time.Minute)
	if err := store.SaveUpdateCheck(context.Background(), storage.UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: checkedAt}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSchedulerTask(context.Background(), storage.SchedulerTask{ID: "update_check", Name: "Update check", TaskType: "local", Enabled: true, Schedule: "0 6 * * *", LastStatus: "failed", LastError: "private path must not be exposed"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"healthy","version":"1.2.3","uptime":"1m","mode":"production"}`))
	}))
	defer server.Close()
	address, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(address.Host)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	cfg := config.ServerConfig{Address: host, Port: port, BaseURL: "/", Version: "1.2.3", DataDir: dataDir}
	if code := Status(cfg, &stdout, &stderr); code != 0 {
		t.Fatalf("Status() = %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Update: available (latest 1.2.4") || !strings.Contains(stdout.String(), "Update check task: failed (showing last successful check)") || strings.Contains(stdout.String(), "private path") {
		t.Fatalf("status output = %q", stdout.String())
	}
	store, err = storage.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUpdateCheck(context.Background(), storage.UpdateCheckState{ID: "server", Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: time.Now().UTC().Add(-49 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := Status(cfg, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Update: unknown") {
		t.Fatalf("stale update status = %d, %q", code, stdout.String())
	}
}
