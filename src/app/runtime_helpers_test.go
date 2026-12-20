package app

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/config"
)

func TestBindStartupListenersClosesPartialStartup(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address, port, err := net.SplitHostPort(occupied.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if listeners, err := bindStartupListeners(&config.ServerConfig{Address: address, Port: "0"}); err != nil || listeners == nil || listeners.main == nil {
		if listeners != nil {
			listeners.close()
		}
		t.Fatalf("bindStartupListeners on an ephemeral port = %v, %v", listeners, err)
	} else {
		listeners.close()
	}
	if _, err := bindStartupListeners(&config.ServerConfig{Address: address, Port: port}); err == nil || !strings.Contains(err.Error(), "listen on") {
		t.Fatalf("bindStartupListeners on occupied port error = %v", err)
	}
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEmailApplicationURLNormalization(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  config.ServerConfig
		tls  bool
		want string
	}{
		{name: "default host and root", want: "http://localhost"},
		{name: "https default port", cfg: config.ServerConfig{FQDN: "example.test", Port: "443", BaseURL: "/app/"}, tls: true, want: "https://example.test/app"},
		{name: "http explicit port and relative base", cfg: config.ServerConfig{FQDN: "example.test", Port: "8080", BaseURL: "gateway"}, want: "http://example.test:8080/gateway"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := emailApplicationURL(test.cfg, test.tls); got != test.want {
				t.Fatalf("emailApplicationURL() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSchedulerTaskOverridesAndRequiredTaskProtection(t *testing.T) {
	var warnings strings.Builder
	logger := slog.New(slog.NewTextHandler(&warnings, nil))
	cfg := config.ServerConfig{
		SchedulerEnabled:    map[string]bool{"geoip_update": false, "database_check": false},
		SchedulerSchedules:  map[string]string{"database_check": "*/5 * * * *"},
		SchedulerRetryDelay: map[string]time.Duration{"database_check": 3 * time.Minute},
		SchedulerTimeout:    map[string]time.Duration{"database_check": 10 * time.Minute},
	}
	if schedulerTaskEnabled(cfg, "geoip_update", logger) {
		t.Fatal("disabled optional GeoIP task was enabled")
	}
	if !schedulerTaskEnabled(cfg, "database_check", logger) || !strings.Contains(warnings.String(), "required scheduler task cannot be disabled") {
		t.Fatal("disabled required task was not retained with a warning")
	}
	if schedulerTaskSchedule(cfg, "database_check", "0 * * * *") != "*/5 * * * *" || schedulerTaskRetryDelay(cfg, "database_check") != 3*time.Minute || schedulerTaskTimeout(cfg, "database_check") != 10*time.Minute {
		t.Fatal("scheduler overrides were not applied")
	}
	if schedulerTaskSchedule(cfg, "missing", "fallback") != "fallback" || schedulerTaskRetryDelay(cfg, "missing") != 5*time.Minute || schedulerTaskTimeout(cfg, "missing") != time.Hour {
		t.Fatal("scheduler fallbacks were not applied")
	}
}

func TestOpenSchedulerLoggerUsesPrivatePath(t *testing.T) {
	logDir := filepath.Join(t.TempDir(), "logs")
	closer, logger, err := openSchedulerLogger(logDir)
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("scheduler test")
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(logDir, "scheduler.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("scheduler log mode = %04o, want 0600", info.Mode().Perm())
	}
}
