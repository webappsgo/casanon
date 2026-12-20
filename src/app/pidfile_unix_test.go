//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestAcquirePIDFileCreatesAndRemovesOwnedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.pid")
	release, err := acquirePIDFile(path, true, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("PID file contains %q", data)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("PID file still exists after release: %v", err)
	}
}

func TestAcquirePIDFileRejectsLiveInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.pid")
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := acquirePIDFile(path, true, false); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("acquire with live PID returned %v", err)
	}
}

func TestAcquirePIDFileReplacesStaleAndCorruptFiles(t *testing.T) {
	for _, initial := range []string{"999999999", "not a PID"} {
		t.Run(initial, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.pid")
			if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
				t.Fatal(err)
			}
			release, err := acquirePIDFile(path, true, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = release() }()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
				t.Fatalf("PID file contains %q", data)
			}
		})
	}
}

func TestAcquirePIDFileSkipsDisabledAndContainerRuns(t *testing.T) {
	for _, test := range []struct {
		name      string
		enabled   bool
		container bool
	}{
		{name: "disabled", enabled: false},
		{name: "container", enabled: true, container: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.pid")
			release, err := acquirePIDFile(path, test.enabled, test.container)
			if err != nil {
				t.Fatal(err)
			}
			if err := release(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unexpected PID file: %v", err)
			}
		})
	}
}
