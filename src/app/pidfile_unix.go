//go:build !windows

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func acquirePIDFile(path string, enabled, container bool) (func() error, error) {
	if !enabled || container || path == "" {
		return func() error { return nil }, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("create PID file directory: %w", err)
	}
	if running, pid, err := checkExistingPID(path); err != nil {
		return nil, err
	} else if running {
		return nil, fmt.Errorf("already running (pid %d)", pid)
	}
	mode := os.FileMode(0600)
	if os.Geteuid() == 0 {
		mode = 0644
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("PID file %s appeared while starting; check for another instance", path)
		}
		return nil, fmt.Errorf("create PID file %s: %w", path, err)
	}
	pid := os.Getpid()
	if _, err := fmt.Fprintln(file, pid); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write PID file %s: %w", path, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("sync PID file %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("close PID file %s: %w", path, err)
	}
	return func() error {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(data)) != strconv.Itoa(pid) {
			return fmt.Errorf("PID file %s no longer belongs to this process", path)
		}
		return os.Remove(path)
	}, nil
}

func checkExistingPID(path string) (bool, int, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("read PID file %s: %w", path, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err == nil && pid > 0 && processExists(pid) && isOwnExecutable(pid) {
		return true, pid, nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, 0, fmt.Errorf("remove stale PID file %s: %w", path, err)
	}
	return false, 0, nil
}

func processExists(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func isOwnExecutable(pid int) bool {
	current, currentErr := os.Executable()
	other, otherErr := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if currentErr == nil && otherErr == nil {
		return filepath.Base(current) == filepath.Base(strings.TrimSuffix(other, " (deleted)"))
	}
	command := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=")
	output, err := command.Output()
	if err != nil || currentErr != nil {
		return false
	}
	return filepath.Base(current) == filepath.Base(strings.TrimSpace(string(output)))
}
