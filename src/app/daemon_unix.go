//go:build !windows

package app

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/webappsgo/casanon/src/config"
)

func MaybeDaemonize(cfg config.ServerConfig, args []string) (bool, error) {
	if !cfg.Daemon || os.Getenv("_DAEMON_CHILD") != "" || config.IsContainer() || cfg.Service != "" || os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable for daemonization: %w", err)
	}
	command := exec.Command(executable, filterDaemonFlag(args)...)
	command.Env = append(os.Environ(), "_DAEMON_CHILD=1")
	command.Stdin = nil
	command.Stdout = nil
	command.Stderr = nil
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return false, fmt.Errorf("start daemon process: %w", err)
	}
	if err := command.Process.Release(); err != nil {
		return false, fmt.Errorf("release daemon process: %w", err)
	}
	if _, err := fmt.Fprintf(os.Stdout, "Daemon started with PID %d\n", command.Process.Pid); err != nil {
		return false, fmt.Errorf("display daemon process ID: %w", err)
	}
	return true, nil
}

func filterDaemonFlag(args []string) []string {
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--daemon" || strings.HasPrefix(arg, "--daemon=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}
