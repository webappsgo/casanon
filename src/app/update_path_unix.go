//go:build !windows

package app

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/casanon/src/config"
)

func userInstallPathAllowed() bool {
	original, err := os.Executable()
	if err != nil {
		return false
	}
	originalInfo, err := os.Lstat(original)
	if err != nil || originalInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	path := executablePath()
	if path == "" {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return false
	}
	directory, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return false
	}
	directoryStat, ok := directory.Sys().(*syscall.Stat_t)
	if !ok || int(directoryStat.Uid) != os.Geteuid() {
		return false
	}
	ownerWrite := os.FileMode(0200)
	return directory.Mode().Perm()&ownerWrite != 0
}

func expectedUpdateOwner(cfg config.ServerConfig) (string, error) {
	account, err := user.Lookup(strings.ToLower(cfg.InternalName))
	if err != nil {
		return "", err
	}
	return account.Uid, nil
}

func currentUpdateOwner() string { return strconv.Itoa(os.Geteuid()) }

func windowsServiceProcess() bool { return false }

func startWindowsUpdater(config.ServerConfig, []string) error {
	return errors.New("windows update helper is unavailable on this platform")
}

func RunUpdateHelper(string) int { return 2 }

func reexecUpdatedBinary(path, version string, cfg config.ServerConfig) error {
	environment := make([]string, 0, len(os.Environ())+1)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, strings.ToUpper(cfg.ProjectName)+"_UPDATE_ATTEMPT=") {
			environment = append(environment, value)
		}
	}
	environment = append(environment, strings.ToUpper(cfg.ProjectName)+"_UPDATE_ATTEMPT="+version)
	return syscall.Exec(path, os.Args, environment)
}
