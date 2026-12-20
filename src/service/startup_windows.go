//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/webappsgo/casanon/src/config"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

func PrepareStartup(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	for _, path := range serviceManagedPaths(cfg) {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			return fmt.Errorf("create %s: %w", path, err)
		}
	}
	privateDirectories := []string{
		filepath.Join(cfg.ConfigDir, "server.d"),
		filepath.Join(cfg.ConfigDir, "ssl"),
		filepath.Join(cfg.ConfigDir, "tor"),
		filepath.Join(cfg.ConfigDir, "i2p"),
		filepath.Join(cfg.DataDir, "assets"),
		filepath.Join(cfg.DataDir, "security"),
		filepath.Join(cfg.DataDir, "tor"),
		filepath.Join(cfg.DataDir, "tor", "site"),
	}
	for _, path := range privateDirectories {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create private directory %s: %w", path, err)
		}
	}
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service context: %w", err)
	}
	if isService && isProgramDataPath(cfg.ConfigDir) {
		privatePaths := append(privateDirectories, cfg.DatabaseDir, filepath.Join(cfg.ConfigDir, "server.yml"), filepath.Join(cfg.ConfigDir, "secrets.yml"), filepath.Join(cfg.ConfigDir, "setup_token.txt"))
		for _, path := range privatePaths {
			if _, err := os.Lstat(path); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return fmt.Errorf("inspect private path %s: %w", path, err)
			}
			grant := []string{"NT SERVICE\\" + serviceName + ":F", "NT AUTHORITY\\SYSTEM:F", "BUILTIN\\Administrators:F"}
			if info, err := os.Lstat(path); err == nil && info.IsDir() {
				grant = []string{"NT SERVICE\\" + serviceName + ":(OI)(CI)F", "NT AUTHORITY\\SYSTEM:(OI)(CI)F", "BUILTIN\\Administrators:(OI)(CI)F"}
			}
			cmd := exec.Command("icacls.exe", append([]string{path, "/inheritance:r", "/grant:r"}, grant...)...)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("secure private path %s ACL: %w: %s", path, err, strings.TrimSpace(string(output)))
			}
		}
	}
	return nil
}

func isProgramDataPath(path string) bool {
	programData := os.Getenv("ProgramData")
	if programData == "" || path == "" {
		return false
	}
	root, err := filepath.Abs(programData)
	if err != nil {
		return false
	}
	resolved, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	root = strings.TrimRight(strings.ToLower(filepath.Clean(root)), `\\/`)
	resolved = strings.ToLower(filepath.Clean(resolved))
	return resolved == root || strings.HasPrefix(resolved, root+string(os.PathSeparator))
}

func FinalizeStartup(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	return nil
}

func setWindowsServiceDatabaseDirectory(value string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+serviceName, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	entries, _, err := key.GetStringsValue("Environment")
	if err != nil && err != registry.ErrNotExist {
		return err
	}
	updated := make([]string, 0, len(entries)+1)
	for _, entry := range entries {
		if !strings.HasPrefix(strings.ToUpper(entry), "DATABASE_DIR=") {
			updated = append(updated, entry)
		}
	}
	if value != "" {
		updated = append(updated, "DATABASE_DIR="+value)
	}
	if len(updated) == 0 {
		if err := key.DeleteValue("Environment"); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	return key.SetStringsValue("Environment", updated)
}

func chownBackupDirectory(string) error { return nil }

func chownTree(string) error { return nil }

func DropStartupPrivileges(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	return nil
}
