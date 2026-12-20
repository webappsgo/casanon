//go:build !windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/webappsgo/casanon/src/config"
)

func PrepareStartup(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	paths := serviceManagedPaths(cfg)
	if cfg.PIDFile != "" {
		paths = append(paths, filepath.Dir(cfg.PIDFile))
	}
	if os.Geteuid() == 0 {
		if err := createServiceUser(cfg); err != nil {
			return err
		}
		if err := prepareConfigParent(cfg.ConfigDir); err != nil {
			return err
		}
	}
	mode := os.FileMode(0755)
	if os.Geteuid() != 0 {
		mode = 0700
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		if err := os.MkdirAll(path, mode); err != nil {
			return fmt.Errorf("create %s: %w", path, err)
		}
		if path != cfg.BackupDir {
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("set permissions on %s: %w", path, err)
			}
		}
	}
	if os.Geteuid() == 0 {
		for _, path := range paths {
			if path == "" {
				continue
			}
			var err error
			if path == cfg.BackupDir {
				err = chownBackupDirectory(path)
			} else {
				err = chownTree(path)
			}
			if err != nil {
				return fmt.Errorf("set service ownership on %s: %w", path, err)
			}
		}
	}
	privateDirectories := []string{
		filepath.Join(cfg.ConfigDir, "server.d"), filepath.Join(cfg.ConfigDir, "ssl"),
		filepath.Join(cfg.ConfigDir, "tor"), filepath.Join(cfg.ConfigDir, "i2p"),
		filepath.Join(cfg.DataDir, "assets"), filepath.Join(cfg.DataDir, "security"),
		filepath.Join(cfg.DataDir, "tor"), filepath.Join(cfg.DataDir, "tor", "site"),
	}
	for _, path := range privateDirectories {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create private directory %s: %w", path, err)
		}
	}
	if os.Geteuid() == 0 {
		for _, path := range privateDirectories {
			if err := chownTree(path); err != nil {
				return fmt.Errorf("set service ownership on %s: %w", path, err)
			}
		}
	}
	for _, path := range privateDirectories {
		if err := repairPrivateTree(path); err != nil {
			return err
		}
	}
	return nil
}

func prepareConfigParent(configDir string) error {
	parent := filepath.Dir(configDir)
	if !filepath.IsAbs(parent) || parent == string(filepath.Separator) || parent == "." {
		return nil
	}
	info, err := os.Stat(parent)
	if err != nil {
		return fmt.Errorf("inspect configuration parent %s: %w", parent, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("configuration parent %s is not a directory", parent)
	}
	if err := os.Chmod(parent, 0755); err != nil {
		return fmt.Errorf("make configuration parent traversable %s: %w", parent, err)
	}
	return nil
}

func FinalizeStartup(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	if os.Geteuid() != 0 {
		return nil
	}
	paths := serviceManagedPaths(cfg)
	if cfg.PIDFile != "" {
		paths = append(paths, filepath.Dir(cfg.PIDFile))
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		var err error
		if path == cfg.BackupDir {
			err = chownBackupDirectory(path)
		} else {
			err = chownTree(path)
		}
		if err != nil {
			return fmt.Errorf("set service ownership on %s: %w", path, err)
		}
	}
	return nil
}

func setWindowsServiceDatabaseDirectory(string) error { return nil }

func chownBackupDirectory(path string) error {
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

func chownTree(root string) error {
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := os.Lchown(path, uid, gid); err != nil {
			return err
		}
		return nil
	})
}

func repairPrivateTree(root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("inspect private path %s: %w", path, walkErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			if err := os.Chmod(path, 0700); err != nil {
				return fmt.Errorf("secure private directory %s: %w", path, err)
			}
			return nil
		}
		if info.Mode().IsRegular() {
			if err := os.Chmod(path, 0600); err != nil {
				return fmt.Errorf("secure private file %s: %w", path, err)
			}
		}
		return nil
	})
}

func DropStartupPrivileges(cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	if os.Geteuid() != 0 {
		return nil
	}
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return err
	}
	if err := exec.Command("id", "-G", serviceAccountName).Run(); err != nil {
		return fmt.Errorf("verify service group: %w", err)
	}
	if err := setGroupIDs(gid); err != nil {
		return err
	}
	if err := setUserID(uid); err != nil {
		return err
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return fmt.Errorf("privilege drop failed: uid=%d euid=%d", os.Getuid(), os.Geteuid())
	}
	return nil
}
