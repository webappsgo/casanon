//go:build !windows

package theme

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func IsSystemDarkTheme() bool {
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("defaults"); err != nil {
			return true
		}
		output, err := runThemeCommand("defaults", "read", "-g", "AppleInterfaceStyle")
		if err != nil {
			return false
		}
		return strings.EqualFold(strings.TrimSpace(string(output)), "dark")
	}
	if runtime.GOOS != "linux" {
		return true
	}
	if _, err := exec.LookPath("gsettings"); err != nil {
		return true
	}
	output, err := runThemeCommand("gsettings", "get", "org.gnome.desktop.interface", "color-scheme")
	if err != nil {
		return true
	}
	preference := strings.Trim(strings.ToLower(strings.TrimSpace(string(output))), `"'`)
	return preference != "prefer-light" && preference != "light"
}

func runThemeCommand(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}
