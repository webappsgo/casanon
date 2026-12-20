//go:build !windows

package display

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func (env *DisplayEnv) detectPlatformDisplay() {
	if wayland := os.Getenv("WAYLAND_DISPLAY"); wayland != "" {
		env.HasDisplay = true
		env.DisplayType = "wayland"
		return
	}
	if os.Getenv("DISPLAY") != "" {
		env.HasDisplay = true
		env.DisplayType = "x11"
		return
	}
	if runtime.GOOS == "darwin" && !env.IsSSH {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "launchctl", "managername").Output()
		if err == nil && strings.Contains(string(output), "Aqua") {
			env.HasDisplay = true
			env.DisplayType = "macos"
			return
		}
	}
	env.DisplayType = "none"
}
