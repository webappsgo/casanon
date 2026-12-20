//go:build windows

package display

import (
	"os"

	"golang.org/x/sys/windows"
)

func (env *DisplayEnv) detectPlatformDisplay() {
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getConsoleWindow := kernel32.NewProc("GetConsoleWindow")
	consoleWindow, _, _ := getConsoleWindow.Call()
	var sessionID uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionID); err != nil || sessionID == 0 {
		env.DisplayType = "none"
		return
	}
	if os.Getenv("SESSIONNAME") != "" {
		env.HasDisplay = true
		env.DisplayType = "windows-rdp"
		return
	}
	env.HasDisplay = consoleWindow != 0
	if env.HasDisplay {
		env.DisplayType = "windows"
		return
	}
	env.DisplayType = "none"
}
