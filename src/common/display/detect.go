package display

import (
	"os"
	"strings"

	"golang.org/x/term"
)

type DisplayMode int

const (
	DisplayModeHeadless DisplayMode = iota
	DisplayModeCLI
	DisplayModeTUI
	DisplayModeGUI
)

type DisplayEnv struct {
	Mode         DisplayMode
	HasDisplay   bool
	DisplayType  string
	IsTerminal   bool
	IsSSH        bool
	IsMosh       bool
	IsScreen     bool
	TerminalType string
	Cols         int
	Rows         int
}

func DetectDisplayEnv() DisplayEnv {
	env := DisplayEnv{
		IsTerminal:   term.IsTerminal(int(os.Stdout.Fd())),
		TerminalType: os.Getenv("TERM"),
		IsSSH:        os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "",
		IsMosh:       os.Getenv("MOSH") != "" || strings.Contains(strings.ToLower(os.Getenv("TERM")), "mosh"),
		IsScreen:     os.Getenv("STY") != "" || os.Getenv("TMUX") != "",
	}
	if env.IsTerminal {
		env.Cols, env.Rows, _ = term.GetSize(int(os.Stdout.Fd()))
	}
	env.detectPlatformDisplay()
	env.Mode = env.autoDetectDisplayMode()
	return env
}

func (env *DisplayEnv) autoDetectDisplayMode() DisplayMode {
	if env.IsDumbTerminal() {
		return DisplayModeCLI
	}
	if env.HasDisplay && !env.IsSSH && !env.IsMosh {
		return DisplayModeGUI
	}
	if env.IsTerminal {
		return DisplayModeTUI
	}
	if !env.HasDisplay {
		return DisplayModeHeadless
	}
	return DisplayModeCLI
}

func (env DisplayEnv) IsDumbTerminal() bool { return env.TerminalType == "dumb" }

func (env DisplayEnv) IsAutoDetectDisplayModeGUI() bool      { return env.Mode == DisplayModeGUI }
func (env DisplayEnv) IsAutoDetectDisplayModeTUI() bool      { return env.Mode == DisplayModeTUI }
func (env DisplayEnv) IsAutoDetectDisplayModeCLI() bool      { return env.Mode == DisplayModeCLI }
func (env DisplayEnv) IsAutoDetectDisplayModeHeadless() bool { return env.Mode == DisplayModeHeadless }

func CanUseANSI(env DisplayEnv) bool {
	return env.IsTerminal && !env.IsDumbTerminal() && os.Getenv("NO_COLOR") == ""
}
