package display

import "testing"

func TestAutoDetectDisplayMode(t *testing.T) {
	tests := []struct {
		name string
		env  DisplayEnv
		want DisplayMode
	}{
		{name: "headless", env: DisplayEnv{}, want: DisplayModeHeadless},
		{name: "terminal", env: DisplayEnv{IsTerminal: true}, want: DisplayModeTUI},
		{name: "display", env: DisplayEnv{HasDisplay: true}, want: DisplayModeGUI},
		{name: "remote display terminal", env: DisplayEnv{HasDisplay: true, IsSSH: true, IsTerminal: true}, want: DisplayModeTUI},
		{name: "mosh terminal", env: DisplayEnv{IsMosh: true, IsTerminal: true}, want: DisplayModeTUI},
		{name: "dumb terminal", env: DisplayEnv{IsTerminal: true, HasDisplay: true, TerminalType: "dumb"}, want: DisplayModeCLI},
		{name: "dumb headless", env: DisplayEnv{TerminalType: "dumb"}, want: DisplayModeCLI},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.env.autoDetectDisplayMode(); got != test.want {
				t.Fatalf("autoDetectDisplayMode() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCanUseANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if !CanUseANSI(DisplayEnv{IsTerminal: true}) {
		t.Fatal("CanUseANSI() = false for a normal terminal")
	}
	if CanUseANSI(DisplayEnv{IsTerminal: true, TerminalType: "dumb"}) {
		t.Fatal("CanUseANSI() = true for TERM=dumb")
	}
	t.Setenv("NO_COLOR", "1")
	if CanUseANSI(DisplayEnv{IsTerminal: true}) {
		t.Fatal("CanUseANSI() = true when NO_COLOR is set")
	}
}
