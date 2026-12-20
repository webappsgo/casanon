package console

import (
	"os"
	"strings"

	"github.com/mattn/go-isatty"
)

func ColorEnabled(forceColor *bool) bool {
	var configured *bool
	if value := os.Getenv("CASANON_OUTPUT_COLOR"); value != "" {
		if enabled, valid := parseBool(value); valid {
			configured = &enabled
		}
	}
	return ColorDecision(isatty.IsTerminal(uintptr(os.Stdout.Fd())), os.Getenv("NO_COLOR"), os.Getenv("TERM"), forceColor, configured)
}

func EmojiEnabled() bool {
	var configured *bool
	if value := os.Getenv("CASANON_OUTPUT_EMOJI"); value != "" {
		if enabled, valid := parseBool(value); valid {
			configured = &enabled
		}
	}
	return EmojiDecision(isatty.IsTerminal(uintptr(os.Stdout.Fd())), os.Getenv("NO_COLOR"), os.Getenv("TERM"), configured)
}

func ColorDecision(tty bool, noColor, term string, forceColor, configured *bool) bool {
	if !tty || noColor != "" {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if term == "dumb" {
		return false
	}
	if configured != nil {
		return *configured
	}
	return true
}

func EmojiDecision(tty bool, noColor, term string, configured *bool) bool {
	if !tty || noColor != "" || term == "dumb" {
		return false
	}
	return configured == nil || *configured
}

func parseBool(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "t", "true", "y", "yes", "on", "enable", "enabled":
		return true, true
	case "0", "f", "false", "n", "no", "off", "disable", "disabled":
		return false, true
	default:
		return false, false
	}
}
