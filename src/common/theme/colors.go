package theme

import (
	"os"
	"strconv"
	"strings"
)

type ThemePalette struct {
	Background string `json:"background"`
	Foreground string `json:"foreground"`
	Primary    string `json:"primary"`
	Secondary  string `json:"secondary"`
	Accent     string `json:"accent"`
	Success    string `json:"success"`
	Warning    string `json:"warning"`
	Error      string `json:"error"`
	Info       string `json:"info"`
	Surface    string `json:"surface"`
	SurfaceAlt string `json:"surface_alt"`
	Border     string `json:"border"`
	Muted      string `json:"muted"`
}

type TerminalPalette struct {
	Foreground string `json:"foreground"`
	Muted      string `json:"muted"`
	Primary    string `json:"primary"`
	Success    string `json:"success"`
	Warning    string `json:"warning"`
	Error      string `json:"error"`
	Info       string `json:"info"`
	Border     string `json:"border"`
}

var ThemePaletteDark = ThemePalette{
	Background: "#282a36", Foreground: "#f8f8f2",
	Primary: "#e0c7ff", Secondary: "#50fa7b", Accent: "#ffb3d9",
	Success: "#50fa7b", Warning: "#ffb86c", Error: "#ffb3b3", Info: "#8be9fd",
	Surface: "#2b2d3a", SurfaceAlt: "#21222c", Border: "#959bad", Muted: "#b8c0e0",
}

var ThemePaletteLight = ThemePalette{
	Background: "#ffffff", Foreground: "#1f2328",
	Primary: "#0969da", Secondary: "#1a7f37", Accent: "#8250df",
	Success: "#1a7f37", Warning: "#7d4e00", Error: "#d1242f", Info: "#0969da",
	Surface: "#ffffff", SurfaceAlt: "#f6f8fa", Border: "#818b98", Muted: "#59636e",
}

var TerminalPaletteDark = TerminalPalette{
	Foreground: "15", Muted: "7", Primary: "13",
	Success: "10", Warning: "11", Error: "9", Info: "12", Border: "13",
}

var TerminalPaletteLight = TerminalPalette{
	Foreground: "0", Muted: "8", Primary: "4",
	Success: "2", Warning: "3", Error: "1", Info: "4", Border: "4",
}

func GetThemePalette(themeMode string) ThemePalette {
	switch strings.ToLower(strings.TrimSpace(themeMode)) {
	case "light":
		return ThemePaletteLight
	case "auto":
		if IsSystemDarkTheme() {
			return ThemePaletteDark
		}
		return ThemePaletteLight
	default:
		return ThemePaletteDark
	}
}

func GetTerminalPalette(themeMode string) TerminalPalette {
	switch strings.ToLower(strings.TrimSpace(themeMode)) {
	case "light":
		return TerminalPaletteLight
	case "system":
		if IsTerminalDarkTheme() {
			return TerminalPaletteDark
		}
		return TerminalPaletteLight
	default:
		return TerminalPaletteDark
	}
}

func IsTerminalDarkTheme() bool {
	value := strings.TrimSpace(os.Getenv("COLORFGBG"))
	if value == "" {
		return true
	}
	parts := strings.Split(value, ";")
	background, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || background < 0 || background > 15 {
		return true
	}
	return background <= 6
}
