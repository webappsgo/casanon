package theme

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestCommonCSSMatchesSharedSemanticPalette(t *testing.T) {
	css, err := os.ReadFile("../../server/static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		selector string
		palette  ThemePalette
	}{
		{selector: `:root\s*\{`, palette: ThemePaletteDark},
		{selector: `html\.theme-light\s*\{`, palette: ThemePaletteLight},
	}
	roles := []struct {
		field string
		token string
	}{
		{"Background", "--color-bg"}, {"Foreground", "--color-text"},
		{"Primary", "--color-primary"}, {"Secondary", "--color-secondary"},
		{"Accent", "--color-accent"}, {"Success", "--color-success"},
		{"Warning", "--color-warning"}, {"Error", "--color-error"},
		{"Info", "--color-info"}, {"Surface", "--color-bg-card"},
		{"SurfaceAlt", "--color-bg-secondary"}, {"Border", "--color-border"},
		{"Muted", "--color-muted"},
	}
	for _, check := range checks {
		blockPattern := regexp.MustCompile(`(?s)` + check.selector + `([^{}]*)\}`)
		block := blockPattern.FindSubmatch(css)
		if len(block) != 2 {
			t.Fatalf("CSS does not define selector %q", check.selector)
		}
		for _, role := range roles {
			field := reflectPaletteField(check.palette, role.field)
			property := regexp.MustCompile(regexp.QuoteMeta(role.token) + `\s*:\s*([^;]+);`)
			match := property.FindSubmatch(block[1])
			if len(match) != 2 || strings.TrimSpace(string(match[1])) != field {
				t.Errorf("%s %s = %q; want %q", check.selector, role.token, strings.TrimSpace(string(matchValue(match))), field)
			}
		}
	}
}

func TestGetThemePaletteAndTerminalPalette(t *testing.T) {
	t.Setenv("COLORFGBG", "")
	if got := GetThemePalette("dark"); got != ThemePaletteDark {
		t.Fatal("dark theme returned the wrong palette")
	}
	if got := GetThemePalette("light"); got != ThemePaletteLight {
		t.Fatal("light theme returned the wrong palette")
	}
	if got := GetThemePalette("invalid"); got != ThemePaletteDark {
		t.Fatal("invalid theme should fall back to dark")
	}
	if got := GetTerminalPalette("system"); got != TerminalPaletteDark {
		t.Fatal("missing COLORFGBG should select the dark terminal palette")
	}
}

func TestIsTerminalDarkThemeUsesFinalBackgroundField(t *testing.T) {
	for _, test := range []struct {
		value string
		dark  bool
	}{{"15;0", true}, {"15;7", false}, {"15;15", false}, {"15;16", true}, {"bad", true}} {
		t.Setenv("COLORFGBG", test.value)
		if got := IsTerminalDarkTheme(); got != test.dark {
			t.Errorf("IsTerminalDarkTheme(%q) = %v; want %v", test.value, got, test.dark)
		}
	}
}

func reflectPaletteField(palette ThemePalette, field string) string {
	switch field {
	case "Background":
		return palette.Background
	case "Foreground":
		return palette.Foreground
	case "Primary":
		return palette.Primary
	case "Secondary":
		return palette.Secondary
	case "Accent":
		return palette.Accent
	case "Success":
		return palette.Success
	case "Warning":
		return palette.Warning
	case "Error":
		return palette.Error
	case "Info":
		return palette.Info
	case "Surface":
		return palette.Surface
	case "SurfaceAlt":
		return palette.SurfaceAlt
	case "Border":
		return palette.Border
	case "Muted":
		return palette.Muted
	default:
		return ""
	}
}

func matchValue(match [][]byte) []byte {
	if len(match) == 2 {
		return match[1]
	}
	return nil
}
