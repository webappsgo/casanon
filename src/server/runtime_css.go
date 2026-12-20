package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	sharedtheme "github.com/webappsgo/casanon/src/common/theme"
)

func (s *Server) runtimeCSSValues() (string, int, int) {
	accent := strings.TrimSpace(s.options.WebUIAccent)
	duration := s.options.ToastDuration
	warningDuration := s.options.ToastWarningDuration
	if s.options.RuntimeCSSSettings != nil {
		accent, duration, warningDuration = s.options.RuntimeCSSSettings()
		accent = strings.TrimSpace(accent)
	}
	if duration < 0 {
		duration = 3
	}
	if warningDuration < 0 {
		warningDuration = 5
	}
	if accent != "" && !validRuntimeColor(accent) {
		accent = ""
	}
	return strings.ToUpper(accent), duration, warningDuration
}

func (s *Server) toastPosition() string {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	if position, ok := s.options.ServerSettings["notify.webui.position"].(string); ok && validToastPosition(position) {
		return position
	}
	return "top-right"
}

func (s *Server) runtimeCSS() string {
	accent, duration, warningDuration := s.runtimeCSSValues()
	var output strings.Builder
	fmt.Fprintf(&output, "@layer tokens {\n  :root { --toast-duration: %ds; --toast-duration-warning: %ds; }\n", duration, warningDuration)
	if accent != "" {
		darkPalette, lightPalette := sharedtheme.ThemePaletteDark, sharedtheme.ThemePaletteLight
		dark := contrastColor(accent, darkPalette.Background, true)
		light := contrastColor(accent, lightPalette.Background, false)
		fmt.Fprintf(&output, "  :root, html.theme-dark { --color-primary: %s; --color-on-primary: %s; --color-link: %s; --color-primary-bg: %s; }\n", dark, onPrimaryColor(dark, darkPalette), dark, tintColor(dark, 0.15))
		fmt.Fprintf(&output, "  html.theme-light { --color-primary: %s; --color-on-primary: %s; --color-link: %s; --color-primary-bg: %s; }\n", light, onPrimaryColor(light, lightPalette), light, tintColor(light, 0.12))
		output.WriteString("  @media (prefers-color-scheme: light) {\n")
		fmt.Fprintf(&output, "    html.theme-auto { --color-primary: %s; --color-on-primary: %s; --color-link: %s; --color-primary-bg: %s; }\n", light, onPrimaryColor(light, lightPalette), light, tintColor(light, 0.12))
		output.WriteString("  }\n  @media (prefers-color-scheme: dark) {\n")
		fmt.Fprintf(&output, "    html.theme-auto { --color-primary: %s; --color-on-primary: %s; --color-link: %s; --color-primary-bg: %s; }\n", dark, onPrimaryColor(dark, darkPalette), dark, tintColor(dark, 0.15))
		output.WriteString("  }\n")
	}
	output.WriteString("}\n")
	return output.String()
}

func onPrimaryColor(background string, palette sharedtheme.ThemePalette) string {
	lightContrast := contrastRatioColors(palette.Background, background)
	darkContrast := contrastRatioColors(palette.Foreground, background)
	if darkContrast >= lightContrast {
		return palette.Foreground
	}
	return palette.Background
}

func contrastRatioColors(foreground, background string) float64 {
	red, green, blue := parseRGB(foreground)
	return contrastRatioRGBValues(red, green, blue, background)
}

func (s *Server) runtimeCSSAssetStamp() string {
	body := s.runtimeCSS()
	digest := sha256.Sum256([]byte(body))
	return buildAssetStamp(s.options.Version, s.options.Commit) + "-" + hex.EncodeToString(digest[:6])
}

func (s *Server) runtimeCSSHandler(w http.ResponseWriter, r *http.Request) {
	body := s.runtimeCSS()
	stamp := s.runtimeCSSAssetStamp()
	etag := `"` + stamp + `"`
	w.Header().Set("ETag", etag)
	if r.URL.Query().Get("v") == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

func validRuntimeColor(value string) bool {
	if len(value) != 7 || value[0] != '#' {
		return false
	}
	_, err := strconv.ParseUint(value[1:], 16, 24)
	return err == nil
}

func contrastColor(foreground, background string, lighten bool) string {
	red, green, blue := parseRGB(foreground)
	hue, saturation, lightness := rgbToHSL(red, green, blue)
	backgroundRed, backgroundGreen, backgroundBlue := parseRGB(background)
	for range 101 {
		red, green, blue = hslToRGB(hue, saturation, lightness)
		if contrastRatio(red, green, blue, backgroundRed, backgroundGreen, backgroundBlue) >= 4.5 {
			return fmt.Sprintf("#%02x%02x%02x", red, green, blue)
		}
		if lighten {
			lightness = math.Min(1, lightness+0.01)
		} else {
			lightness = math.Max(0, lightness-0.01)
		}
	}
	return fmt.Sprintf("#%02x%02x%02x", red, green, blue)
}

func tintColor(value string, alpha float64) string {
	red, green, blue := parseRGB(value)
	return fmt.Sprintf("rgba(%d, %d, %d, %.2f)", red, green, blue, alpha)
}

func parseRGB(value string) (int, int, int) {
	parsed, _ := strconv.ParseUint(strings.TrimPrefix(value, "#"), 16, 24)
	return int(parsed >> 16), int((parsed >> 8) & 0xff), int(parsed & 0xff)
}

func rgbToHSL(red, green, blue int) (float64, float64, float64) {
	r, g, b := float64(red)/255, float64(green)/255, float64(blue)/255
	maximum := math.Max(r, math.Max(g, b))
	minimum := math.Min(r, math.Min(g, b))
	lightness := (maximum + minimum) / 2
	if maximum == minimum {
		return 0, 0, lightness
	}
	delta := maximum - minimum
	saturation := delta / (1 - math.Abs(2*lightness-1))
	var hue float64
	switch maximum {
	case r:
		hue = math.Mod((g-b)/delta, 6)
	case g:
		hue = (b-r)/delta + 2
	default:
		hue = (r-g)/delta + 4
	}
	hue *= 60
	if hue < 0 {
		hue += 360
	}
	return hue, saturation, lightness
}

func hslToRGB(hue, saturation, lightness float64) (int, int, int) {
	chroma := (1 - math.Abs(2*lightness-1)) * saturation
	x := chroma * (1 - math.Abs(math.Mod(hue/60, 2)-1))
	var red, green, blue float64
	switch {
	case hue < 60:
		red, green = chroma, x
	case hue < 120:
		red, green = x, chroma
	case hue < 180:
		green, blue = chroma, x
	case hue < 240:
		green, blue = x, chroma
	case hue < 300:
		red, blue = x, chroma
	default:
		red, blue = chroma, x
	}
	match := lightness - chroma/2
	return int(math.Round((red + match) * 255)), int(math.Round((green + match) * 255)), int(math.Round((blue + match) * 255))
}

func contrastRatio(red, green, blue, backgroundRed, backgroundGreen, backgroundBlue int) float64 {
	luminance := func(channel int) float64 {
		value := float64(channel) / 255
		if value <= 0.04045 {
			return value / 12.92
		}
		return math.Pow((value+0.055)/1.055, 2.4)
	}
	first := 0.2126*luminance(red) + 0.7152*luminance(green) + 0.0722*luminance(blue)
	second := 0.2126*luminance(backgroundRed) + 0.7152*luminance(backgroundGreen) + 0.0722*luminance(backgroundBlue)
	if first < second {
		first, second = second, first
	}
	return (first + 0.05) / (second + 0.05)
}

func contrastRatioRGBValues(red, green, blue int, background string) float64 {
	backgroundRed, backgroundGreen, backgroundBlue := parseRGB(background)
	return contrastRatio(red, green, blue, backgroundRed, backgroundGreen, backgroundBlue)
}
