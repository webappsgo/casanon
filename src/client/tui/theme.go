package tui

import (
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/casanon/src/common/theme"
)

type Styles struct {
	Title    lipgloss.Style
	Primary  lipgloss.Style
	Muted    lipgloss.Style
	Selected lipgloss.Style
	Error    lipgloss.Style
	Success  lipgloss.Style
	Border   lipgloss.Style
}

func StylesFromTerminalPalette(palette theme.TerminalPalette, colored bool) Styles {
	if !colored {
		plain := lipgloss.NewStyle()
		return Styles{
			Title: plain, Primary: plain, Muted: plain,
			Selected: plain, Error: plain, Success: plain, Border: plain,
		}
	}
	foreground := lipgloss.Color(palette.Foreground)
	muted := lipgloss.Color(palette.Muted)
	primary := lipgloss.Color(palette.Primary)
	return Styles{
		Title:    lipgloss.NewStyle().Bold(true).Foreground(foreground),
		Primary:  lipgloss.NewStyle().Foreground(primary),
		Muted:    lipgloss.NewStyle().Foreground(muted),
		Selected: lipgloss.NewStyle().Bold(true).Foreground(primary),
		Error:    lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(palette.Error)),
		Success:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(palette.Success)),
		Border:   lipgloss.NewStyle().Foreground(lipgloss.Color(palette.Border)),
	}
}

func CurrentStyles(themeMode string, colored bool) Styles {
	return StylesFromTerminalPalette(theme.GetTerminalPalette(themeMode), colored)
}
