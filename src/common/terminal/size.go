package terminal

import (
	"os"

	"golang.org/x/term"
)

type SizeMode int

const (
	SizeModeMicro SizeMode = iota
	SizeModeMinimal
	SizeModeCompact
	SizeModeStandard
	SizeModeWide
	SizeModeUltrawide
	SizeModeMassive
)

type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

func GetTerminalSize() TerminalSize {
	cols, rows, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || cols == 0 {
		cols = 80
	}
	if err != nil || rows == 0 {
		rows = 24
	}
	return TerminalSize{Cols: cols, Rows: rows, Mode: ModeForSize(cols, rows)}
}

func ModeForSize(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

func (s SizeMode) ShowBorders() bool { return s >= SizeModeCompact }
func (s SizeMode) ShowSidebar() bool { return s >= SizeModeWide }
func (s SizeMode) ShowIcons() bool   { return s >= SizeModeMinimal }

func (s SizeMode) MaxTableColumns() int {
	switch s {
	case SizeModeMicro:
		return 2
	case SizeModeMinimal:
		return 3
	case SizeModeCompact:
		return 4
	case SizeModeStandard:
		return 6
	default:
		return 10
	}
}
