package banner

import (
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/mattn/go-isatty"
	"github.com/webappsgo/casanon/src/common/console"
	"github.com/webappsgo/casanon/src/common/logging"
	"golang.org/x/term"
)

// Line contains the plain and decorated forms of a startup message.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) decorated() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner is the complete startup output, including any lines after the banner.
type Banner struct {
	Groups     [][]Line
	Micro      string
	SmallToken string
	After      []string
	ForceColor *bool
}

// Render formats a banner using the current stdout width and output settings.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, sizeErr := term.GetSize(fd)
	if sizeErr != nil || width < 1 {
		width = 80
	}
	tty := isatty.IsTerminal(uintptr(fd)) || isatty.IsCygwinTerminal(uintptr(fd))
	emoji := strings.ToLower(strings.TrimSpace(os.Getenv("CASANON_OUTPUT_EMOJI")))
	plain := !tty || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || emoji == "false" || emoji == "0" || emoji == "no" || emoji == "off"
	color := console.ColorEnabled(b.ForceColor)
	return renderAt(b, width, plain, color)
}

func renderAt(b Banner, width int, plain, color bool) string {
	style := lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	styled := func(value string) string {
		if color {
			return style.Render(value)
		}
		return value
	}
	var out strings.Builder
	writeLines := func(decorated bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if decorated {
					out.WriteString(styled(line.decorated()))
				} else {
					out.WriteString(styled(line.Plain))
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		micro := strings.TrimSpace(b.Micro)
		if lipgloss.Width(micro) <= width {
			out.WriteString(styled(micro) + "\n")
		} else if split := strings.LastIndex(micro, " "); split > 0 {
			out.WriteString(styled(micro[:split]) + "\n" + styled(micro[split+1:]) + "\n")
		} else {
			out.WriteString(styled(micro) + "\n")
		}
		if b.SmallToken != "" {
			out.WriteString(styled(b.SmallToken) + "\n")
		}
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width); !ok {
			writeLines(true)
		} else {
			if color {
				out.WriteString(styled(box))
			} else {
				out.WriteString(box)
			}
		}
	}
	for _, line := range b.After {
		out.WriteString(styled(line) + "\n")
	}
	return out.String()
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			if current := lipgloss.Width(line.decorated()); current > inner {
				inner = current
			}
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var box strings.Builder
	box.WriteString("╭" + bar + "╮\n")
	for _, group := range groups {
		for _, line := range group {
			decorated := line.decorated()
			box.WriteString("│  " + decorated + strings.Repeat(" ", inner-lipgloss.Width(decorated)) + "  │\n")
		}
	}
	box.WriteString("╰" + bar + "╯\n")
	return box.String(), true
}

// Print writes the complete banner with one write while holding the console lock.
func Print(b Banner) error { return PrintTo(os.Stdout, b) }

// PrintTo is the writer-injectable form of Print.
func PrintTo(w io.Writer, b Banner) error {
	content := Render(b)
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	n, err := io.WriteString(w, content)
	if err != nil {
		return err
	}
	if n != len(content) {
		return fmt.Errorf("write startup banner: %w", io.ErrShortWrite)
	}
	return nil
}
