package banner

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type writeCounter struct {
	bytes.Buffer
	writes int
}

func (writer *writeCounter) Write(value []byte) (int, error) {
	writer.writes++
	return writer.Buffer.Write(value)
}

func (writer *writeCounter) WriteString(value string) (int, error) {
	writer.writes++
	return writer.Buffer.WriteString(value)
}

type shortWriter struct{}

func (shortWriter) Write(value []byte) (int, error) {
	return len(value) - 1, nil
}

func TestRenderUsesPlainLinesAndPrintsAfterLines(t *testing.T) {
	got := Render(Banner{
		Groups: [][]Line{{
			{Icon: "🚀", Plain: "Casanon: 1.0", Fancy: "🚀 Casanon: 1.0"},
			{Icon: "✅", Plain: "started"},
		}},
		Micro: "Casanon https://example.test",
		After: []string{"Setup URL: https://example.test/setup"},
	})
	want := "Casanon: 1.0\nstarted\nSetup URL: https://example.test/setup\n"
	if got != want {
		t.Fatalf("Render() = %q, want %q", got, want)
	}
	if strings.ContainsAny(got, "🚀✅╭╮") {
		t.Fatalf("plain render contains decoration: %q", got)
	}
}

func TestRenderBoxFitsAndRejectsOverflow(t *testing.T) {
	groups := [][]Line{{
		{Icon: "🚀", Plain: "Casanon", Fancy: "🚀 Casanon"},
		{Icon: "✅", Plain: "started", Fancy: "✅ started"},
	}}
	box, ok := renderBox(groups, 80)
	if !ok {
		t.Fatal("renderBox() rejected a fitting banner")
	}
	if !strings.HasPrefix(box, "╭") || !strings.Contains(box, "│  🚀 Casanon  │") || !strings.HasSuffix(box, "╯\n") {
		t.Fatalf("renderBox() returned an invalid box: %q", box)
	}
	if overflow, ok := renderBox([][]Line{{{Plain: strings.Repeat("x", 80)}}}, 80); ok || overflow != "" {
		t.Fatalf("renderBox() = (%q, %t) for an overflowing line", overflow, ok)
	}
}

func TestRenderEveryLayout(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{{
			{Icon: "🚀", Plain: "Casanon: 1.0", Fancy: "🚀 Casanon: 1.0"},
			{Icon: "✅", Plain: "started", Fancy: "✅ started"},
			{Icon: "🔑", Plain: "token: new-token (shown once)", Fancy: "🔑 token: new-token (shown once)"},
		}},
		Micro:      "Casanon https://e.test",
		SmallToken: "new-token",
		After:      []string{"Setup URL: https://e.test/setup"},
	}

	for _, test := range []struct {
		name  string
		width int
		plain bool
		want  []string
		avoid []string
	}{
		{name: "plain", width: 100, plain: true, want: []string{"Casanon: 1.0", "started", "Setup URL:"}, avoid: []string{"🚀", "✅", "╭"}},
		{name: "micro", width: 30, want: []string{"Casanon https://e.test", "new-token", "Setup URL:"}, avoid: []string{"🚀", "✅", "╭"}},
		{name: "lines", width: 50, want: []string{"Casanon: 1.0", "started", "token: new-token", "Setup URL:"}, avoid: []string{"🚀", "✅", "╭"}},
		{name: "medium", width: 70, want: []string{"🚀 Casanon: 1.0", "✅ started", "token: new-token", "Setup URL:"}, avoid: []string{"╭"}},
		{name: "boxed", width: 100, want: []string{"╭", "🚀 Casanon: 1.0", "✅ started", "token: new-token", "╰", "Setup URL:"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := renderAt(banner, test.width, test.plain, false)
			for _, value := range test.want {
				if !strings.Contains(got, value) {
					t.Errorf("rendered %s layout omits %q: %q", test.name, value, got)
				}
			}
			for _, value := range test.avoid {
				if strings.Contains(got, value) {
					t.Errorf("rendered %s layout contains %q: %q", test.name, value, got)
				}
			}
			if strings.Index(got, "Setup URL:") < strings.Index(got, "started") {
				t.Errorf("setup URL does not follow banner lines: %q", got)
			}
		})
	}
}

func TestPrintToWritesTheCompleteBannerOnce(t *testing.T) {
	writer := &writeCounter{}
	banner := Banner{Groups: [][]Line{{{Plain: "Casanon"}}}}
	if err := PrintTo(writer, banner); err != nil {
		t.Fatalf("PrintTo() error = %v", err)
	}
	if writer.writes != 1 || writer.String() != "Casanon\n" {
		t.Fatalf("PrintTo() wrote %d times with content %q", writer.writes, writer.String())
	}
	if err := PrintTo(shortWriter{}, banner); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("PrintTo() accepted a short write")
	}
}
