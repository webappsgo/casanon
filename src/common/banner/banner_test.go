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
