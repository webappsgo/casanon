package clihelp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPrintFormatsUsageAndSections(t *testing.T) {
	var output bytes.Buffer
	err := Print(&output, "casanon", "casanon [flags]", Section{Title: "Commands", Items: []Item{{Name: "--help", Description: "Show help"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"casanon", "Usage: casanon [flags]", "Commands:", "--help", "Show help"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("help output does not contain %q: %s", expected, output.String())
		}
	}
}

type failingWriter struct {
	remaining int
}

func (w *failingWriter) Write(data []byte) (int, error) {
	if w.remaining == 0 {
		return 0, errors.New("write failed")
	}
	w.remaining--
	return len(data), nil
}

func TestPrintReturnsEveryOutputFailure(t *testing.T) {
	for failAfter := 0; failAfter < 4; failAfter++ {
		writer := &failingWriter{remaining: failAfter}
		err := Print(writer, "heading", "usage", Section{Title: "section", Items: []Item{{Name: "name", Description: "description"}}})
		if err == nil {
			t.Errorf("Print with failure after %d writes returned nil", failAfter)
		}
	}
	if err := Print(&bytes.Buffer{}, "heading", "", Section{Items: []Item{{Name: "name"}}}); err != nil {
		t.Fatalf("Print without usage or section title: %v", err)
	}
}
