package logging

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestSynchronizedHandlerDelegatesRecordsAndAttributes(t *testing.T) {
	var output bytes.Buffer
	handler := SynchronizedHandler{Handler: slog.NewTextHandler(&output, nil)}
	logger := slog.New(handler).With("component", "test").WithGroup("startup")
	logger.Info("ready", "port", 8080)
	if got := output.String(); !strings.Contains(got, "msg=ready") || !strings.Contains(got, "component=test") || !strings.Contains(got, "startup.port=8080") {
		t.Fatalf("logged output = %q", got)
	}
	if !handler.Enabled(context.Background(), slog.LevelInfo) || handler.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("Enabled() did not delegate the configured log level")
	}
}
