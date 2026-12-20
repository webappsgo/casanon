package logging

import (
	"context"
	"log/slog"
	"sync"
)

var ConsoleMu sync.Mutex

// SynchronizedHandler serializes log records with other console output.
type SynchronizedHandler struct {
	Handler slog.Handler
}

func (handler SynchronizedHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return handler.Handler.Enabled(ctx, level)
}

func (handler SynchronizedHandler) Handle(ctx context.Context, record slog.Record) error {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return handler.Handler.Handle(ctx, record)
}

func (handler SynchronizedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return SynchronizedHandler{Handler: handler.Handler.WithAttrs(attrs)}
}

func (handler SynchronizedHandler) WithGroup(name string) slog.Handler {
	return SynchronizedHandler{Handler: handler.Handler.WithGroup(name)}
}
