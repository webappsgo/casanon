package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) databaseMirrorProbeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.store == nil || s.store.Driver() == "sqlite" || s.store.IsDegraded() || isStaticMirrorProbeRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		err := s.store.ProbeDatabase(ctx)
		cancel()
		if errors.Is(err, storage.ErrDatabaseDegraded) {
			next.ServeHTTP(w, r)
			s.refreshMirrorAfterWrite(r)
			return
		}
		if err == nil {
			if databaseMirrorReadOnlyRequest(r) {
				s.serveReadWithMirrorRetry(w, r, next)
			} else {
				buffer := newMirrorResponseBuffer()
				next.ServeHTTP(buffer, r)
				s.refreshMirrorAfterWrite(r)
				buffer.flush(w)
				return
			}
			return
		}
		if isMaintenanceDiagnosticRoute(r, s.adminPath) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "30")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false,
				"error": "MAINTENANCE",
				"message": translateAdmin(r, "error.maintenance"),
				"details": map[string]any{"reason": "database_connection"},
			})
			return
		}
		http.Error(w, translateAdmin(r, "error.maintenance"), http.StatusServiceUnavailable)
	})
}

func databaseMirrorReadOnlyRequest(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || (r.Method == http.MethodPost && r.URL.Path == "/dns-query")
}

func isStaticMirrorProbeRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	return path == "/favicon.ico" || path == "/manifest.json" || path == "/sw.js" || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/assets/")
}

func (s *Server) serveReadWithMirrorRetry(w http.ResponseWriter, r *http.Request, next http.Handler) {
	buffer := newMirrorResponseBuffer()
	next.ServeHTTP(buffer, r)
	if buffer.status < http.StatusInternalServerError {
		buffer.flush(w)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		buffer.flush(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	err := s.store.CheckDatabase(ctx)
	cancel()
	if errors.Is(err, storage.ErrDatabaseDegraded) {
		next.ServeHTTP(w, r)
		return
	}
	buffer.flush(w)
}

type mirrorResponseBuffer struct {
	header http.Header
	status int
	body   strings.Builder
}

func newMirrorResponseBuffer() *mirrorResponseBuffer {
	return &mirrorResponseBuffer{header: make(http.Header)}
}

func (w *mirrorResponseBuffer) Header() http.Header {
	return w.header
}

func (w *mirrorResponseBuffer) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *mirrorResponseBuffer) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func (w *mirrorResponseBuffer) flush(target http.ResponseWriter) {
	for key, values := range w.header {
		target.Header()[key] = append([]string(nil), values...)
	}
	if w.status != 0 {
		target.WriteHeader(w.status)
	}
	_, _ = target.Write([]byte(w.body.String()))
}

func (s *Server) refreshMirrorAfterWrite(r *http.Request) {
	if s.store == nil || databaseMirrorReadOnlyRequest(r) || s.store.IsDegraded() {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.store.CheckDatabase(ctx); err != nil && !errors.Is(err, storage.ErrDatabaseDegraded) {
		return
	}
}
