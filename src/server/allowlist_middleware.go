package server

import (
	"context"
	"log/slog"
	"net/http"
)

type allowlistContextKey struct{}

func IsAllowlisted(ctx context.Context) bool {
	value, _ := ctx.Value(allowlistContextKey{}).(bool)
	return value
}

func (s *Server) allowlistMiddleware(next http.Handler) http.Handler {
	if s.allowlistLookup == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.store != nil && s.allowlistRefreshAt.Load() != 0 {
			if err := s.refreshSecurityAllowlistIfStale(r.Context()); err != nil {
			slog.Warn("refresh security allowlist failed", "error", err)
			}
		}
		address := clientAddress(r)
		if address.IsValid() {
			if _, matched := s.allowlistLookup.Contains(address.String()); matched {
				r = r.WithContext(context.WithValue(r.Context(), allowlistContextKey{}, true))
			}
		}
		next.ServeHTTP(w, r)
	})
}
