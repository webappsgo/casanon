package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/ratelimit"
)

func TestRateLimitMiddlewareReturns429AndAllowlistBypassesIt(t *testing.T) {
	backend, err := ratelimit.NewMemoryBackend(64)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := ratelimit.New(backend, map[ratelimit.Class]ratelimit.Limit{
		ratelimit.Read:        {Requests: 1, Window: time.Minute},
		ratelimit.GlobalBurst: {Requests: 10, Window: time.Minute},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		options:         Options{RateLimiter: manager},
		allowlistLookup: allowlist.NewLookup([]allowlist.Entry{{CIDR: "192.0.2.0/24"}}),
	}
	handler := s.allowlistMiddleware(s.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for requestNumber, wantStatus := range []int{http.StatusNoContent, http.StatusTooManyRequests} {
		request := httptest.NewRequest(http.MethodGet, "/resource", nil)
		request.RemoteAddr = "198.51.100.8:9000"
		request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey, "request-id"))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != wantStatus {
			t.Errorf("request %d status = %d, want %d", requestNumber+1, response.Code, wantStatus)
		}
		if requestNumber == 1 && response.Header().Get("Retry-After") == "" {
			t.Error("rate limited response did not set Retry-After")
		}
	}
	allowlisted := httptest.NewRequest(http.MethodGet, "/resource", nil)
	allowlisted.RemoteAddr = "192.0.2.10:9000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, allowlisted)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted request status = %d, want %d", response.Code, http.StatusNoContent)
	}
}
