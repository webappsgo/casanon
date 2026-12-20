package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casanon/src/allowlist"
)

func TestAllowlistMiddlewareMarksOnlyConfiguredClientAddresses(t *testing.T) {
	server := &Server{allowlistLookup: allowlist.NewLookup([]allowlist.Entry{{CIDR: "192.0.2.0/24"}})}
	handler := server.allowlistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	for _, test := range []struct {
		remote string
		status int
	}{
		{remote: "192.0.2.5:8080", status: http.StatusNoContent},
		{remote: "198.51.100.5:8080", status: http.StatusOK},
		{remote: "invalid", status: http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = test.remote
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("remote %q status = %d, want %d", test.remote, response.Code, test.status)
		}
	}
}
