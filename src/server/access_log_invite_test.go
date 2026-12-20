package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccessLogsRedactAdministratorInviteTokens(t *testing.T) {
	const secret = "one-time-invitation-token"
	paths := []string{
		"/server/auth/invite/server/" + secret,
		"/server/auth/invite/user/" + secret,
		"/api/v1/server/auth/invite/server/" + secret,
		"/api/v1/server/auth/invite/user/" + secret,
	}
	for _, format := range []string{"apache", "nginx", "json", "custom"} {
		for _, path := range paths {
			t.Run(format+path, func(t *testing.T) {
				var logs bytes.Buffer
				handler := accessLogMiddleware(&logs, format, "{path} {query}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusNotFound)
				}))
				handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
				if strings.Contains(logs.String(), secret) || !strings.Contains(logs.String(), "[redacted]") {
					t.Fatalf("access log leaked an invitation token: %s", logs.String())
				}
			})
		}
	}
}
