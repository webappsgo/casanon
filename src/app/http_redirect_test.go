package app

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectHTTPToHTTPS(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := redirectHTTPToHTTPS(next, "gateway.example.test", "8443", []string{"www.example.test"})
	for _, test := range []struct {
		name       string
		host       string
		remote     string
		path       string
		wantStatus int
		wantLoc    string
		tls        bool
	}{
		{name: "redirect own host", host: "www.example.test:80", remote: "198.51.100.9:4000", path: "/docs?q=one", wantStatus: http.StatusPermanentRedirect, wantLoc: "https://www.example.test:8443/docs?q=one"},
		{name: "untrusted host falls back", host: "attacker.example:80", remote: "198.51.100.9:4000", path: "/", wantStatus: http.StatusPermanentRedirect, wantLoc: "https://gateway.example.test:8443/"},
		{name: "loopback remains plain", host: "gateway.example.test:80", remote: "127.0.0.1:4000", path: "/healthz", wantStatus: http.StatusNoContent},
		{name: "onion remains plain", host: "abc.onion", remote: "198.51.100.9:4000", path: "/", wantStatus: http.StatusNoContent},
		{name: "i2p remains plain", host: "abc.i2p", remote: "198.51.100.9:4000", path: "/", wantStatus: http.StatusNoContent},
		{name: "existing TLS request passes", host: "gateway.example.test", remote: "198.51.100.9:4000", path: "/", wantStatus: http.StatusNoContent, tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+test.path, nil)
			request.RemoteAddr = test.remote
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, test.wantStatus)
			}
			if location := response.Header().Get("Location"); test.wantLoc != "" && location != test.wantLoc {
				t.Fatalf("Location = %q, want %q", location, test.wantLoc)
			}
			if test.wantLoc == "" && strings.Contains(response.Header().Get("Location"), "attacker.example") {
				t.Fatal("untrusted Host header influenced the redirect")
			}
		})
	}
}
