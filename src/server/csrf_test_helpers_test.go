package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signedTestCSRF(server *Server, seed string) string {
	nonce := sha256.Sum256([]byte(seed))
	return signCSRF(server.csrfSecret, base64.RawURLEncoding.EncodeToString(nonce[:]))
}

func TestCSRFValidationFailureIsLoggedWithoutToken(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "security.log")
	server := &Server{
		csrfSecret: []byte("01234567890123456789012345678901"),
		options:    Options{LogFiles: map[string]string{"security": logPath}},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader("csrf_token=do-not-log-this"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "invalid-token"})
	if server.validAdminCSRF(request) {
		t.Fatal("cross-origin request with an invalid token was accepted")
	}
	contents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(contents)
	for _, want := range []string{"security.csrf_failure", "endpoint", "/server/administration/settings", "reason", "token_validation_failed"} {
		if !strings.Contains(log, want) {
			t.Errorf("security log does not contain %q: %s", want, log)
		}
	}
	if strings.Contains(log, "do-not-log-this") || strings.Contains(log, "invalid-token") {
		t.Fatalf("security log contains CSRF token data: %s", log)
	}
}

func TestCSRFValidationAcceptsPreviousSecretOnlyDuringGrace(t *testing.T) {
	current := bytes.Repeat([]byte{1}, 32)
	previous := bytes.Repeat([]byte{2}, 32)
	server := &Server{
		csrfSecret:         current,
		csrfPreviousSecret: previous,
		csrfPreviousUntil:  time.Now().Add(time.Minute),
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	token := signCSRF(previous, base64.RawURLEncoding.EncodeToString(nonce))
	if !server.csrfTokenValid(token, token) {
		t.Fatal("token signed by the previous secret was rejected during grace")
	}
	server.csrfPreviousUntil = time.Now().Add(-time.Second)
	if server.csrfTokenValid(token, token) {
		t.Fatal("token signed by the previous secret was accepted after grace")
	}
}

func sameOriginTestRequest(method, target string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, target, body)
	if (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) && strings.HasPrefix(request.URL.Path, "/server/") {
		request.Header.Set("Origin", requestScheme(request)+"://"+request.Host)
	}
	return request
}
