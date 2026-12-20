package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHasControlCharacters(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "plain text", value: "Laptop passkey", want: false},
		{name: "tab", value: "Laptop\tpasskey", want: true},
		{name: "delete", value: "Laptop\u007fpasskey", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasControlCharacters(test.value); got != test.want {
				t.Fatalf("hasControlCharacters(%q) = %t, want %t", test.value, got, test.want)
			}
		})
	}
}

func TestAdminReauthBindingFingerprintsCurrentSessionOrBearerToken(t *testing.T) {
	sessionRequest := httptest.NewRequest(http.MethodPost, "/reauth", nil)
	sessionRequest.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "session-secret"})
	sessionBinding, err := adminReauthBinding(sessionRequest)
	if err != nil {
		t.Fatal(err)
	}
	sessionHash := sha256.Sum256([]byte("session-secret"))
	if sessionBinding != "session:"+hex.EncodeToString(sessionHash[:]) || strings.Contains(sessionBinding, "session-secret") {
		t.Fatalf("session binding = %q, want a prefixed secret fingerprint", sessionBinding)
	}
	tokenRequest := httptest.NewRequest(http.MethodPost, "/reauth", nil)
	tokenRequest.Header.Set("Authorization", "Bearer bearer-secret")
	tokenBinding, err := adminReauthBinding(tokenRequest)
	if err != nil {
		t.Fatal(err)
	}
	tokenHash := sha256.Sum256([]byte("bearer-secret"))
	if tokenBinding != "bearer:"+hex.EncodeToString(tokenHash[:]) || strings.Contains(tokenBinding, "bearer-secret") {
		t.Fatalf("Bearer binding = %q, want a prefixed secret fingerprint", tokenBinding)
	}
	if sessionBinding == tokenBinding {
		t.Fatal("session and Bearer reauthentication bindings are interchangeable")
	}
	if _, err := adminReauthBinding(httptest.NewRequest(http.MethodPost, "/reauth", nil)); err == nil {
		t.Fatal("missing authentication did not fail closed")
	}
}
