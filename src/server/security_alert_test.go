package server

import (
	"context"
	"strings"
	"testing"
)

func TestNotifySecurityThreatEmailsConfiguredAdmin(t *testing.T) {
	var recipient, subject, body string
	server := &Server{options: Options{
		EmailAvailable:  func() bool { return true },
		ContactSettings: map[string]any{"contact.admin.email": "admin@example.test"},
		SendContactEmail: func(_ context.Context, to, _, sentSubject, sentBody string) error {
			recipient, subject, body = to, sentSubject, sentBody
			return nil
		},
	}}
	server.notifySecurityThreat(context.Background(), "credential_stuffing", "high", "192.0.2.4", "rate_limit")
	if recipient != "admin@example.test" || subject == "" {
		t.Fatalf("security alert was not delivered to admin: recipient=%q subject=%q", recipient, subject)
	}
	for _, expected := range []string{"credential_stuffing", "high", "192.0.2.4", "rate_limit"} {
		if !strings.Contains(body, expected) {
			t.Errorf("security alert body %q does not include %q", body, expected)
		}
	}
}

func TestNotifySecurityThreatRespectsEmailPolicy(t *testing.T) {
	sent := false
	server := &Server{options: Options{
		EmailAvailable:  func() bool { return true },
		ServerSettings:  map[string]any{"notify.email.events_security_alert": false},
		ContactSettings: map[string]any{"contact.admin.email": "admin@example.test"},
		SendContactEmail: func(context.Context, string, string, string, string) error {
			sent = true
			return nil
		},
	}}
	server.notifySecurityThreat(context.Background(), "brute_force", "medium", "192.0.2.5", "ip_block")
	if sent {
		t.Fatal("security alert sent while email policy was disabled")
	}
}
