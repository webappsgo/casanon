package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestCaptchaChallengeIsConsumedOnce(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	if err := store.PutCaptchaChallenge(ctx, CaptchaChallenge{ID: "challenge-1", Answer: "17", ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	valid, err := store.ConsumeCaptchaChallenge(ctx, "challenge-1", "17", now)
	if err != nil || !valid {
		t.Fatalf("captcha answer valid=%t, err=%v", valid, err)
	}
	valid, err = store.ConsumeCaptchaChallenge(ctx, "challenge-1", "17", now)
	if err != nil || valid {
		t.Fatalf("reused captcha answer valid=%t, err=%v", valid, err)
	}
}

func TestSecurityReportLifecycleKeepsEncryptedStateAndCredit(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := []byte("encrypted-body-placeholder")
	tokenHash := sha256.Sum256([]byte("one-time-status-token"))
	credit := "Researcher"
	err = store.CreateSecurityReport(ctx, NewSecurityReport{
		TrackingID: "sec_0123456789abcdef", IDWindow: 10000, Severity: "high", Component: "API",
		BodyEncrypted: key, BodyAlgorithm: "aes-256-gcm", ContactEncrypted: []byte("encrypted-contact"),
		ResearcherLanguage: "en", CreditPreference: "name", CreditName: &credit,
		TokenHash: hex.EncodeToString(tokenHash[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.SecurityReport(ctx, "sec_0123456789abcdef")
	if err != nil || string(stored.BodyEncrypted) != string(key) {
		t.Fatalf("security report lookup failed: %#v, err=%v", stored, err)
	}
	if _, err := store.UpdateSecurityReport(ctx, stored.TrackingID, SecurityReportUpdate{Status: "disclosed", Severity: "high", ResearcherComment: "Fix released"}); err != nil {
		t.Fatal(err)
	}
	entries, err := store.SecurityThanks(ctx)
	if err != nil || len(entries) != 1 || entries[0]["credit"] != credit {
		t.Fatalf("security acknowledgments = %#v, err=%v", entries, err)
	}
	used, err := store.ConsumeSecurityStatusToken(ctx, stored.TrackingID, hex.EncodeToString(tokenHash[:]), time.Now().UTC())
	if err != nil || used.TrackingID != stored.TrackingID {
		t.Fatalf("status token lookup failed: %#v, err=%v", used, err)
	}
	if _, err := store.ConsumeSecurityStatusToken(ctx, stored.TrackingID, hex.EncodeToString(tokenHash[:]), time.Now().UTC()); err == nil {
		t.Fatal("status token was accepted twice in one day")
	}
}

func TestSensitivePGPActionsShareActorLimitAndRestrictPrivateExport(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for attempt := 0; attempt < 5; attempt++ {
		allowed, err := store.RecordSensitiveActionAttempt(ctx, "admin-7", "pgp_rotate", now, 5, time.Hour)
		if err != nil || !allowed {
			t.Fatalf("general attempt %d allowed=%t, err=%v", attempt+1, allowed, err)
		}
	}
	allowed, err := store.RecordSensitiveActionAttempt(ctx, "admin-7", "pgp_delete", now, 5, time.Hour)
	if err != nil || allowed {
		t.Fatalf("sixth cross-action attempt allowed=%t, err=%v", allowed, err)
	}
	allowed, err = store.RecordSensitiveActionAttempt(ctx, "admin-8", "pgp_export", now, 1, time.Hour)
	if err != nil || !allowed {
		t.Fatalf("first private export allowed=%t, err=%v", allowed, err)
	}
	allowed, err = store.RecordSensitiveActionAttempt(ctx, "admin-8", "pgp_export", now, 1, time.Hour)
	if err != nil || allowed {
		t.Fatalf("second private export allowed=%t, err=%v", allowed, err)
	}
	allowed, err = store.RecordSensitiveActionAttempt(ctx, "admin-9", "pgp_export", now, 1, time.Hour)
	if err != nil || !allowed {
		t.Fatalf("another actor's private export allowed=%t, err=%v", allowed, err)
	}
}
