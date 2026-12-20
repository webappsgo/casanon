package storage

import (
	"context"
	"testing"
	"time"
)

func TestReauthWebAuthnChallengeBindsAccountAndAuthenticationToken(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(5 * time.Minute)
	if err := store.CreateWebAuthnChallenge(ctx, "challenge-id", "reauth", admin.ID, "session:fingerprint", "challenge", "example.test", "https://example.test", `{}`, expires); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ConsumeWebAuthnChallenge(ctx, "challenge-id", "reauth", admin.ID, "session:other"); err == nil {
		t.Fatal("reauth challenge accepted a different authentication binding")
	}
	challenge, err := store.ConsumeWebAuthnChallenge(ctx, "challenge-id", "reauth", admin.ID, "session:fingerprint")
	if err != nil || challenge.UserID != admin.ID || challenge.Binding != "session:fingerprint" {
		t.Fatalf("bound reauth challenge = %#v, error = %v", challenge, err)
	}
	if _, err := store.ConsumeWebAuthnChallenge(ctx, "challenge-id", "reauth", admin.ID, "session:fingerprint"); err == nil {
		t.Fatal("reauth challenge was reusable")
	}
}
