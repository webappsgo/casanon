package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func seedSecurityThanksAdminEntry(t *testing.T, store *Store, trackingID, severity, credit string) {
	t.Helper()
	ctx := context.Background()
	hash := sha256.Sum256([]byte("status-token-" + trackingID))
	if err := store.CreateSecurityReport(ctx, NewSecurityReport{
		TrackingID: trackingID, IDWindow: 1, Severity: severity, Component: "server",
		BodyEncrypted: []byte("encrypted-report"), BodyAlgorithm: "aes-256-gcm",
		ContactEncrypted: []byte("encrypted-contact"), CreditPreference: "name", CreditName: &credit,
		TokenHash: hex.EncodeToString(hash[:]),
	}); err != nil {
		t.Fatalf("CreateSecurityReport(): %v", err)
	}
	if _, err := store.UpdateSecurityReport(ctx, trackingID, SecurityReportUpdate{
		Status: "disclosed", Severity: severity, ResearcherComment: "Fix released",
	}); err != nil {
		t.Fatalf("UpdateSecurityReport(): %v", err)
	}
}

func TestUpdateSecurityThanksUsesHandleAsDisplayLabelAndTogglesVisibility(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	seedSecurityThanksAdminEntry(t, store, "sec_0123456789abcdef", "high", "Researcher Name")

	entries, err := store.ListSecurityThanksAdmin(ctx, "disclosed_on")
	if err != nil || len(entries) != 1 || !entries[0].Visible || entries[0].Credit != "Researcher Name" {
		t.Fatalf("initial acknowledgment = %#v, err=%v", entries, err)
	}
	if err := store.UpdateSecurityThanks(ctx, []SecurityThanksAdminUpdate{{
		TrackingID: entries[0].TrackingID, Credit: "Researcher Name", Handle: "researcher", Visible: false,
	}}); err != nil {
		t.Fatalf("UpdateSecurityThanks(): %v", err)
	}
	entries, err = store.ListSecurityThanksAdmin(ctx, "severity")
	if err != nil || len(entries) != 1 || entries[0].Visible || entries[0].Credit != "researcher" {
		t.Fatalf("updated acknowledgment = %#v, err=%v", entries, err)
	}
	public, err := store.SecurityThanks(ctx)
	if err != nil || len(public) != 0 {
		t.Fatalf("public acknowledgments = %#v, err=%v", public, err)
	}
}

func TestUpdateSecurityThanksIsAtomicAndValidatesExistingIDs(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	seedSecurityThanksAdminEntry(t, store, "sec_0123456789abcdef", "high", "Researcher Name")
	if err := store.UpdateSecurityThanks(ctx, []SecurityThanksAdminUpdate{
		{TrackingID: "sec_0123456789abcdef", Credit: "Changed Name", Visible: false},
		{TrackingID: "sec_fedcba9876543210", Credit: "Unknown", Visible: true},
	}); err == nil {
		t.Fatal("UpdateSecurityThanks() accepted an unknown entry")
	}
	entries, err := store.ListSecurityThanksAdmin(ctx, "disclosed_on")
	if err != nil || len(entries) != 1 || !entries[0].Visible || entries[0].Credit != "Researcher Name" {
		t.Fatalf("failed batch partially changed acknowledgments: %#v, err=%v", entries, err)
	}
	if err := store.UpdateSecurityThanks(ctx, []SecurityThanksAdminUpdate{{
		TrackingID: entries[0].TrackingID, Credit: strings.Repeat("x", 121), Visible: true,
	}}); err == nil {
		t.Fatal("UpdateSecurityThanks() accepted an overlong label")
	}
}

