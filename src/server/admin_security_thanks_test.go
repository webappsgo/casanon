package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/storage"
)

func seedAdminThanksTestEntry(t *testing.T, store *storage.Store, trackingID, credit string) {
	t.Helper()
	ctx := context.Background()
	hash := sha256.Sum256([]byte("thanks-status-token"))
	if err := store.CreateSecurityReport(ctx, storage.NewSecurityReport{
		TrackingID: trackingID, IDWindow: 1, Severity: "high", Component: "server",
		BodyEncrypted: []byte("encrypted-report"), BodyAlgorithm: "aes-256-gcm",
		ContactEncrypted: []byte("encrypted-contact"), CreditPreference: "name", CreditName: &credit,
		TokenHash: hex.EncodeToString(hash[:]),
	}); err != nil {
		t.Fatalf("CreateSecurityReport(): %v", err)
	}
	if _, err := store.UpdateSecurityReport(ctx, trackingID, storage.SecurityReportUpdate{
		Status: "disclosed", Severity: "high", ResearcherComment: "Fix released",
	}); err != nil {
		t.Fatalf("UpdateSecurityReport(): %v", err)
	}
}

func TestAdminSecurityThanksPageSavesDisplayHandleAndVisibility(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "thanks-admin", "thanks@example.test")
	session := strings.Repeat("c", 64)
	if err := store.CreateSessionWithMethod(ctx, admin, session, "127.0.0.1", "thanks-test", "password"); err != nil {
		t.Fatal(err)
	}
	const trackingID = "sec_0123456789abcdef"
	seedAdminThanksTestEntry(t, store, trackingID, "Researcher Name")
	server := New(Options{Store: store, AdminPath: "administration"})
	path := "/server/administration/security/thanks"

	page := httptest.NewRecorder()
	server.ServeHTTP(page, adminRequest(http.MethodGet, path, nil, session, ""))
	for _, expected := range []string{"Security acknowledgments", "Researcher Name", `name="handle_` + trackingID + `"`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), expected) {
			t.Fatalf("admin acknowledgment page status=%d missing %q: %s", page.Code, expected, page.Body.String())
		}
	}

	form := url.Values{}
	form.Add("tracking_id", trackingID)
	form.Set("credit_"+trackingID, "Researcher Name")
	form.Set("handle_"+trackingID, "researcher")
	post := httptest.NewRecorder()
	server.ServeHTTP(post, adminRequest(http.MethodPost, path, strings.NewReader(form.Encode()), session, ""))
	if post.Code != http.StatusSeeOther {
		t.Fatalf("acknowledgment save status = %d: %s", post.Code, post.Body.String())
	}
	entries, err := store.SecurityThanks(ctx)
	if err != nil || len(entries) != 0 {
		t.Fatalf("hidden public acknowledgment entries = %#v, err=%v", entries, err)
	}
	adminEntries, err := store.ListSecurityThanksAdmin(ctx, "disclosed_on")
	if err != nil || len(adminEntries) != 1 || adminEntries[0].Visible || adminEntries[0].Credit != "researcher" {
		t.Fatalf("saved admin acknowledgment = %#v, err=%v", adminEntries, err)
	}
}

func TestAdminSecurityThanksPageRejectsCrossOriginPost(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "thanks-csrf", "thanks-csrf@example.test")
	session := strings.Repeat("d", 64)
	if err := store.CreateSessionWithMethod(ctx, admin, session, "127.0.0.1", "thanks-csrf-test", "password"); err != nil {
		t.Fatal(err)
	}
	const trackingID = "sec_0123456789abcdef"
	seedAdminThanksTestEntry(t, store, trackingID, "Researcher Name")
	server := New(Options{Store: store, AdminPath: "administration"})
	form := url.Values{"tracking_id": {trackingID}, "credit_" + trackingID: {"Changed Name"}}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/server/administration/security/thanks", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: session})
	response := httptest.NewRecorder()
	server.adminSecurityThanksPage(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin save status = %d, want %d: %s", response.Code, http.StatusForbidden, response.Body.String())
	}
	entries, err := store.SecurityThanks(ctx)
	if err != nil || len(entries) != 1 || entries[0]["credit"] != "Researcher Name" {
		t.Fatalf("cross-origin request changed public acknowledgment: %#v, err=%v", entries, err)
	}
}
