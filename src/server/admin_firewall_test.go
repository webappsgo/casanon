package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/geoip"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminFirewallPageShowsProtectionStatusAndLinks(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "firewall-admin", "firewall@example.test")
	if err := store.CreateSession(ctx, admin, "firewall-admin-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/firewall", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "firewall-admin-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("firewall page status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		"Administrator sign-in attempts are limited to five",
		"0 of 1 sources active; 0 rules loaded; 0 requests blocked in the last 24 hours.",
		"No successful update has been recorded.",
		"GeoIP database manager is unavailable; country lookups are degraded.",
		"/server/administration/security/ratelimit",
		"/server/administration/network/blocklists",
		"/server/administration/network/geoip",
		"/server/administration/security/blocked-ips",
		"/server/administration/security/allowlist",
		"/server/administration/security/locked-accounts",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("firewall page omitted %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "not available in this build") {
		t.Fatal("firewall page displayed stale unavailable status")
	}
}

func TestAdminFirewallDisplaysLiveBlocklistAndGeoIPCounts(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "firewall-live-admin", "firewall-live@example.test")
	if err := store.CreateSession(ctx, admin, "firewall-live-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	updated := time.Now().UTC()
	handler := New(Options{
		Store: store, AdminPath: "administration", BlocklistsEnabled: true,
		BlocklistSources: func() []blocklist.Source {
			return []blocklist.Source{{ID: "trusted-feed", Type: blocklist.IPSource, URL: "https://example.test/feed", Enabled: true}}
		},
		BlocklistFreshness: func() []blocklist.Freshness {
			return []blocklist.Freshness{{SourceID: "trusted-feed", UpdatedAt: updated, FileSize: 12}}
		},
		GeoIPManager: geoip.NewManager(geoip.ManagerOptions{Directory: t.TempDir()}),
	})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/firewall", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "firewall-live-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("firewall page status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		"1 of 1 sources active; 0 rules loaded; 0 requests blocked in the last 24 hours.",
		"Last successful update: " + updated.Format(time.RFC3339),
		"0 of 4 databases are current.",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("firewall page omitted live value %q", expected)
		}
	}
}
