package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/i2p"
	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/tor"
)

func TestHealthNegotiationAndAliases(t *testing.T) {
	handler := New(Options{StartTime: time.Now().Add(-time.Hour), Version: "1.2.3", Commit: "abc1234", BuildDate: "2026-01-01T00:00:00Z"})
	for _, test := range []struct {
		path   string
		accept string
		want   string
	}{
		{path: "/api/v1/server/healthz", want: `"go_version"`},
		{path: "/api/healthz", want: `"checks"`},
		{path: "/server/healthz", accept: "text/plain", want: "Status:    unhealthy"},
		{path: "/server/healthz", accept: "text/html", want: `<h1 class="page-title">Casanon</h1>`},
		{path: "/api/v1/server/healthz.txt", want: "checks.geoip_country: degraded"},
	} {
		t.Run(test.path+test.accept, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, test.path, nil)
			req.Header.Set("Accept", test.accept)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
			}
			if !strings.Contains(rec.Body.String(), test.want) {
				t.Fatalf("response missing %q", test.want)
			}
		})
	}
}

func TestCriticalHealthFailureEntersMaintenanceAndRejectsWrites(t *testing.T) {
	handler := New(Options{
		DatabaseHealthy: func() bool { return false },
		Version:         "1.2.3",
	})
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("health status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	var health map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "maintenance" {
		t.Fatalf("health status = %v, want maintenance", health["status"])
	}
	maintenance, ok := health["maintenance"].(map[string]any)
	if !ok || maintenance["reason"] != "database_connection" || maintenance["message"] != "Database connection failed" {
		t.Fatalf("maintenance details = %#v", health["maintenance"])
	}

	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(`{"message":"hello"}`))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("write status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if response.Header().Get("X-Maintenance-Mode") != "true" || response.Header().Get("X-Maintenance-Reason") != "database_connection" || response.Header().Get("Retry-After") != "30" {
		t.Errorf("maintenance response headers = %#v", response.Header())
	}
	if !strings.Contains(response.Body.String(), `"error":"MAINTENANCE"`) || !strings.Contains(response.Body.String(), `"details":{"reason":"database_connection","self_healing":true}`) {
		t.Fatalf("write response is missing canonical maintenance details: %s", response.Body.String())
	}
}

func TestMaintenanceDiagnosticsAppearInPublicHealthFormats(t *testing.T) {
	handler := New(Options{DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: time.Minute})
	for _, test := range []struct {
		path, accept string
		want         []string
	}{
		{path: "/server/healthz", accept: "text/html", want: []string{"Maintenance", "database_connection", "Database connection failed", "Self-healing enabled", "Self-healing exhausted", "Last attempt", "Next attempt"}},
		{path: "/server/healthz", accept: "text/plain", want: []string{"Reason: database_connection", "Self-healing enabled: true", "Self-healing exhausted: false", "Self-healing attempts: 0"}},
		{path: "/api/v1/server/healthz.txt", want: []string{"maintenance.reason: database_connection", "maintenance.message: Database connection failed", "maintenance.self_healing.enabled: true", "maintenance.self_healing.attempts: 0"}},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Accept", test.accept)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s status = %d, want %d", test.path, response.Code, http.StatusServiceUnavailable)
		}
		for _, want := range test.want {
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("%s %q response missing %q", test.path, test.accept, want)
			}
		}
		for _, forbidden := range []string{"driver error", "host.example", "/var/lib/casanon", "suggested command"} {
			if strings.Contains(response.Body.String(), forbidden) {
				t.Errorf("%s response exposed operator-only detail %q", test.path, forbidden)
			}
		}
	}
}

func TestMaintenanceHealthCountsFailedRetriesAndResetsAfterRecovery(t *testing.T) {
	handler := New(Options{DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: time.Second, MaintenanceMaxAttempts: 1})
	started := time.Now().UTC()
	result := healthResponse{Checks: checks{Database: "error", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started, true)
	if result.Status != "maintenance" || result.Maintenance == nil || result.Maintenance.SelfHealing.Attempts != 0 {
		t.Fatalf("initial maintenance state = %+v", result)
	}

	result = healthResponse{Checks: checks{Database: "error", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started.Add(time.Second), true)
	if !result.Maintenance.SelfHealing.Exhausted || result.Maintenance.SelfHealing.Enabled || result.Maintenance.SelfHealing.Attempts != 1 || result.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted maintenance state = %+v", result.Maintenance.SelfHealing)
	}

	result = healthResponse{Status: "healthy", Checks: checks{Database: "ok", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started.Add(2*time.Second), true)
	if result.Maintenance != nil || handler.maintenanceState.reason != "" {
		t.Fatalf("maintenance state did not clear after recovery: result=%+v state=%+v", result, handler.maintenanceState)
	}
}

func TestMaintenanceCountsOnlyScheduledRetryProbes(t *testing.T) {
	handler := New(Options{DatabaseHealthy: func() bool { return false }, MaintenanceRetryInterval: time.Second})
	started := time.Now().UTC()
	result := healthResponse{Checks: checks{Database: "error", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started, true)
	result = healthResponse{Checks: checks{Database: "error", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started.Add(time.Second), false)
	if result.Maintenance.SelfHealing.Attempts != 0 {
		t.Fatalf("non-probe refresh counted as a retry: %+v", result.Maintenance.SelfHealing)
	}
	result = healthResponse{Checks: checks{Database: "error", Disk: "ok"}}
	handler.updateMaintenanceHealth(&result, started.Add(time.Second), true)
	if result.Maintenance.SelfHealing.Attempts != 1 {
		t.Fatalf("scheduled retry probe was not counted: %+v", result.Maintenance.SelfHealing)
	}
}

func TestMaintenanceHealthMessageUsesRequestedLocale(t *testing.T) {
	locales := map[string]string{
		"en": "Database connection failed",
		"es": "Falló la conexión a la base de datos",
		"fr": "La connexion à la base de données a échoué",
		"de": "Datenbankverbindung fehlgeschlagen",
		"it": "Connessione al database non riuscita",
		"ar": "تعذر الاتصال بقاعدة البيانات",
	}
	handler := New(Options{DatabaseHealthy: func() bool { return false }})
	for locale, want := range locales {
		t.Run(locale, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz?lang="+locale, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var health healthResponse
			if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
				t.Fatal(err)
			}
			if health.Maintenance == nil || health.Maintenance.Reason != "database_connection" || health.Maintenance.Message != want {
				t.Fatalf("maintenance = %+v, want localized message %q", health.Maintenance, want)
			}
		})
	}
}

func TestHealthCheckRegistryPreservesRegistrationOrderAndCriticality(t *testing.T) {
	server := New(Options{
		BlocklistsEnabled: true,
		BlocklistFreshness: func() []blocklist.Freshness {
			return []blocklist.Freshness{{SourceID: "local"}, {SourceID: "extra", Degraded: true}}
		},
	})
	if err := server.RegisterHealthCheck("upstream_primary", false, func(context.Context) string { return "degraded" }); err != nil {
		t.Fatalf("register first check: %v", err)
	}
	if err := server.RegisterHealthCheck("data_countries", true, func(context.Context) string { return "error" }); err != nil {
		t.Fatalf("register critical check: %v", err)
	}
	if err := server.RegisterHealthCheck("data_countries", false, func(context.Context) string { return "ok" }); err == nil {
		t.Fatal("duplicate check registration succeeded")
	}
	result := server.currentHealth(context.Background())
	if result.Status != "unhealthy" {
		t.Fatalf("status = %q, want unhealthy for critical error", result.Status)
	}
	wantKeys := []string{"geoip_asn", "geoip_country", "geoip_city_ipv4", "geoip_city_ipv6", "blocklist_local", "blocklist_extra", "upstream_primary", "data_countries"}
	if len(result.Checks.Additional) != len(wantKeys) {
		t.Fatalf("registered check count = %d, want %d: %+v", len(result.Checks.Additional), len(wantKeys), result.Checks.Additional)
	}
	for index, want := range wantKeys {
		if result.Checks.Additional[index].Key != want {
			t.Fatalf("registered check order = %+v, want %v", result.Checks.Additional, wantKeys)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal health response: %v", err)
	}
	body := string(encoded)
	checksStart := strings.Index(body, `"checks":{`)
	if checksStart < 0 {
		t.Fatalf("health checks object missing from %s", body)
	}
	checksEnd := strings.Index(body[checksStart:], `},"stats":`)
	if checksEnd < 0 {
		t.Fatalf("health checks object end missing from %s", body)
	}
	checksBody := body[checksStart : checksStart+checksEnd+1]
	positions := []int{strings.Index(checksBody, `"database"`), strings.Index(checksBody, `"cache"`), strings.Index(checksBody, `"disk"`), strings.Index(checksBody, `"scheduler"`), strings.Index(checksBody, `"geoip_asn"`), strings.Index(checksBody, `"blocklist_local"`), strings.Index(checksBody, `"blocklist_extra"`), strings.Index(checksBody, `"upstream_primary"`), strings.Index(checksBody, `"data_countries"`)}
	for index := 1; index < len(positions); index++ {
		if positions[index-1] < 0 || positions[index] <= positions[index-1] {
			t.Fatalf("health check keys are missing or out of order: %v in %s", positions, body)
		}
	}
	if strings.Count(body, `"blocklist_local"`) != 1 || strings.Count(body, `"blocklist_extra"`) != 1 {
		t.Fatalf("health JSON duplicated legacy blocklist checks: %s", body)
	}
}

func TestSecurityHeadersApplyRuntimeCSPAndHSTSSettings(t *testing.T) {
	base := &Server{options: Options{ServerSettings: map[string]any{
		"web.csp.enabled": true, "web.hsts.enabled": true, "web.hsts.max_age_seconds": 300,
	}}}
	handler := base.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Security-Policy") == "" || response.Header().Get("Strict-Transport-Security") != "max-age=300" {
		t.Fatalf("enabled security headers = CSP %q, HSTS %q", response.Header().Get("Content-Security-Policy"), response.Header().Get("Strict-Transport-Security"))
	}
	base.options.ServerSettings["web.csp.enabled"] = false
	base.options.ServerSettings["web.hsts.enabled"] = false
	request = httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Security-Policy") != "" || response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("disabled security headers = CSP %q, HSTS %q", response.Header().Get("Content-Security-Policy"), response.Header().Get("Strict-Transport-Security"))
	}
	base.options.ServerSettings["web.csp.enabled"] = true
	base.options.ServerSettings["web.hsts.enabled"] = true
	request = httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("HSTS was emitted over HTTP: %q", response.Header().Get("Strict-Transport-Security"))
	}
}

func TestHealthReportsTorComponentCheckOnlyWhenProviderExists(t *testing.T) {
	options := Options{
		TorConfigured: true,
		TorEnabled:    true,
		TorInstalled:  true,
		TorExpose:     true,
		TorStatus: func() tor.State {
			return tor.State{Running: true, Bootstrapped: true, OnionHostname: "exampleonionaddress.onion"}
		},
	}
	for _, test := range []struct {
		path   string
		accept string
		want   string
	}{
		{path: "/api/v1/server/healthz", want: `"tor":"ok"`},
		{path: "/api/v1/server/healthz.txt", want: "checks.tor: ok"},
		{path: "/server/healthz", accept: "text/plain", want: "Tor:                ok"},
		{path: "/server/healthz", accept: "text/html", want: `<th scope="row">🧅 Tor</th><td><span class="status status-ok">✅ OK`},
	} {
		t.Run(test.path+test.accept, func(t *testing.T) {
			handler := New(options)
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("health response missing %q: %q", test.want, response.Body.String())
			}
			if test.accept == "text/html" && (!strings.Contains(response.Body.String(), `datetime="`) || !strings.Contains(response.Body.String(), `data-copy-target="health-tor-address"`) || !strings.Contains(response.Body.String(), "exampleonionaddress.onion")) {
				t.Fatalf("health page omitted machine timestamp or exposed Tor address controls: %s", response.Body.String())
			}
		})
	}
	disabled := httptest.NewRecorder()
	New(Options{TorConfigured: true, TorEnabled: true}).ServeHTTP(disabled, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var body struct {
		Checks map[string]string `json:"checks"`
	}
	if err := json.Unmarshal(disabled.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, exists := body.Checks["tor"]; exists {
		t.Fatalf("missing Tor provider emitted a component check: %s", disabled.Body.String())
	}
}

func TestRootHealthzAliasIsOptInAndUsesHealthHandler(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		status  int
	}{
		{name: "disabled", status: http.StatusNotFound},
		{name: "enabled", enabled: true, status: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(Options{RootHealthzEnabled: test.enabled, Version: "1.2.3"})
			request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			request.Header.Set("Accept", "text/plain")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if test.enabled && !strings.Contains(response.Body.String(), "Status:    unhealthy") {
				t.Fatalf("enabled alias did not negotiate through health handler: %q", response.Body.String())
			}
		})
	}
}

func TestCORSOriginPolicyAndPreflight(t *testing.T) {
	t.Setenv("DOMAIN", "domain.example.com")
	handler := New(Options{CORSConfigured: true, CORSPolicy: "https://app.example.com,fqdn", FQDN: "server.example.com"})
	for _, test := range []struct {
		origin string
		want   string
	}{
		{"https://app.example.com", "https://app.example.com"},
		{"http://domain.example.com", "http://domain.example.com"},
		{"https://server.example.com", ""},
		{"https://other.example.com", ""},
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
		request.Header.Set("Origin", test.origin)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if got := response.Header().Get("Access-Control-Allow-Origin"); got != test.want {
			t.Errorf("origin %q allowed as %q, want %q", test.origin, got, test.want)
		}
		if test.want != "" && response.Header().Get("Access-Control-Allow-Credentials") != "true" {
			t.Errorf("origin %q did not receive credential permission", test.origin)
		}
	}
	t.Run("configured fqdn is not an origin source", func(t *testing.T) {
		t.Setenv("DOMAIN", "")
		handler := New(Options{CORSConfigured: true, CORSPolicy: "fqdn", FQDN: "server.example.test"})
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Origin", "https://server.example.test")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("server.fqdn was used as an origin: %q", got)
		}
	})
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/server/healthz", nil)
	request.Header.Set("Origin", "https://app.example.com")
	request.Header.Set("Access-Control-Request-Method", "POST")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Methods") != "GET, HEAD, OPTIONS" || response.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("preflight response = %d %#v", response.Code, response.Header())
	}
	request = httptest.NewRequest(http.MethodOptions, "/server/consent", nil)
	request.Header.Set("Origin", "https://app.example.com")
	request.Header.Set("Access-Control-Request-Method", "POST")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Methods") != "POST, OPTIONS" {
		t.Fatalf("POST-only preflight response = %d %#v", response.Code, response.Header())
	}
	request = httptest.NewRequest(http.MethodOptions, "/api/v1/server/anything", nil)
	request.Header.Set("Origin", "https://app.example.test")
	request.Header.Set("Access-Control-Request-Method", "POST")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unknown-route preflight response = %d %#v", response.Code, response.Header())
	}
}

func TestCORSWildcardAndDisabledPolicies(t *testing.T) {
	for _, test := range []struct {
		name, policy, want, credentials string
	}{
		{"wildcard", "*", "*", ""},
		{"disabled", "", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(Options{CORSConfigured: true, CORSPolicy: test.policy})
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Origin", "https://any.example.test")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Header().Get("Access-Control-Allow-Origin") != test.want || response.Header().Get("Access-Control-Allow-Credentials") != test.credentials {
				t.Fatalf("CORS headers = %#v", response.Header())
			}
		})
	}
}

func TestCORSLearnsOnlyTrustedProxyOrigins(t *testing.T) {
	handler := New(Options{Address: "127.0.0.1:8080", TrustedProxies: []string{"192.0.2.10"}, CORSConfigured: true, CORSPolicy: "remote"})
	var response *httptest.ResponseRecorder
	for range 3 {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = "192.0.2.10:4321"
		request.Header.Set("X-Forwarded-Host", "learned.example.com:8443")
		request.Header.Set("X-Forwarded-Proto", "https")
		request.Header.Set("Origin", "https://learned.example.com:8443")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "https://learned.example.com:8443" {
		t.Fatalf("trusted proxy learned origin = %q", got)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.10:4321"
	request.Header.Set("X-Forwarded-Host", "attacker.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://attacker.example.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("untrusted proxy origin was allowed: %q", got)
	}
}

func TestAdminWebSettingsAPIUpdatesCORSAndHealthAlias(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "web-admin", "web-admin@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	handler := New(Options{Store: store, CORSConfigured: true, CORSPolicy: "*", SaveServerSettings: func(values map[string]any) error {
		saved = values
		return nil
	}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/web", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"healthz"`) || !strings.Contains(response.Body.String(), `"well_known"`) {
		t.Fatalf("web settings GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/web/well-known", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"/.well-known/security.txt"`) {
		t.Fatalf("well-known metadata GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/web/well-known/preview/security.txt", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "security/advisories/new") || !strings.Contains(response.Body.String(), "Expires:") {
		t.Fatalf("security.txt preview GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/web", strings.NewReader(`{"web":{"cors":"https://app.example.test"},"healthz":{"root":{"enabled":true}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || saved["web.cors"] != "https://app.example.test" || saved["healthz.root.enabled"] != true {
		t.Fatalf("web settings PATCH = %d %s, saved %#v", response.Code, response.Body.String(), saved)
	}
	request = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code == http.StatusNotFound {
		t.Fatalf("updated root health alias remained disabled: %d", response.Code)
	}
}

func TestPWAManifestIconsAndSplashAssetsAreServed(t *testing.T) {
	handler := New(Options{Version: "1.2.3", Commit: "abcdef0"})
	manifestResponse := httptest.NewRecorder()
	handler.ServeHTTP(manifestResponse, httptest.NewRequest(http.MethodGet, "/manifest.json", nil))
	if manifestResponse.Code != http.StatusOK || manifestResponse.Header().Get("Content-Type") != "application/manifest+json; charset=utf-8" {
		t.Fatalf("manifest response = %d %q", manifestResponse.Code, manifestResponse.Header().Get("Content-Type"))
	}
	if manifestResponse.Header().Get("Cache-Control") != "no-cache" || manifestResponse.Header().Get("ETag") != `"1.2.3-abcdef0"` {
		t.Fatalf("manifest cache headers = %#v", manifestResponse.Header())
	}
	var manifest struct {
		Name  string `json:"name"`
		Icons []struct {
			Src     string `json:"src"`
			Sizes   string `json:"sizes"`
			Purpose string `json:"purpose"`
		} `json:"icons"`
		Shortcuts []struct {
			Icons []struct {
				Src string `json:"src"`
			} `json:"icons"`
		} `json:"shortcuts"`
	}
	if err := json.Unmarshal(manifestResponse.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "Casanon" || len(manifest.Icons) != 10 || len(manifest.Shortcuts) != 1 {
		t.Fatalf("manifest metadata = %+v", manifest)
	}
	for _, icon := range manifest.Icons {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, icon.Src, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" {
			t.Errorf("icon %q response = %d %q", icon.Src, response.Code, response.Header().Get("Content-Type"))
			continue
		}
		if _, err := png.DecodeConfig(bytes.NewReader(response.Body.Bytes())); err != nil {
			t.Errorf("icon %q is not a valid PNG: %v", icon.Src, err)
		}
	}
	for _, shortcut := range manifest.Shortcuts {
		for _, icon := range shortcut.Icons {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, icon.Src, nil))
			if response.Code != http.StatusOK {
				t.Errorf("shortcut icon %q status = %d", icon.Src, response.Code)
			}
		}
	}
	for _, asset := range []string{"/static/icons/favicon-48.png", "/static/splash/iphone-1179x2556.png", "/static/splash/iphone-1284x2778.png"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, asset, nil))
		if response.Code != http.StatusOK {
			t.Errorf("splash asset %q status = %d", asset, response.Code)
		}
	}
}

func TestAssetURLStampsOnlySameOriginStaticPaths(t *testing.T) {
	for _, test := range []struct {
		stamp string
		path  string
		want  string
	}{
		{stamp: "1.2.3-abcdef0", path: "/static/css/common.css", want: "/static/css/common.css?v=1.2.3-abcdef0"},
		{stamp: "1.2.3-abcdef0", path: "/static/app.js?v=old", want: "/static/app.js?v=1.2.3-abcdef0"},
		{stamp: "", path: "/static/css/common.css", want: "/static/css/common.css"},
		{stamp: "1.2.3-abcdef0", path: "https://example.test/static/css/common.css", want: ""},
		{stamp: "1.2.3-abcdef0", path: "/static/../server/secrets", want: ""},
	} {
		if got := assetURL(test.stamp, test.path); got != test.want {
			t.Errorf("assetURL(%q, %q) = %q, want %q", test.stamp, test.path, got, test.want)
		}
	}
}

func TestPWAServiceWorkerUsesBuildStampAndPublicPagesDeclareOfflineVariant(t *testing.T) {
	handler := New(Options{Version: "1.2.3", Commit: "abcdef0"})
	worker := httptest.NewRecorder()
	handler.ServeHTTP(worker, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	if worker.Code != http.StatusOK || !strings.Contains(worker.Body.String(), `const CACHE_VERSION = "1.2.3-abcdef0";`) || strings.Contains(worker.Body.String(), "__ASSET_STAMP__") {
		t.Fatalf("service worker response is not stamped: %d", worker.Code)
	}
	if worker.Header().Get("Cache-Control") != "no-cache" || worker.Header().Get("ETag") != `"1.2.3-abcdef0"` {
		t.Fatalf("service worker cache headers = %#v", worker.Header())
	}
	for _, cacheName := range []string{`const CACHE_PREFIX = "Casanon-cache-"`, `const STRINGS_CACHE = "Casanon-offline-strings"`, `key.toLowerCase().startsWith("casanon-")`} {
		if !strings.Contains(worker.Body.String(), cacheName) {
			t.Errorf("service worker is missing application-owned cache name %q", cacheName)
		}
	}
	for _, asset := range []string{
		"`/static/css/common.css?v=${CACHE_VERSION}`",
		"`/static/css/components.css?v=${CACHE_VERSION}`",
		"`/static/css/public.css?v=${CACHE_VERSION}`",
	} {
		if !strings.Contains(worker.Body.String(), asset) {
			t.Errorf("service worker precache is missing %q", asset)
		}
	}
	for _, asset := range []string{"runtime.css", "swagger-theme.css", "graphql-theme.css"} {
		if strings.Contains(worker.Body.String(), "/static/css/"+asset+"?v=") {
			t.Errorf("generated stylesheet %q must not be precached", asset)
		}
	}
	app := httptest.NewRecorder()
	handler.ServeHTTP(app, httptest.NewRequest(http.MethodGet, "/static/js/app.js", nil))
	for _, contract := range []string{
		`meta[name="service-worker"][content="required"]`,
		`if (!isInstalledApp() && !workerRequired)`,
		`registration.scope === rootScope`,
		`name.startsWith(prefix)`,
		`updateViaCache: "none"`,
	} {
		if !strings.Contains(app.Body.String(), contract) {
			t.Errorf("application script is missing service-worker contract %q", contract)
		}
	}
	if strings.Contains(app.Body.String(), `serviceWorker.register("/sw.js", { scope: "/" })`) {
		t.Fatal("application script registers the service worker without disabling the worker script cache")
	}
	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if api.Header().Get("X-Build") != "1.2.3-abcdef0" {
		t.Fatalf("API X-Build = %q", api.Header().Get("X-Build"))
	}
	for _, assetPath := range []string{"/static/css/common.css", "/static/css/components.css", "/static/css/public.css"} {
		asset := httptest.NewRecorder()
		handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, assetPath+"?v=1.2.3-abcdef0", nil))
		if asset.Code != http.StatusOK || asset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Fatalf("stamped asset %q = %d, Cache-Control %q", assetPath, asset.Code, asset.Header().Get("Cache-Control"))
		}
	}
	runtimeStamp := (&Server{options: Options{
		Version: "1.2.3", Commit: "abcdef0", ToastDuration: 3,
		ToastWarningDuration: 5,
	}}).runtimeCSSAssetStamp()
	runtimeAsset := httptest.NewRecorder()
	handler.ServeHTTP(runtimeAsset, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css?v="+runtimeStamp, nil))
	if runtimeAsset.Code != http.StatusOK || runtimeAsset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("stamped runtime asset = %d, Cache-Control %q", runtimeAsset.Code, runtimeAsset.Header().Get("Cache-Control"))
	}
	adminAsset := httptest.NewRecorder()
	handler.ServeHTTP(adminAsset, httptest.NewRequest(http.MethodGet, "/static/css/admin.css?v=1.2.3-abcdef0", nil))
	if adminAsset.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("stamped admin asset Cache-Control = %q", adminAsset.Header().Get("Cache-Control"))
	}
	favicon := httptest.NewRecorder()
	handler.ServeHTTP(favicon, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if favicon.Code != http.StatusOK || favicon.Header().Get("Content-Type") != "image/x-icon" || !bytes.HasPrefix(favicon.Body.Bytes(), []byte{0, 0, 1, 0}) {
		t.Fatalf("favicon response = %d %q", favicon.Code, favicon.Header().Get("Content-Type"))
	}
	public := httptest.NewRecorder()
	handler.ServeHTTP(public, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if public.Code != http.StatusOK || public.Header().Get("X-Offline-Cache") != "public" || public.Header().Get("X-Offline-Variant") != "dark.en.e0p0a0" || public.Header().Get("Vary") != "Cookie, Accept-Language" {
		t.Fatalf("public page offline metadata = %d %#v", public.Code, public.Header())
	}
	if public.Header().Get("ETag") != `"1.2.3-abcdef0"` || public.Header().Get("Set-Cookie") == "" {
		t.Fatalf("public page is missing its build ETag or stamp cookie: %#v", public.Header())
	}
	for _, marker := range []string{`rel="manifest"`, `name="offline-variant" content="dark.en.e0p0a0"`, `name="build-stamp" content="1.2.3-abcdef0"`, `apple-mobile-web-app-capable`} {
		if !strings.Contains(public.Body.String(), marker) {
			t.Errorf("public page omitted %q", marker)
		}
	}
	private := httptest.NewRecorder()
	handler.ServeHTTP(private, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if private.Header().Get("X-Offline-Cache") != "" || private.Header().Get("X-Offline-Variant") != "" {
		t.Fatalf("preferences form was marked offline-cacheable: %#v", private.Header())
	}
	help := httptest.NewRecorder()
	handler.ServeHTTP(help, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	for _, marker := range []string{`id="install"`, `data-install-action hidden`, "Chrome and Edge", "Firefox on desktop"} {
		if !strings.Contains(help.Body.String(), marker) {
			t.Errorf("Help page omitted install guidance %q", marker)
		}
	}
	adminSession := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	adminSession.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "opaque"})
	privatePublicPage := httptest.NewRecorder()
	handler.ServeHTTP(privatePublicPage, adminSession)
	if privatePublicPage.Header().Get("X-Offline-Cache") != "" {
		t.Fatal("request with an administrator session was marked offline-cacheable")
	}
	staleBuild := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	staleBuild.AddCookie(&http.Cookie{Name: "casanon_build", Value: "0.9.0-old"})
	staleResponse := httptest.NewRecorder()
	handler.ServeHTTP(staleResponse, staleBuild)
	if staleResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("stale build purge header = %q", staleResponse.Header().Get("Clear-Site-Data"))
	}
}

type healthHeartbeatStub struct {
	last time.Time
}

func (healthHeartbeatStub) RunNow(context.Context, string) error { return nil }
func (healthHeartbeatStub) CanDisable(string) bool               { return true }
func (healthHeartbeatStub) UpdateSettings(context.Context, string, string, bool) error {
	return nil
}
func (stub healthHeartbeatStub) Heartbeat() time.Time { return stub.last }

func TestHealthSchedulerCheckRequiresRecentHeartbeat(t *testing.T) {
	for _, test := range []struct {
		name string
		last time.Time
		want string
	}{
		{name: "fresh", last: time.Now(), want: "ok"},
		{name: "stale", last: time.Now().Add(-3 * time.Minute), want: "error"},
		{name: "missing", want: "error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &Server{options: Options{StartTime: time.Now(), SchedulerRunning: true, Scheduler: healthHeartbeatStub{last: test.last}}}
			if got := s.currentHealth(context.Background()).Checks.Scheduler; got != test.want {
				t.Fatalf("scheduler check = %q, want %q", got, test.want)
			}
		})
	}
}

func TestCurrentHealthUsesCachedDatabaseProbeResult(t *testing.T) {
	called := false
	server := &Server{options: Options{DatabaseHealthy: func() bool {
		called = true
		return true
	}}}
	if got := server.currentHealth(context.Background()).Checks.Database; got != "ok" {
		t.Fatalf("database health check = %q, want ok", got)
	}
	if !called {
		t.Fatal("health response did not read the cached database result")
	}
}

func TestDatabaseDegradedIsNotMaintenance(t *testing.T) {
	server := &Server{options: Options{DatabaseHealthy: func() bool { return true }}}
	result := healthResponse{Checks: checks{Database: "degraded"}}
	if event := server.updateMaintenanceHealth(&result, time.Now(), false); event != nil {
		t.Fatalf("degraded database entered maintenance: %#v", event)
	}
	if server.maintenanceState.reason != "" {
		t.Fatalf("maintenance reason = %q, want empty", server.maintenanceState.reason)
	}
}

func TestHealthEndpointsReuseSharedSnapshotUntilRefresh(t *testing.T) {
	server := New(Options{Version: "v1", DatabaseHealthy: func() bool { return true }})
	first := httptest.NewRecorder()
	server.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var firstResponse healthResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstResponse); err != nil {
		t.Fatalf("decode first health response: %v", err)
	}
	server.options.Version = "v2"
	second := httptest.NewRecorder()
	secondRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	secondRequest.Header.Set("Accept", "application/json")
	server.ServeHTTP(second, secondRequest)
	var secondResponse healthResponse
	if err := json.Unmarshal(second.Body.Bytes(), &secondResponse); err != nil {
		t.Fatalf("decode second health response: %v", err)
	}
	if firstResponse.Version != "v1" || secondResponse.Version != firstResponse.Version || !secondResponse.Timestamp.Equal(firstResponse.Timestamp) || secondResponse.Uptime != firstResponse.Uptime || secondResponse.Stats != firstResponse.Stats {
		t.Fatalf("health endpoint did not reuse one shared snapshot: first=%+v second=%+v", firstResponse, secondResponse)
	}
	server.RefreshHealthSnapshot(context.Background())
	if refreshed := server.HealthSnapshot(); refreshed.Version != "v2" {
		t.Fatalf("refreshed version = %q, want v2", refreshed.Version)
	}
}

func TestCurrentTorFeatureReportsManagedLifecycleState(t *testing.T) {
	server := &Server{options: Options{
		TorConfigured: true,
		TorEnabled:    true,
		TorInstalled:  true,
		TorStatus: func() tor.State {
			return tor.State{Running: true, Bootstrapped: true, OnionHostname: "exampleonionaddress.onion"}
		},
	}}
	feature := server.currentTorFeature()
	if !feature.Enabled || !feature.Running || feature.State != "running" || feature.Status != "healthy" || feature.Hostname != "exampleonionaddress.onion" {
		t.Fatalf("Tor health feature = %+v", feature)
	}
	server.options.TorEnabled = false
	if feature := server.currentTorFeature(); feature.Enabled || feature.State != "disabled" {
		t.Fatalf("disabled Tor health feature = %+v", feature)
	}
	server.options.TorEnabled = true
	server.options.TorInstalled = false
	if feature := server.currentTorFeature(); feature.Enabled || feature.Running || feature.State != "no_provider" || feature.Status != "disabled" || feature.Hostname != "" {
		t.Fatalf("Tor without a provider must be disabled in health: %+v", feature)
	}
}

func TestAutodiscoverPublishesOnlyExplicitlyExposedOnionAddress(t *testing.T) {
	options := Options{
		Version: "1.2.3", TorConfigured: true, TorEnabled: true,
		TorInstalled: true, TorExpose: true, CLIMinVersion: "1.0.0",
		I2PEnabled: true, I2PExpose: true,
		TorStatus: func() tor.State {
			return tor.State{Running: true, Bootstrapped: true, OnionHostname: "exampleonionaddress.onion"}
		},
		I2PStatus: func() i2p.State {
			return i2p.State{Enabled: true, Running: true, State: "running", Provider: i2p.ProviderSAM, Hostname: "example.b32.i2p"}
		},
	}
	handler := New(options)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data := payload["data"].(map[string]any)
	if data["onion"] != "exampleonionaddress.onion" || data["i2p"] != "example.b32.i2p" || data["cli_min_version"] != "1.0.0" {
		t.Fatalf("autodiscovery data = %#v", data)
	}
	if len(data["urls"].([]any)) != 0 {
		t.Fatalf("autodiscovery unexpectedly published clearnet origins: %#v", data["urls"])
	}
	options.TorExpose = false
	options.I2PExpose = false
	handler = New(options)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	data = payload["data"].(map[string]any)
	if _, exists := data["onion"]; exists {
		t.Fatalf("autodiscovery exposed onion without consent: %#v", data)
	}
	if _, exists := data["i2p"]; exists {
		t.Fatalf("autodiscovery exposed I2P without consent: %#v", data)
	}
}

func TestHealthPublishesOnionAddressOnlyWhenExposed(t *testing.T) {
	for _, exposed := range []bool{false, true} {
		t.Run(map[bool]string{false: "hidden", true: "exposed"}[exposed], func(t *testing.T) {
			handler := New(Options{
				TorConfigured: true, TorEnabled: true, TorInstalled: true, TorExpose: exposed,
				TorStatus: func() tor.State {
					return tor.State{Running: true, Bootstrapped: true, OnionHostname: "exampleonionaddress.onion"}
				},
			})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
			contains := strings.Contains(response.Body.String(), "exampleonionaddress.onion")
			if contains != exposed {
				t.Fatalf("health onion address exposed = %t, setting = %t; body: %s", contains, exposed, response.Body.String())
			}
		})
	}
}

func TestTorAdminPageShowsAddressAndCopyControlWhenReady(t *testing.T) {
	server := &Server{
		options: Options{Version: "1.0.0", TorEnabled: true, TorInstalled: true, TorConfigured: true,
			TorStatus: func() tor.State {
				return tor.State{Running: true, Bootstrapped: true, OnionHostname: "exampleonionaddress.onion"}
			}},
		adminPath: "administration",
	}
	response := httptest.NewRecorder()
	server.adminTorPage(response, httptest.NewRequest(http.MethodGet, "/", nil), storage.Admin{Username: "operator"})
	for _, expected := range []string{"exampleonionaddress.onion", "Copy Address", `data-copy-target="tor-onion-address"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("Tor page is missing %q", expected)
		}
	}
}

func TestOnionLocationIsLimitedToExposedClearnetDocumentNavigations(t *testing.T) {
	status := func() tor.State {
		return tor.State{Running: true, Bootstrapped: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
	}
	server := &Server{options: Options{TorEnabled: true, TorInstalled: true, TorConfigured: true, TorExpose: true, TorStatus: status}}
	for _, test := range []struct {
		name       string
		method     string
		accept     string
		mode       string
		dest       string
		torRequest bool
		want       string
	}{
		{name: "document navigation", method: http.MethodGet, accept: "text/html", mode: "navigate", dest: "document", want: "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/path?q=1"},
		{name: "API response", method: http.MethodGet, accept: "application/json", mode: "cors", dest: "empty"},
		{name: "non-navigation", method: http.MethodGet, accept: "text/html", mode: "no-cors", dest: "image"},
		{name: "post", method: http.MethodPost, accept: "text/html", mode: "navigate", dest: "document"},
		{name: "onion request", method: http.MethodGet, accept: "text/html", mode: "navigate", dest: "document", torRequest: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "http://example.com/path?q=1", nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("Sec-Fetch-Mode", test.mode)
			request.Header.Set("Sec-Fetch-Dest", test.dest)
			if test.torRequest {
				request.RemoteAddr = "tor:16909060"
				request.Host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"
			}
			recorder := httptest.NewRecorder()
			torRequestMiddleware(status, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				server.addOnionLocation(w, r, http.StatusOK)
			})).ServeHTTP(recorder, request)
			if got := recorder.Header().Get("Onion-Location"); got != test.want {
				t.Fatalf("Onion-Location = %q, want %q", got, test.want)
			}
		})
	}
}

func TestOverlayHealthChecksUseSpecValues(t *testing.T) {
	tests := []struct {
		name      string
		torStatus string
		torCheck  string
		i2pState  string
		i2pCheck  string
	}{
		{name: "disabled", torStatus: "disabled", i2pState: "disabled"},
		{name: "starting", torStatus: "starting", torCheck: "ok", i2pState: "building", i2pCheck: "ok"},
		{name: "healthy", torStatus: "healthy", torCheck: "ok", i2pState: "running", i2pCheck: "ok"},
		{name: "unavailable", torStatus: "unavailable", torCheck: "degraded", i2pState: "error", i2pCheck: "degraded"},
		{name: "I2P provider missing", torStatus: "disabled", i2pState: "no_provider"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{options: Options{
				TorEnabled: test.torStatus != "disabled", TorInstalled: test.torStatus != "disabled",
				TorStatus: func() tor.State {
					return tor.State{Running: test.torStatus == "starting" || test.torStatus == "healthy", Bootstrapped: test.torStatus == "healthy"}
				},
				I2PEnabled: test.i2pState != "disabled",
				I2PStatus: func() i2p.State {
					return i2p.State{Enabled: true, Running: test.i2pState == "running", State: test.i2pState}
				},
			}}
			checks := server.currentHealth(context.Background()).Checks
			if checks.Tor != test.torCheck || checks.I2P != test.i2pCheck {
				t.Fatalf("overlay checks = tor:%q i2p:%q, want tor:%q i2p:%q", checks.Tor, checks.I2P, test.torCheck, test.i2pCheck)
			}
			feature := server.currentHealth(context.Background()).Features.I2P
			if test.i2pState == "no_provider" && (feature.Enabled || feature.Running || feature.Status != "disabled" || feature.Hostname != "") {
				t.Fatalf("I2P without a provider must be disabled in health: %+v", feature)
			}
		})
	}
}

func TestAboutPageOmitsUnavailableDocumentationHost(t *testing.T) {
	response := httptest.NewRecorder()
	RenderPublicPageStatus(response, httptest.NewRequest(http.MethodGet, "http://example.com/server/about", nil), AboutPage("1.0.0", "2026-12-15"), "csrf_token", http.StatusOK)
	body := response.Body.String()
	if strings.Contains(body, "readthedocs.io") || strings.Contains(body, "Read the Casanon documentation") {
		t.Fatal("about page links to a documentation host that is not available")
	}
}

func TestTorPublicPagesOmitUnavailableDocumentationAndExternalAttributionLinks(t *testing.T) {
	status := func() tor.State {
		return tor.State{Running: true, Bootstrapped: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "tor:16909060"
	request.Host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"
	response := httptest.NewRecorder()
	torRequestMiddleware(status, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		RenderPublicPageStatus(w, r, AboutPage("1.0.0", "2026-12-15"), "csrf_token", http.StatusOK)
	})).ServeHTTP(response, request)
	body := response.Body.String()
	if strings.Contains(body, "readthedocs.io") || strings.Contains(body, `href="https://db-ip.com`) {
		t.Fatalf("Tor page exposed an unavailable documentation host or external attribution link: %s", body)
	}
	for _, expected := range []string{"Made with ❤️", "IP Geolocation by DB-IP"} {
		if !strings.Contains(body, expected) {
			t.Errorf("Tor page omitted external-link text %q", expected)
		}
	}
	if strings.Contains(body, "Read the Casanon documentation") {
		t.Error("Tor page displays an unavailable documentation link")
	}
}

func TestExternalPageLinkDetection(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "/server/about", want: false},
		{value: "https://example.com", want: true},
		{value: "mailto:security@example.com", want: true},
		{value: " //example.com", want: true},
	} {
		if got := isExternalPageLink(test.value); got != test.want {
			t.Errorf("isExternalPageLink(%q) = %t, want %t", test.value, got, test.want)
		}
	}
}

func TestTorRequestTimestampsUseUTC(t *testing.T) {
	zone := time.FixedZone("operator-local", -5*60*60)
	status := func() tor.State {
		return tor.State{Running: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "tor:16909060"
	request.Host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"
	var torZone, clearnetZone *time.Location
	handler := torRequestMiddleware(status, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		torZone = requestDateTimeZone(r, zone)
		clearnetRequest := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		clearnetZone = requestDateTimeZone(clearnetRequest, zone)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if torZone != time.UTC {
		t.Fatalf("Tor timestamp zone = %q, want UTC", torZone)
	}
	if clearnetZone != zone {
		t.Fatalf("clearnet timestamp zone = %q, want %q", clearnetZone, zone)
	}
}

func TestValidAdminUsernameRejectsAdminSections(t *testing.T) {
	for _, username := range []string{"settings", "SECURITY", "users", "setup", "metrics"} {
		if validAdminUsername(username) {
			t.Errorf("validAdminUsername(%q) = true; admin section names must be reserved", username)
		}
	}
	for _, username := range []string{"steward", "backup-admin", "admin_1"} {
		if !validAdminUsername(username) {
			t.Errorf("validAdminUsername(%q) = false; expected a valid username", username)
		}
	}
}

func TestURLNormalizeMiddleware(t *testing.T) {
	var gotPath string
	endpoint := URLNormalizeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantPath   string
		wantTarget string
	}{
		{name: "root", method: http.MethodGet, path: "/", wantStatus: http.StatusNoContent, wantPath: "/"},
		{name: "collapse repeated slashes", method: http.MethodGet, path: "//server///about", wantStatus: http.StatusNoContent, wantPath: "/server/about"},
		{name: "trailing slash preserves query", method: http.MethodGet, path: "/server/about/?from=test", wantStatus: http.StatusMovedPermanently, wantTarget: "/server/about?from=test"},
		{name: "post preserves method", method: http.MethodPost, path: "/server/preferences/", wantStatus: http.StatusPermanentRedirect, wantTarget: "/server/preferences"},
		{name: "file path", method: http.MethodGet, path: "/static/css/common.css", wantStatus: http.StatusNoContent, wantPath: "/static/css/common.css"},
	} {
		t.Run(test.name, func(t *testing.T) {
			gotPath = ""
			rec := httptest.NewRecorder()
			endpoint.ServeHTTP(rec, httptest.NewRequest(test.method, test.path, nil))
			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, test.wantStatus)
			}
			if test.wantTarget != "" && rec.Header().Get("Location") != test.wantTarget {
				t.Errorf("redirect target = %q, want %q", rec.Header().Get("Location"), test.wantTarget)
			}
			if test.wantPath != "" && gotPath != test.wantPath {
				t.Errorf("normalized path = %q, want %q", gotPath, test.wantPath)
			}
		})
	}
}

func TestNormalizedRedirectCarriesRequestID(t *testing.T) {
	recorder := httptest.NewRecorder()
	New(Options{Version: "1.0.0"}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/server/about/", nil))
	if recorder.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusMovedPermanently)
	}
	if recorder.Header().Get("Location") != "/server/about" {
		t.Fatalf("redirect target = %q, want /server/about", recorder.Header().Get("Location"))
	}
	if !isValidUUID(recorder.Header().Get("X-Request-ID")) {
		t.Fatalf("redirect request ID = %q, want UUID v4", recorder.Header().Get("X-Request-ID"))
	}
}

func TestPathSecurityMiddlewareRejectsTraversal(t *testing.T) {
	endpoint := URLNormalizeMiddleware(PathSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for _, path := range []string{
		"/static/../server/administration",
		"/api/%2e%2e/secret",
		"/server/administration/....//secret/",
	} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			endpoint.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
		})
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	const validID = "550e8400-e29b-41d4-a716-446655440000"
	for _, test := range []struct {
		name    string
		headers map[string]string
		wantID  string
	}{
		{name: "request ID header", headers: map[string]string{"X-Request-ID": validID}, wantID: validID},
		{name: "correlation ID fallback", headers: map[string]string{"X-Correlation-ID": validID}, wantID: validID},
		{name: "trace ID fallback", headers: map[string]string{"X-Trace-ID": validID}, wantID: validID},
		{name: "invalid ID is replaced", headers: map[string]string{"X-Request-ID": "invalid"}},
		{name: "missing ID is generated"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var contextID any
			endpoint := RequestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				contextID = r.Context().Value(requestIDContextKey)
				w.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			for name, value := range test.headers {
				request.Header.Set(name, value)
			}
			rec := httptest.NewRecorder()
			endpoint.ServeHTTP(rec, request)
			requestID := rec.Header().Get("X-Request-ID")
			if test.wantID != "" && requestID != test.wantID {
				t.Fatalf("response ID = %q, want %q", requestID, test.wantID)
			}
			if !isValidUUID(requestID) {
				t.Fatalf("response ID %q is not a valid UUID v4", requestID)
			}
			if contextID != requestID {
				t.Errorf("context ID = %v, response ID = %q", contextID, requestID)
			}
		})
	}
}

func TestPublicPagesAndAPI(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	for _, path := range []string{"/", "/robots.txt", "/server/about", "/server/privacy", "/server/terms", "/server/help", "/server/preferences", "/server/preferences/sync", "/server/docs/swagger", "/server/docs/graphql", "/api/swagger", "/api/graphql", "/api/autodiscover", "/static/css/common.css", "/static/css/runtime.css", "/static/css/components.css", "/static/css/public.css", "/static/js/app.js"} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code < 200 || rec.Code >= 300 {
				t.Fatalf("status = %d", rec.Code)
			}
		})
	}
}

func TestRobotsAndSitemapUseConfiguredRulesAndRequestOrigin(t *testing.T) {
	handler := New(Options{
		AdminPath:      "private-admin",
		BuildDate:      "2026-12-14T12:00:00Z",
		TrustedProxies: []string{"192.0.2.0/24"},
		RobotsAllow:    []string{"/", "/api"},
		RobotsDeny:     []string{"/server/private-admin"},
	})
	robots := httptest.NewRecorder()
	robotsRequest := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	robotsRequest.Header.Set("X-Forwarded-Host", "gateway.example")
	robotsRequest.Header.Set("X-Forwarded-Proto", "https")
	handler.ServeHTTP(robots, robotsRequest)
	for _, expected := range []string{
		"User-agent: *\n",
		"Allow: /\n",
		"Allow: /api\n",
		"Disallow: /server/private-admin\n",
		"Sitemap: https://gateway.example/sitemap.xml\n",
	} {
		if !strings.Contains(robots.Body.String(), expected) {
			t.Errorf("robots.txt missing %q: %s", expected, robots.Body.String())
		}
	}
	sitemap := httptest.NewRecorder()
	sitemapRequest := httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil)
	sitemapRequest.Header.Set("X-Forwarded-Host", "gateway.example")
	sitemapRequest.Header.Set("X-Forwarded-Proto", "https")
	handler.ServeHTTP(sitemap, sitemapRequest)
	for _, expected := range []string{
		"https://gateway.example/",
		"https://gateway.example/server/docs/swagger",
		"2026-12-14",
	} {
		if !strings.Contains(sitemap.Body.String(), expected) {
			t.Errorf("sitemap.xml missing %q: %s", expected, sitemap.Body.String())
		}
	}
	if strings.Contains(sitemap.Body.String(), "/server/private-admin") || strings.Contains(sitemap.Body.String(), "/api/") {
		t.Fatalf("sitemap.xml includes a denied or API path: %s", sitemap.Body.String())
	}
	decoder := xml.NewDecoder(strings.NewReader(sitemap.Body.String()))
	for {
		if _, err := decoder.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("sitemap.xml is not well-formed XML: %v", err)
		}
	}
	sitemapHead := httptest.NewRecorder()
	sitemapHeadRequest := httptest.NewRequest(http.MethodHead, "/sitemap.xml", nil)
	sitemapHeadRequest.Header.Set("X-Forwarded-Host", "gateway.example")
	sitemapHeadRequest.Header.Set("X-Forwarded-Proto", "https")
	handler.ServeHTTP(sitemapHead, sitemapHeadRequest)
	if sitemapHead.Code != http.StatusOK || sitemapHead.Body.Len() != 0 {
		t.Fatalf("HEAD /sitemap.xml = status %d body %q", sitemapHead.Code, sitemapHead.Body.String())
	}
	unsupported := httptest.NewRecorder()
	handler.ServeHTTP(unsupported, httptest.NewRequest(http.MethodPost, "/robots.txt", nil))
	if unsupported.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /robots.txt status = %d, want %d", unsupported.Code, http.StatusMethodNotAllowed)
	}
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/robots.txt", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD /robots.txt = status %d body %q", head.Code, head.Body.String())
	}
	defaultRules := httptest.NewRecorder()
	New(Options{AdminPath: "private-admin"}).ServeHTTP(defaultRules, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if !strings.Contains(defaultRules.Body.String(), "Disallow: /server/private-admin\n") {
		t.Fatalf("default robots rules do not deny the configured admin path: %q", defaultRules.Body.String())
	}
}

func TestRobotsOmitsSitemapWhenOriginIsUnresolved(t *testing.T) {
	handler := New(Options{RobotsAllow: []string{"/"}, RobotsDeny: []string{}})
	request := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	request.Host = ""
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "Sitemap:") {
		t.Fatalf("robots response = %d %q; expected no invented sitemap origin", response.Code, response.Body.String())
	}
	sitemap := httptest.NewRecorder()
	handler.ServeHTTP(sitemap, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if sitemap.Code != http.StatusServiceUnavailable {
		t.Fatalf("sitemap status = %d, want %d", sitemap.Code, http.StatusServiceUnavailable)
	}
}

func TestPublicContentPagesUseSharedShell(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	for _, path := range []string{"/server/about", "/server/privacy", "/server/terms", "/server/help", "/server/help/mcp", "/server/preferences", "/server/preferences/sync"} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			for _, expected := range []string{
				`<html lang="en" dir="ltr" class="theme-dark">`,
				`<main id="main-content" class="site-main" tabindex="-1">`,
				`<h1 class="page-title">`,
				`<footer class="site-footer">`,
				`<a href="/server/preferences#language" lang="en">English</a>`,
				`<a href="https://github.com/webappsgo/casanon" target="_blank" rel="noopener">Made with</a> ❤️`,
				`<span aria-hidden="true"> • </span>`,
				`<a href="/server/healthz">Last update:`,
				`href="/static/css/common.css?v=1.0.0-unknown"`,
				`href="/static/css/runtime.css?v=1.0.0-unknown-`,
				`href="/static/css/components.css?v=1.0.0-unknown"`,
				`href="/static/css/public.css?v=1.0.0-unknown"`,
				`id="toast-container" role="status" aria-label="Notifications"`,
				`<script src="/static/js/app.js?v=1.0.0-unknown" defer></script>`,
				`href="/server/preferences#language" lang="en">English</a>`,
				`href="/server/privacy"`,
				`href="/server/terms"`,
				`href="/server/help"`,
			} {
				if !strings.Contains(rec.Body.String(), expected) {
					t.Errorf("page %s is missing %q", path, expected)
				}
			}
			scriptTag := `<script src="/static/js/app.js?v=1.0.0-unknown" defer></script>`
			scriptIndex := strings.LastIndex(rec.Body.String(), scriptTag)
			if scriptIndex < 0 || strings.TrimSpace(rec.Body.String()[scriptIndex+len(scriptTag):]) != "</body>\n</html>" {
				t.Errorf("page %s does not end with the shared script element", path)
			}
			if path == "/server/preferences/sync" && !strings.Contains(rec.Body.String(), `<nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/preferences">← Preferences</a></nav>`) {
				t.Error("sync page is missing its Preferences back link")
			}
			if path == "/server/help/mcp" && !strings.Contains(rec.Body.String(), `<nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/help">← Help</a></nav>`) {
				t.Error("MCP help page is missing its Help back link")
			}
		})
	}
}

func TestHomepageMatchesIDEASectionsAndLinks(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	body := recorder.Body.String()
	for _, fragment := range []string{
		`<h1 class="page-title">Gateway access</h1>`,
		`id="homepage-section-gateway-services"`,
		`id="homepage-section-tor"`,
		`id="homepage-section-operator-controls"`,
		`id="homepage-section-learn-more"`,
		`id="homepage-item-learn-more-about" href="/server/about"`,
		`clearnet DNS forwarding through the system resolver`,
		`SOCKS5`,
		`Available on port 9050`,
		`DNS, HTTP proxy, and SOCKS clients can be restricted`,
		`Available on port 3128`,
		`id="homepage-item-tor-tor-connectivity"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("homepage is missing IDEA.md content %q", fragment)
		}
	}
	if strings.Contains(body, "Tor roles") || strings.Contains(body, "Exit relay") {
		t.Error("homepage advertises Tor roles excluded by IDEA.md")
	}
	if strings.Contains(body, `class="section-card"`) || strings.Contains(body, `href="/server/administration`) {
		t.Error("homepage contains a forbidden card wrapper or admin link")
	}
}

func TestStandardPublicPagesShowCurrentProductFacts(t *testing.T) {
	handler := New(Options{Version: "1.0.0", BuildDate: "2026-12-15T00:00:00Z"})
	for _, test := range []struct {
		path     string
		contains []string
	}{
		{path: "/server/about", contains: []string{"About Casanon", "Gateway features", "Tor connectivity", "Third-party attribution"}},
		{path: "/server/privacy", contains: []string{"Last updated: December 15, 2026 at 00:00:00 UTC", "Data retention", "Manage preferences", "Retention: Account data is retained while your account is active.", "Global Privacy Control signals are honored", "policy configured by the operator"}},
		{path: "/server/terms", contains: []string{"Acceptance", "Acceptable use", "Governing law"}},
		{path: "/server/help", contains: []string{"Getting started", "Using gateway services", "Swagger UI", "Clearnet DNS", "system DNS servers", "client transport to /dns-query", "UDP and TCP listeners use port 53", "DNS-over-TLS uses port 853", "dns.allowed_sources", "SOCKS5 listener uses port 9050", "Outbound I2P proxy destinations fail closed because I2P client proxying is unsupported"}},
	} {
		t.Run(test.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, test.path, nil))
			for _, fragment := range test.contains {
				if !strings.Contains(recorder.Body.String(), fragment) {
					t.Errorf("page %s is missing expected current content %q", test.path, fragment)
				}
			}
		})
	}
}

func TestHelpTorAccessRequiresPublishedRunningTorAndSuppressesClearnetLinkOnTor(t *testing.T) {
	onion := strings.Repeat("a", 56) + ".onion"
	for _, test := range []struct {
		name    string
		options Options
		visible bool
	}{
		{
			name: "published enabled service",
			options: Options{
				TorEnabled: true, TorInstalled: true, TorExpose: true,
				TorStatus: func() tor.State { return tor.State{Running: true, Bootstrapped: true, OnionHostname: onion} },
			},
			visible: true,
		},
		{
			name: "exposure disabled",
			options: Options{
				TorEnabled: true, TorInstalled: true,
				TorStatus: func() tor.State { return tor.State{Running: true, Bootstrapped: true, OnionHostname: onion} },
			},
		},
		{
			name: "service not running",
			options: Options{
				TorEnabled: true, TorInstalled: true, TorExpose: true,
				TorStatus: func() tor.State { return tor.State{OnionHostname: onion} },
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(test.options)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://gateway.example/server/help", nil))
			body := response.Body.String()
			if got := strings.Contains(body, `id="tor-access"`); got != test.visible {
				t.Fatalf("Tor Access visible = %t, want %t", got, test.visible)
			}
			if test.visible {
				for _, expected := range []string{onion, `data-copy-target="tor-onion-address"`, "Tor Browser", `href="https://www.torproject.org/download/"`} {
					if !strings.Contains(body, expected) {
						t.Errorf("Tor Access section is missing %q", expected)
					}
				}
			}
		})
	}

	handler := New(Options{
		TorEnabled: true, TorInstalled: true, TorExpose: true,
		TorStatus: func() tor.State { return tor.State{Running: true, Bootstrapped: true, OnionHostname: onion} },
	})
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://"+onion+"/server/help", nil)
	request.RemoteAddr = "tor:123"
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `id="tor-access"`) {
		t.Fatal("Tor Access section is missing on the published onion host")
	}
	if strings.Contains(response.Body.String(), `href="https://www.torproject.org/download/"`) {
		t.Error("Tor request page contains a clearnet Tor Browser link")
	}
}

func TestPublicFooterAndHelpUsePublishedOverlayAddresses(t *testing.T) {
	onion := strings.Repeat("a", 56) + ".onion"
	i2pAddress := strings.Repeat("b", 52) + ".b32.i2p"
	for _, test := range []struct {
		name       string
		torExpose  bool
		i2pExpose  bool
		i2pRunning bool
		wantTor    bool
		wantI2P    bool
	}{
		{name: "published overlays", torExpose: true, i2pExpose: true, i2pRunning: true, wantTor: true, wantI2P: true},
		{name: "both exposure switches off", i2pRunning: true},
		{name: "I2P not running", torExpose: true, i2pExpose: true, wantTor: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := New(Options{
				TorEnabled: true, TorInstalled: true, TorExpose: test.torExpose,
				TorStatus: func() tor.State {
					return tor.State{Running: true, Bootstrapped: true, OnionHostname: onion}
				},
				I2PEnabled: true, I2PExpose: test.i2pExpose,
				I2PStatus: func() i2p.State {
					return i2p.State{Enabled: true, Running: test.i2pRunning, State: "running", Provider: i2p.ProviderSAM, Hostname: i2pAddress}
				},
			})
			for _, pagePath := range []string{"/server/about", "/server/help"} {
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, pagePath, nil))
				body := response.Body.String()
				if got := strings.Contains(body, `class="footer-onion"`); got != test.wantTor {
					t.Errorf("%s onion footer visible = %t, want %t", pagePath, got, test.wantTor)
				}
				if got := strings.Contains(body, `class="footer-i2p"`); got != test.wantI2P {
					t.Errorf("%s I2P footer visible = %t, want %t", pagePath, got, test.wantI2P)
				}
				if test.wantTor && !strings.Contains(body, `data-js-copy data-copy-target="footer-onion-address"`) {
					t.Errorf("%s onion footer is missing its copy control", pagePath)
				}
				if test.wantI2P && !strings.Contains(body, `data-js-copy data-copy-target="footer-i2p-address"`) {
					t.Errorf("%s I2P footer is missing its copy control", pagePath)
				}
				if test.wantTor != strings.Contains(body, onion) {
					t.Errorf("%s onion address publication = %t, want %t", pagePath, strings.Contains(body, onion), test.wantTor)
				}
				if test.wantI2P != strings.Contains(body, i2pAddress) {
					t.Errorf("%s I2P address publication = %t, want %t", pagePath, strings.Contains(body, i2pAddress), test.wantI2P)
				}
				if pagePath == "/server/help" && test.wantI2P {
					for _, expected := range []string{`id="i2p-access"`, `id="i2p-address"`, "127.0.0.1:4444", "I2P tunnel provides transport encryption"} {
						if !strings.Contains(body, expected) {
							t.Errorf("I2P help section is missing %q", expected)
						}
					}
				} else if pagePath == "/server/help" && strings.Contains(body, `id="i2p-access"`) {
					t.Error("I2P help section appeared without a published address")
				}
			}
		})
	}
}

func TestLanguageDisplayNamesUseNativeNames(t *testing.T) {
	for _, test := range []struct {
		tag  string
		name string
	}{
		{tag: "en", name: "English"},
		{tag: "es", name: "Español"},
		{tag: "fr", name: "Français"},
		{tag: "de", name: "Deutsch"},
		{tag: "it", name: "Italiano"},
		{tag: "ar", name: "العربية"},
	} {
		if got := languageDisplayName(test.tag); got != test.name {
			t.Errorf("languageDisplayName(%q) = %q, want %q", test.tag, got, test.name)
		}
	}
}

func TestInteractiveAPIDocumentationUsesPublicShellAndNoScriptFallback(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	for _, test := range []struct {
		path     string
		contains []string
	}{
		{path: "/server/docs/swagger", contains: []string{"<main id=\"main-content\" class=\"site-main\" tabindex=\"-1\">", `<h1 class="page-title">API documentation</h1>`, `href="/api/v1/server/swagger"`, "GET /api/v1/server/healthz"}},
		{path: "/server/docs/graphql", contains: []string{"<main id=\"main-content\" class=\"site-main\" tabindex=\"-1\">", `<h1 class="page-title">GraphQL documentation</h1>`, `action="/api/v1/server/graphql"`, `name="query"`}},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
			}
			for _, fragment := range test.contains {
				if !strings.Contains(response.Body.String(), fragment) {
					t.Errorf("page is missing %q", fragment)
				}
			}
		})
	}
}

func TestUnknownPublicPageUsesSharedShell(t *testing.T) {
	response := httptest.NewRecorder()
	New(Options{Version: "1.0.0"}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/missing-page", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}
	for _, fragment := range []string{`<main id="main-content" class="site-main" tabindex="-1">`, `<h1 class="page-title">Page not found</h1>`, `href="/server/help"`} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("not-found page is missing %q", fragment)
		}
	}
}

func TestHealthHTMLUsesPublicShellAndHealthSections(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	New(Options{Version: "1.2.3", Commit: "abc1234", BuildDate: "2026-01-01T00:00:00Z"}).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	for _, fragment := range []string{
		`<main id="main-content" class="site-main" tabindex="-1">`,
		`<h1 class="page-title">Casanon</h1>`,
		`<footer class="site-footer">`,
		`<div class="status-banner status-error" role="status"><span class="status-icon" aria-hidden="true">❌</span><span class="status-text">Systems Unhealthy</span></div>`,
		"Status",
		"Version",
		"Runtime",
		"Cluster",
		"Features",
		"🔧 Component Status",
		"📈 Server Statistics",
		`<dl class="info-list stats-grid">`,
		`<dt>📥 Total Requests</dt>`,
		`<dt>📅 Requests (24 hours)</dt>`,
		`<dt>🔌 Active Connections</dt>`,
		`<p class="auto-refresh">Auto-refreshing in <span id="countdown">30</span>s</p>`,
		`<p class="text-muted">Last checked: <time datetime="`,
		`<span class="status status-error">❌ Error</span>`,
	} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("health page is missing %q", fragment)
		}
	}
	if strings.Contains(response.Body.String(), "health.check.unknown") || strings.Contains(response.Body.String(), "❔ Check:") {
		t.Error("health page used the unknown check label")
	}
}

func TestHealthPageLocalizesVisibleLabelsForEveryLocale(t *testing.T) {
	locales := []struct {
		language   string
		build      string
		active     string
		statusIcon string
		status     string
	}{
		{language: "en", build: "Build date", active: "✅ Always active", statusIcon: "⚠️", status: "Degraded Performance"},
		{language: "es", build: "Fecha de compilación", active: "✅ Siempre activo", statusIcon: "⚠️", status: "Rendimiento degradado"},
		{language: "fr", build: "Date de compilation", active: "✅ Toujours actif", statusIcon: "⚠️", status: "Performances dégradées"},
		{language: "de", build: "Build-Datum", active: "✅ Immer aktiv", statusIcon: "⚠️", status: "Leistung eingeschränkt"},
		{language: "it", build: "Data di compilazione", active: "✅ Sempre attivo", statusIcon: "⚠️", status: "Prestazioni ridotte"},
		{language: "ar", build: "تاريخ البناء", active: "✅ نشط دائمًا", statusIcon: "⚠️", status: "أداء منخفض"},
	}
	for _, locale := range locales {
		t.Run(locale.language, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/healthz?lang="+locale.language, nil)
			request.Header.Set("Accept", "text/html")
			response := httptest.NewRecorder()
			New(Options{DatabaseHealthy: func() bool { return true }, Version: "1.2.3"}).ServeHTTP(response, request)
			for _, fragment := range []string{locale.build, locale.active, locale.statusIcon, locale.status, `id="countdown"`} {
				if !strings.Contains(response.Body.String(), fragment) {
					body := response.Body.String()
					start := strings.Index(body, `class="status-banner`)
					end := start + 250
					if start < 0 {
						start, end = 0, min(250, len(body))
					}
					if end > len(body) {
						end = len(body)
					}
					t.Errorf("health page for %s is missing %q; status excerpt: %s", locale.language, fragment, body[start:end])
				}
			}
		})
	}
}

type testUpdateOperations struct{}

func (testUpdateOperations) Snapshot(context.Context, int64) (map[string]any, error) {
	return map[string]any{"current": "1.0.0", "channel": "stable", "status": "current", "update_available": false, "update_pending": false}, nil
}

func (testUpdateOperations) Check(context.Context) (map[string]any, error) {
	return map[string]any{"current": "1.0.0", "latest": "1.0.0", "channel": "stable", "update_available": false}, nil
}

func (testUpdateOperations) Apply(context.Context) (map[string]any, error) {
	return map[string]any{"state": "current", "current": "1.0.0"}, nil
}

func (testUpdateOperations) Dismiss(context.Context, int64, string) error { return nil }

func (testUpdateOperations) Restart(context.Context) error { return nil }

func TestInvalidOperatorTokenDegradesHealthWithoutLeakingSecret(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, DatabaseHealthy: func() bool { return true }, Version: "1.0.0", OperatorTokenInvalid: true})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("degraded health status = %d", response.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "degraded" {
		t.Errorf("health status = %v", health["status"])
	}
	reasons, ok := health["degraded_reasons"].([]any)
	if !ok || len(reasons) != 1 || reasons[0] != "server_token_invalid" {
		t.Errorf("degraded reasons = %v", health["degraded_reasons"])
	}
	textRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil)
	textResponse := httptest.NewRecorder()
	handler.ServeHTTP(textResponse, textRequest)
	if !strings.Contains(textResponse.Body.String(), "degraded_reasons: server_token_invalid") {
		t.Error("health text omitted the degraded reason")
	}
	htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	htmlRequest.Header.Set("Accept", "text/html")
	htmlResponse := httptest.NewRecorder()
	handler.ServeHTTP(htmlResponse, htmlRequest)
	if !strings.Contains(htmlResponse.Body.String(), "Operator token is invalid") {
		t.Error("health page omitted the human-readable degraded reason")
	}
}

func TestUnreadableSecretsDegradesHealth(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	response := httptest.NewRecorder()
	New(Options{Store: store, DatabaseHealthy: func() bool { return true }, Version: "1.0.0", SecretsUnreadable: true}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var health map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	reasons, ok := health["degraded_reasons"].([]any)
	if response.Code != http.StatusOK || health["status"] != "degraded" || !ok || len(reasons) != 1 || reasons[0] != "secrets_unreadable" {
		t.Fatalf("unreadable secrets health response = %d, status %v, reasons %v", response.Code, health["status"], health["degraded_reasons"])
	}
}

func TestHealthDegradedReasonDescriptionsMatchCause(t *testing.T) {
	for _, test := range []struct {
		reason string
		label  string
		text   string
	}{
		{"server_token_invalid", "Operator token is invalid", "Operator-token authentication is unavailable"},
		{"secrets_unreadable", "Secrets file is unreadable", "Secrets could not be loaded"},
	} {
		items := healthDegradedReasonItems([]string{test.reason})
		if len(items) != 1 || items[0].Title != test.label || !strings.Contains(items[0].Description, test.text) {
			t.Errorf("health reason %q rendered as %#v", test.reason, items)
		}
	}
}

func TestInvalidOperatorTokenIsReportedAsDegradedHealth(t *testing.T) {
	response := httptest.NewRecorder()
	New(Options{Version: "1.0.0", OperatorTokenInvalid: true, DatabaseHealthy: func() bool { return true }}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var health map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || health["status"] != "degraded" {
		t.Fatalf("operator-token failure response = %d, status %v", response.Code, health["status"])
	}
	if reasons, ok := health["degraded_reasons"].([]any); !ok || len(reasons) != 1 || reasons[0] != "server_token_invalid" {
		t.Errorf("operator-token degraded reason = %#v", health["degraded_reasons"])
	}
}

func TestPreferenceSyncExportAndAPIContract(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/preferences/sync", nil)
	request.Header.Set("Accept", "application/json")
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr-CA"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("sync export status = %d", response.Code)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Theme string `json:"theme"`
			Lang  string `json:"lang"`
			URL   string `json:"url"`
			Code  string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Theme != "light" || envelope.Data.Lang != "fr" || envelope.Data.URL == "" || envelope.Data.Code == "" {
		t.Fatalf("sync export response = %#v", envelope)
	}
	if !strings.Contains(envelope.Data.URL, "/server/preferences/sync/import?lang=fr&theme=light") {
		t.Fatalf("sync URL has noncanonical preferences: %q", envelope.Data.URL)
	}
	plain := httptest.NewRecorder()
	plainRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	plainRequest.Header.Set("Accept", "text/plain")
	handler.ServeHTTP(plain, plainRequest)
	if plain.Code != http.StatusOK || !strings.HasPrefix(plain.Body.String(), "URL: ") || !strings.Contains(plain.Body.String(), "\nCode: ") {
		t.Fatalf("plain sync export status = %d", plain.Code)
	}
}

func TestPreferenceSyncImportRequiresExistingConsentAndIsAdditive(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=light&lang=en&cookie_consent=forged", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(response.Result().Cookies()) != 0 {
		t.Fatalf("unconsented import = %d, cookies %#v", response.Code, response.Result().Cookies())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Theme           string   `json:"theme"`
			Lang            string   `json:"lang"`
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || !envelope.Data.ConsentRequired || len(envelope.Data.Applied) != 0 || len(envelope.Data.Ignored) != 2 {
		t.Fatalf("unconsented import result = %#v", envelope)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=light&lang=en&cookie_consent=forged", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"policy_version":"1"}`)})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("consented import status = %d", response.Code)
	}
	cookies := response.Result().Cookies()
	if findCookie(t, cookies, "theme").Value != "light" || findCookie(t, cookies, "lang").Value != "en" {
		t.Fatalf("valid preferences were not imported: %#v", cookies)
	}
	if findCookie(t, cookies, "theme").SameSite != http.SameSiteLaxMode || !findCookie(t, cookies, "theme").HttpOnly {
		t.Fatal("imported preference cookie does not match the required attributes")
	}
	for _, cookie := range cookies {
		if cookie.Name == "cookie_consent" {
			t.Fatal("import must not alter consent")
		}
	}
}

func TestPreferenceSyncCodeParsingAndPrecedence(t *testing.T) {
	canonical := "lang=en&theme=dark"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(canonical))
	for _, code := range []string{canonical, encoded, encoded + "=", "https://example.com/server/preferences/sync/import?" + canonical} {
		values := preferenceInput(url.Values{"theme": {"light"}}, code)
		if values.Get("theme") != "light" || values.Get("lang") != "en" {
			t.Errorf("code %q produced values %v", code, values)
		}
	}
	values := preferenceInput(url.Values{"lang": {"es"}}, strings.Repeat("x", 2049))
	if values.Get("lang") != "es" || values.Get("theme") != "" {
		t.Fatalf("oversized code affected direct parameters: %v", values)
	}
}

func TestPreferenceAPIReportsNonStringValuesAsIgnored(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"dark","unknown":12}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("preference API status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || !envelope.Data.ConsentRequired || len(envelope.Data.Applied) != 0 {
		t.Fatalf("non-string value import = %#v", envelope)
	}
	if !slices.Contains(envelope.Data.Ignored, "unknown") || !slices.Contains(envelope.Data.Ignored, "theme") {
		t.Fatalf("ignored values = %v", envelope.Data.Ignored)
	}
}

func TestPreferenceSyncImportFiltersValuesAndRedirectsSafely(t *testing.T) {
	handler := New(Options{Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=invalid&lang=xx&casanon_pref_sort=name&cookie_consent=forged&casanon_build=private&redirect=%2F%2Fevil.example", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"policy_version":"1"}`)})
	request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("filtered import status = %d", response.Code)
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Theme   string   `json:"theme"`
			Applied []string `json:"applied"`
			Ignored []string `json:"ignored"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Theme != "dark" || len(envelope.Data.Applied) != 0 {
		t.Fatalf("invalid or excluded preferences changed state: %#v", envelope)
	}
	for _, name := range []string{"theme", "lang", "casanon_pref_sort", "casanon_build"} {
		if !slices.Contains(envelope.Data.Ignored, name) {
			t.Errorf("ignored preferences do not include %q: %v", name, envelope.Data.Ignored)
		}
	}
	if slices.Contains(envelope.Data.Ignored, "cookie_consent") {
		t.Error("cookie_consent control field must not appear in ignored preferences")
	}
	if cookies := response.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("filtered import wrote cookies: %#v", cookies)
	}

	for _, target := range []string{"//evil.example", "/\\evil.example", "https://evil.example/", "/safe\r\nLocation: https://evil.example/"} {
		request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?redirect="+url.QueryEscape(target), nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
			t.Errorf("unsafe redirect %q produced %d %q", target, response.Code, response.Header().Get("Location"))
		}
	}
}

func TestPublicPageThemePreferenceRequiresValidCSRFAndSameOrigin(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, Version: "1.2.3", BuildDate: "2026-12-14T12:00:00Z"})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `class="theme-dark"`) {
		t.Fatalf("preferences page status = %d", page.Code)
	}
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	csrf := formValue(t, page.Body.String(), "csrf_token")
	if csrfCookie.Value != csrf || csrfCookie.HttpOnly || csrfCookie.Path != "/" || csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("CSRF token cookie does not match the form contract: %#v", csrfCookie)
	}
	values := url.Values{"theme": {"light"}, "csrf_token": {csrf}}
	request := sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/preferences")
	request.AddCookie(csrfCookie)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"policy_version":"1"}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/preferences") {
		t.Fatalf("preference save = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	if got := findCookie(t, response.Result().Cookies(), "theme").Value; got != "light" {
		t.Fatalf("theme cookie = %q, want light", got)
	}
	if got := findCookie(t, response.Result().Cookies(), "theme").HttpOnly; !got {
		t.Fatal("theme preference cookie must be HttpOnly")
	}

	page = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.AddCookie(findCookie(t, response.Result().Cookies(), "theme"))
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"policy_version":"1"}`)})
	handler.ServeHTTP(page, request)
	if !strings.Contains(page.Body.String(), `class="theme-light"`) || !strings.Contains(page.Body.String(), `<option value="light" selected>`) {
		t.Fatal("saved light theme was not rendered")
	}

	csrfCookie = findCookie(t, page.Result().Cookies(), "csrf_token")
	csrf = formValue(t, page.Body.String(), "csrf_token")
	values = url.Values{"theme": {"dark"}, "csrf_token": {csrf}}
	request = sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example")
	request.AddCookie(csrfCookie)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin preference update status = %d, want 403", response.Code)
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("cross-origin preference update changed the theme cookie")
		}
	}
}

func TestThemePreferenceRequiresCookieConsent(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	values := url.Values{"theme": {"light"}, "csrf_token": {formValueForAction(t, page.Body.String(), "/server/preferences", "csrf_token")}}
	request := sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/?consent_required=1") {
		t.Fatalf("preference without consent = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("theme was written without preference consent")
		}
	}
}

func TestInvalidThemePreferenceIsDroppedWithRedirect(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	values := url.Values{"theme": {"neon"}, "csrf_token": {formValue(t, page.Body.String(), "csrf_token")}}
	request := sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/preferences")
	request.AddCookie(csrfCookie)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: "%7B%22essential%22%3Atrue%2C%22preferences%22%3Atrue%7D"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/preferences") {
		t.Fatalf("invalid theme response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("invalid theme value was written")
		}
	}
}

func TestConsentBannerAndDecision(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="cookie-consent"`) && !strings.Contains(page.Body.String(), `aria-label="Cookie preferences"`) {
		t.Fatalf("first-visit consent banner missing: status %d", page.Code)
	}
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	csrf := formValue(t, page.Body.String(), "csrf_token")
	values := url.Values{"choice": {"decline"}, "csrf_token": {csrf}}
	request := sameOriginTestRequest(http.MethodPost, "/server/consent", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/") {
		t.Fatalf("consent decision = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	consentCookie := findCookie(t, response.Result().Cookies(), "cookie_consent")
	if !validConsentCookie(consentCookie.Value) || preferencesConsentGranted(consentCookie.Value) {
		t.Fatalf("decline consent state is invalid or grants preferences: %q", consentCookie.Value)
	}
	page = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(consentCookie)
	handler.ServeHTTP(page, request)
	if strings.Contains(page.Body.String(), `aria-label="Cookie preferences"`) {
		t.Fatal("consent banner rendered after a valid choice")
	}

	page = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/privacy", nil)
	handler.ServeHTTP(page, request)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `id="cookie-preferences"`) {
		t.Fatalf("privacy consent fallback missing: status %d", page.Code)
	}
	csrfCookie = findCookie(t, page.Result().Cookies(), "csrf_token")
	values = url.Values{"choice": {"save"}, "consent_preferences": {"on"}, "csrf_token": {formValue(t, page.Body.String(), "csrf_token")}}
	request = sameOriginTestRequest(http.MethodPost, "/server/consent", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/privacy#cookie-preferences")
	request.AddCookie(csrfCookie)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !preferencesConsentGranted(findCookie(t, response.Result().Cookies(), "cookie_consent").Value) {
		t.Fatalf("privacy consent save = %d, location %q", response.Code, response.Header().Get("Location"))
	}
}

func TestConsentRejectsCrossOriginAndInvalidChoice(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	cookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	token := formValue(t, page.Body.String(), "csrf_token")
	for _, test := range []struct {
		name   string
		origin string
		choice string
		want   int
	}{
		{name: "cross-origin", origin: "https://attacker.example", choice: "accept", want: http.StatusForbidden},
		{name: "invalid-choice", origin: "http://example.com", choice: "maybe", want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := url.Values{"choice": {test.choice}, "csrf_token": {token}}
			request := sameOriginTestRequest(http.MethodPost, "/server/consent", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", test.origin)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("consent status = %d, want %d", response.Code, test.want)
			}
			for _, changed := range response.Result().Cookies() {
				if changed.Name == "cookie_consent" {
					t.Fatal("rejected consent request changed the consent cookie")
				}
			}
		})
	}
}

func TestPreferencesSaveConsentCategoriesAndReset(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	csrf := formValue(t, page.Body.String(), "csrf_token")
	values := url.Values{
		"csrf_token": {csrf}, "consent_form": {"1"},
		"consent_preferences": {"on"}, "consent_analytics": {"on"}, "theme": {"light"}, "lang": {"en"},
	}
	request := sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/preferences")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/preferences") {
		t.Fatalf("preference save = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	consent := decodeConsentCookie(findCookie(t, response.Result().Cookies(), "cookie_consent").Value)
	if !consent.Essential || !consent.Preferences || !consent.Analytics {
		t.Fatalf("saved consent state = %#v", consent)
	}
	if got := findCookie(t, response.Result().Cookies(), "theme").Value; got != "light" {
		t.Fatalf("saved theme = %q, want light", got)
	}
	if got := findCookie(t, response.Result().Cookies(), "lang").Value; got != "en" {
		t.Fatalf("saved language = %q, want en", got)
	}

	values = url.Values{"csrf_token": {csrf}, "consent_form": {"1"}, "theme": {"light"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/preferences")
	request.AddCookie(csrfCookie)
	request.AddCookie(findCookie(t, response.Result().Cookies(), "cookie_consent"))
	withdrawal := httptest.NewRecorder()
	handler.ServeHTTP(withdrawal, request)
	if withdrawal.Code != http.StatusSeeOther || withdrawal.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("consent withdrawal = %d, Clear-Site-Data %q", withdrawal.Code, withdrawal.Header().Get("Clear-Site-Data"))
	}
	expiredTheme := findCookie(t, withdrawal.Result().Cookies(), "theme")
	if expiredTheme.MaxAge >= 0 {
		t.Fatal("withdrawing preference consent did not expire the theme cookie")
	}
	if expiredLanguage := findCookie(t, withdrawal.Result().Cookies(), "lang"); expiredLanguage.MaxAge >= 0 {
		t.Fatal("withdrawing preference consent did not expire the language cookie")
	}

	values = url.Values{"csrf_token": {csrf}, "theme": {"light"}, "action": {"reset"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Referer", "http://example.com/server/preferences")
	request.AddCookie(csrfCookie)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d, Clear-Site-Data %q", response.Code, response.Header().Get("Clear-Site-Data"))
	}
	for _, name := range []string{"theme", "cookie_consent"} {
		cookie := findCookie(t, response.Result().Cookies(), name)
		if cookie.MaxAge >= 0 || cookie.Value != "" {
			t.Fatalf("reset cookie %q was not expired: %#v", name, cookie)
		}
	}
}

func TestCCPAOptOutAndGlobalPrivacyControl(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, ServerSettings: map[string]any{"privacy.data.sold": true}})
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/server/ccpa"`) || !strings.Contains(page.Body.String(), `name="ccpa_opt_out"`) {
		t.Fatalf("privacy CCPA control = %d %s", page.Code, page.Body.String())
	}
	csrfCookie := findCookie(t, page.Result().Cookies(), "csrf_token")
	csrf := formValue(t, page.Body.String(), "csrf_token")
	values := url.Values{"csrf_token": {csrf}, "ccpa_opt_out": {"on"}}
	request := sameOriginTestRequest(http.MethodPost, "http://example.com/server/ccpa", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("CCPA opt-out = %d, Clear-Site-Data %q", response.Code, response.Header().Get("Clear-Site-Data"))
	}
	if cookie := findCookie(t, response.Result().Cookies(), "ccpa_opt_out"); cookie.Value != "true" || cookie.MaxAge != 31536000 {
		t.Fatalf("CCPA cookie = %#v", cookie)
	}
	consent := decodeConsentCookie(findCookie(t, response.Result().Cookies(), "cookie_consent").Value)
	if !consent.Essential || consent.Preferences || consent.Analytics {
		t.Fatalf("CCPA opt-out consent state = %#v", consent)
	}
	gpc := httptest.NewRecorder()
	gpcRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	gpcRequest.Header.Set("Sec-GPC", "1")
	handler.ServeHTTP(gpc, gpcRequest)
	if cookie := findCookie(t, gpc.Result().Cookies(), "ccpa_opt_out"); cookie.Value != "true" {
		t.Fatalf("GPC did not set opt-out cookie: %#v", cookie)
	}
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q was not set", name)
	return nil
}

func formValue(t *testing.T, body, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatalf("form field %q not found", name)
	}
	start += len(marker)
	end := strings.IndexByte(body[start:], '"')
	if end < 0 {
		t.Fatalf("form field %q has no value terminator", name)
	}
	return body[start : start+end]
}

func formValueForAction(t *testing.T, body, action, name string) string {
	t.Helper()
	marker := `action="` + action + `"`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatalf("form action %q not found", action)
	}
	return formValue(t, body[start:], name)
}

func TestSecurityHeadersAndRequestLimit(t *testing.T) {
	handler := New(Options{})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got == "" {
		t.Fatal("Content-Security-Policy missing")
	}
}

func TestHealthFormatting(t *testing.T) {
	if got := uptime(45 * time.Second); got != "45s" {
		t.Fatalf("uptime under a minute = %q", got)
	}
	if got := uptime(26*time.Hour + 30*time.Minute); got != "1d 2h 30m" {
		t.Fatalf("uptime = %q", got)
	}
	if got := uptime(48 * time.Hour); got != "2d" {
		t.Fatalf("uptime without zero units = %q", got)
	}
	if got := humanDuration(49 * time.Second); got != "49 seconds" {
		t.Fatalf("human duration under a minute = %q", got)
	}
	if got := humanDuration(24*time.Hour + 2*time.Hour); got != "1 day 2 hours" {
		t.Fatalf("human duration = %q", got)
	}
	if got := humanBuildDate("2024-01-10T10:00:00Z"); got != "January 10, 2024 at 10:00:00 UTC" {
		t.Fatalf("build date = %q", got)
	}
	if got := formatCount(1234567); got != "1,234,567" {
		t.Fatalf("count = %q", got)
	}
}

func TestSetupCreatesAdminAndProtectsDashboard(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	setupToken, err := store.EnsureSetupToken(filepath.Join(configDir, "setup_token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, ConfigDir: configDir, TrustedProxies: []string{"192.0.2.1/32"}, Version: "1.0.0"})
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/server/administration", nil))
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), "one-time setup token") {
		t.Fatalf("setup entry status = %d", first.Code)
	}
	assertSetupAdminShell(t, first.Body.String())
	accountRequest := sameOriginTestRequest(http.MethodPost, "/server/administration/setup", strings.NewReader(url.Values{"setup_token": {setupToken}}.Encode()))
	accountRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	account := httptest.NewRecorder()
	handler.ServeHTTP(account, accountRequest)
	if account.Code != http.StatusOK || !strings.Contains(account.Body.String(), "Create primary administrator") {
		t.Fatalf("account form status = %d", account.Code)
	}
	assertSetupAdminShell(t, account.Body.String())
	reservedValues := url.Values{
		"setup_token":      {setupToken},
		"csrf_token":       {setupCSRF(setupToken)},
		"username":         {"settings"},
		"email":            {"steward@example.net"},
		"password":         {"correct horse battery staple"},
		"password_confirm": {"correct horse battery staple"},
	}
	reservedRequest := sameOriginTestRequest(http.MethodPost, "/server/administration/setup", strings.NewReader(reservedValues.Encode()))
	reservedRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reserved := httptest.NewRecorder()
	handler.ServeHTTP(reserved, reservedRequest)
	if reserved.Code != http.StatusBadRequest || !strings.Contains(reserved.Body.String(), "Choose a valid username") {
		t.Fatalf("reserved admin username response = %d, body %q", reserved.Code, reserved.Body.String())
	}
	accountValues := url.Values{
		"setup_token":      {setupToken},
		"csrf_token":       {setupCSRF(setupToken)},
		"username":         {"steward"},
		"email":            {"steward@example.net"},
		"password":         {"correct horse battery staple"},
		"password_confirm": {"correct horse battery staple"},
	}
	createRequest := sameOriginTestRequest(http.MethodPost, "/server/administration/setup", strings.NewReader(accountValues.Encode()))
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	created := httptest.NewRecorder()
	handler.ServeHTTP(created, createRequest)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), "adm_") {
		t.Fatalf("create account status = %d", created.Code)
	}
	assertSetupAdminShell(t, created.Body.String())
	admin, err := store.PendingAdmin(ctx, "steward")
	if err != nil {
		t.Fatal(err)
	}
	completeValues := url.Values{
		"setup_token":        {setupToken},
		"csrf_token":         {setupCSRF(setupToken)},
		"admin_id":           {strconv.FormatInt(admin.ID, 10)},
		"username":           {admin.Username},
		"token_acknowledged": {"yes"},
	}
	completeRequest := sameOriginTestRequest(http.MethodPost, "/server/administration/setup/complete", strings.NewReader(completeValues.Encode()))
	completeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	completed := httptest.NewRecorder()
	handler.ServeHTTP(completed, completeRequest)
	if completed.Code != http.StatusSeeOther || !hasServerFlashRedirect(completed.Header().Get("Location"), "/server/auth/login") {
		t.Fatalf("completion response = %d, location %q", completed.Code, completed.Header().Get("Location"))
	}
	if _, err := os.Stat(filepath.Join(configDir, "setup_token.txt")); !os.IsNotExist(err) {
		t.Fatalf("setup token still exists: %v", err)
	}
	loginPageRequest := httptest.NewRequest(http.MethodGet, "http://example.net/server/auth/login", nil)
	loginPageRequest.RemoteAddr = "192.0.2.1:1234"
	loginPageRequest.Header.Set("X-Forwarded-Proto", "https")
	loginPage := httptest.NewRecorder()
	handler.ServeHTTP(loginPage, loginPageRequest)
	var loginCSRF string
	for _, cookie := range loginPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			loginCSRF = cookie.Value
			if !cookie.Secure {
				t.Fatal("login CSRF cookie is not Secure behind a trusted TLS proxy")
			}
		}
	}
	loginValues := url.Values{"username": {"steward"}, "password": {"correct horse battery staple"}, "csrf_token": {loginCSRF}}
	loginRequest := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(loginValues.Encode()))
	loginRequest.RemoteAddr = "192.0.2.1:1234"
	loginRequest.Header.Set("X-Forwarded-Proto", "https")
	loginRequest.Header.Set("Origin", "https://example.com")
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: loginCSRF})
	loggedIn := httptest.NewRecorder()
	handler.ServeHTTP(loggedIn, loginRequest)
	if loggedIn.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d", loggedIn.Code)
	}
	var rotatedCSRF string
	for _, cookie := range loggedIn.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			rotatedCSRF = cookie.Value
		}
		if cookie.Name == "casanon_admin_session" || cookie.Name == "csrf_token" {
			if !cookie.Secure {
				t.Errorf("%s is not Secure behind a trusted TLS proxy", cookie.Name)
			}
		}
	}
	if rotatedCSRF == "" || rotatedCSRF == loginCSRF || !validCSRF(handler.csrfSecret, rotatedCSRF, rotatedCSRF) {
		t.Fatalf("successful login did not rotate the signed CSRF token: %q", rotatedCSRF)
	}
	dashboardRequest := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	for _, cookie := range loggedIn.Result().Cookies() {
		dashboardRequest.AddCookie(cookie)
	}
	dashboard := httptest.NewRecorder()
	handler.ServeHTTP(dashboard, dashboardRequest)
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "Dashboard") {
		t.Fatalf("dashboard status = %d", dashboard.Code)
	}
	for _, fragment := range []string{
		`<html lang="en" dir="ltr" class="theme-dark">`,
		`<nav id="admin-navigation" class="nav-panel admin-sidebar-disclosure" aria-label="Admin navigation">`,
		`<main id="main-content" class="site-main admin-content-column" tabindex="-1">`,
		`<footer class="admin-footer">`,
	} {
		if !strings.Contains(dashboard.Body.String(), fragment) {
			t.Errorf("admin dashboard is missing shell element %q", fragment)
		}
	}
	if strings.Contains(dashboard.Body.String(), `class="site-header"`) || strings.Contains(dashboard.Body.String(), `class="site-footer"`) {
		t.Error("admin dashboard rendered public chrome")
	}
}

func assertSetupAdminShell(t *testing.T, body string) {
	t.Helper()
	for _, expected := range []string{`<body class="admin-page admin-shell`, `<main id="main-content" class="site-main admin-content-column" tabindex="-1">`, `<nav id="admin-navigation" class="admin-setup-navigation" aria-label="Admin navigation">`, `<footer class="admin-footer">`, `class="page-title"`, `class="section-card"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("setup page is missing admin shell element %q", expected)
		}
	}
	if strings.Contains(body, `class="site-header"`) || strings.Contains(body, `class="site-footer"`) || strings.Contains(body, `action="/server/auth/logout"`) {
		t.Error("setup page rendered public chrome or an authenticated logout action")
	}
}

func TestAdminDashboardRedirectsWithoutSession(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(context.Background(), "steward", "steward@example.net", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, Version: "1.0.0"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("dashboard response without session = %d, location %q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminServerInfoRendersBuildAndRuntimeDetails(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	started := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(context.Background(), "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		options:   Options{StartTime: started, Version: "1.2.3", Commit: "abc1234", BuildDate: "2026-12-01T00:00:00Z", Mode: "production", Address: "127.0.0.1:8080", Store: store},
		adminPath: "administration",
		store:     store,
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/administration/info", nil)
	s.adminServerInfo(recorder, request, admin)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	body := recorder.Body.String()
	for _, expected := range []string{"Server information", "1.2.3", "abc1234", "2026-12-01T00:00:00Z", "127.0.0.1:8080", started.Format(time.RFC3339), "11/30/2026 7:00 PM", "Go runtime"} {
		if !strings.Contains(body, expected) {
			t.Errorf("server information page is missing %q", expected)
		}
	}
}

func TestAdminServerInfoEscapesRuntimeValues(t *testing.T) {
	s := &Server{
		options:   Options{StartTime: time.Now(), Version: `<script>alert(1)</script>`, Commit: `"><script>`, Address: `"><script>`},
		adminPath: "administration",
	}
	recorder := httptest.NewRecorder()
	s.adminServerInfo(recorder, httptest.NewRequest(http.MethodGet, "/server/administration/info", nil), storage.Admin{Username: "steward"})
	if strings.Contains(recorder.Body.String(), "<script>alert(1)</script>") || strings.Contains(recorder.Body.String(), `"><script>`) {
		t.Fatal("server information page rendered untrusted runtime values as HTML")
	}
}

func TestAdminSchedulerShowsPersistedTasksAndEscapesHistory(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	task := storage.SchedulerTask{ID: "health_probe", Name: `<img src=x onerror=alert(1)>`, TaskType: "local", Enabled: true, Schedule: "@every 30s"}
	if err := store.SaveSchedulerTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	historyID, err := store.StartSchedulerRun(ctx, task.ID, started)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.FinishSchedulerRun(ctx, historyID, task.ID, started, started.Add(time.Second), fmt.Errorf(`<script>alert(1)</script>`)); err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{options: Options{Version: "1.0.0", Scheduler: &schedulerControlStub{canDisable: true}}, adminPath: "administration", store: store}
	response := httptest.NewRecorder()
	s.adminScheduler(response, httptest.NewRequest(http.MethodGet, "/server/administration/scheduler", nil), admin)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Scheduled tasks") || !strings.Contains(body, "health_probe") {
		t.Fatalf("scheduler page response = %d; body lacks task data", response.Code)
	}
	if strings.Contains(body, `<img src=x`) || strings.Contains(body, `<script>alert(1)</script>`) {
		t.Fatal("scheduler page rendered untrusted task data as HTML")
	}
	if !strings.Contains(body, `action="/server/administration/scheduler/health_probe/run"`) || !strings.Contains(body, `name="csrf_token"`) {
		t.Fatal("scheduler page lacks the CSRF-protected Run now form")
	}
	if !strings.Contains(body, `action="/server/administration/scheduler/health_probe"`) || !strings.Contains(body, `name="schedule"`) || !strings.Contains(body, `health_probe/disable`) {
		t.Fatal("scheduler page lacks schedule editing or optional task controls")
	}
	if !strings.Contains(body, "12/15/2026 7:00 AM") || !strings.Contains(body, "America/New_York") {
		t.Fatal("scheduler page does not apply the administrator format and server timezone")
	}
}

func TestFormatAdminDateTimeUsesPreferenceFormatsAndZone(t *testing.T) {
	value := time.Date(2026, 12, 15, 12, 5, 0, 0, time.UTC)
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		preferences storage.AdminPreferences
		want        string
	}{
		{name: "automatic", preferences: storage.AdminPreferences{DateFormat: "auto", TimeFormat: "auto"}, want: "12/15/2026 7:05 AM"},
		{name: "ISO date and 24 hour time", preferences: storage.AdminPreferences{DateFormat: "YYYY-MM-DD", TimeFormat: "24h"}, want: "2026-12-15 07:05"},
		{name: "day first date and 12 hour time", preferences: storage.AdminPreferences{DateFormat: "DD/MM/YYYY", TimeFormat: "12h"}, want: "15/12/2026 7:05 AM"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := formatAdminDateTime(value, test.preferences, zone); got != test.want {
				t.Fatalf("formatted date/time = %q, want %q", got, test.want)
			}
		})
	}
}

type schedulerControlStub struct {
	store      *storage.Store
	taskID     string
	spec       string
	enabled    bool
	canDisable bool
	err        error
}

func (s *schedulerControlStub) RunNow(_ context.Context, taskID string) error {
	s.taskID = taskID
	return s.err
}

func (s *schedulerControlStub) CanDisable(string) bool { return s.canDisable }

func (s *schedulerControlStub) UpdateSettings(ctx context.Context, taskID string, spec string, enabled bool) error {
	s.spec = spec
	s.enabled = enabled
	if s.err != nil {
		return s.err
	}
	if !enabled && !s.canDisable {
		return scheduler.ErrTaskRequired
	}
	if s.store == nil {
		return nil
	}
	return s.store.UpdateSchedulerSettings(ctx, taskID, spec, enabled, nil)
}

func TestAdminSchedulerAPIRequiresBearerAndServesHistoryAndRun(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSchedulerTask(ctx, storage.SchedulerTask{ID: "database_check", Name: "Database check", TaskType: "local", Enabled: true, Schedule: "@every 1m"}); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	historyID, err := store.StartSchedulerRun(ctx, "database_check", started)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.FinishSchedulerRun(ctx, historyID, "database_check", started, started.Add(time.Second), nil); err != nil {
		t.Fatal(err)
	}
	control := &schedulerControlStub{store: store, canDisable: true}
	handler := New(Options{Store: store, Scheduler: control})
	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/scheduler", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("scheduler API without Bearer token = %d, want 401", unauthorized.Code)
	}

	for _, test := range []struct {
		method, path, contains string
		status                 int
	}{
		{http.MethodGet, "/api/v1/server/administration/scheduler", `"database_check"`, http.StatusOK},
		{http.MethodGet, "/api/v1/server/administration/scheduler/database_check", `"schedule":"@every 1m"`, http.StatusOK},
		{http.MethodPatch, "/api/v1/server/administration/scheduler/database_check", `"can_disable":true`, http.StatusOK},
		{http.MethodGet, "/api/v1/server/administration/scheduler/database_check/history", `"total":1`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/scheduler/database_check/run", `"started":true`, http.StatusAccepted},
		{http.MethodPatch, "/api/v1/server/administration/scheduler/database_check", `"schedule":"@every 2m"`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/scheduler/database_check/enable", `"enabled":true`, http.StatusOK},
		{http.MethodPost, "/api/v1/server/administration/scheduler/database_check/disable", `"enabled":false`, http.StatusOK},
	} {
		var body io.Reader
		if test.method == http.MethodPatch {
			body = strings.NewReader(`{"schedule":"@every 2m"}`)
		}
		request := httptest.NewRequest(test.method, test.path, body)
		if test.method == http.MethodPatch {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || !strings.Contains(response.Body.String(), test.contains) {
			t.Errorf("%s %s = %d %s", test.method, test.path, response.Code, response.Body.String())
		}
	}
	if control.taskID != "database_check" {
		t.Fatalf("API Run now task id = %q", control.taskID)
	}
	if control.spec != "@every 2m" || control.enabled {
		t.Fatalf("API scheduler settings = (%q, %t)", control.spec, control.enabled)
	}
}

func TestAdminSchedulerRunNowRequiresSessionAndCSRF(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "scheduler-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSchedulerTask(ctx, storage.SchedulerTask{ID: "health_probe", Name: "Health probe", TaskType: "local", Enabled: true, Schedule: "@every 30s"}); err != nil {
		t.Fatal(err)
	}
	control := &schedulerControlStub{store: store}
	handler := New(Options{Store: store, Scheduler: control})
	request := sameOriginTestRequest(http.MethodPost, "/server/administration/scheduler/health_probe/run", strings.NewReader("csrf_token=csrf-value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || control.taskID != "" {
		t.Fatalf("unauthenticated Run now response = %d, task id = %q", response.Code, control.taskID)
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/scheduler/health_probe/run", strings.NewReader("csrf_token=csrf-value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "scheduler-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/scheduler") || control.taskID != "health_probe" {
		t.Fatalf("Run now response = %d %q, task id = %q", response.Code, response.Header().Get("Location"), control.taskID)
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/scheduler/health_probe", strings.NewReader("csrf_token=csrf-value&schedule=%40every+45s&enabled=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "scheduler-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || control.spec != "" {
		t.Fatalf("invalid scheduler enabled state response = %d, updated schedule = %q", response.Code, control.spec)
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/scheduler/health_probe", strings.NewReader("csrf_token=csrf-value&schedule=%40every+45s&enabled=true"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "scheduler-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || control.spec != "@every 45s" {
		t.Fatalf("scheduler settings form response = %d, schedule = %q", response.Code, control.spec)
	}
	tasks, err := store.SchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].Schedule != "@every 45s" {
		t.Fatalf("persisted scheduler settings = %+v, err = %v", tasks, err)
	}

	request = sameOriginTestRequest(http.MethodPost, "/server/administration/scheduler/health_probe/run", strings.NewReader("csrf_token=wrong"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "scheduler-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF Run now response = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestAdminTokenAPIListsCreatesAndRevokesTokens(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	credential, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	expires := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	createdToken, err := store.CreateNamedAdminToken(ctx, admin.ID, "automation", "read", &expires)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), createdToken) || !strings.Contains(response.Body.String(), `"name":"automation"`) || !strings.Contains(response.Body.String(), `"scopes":["read"]`) || !strings.Contains(response.Body.String(), `"revoked_at":null`) {
		t.Fatalf("token list = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/scheduler", nil)
	request.Header.Set("Authorization", "Bearer "+createdToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("read token GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/scheduler/database_check/run", nil)
	request.Header.Set("Authorization", "Bearer "+createdToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("read token POST = %d %s, want 403", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+createdToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"name":"automation"`) {
		t.Fatalf("read token list = %d %s", response.Code, response.Body.String())
	}

	tokens, err := store.AdminTokens(ctx, admin.ID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("listed stored tokens = %+v, err = %v", tokens, err)
	}
	var id int64
	for _, token := range tokens {
		if token.Name == "automation" {
			id = token.ID
		}
	}
	oldToken := createdToken
	request = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/server/administration/security/tokens/%d/rotate", id), nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("rotate token = %d", response.Code)
	}
	var rotated struct {
		Data struct {
			Token    string `json:"token"`
			Metadata struct {
				ID        int64     `json:"id"`
				Name      string    `json:"name"`
				Prefix    string    `json:"prefix"`
				Scopes    []string  `json:"scopes"`
				ExpiresAt time.Time `json:"expires_at"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil || len(rotated.Data.Token) != 36 || rotated.Data.Metadata.ID != id || rotated.Data.Metadata.Name != "automation" || !strings.HasPrefix(rotated.Data.Metadata.Prefix, "adm_") || len(rotated.Data.Metadata.Scopes) != 1 || rotated.Data.Metadata.Scopes[0] != "read" || !rotated.Data.Metadata.ExpiresAt.Equal(expires) {
		t.Fatalf("rotated token response did not contain a valid token; decode error = %v", err)
	}
	if _, err := store.AdminForToken(ctx, oldToken); err != storage.ErrAdminTokenInvalid {
		t.Fatalf("rotated token remained valid: %v", err)
	}
	request = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/server/administration/security/tokens/%d", id), nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("revoke token = %d %s", response.Code, response.Body.String())
	}
	if _, err := store.AdminForToken(ctx, rotated.Data.Token); err != storage.ErrAdminTokenInvalid {
		t.Fatalf("revoked token remains valid: %v", err)
	}
}

func TestAdminTokenPageRequiresCSRFAndDisclosesCreationOnce(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "token-page-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	path := "/server/administration/security/tokens"
	validToken := signedTestCSRF(handler, "admin-token-page")
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader("csrf_token=wrong"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://attacker.example.test")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "token-page-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "token-page-csrf"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("token form without matching CSRF = %d", response.Code)
	}

	request = sameOriginTestRequest(http.MethodPost, path, strings.NewReader("csrf_token="+validToken))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "token-page-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: validToken})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("token list POST response = %d; token creation belongs to the profile page", response.Code)
	}
	path = "/server/administration/steward/profile"
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "token-page-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Profile token") {
		t.Fatalf("profile page response = %d", response.Code)
	}
	values := url.Values{"csrf_token": {validToken}, "current_password": {"correct horse battery staple"}, "expiration": {"never"}}
	request = sameOriginTestRequest(http.MethodPost, path+"/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "token-page-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: validToken})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Copy this token now") {
		t.Fatalf("profile token create response = %d", response.Code)
	}
	const rawTokenMarker = `<output class="api-token"><code>`
	start := strings.Index(response.Body.String(), rawTokenMarker)
	if start < 0 {
		t.Fatal("token creation response did not contain the one-time token output")
	}
	remaining := response.Body.String()[start+len(rawTokenMarker):]
	rawToken, _, found := strings.Cut(remaining, `</code>`)
	if !found || len(rawToken) != 36 || !strings.HasPrefix(rawToken, "adm_") {
		t.Fatal("token creation response did not contain a valid one-time token")
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "token-page-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), rawToken) {
		t.Fatal("a later token page load disclosed the raw token again")
	}
}

func TestAdminProfileTokenAPIReauthenticatesAndDisclosesOnlyOnce(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	credential, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var notifiedTo, notificationBody string
	handler := New(Options{
		Store: store, TokenDefaultExpiry: 7 * 24 * time.Hour, FQDN: "example.test",
		EmailAvailable: func() bool { return true },
		ServerSettings: map[string]any{"notify.email.events_token_regenerated": true},
		SendContactEmail: func(_ context.Context, to, _, _, body string) error {
			notifiedTo, notificationBody = to, body
			return nil
		},
	})
	path := "/api/v1/server/administration/steward/profile/token"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"wrong password"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "wrong password") {
		t.Fatalf("bad profile reauthentication response = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader("{\"current_password\":\"correct horse battery staple\"} "))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("profile token create response = %d %s", response.Code, response.Body.String())
	}
	var first struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &first); err != nil || len(first.Data.Token) != 36 {
		t.Fatal("profile token create response did not contain a valid one-time value")
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), first.Data.Token) {
		t.Fatal("profile token metadata endpoint disclosed the raw value")
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"correct horse battery staple"}`))
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("profile token rotation response = %d", response.Code)
	}
	if _, err := store.AdminForToken(ctx, first.Data.Token); err != storage.ErrAdminTokenInvalid {
		t.Fatalf("previous profile token remained valid: %v", err)
	}
	if notifiedTo != "steward@example.net" || !strings.Contains(notificationBody, "192.0.2.1") || !strings.Contains(notificationBody, "/security/tokens") {
		t.Fatalf("token regeneration notification was incomplete: to=%q body=%q", notifiedTo, notificationBody)
	}
}

func TestOperatorTokenCanBeRegeneratedFromOperatorSession(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSessionWithMethod(ctx, admin, "operator-session", "127.0.0.1", "test", "server_token"); err != nil {
		t.Fatal(err)
	}
	const oldToken = "adm_0123456789abcdefghijklmnopqrstuv"
	const newToken = "adm_abcdefghijklmnopqrstuvwxyz012345"
	auditPath := filepath.Join(t.TempDir(), "logs", "audit.log")
	handler := New(Options{Store: store, OperatorToken: oldToken, LogFiles: map[string]string{"audit": auditPath}, RegenerateOperatorToken: func() (string, error) { return newToken, nil }})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "operator-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Current operator token") || strings.Contains(response.Body.String(), oldToken) {
		t.Fatalf("security page did not mask operator token: status=%d", response.Code)
	}
	form := url.Values{"csrf_token": {"security-csrf"}, "server_token": {oldToken}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "operator-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "security-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), newToken) {
		t.Fatalf("operator token regeneration response = %d", response.Code)
	}
	if _, err := store.AdminForSession(ctx, "operator-session"); err == nil {
		t.Fatal("operator-token-authenticated session remained valid after rotation")
	}
	for _, token := range []string{oldToken, newToken} {
		request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/tokens", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if token == oldToken && response.Code != http.StatusUnauthorized {
			t.Fatalf("old operator token status = %d", response.Code)
		}
		if token == newToken && response.Code != http.StatusOK {
			t.Fatalf("new operator token status = %d", response.Code)
		}
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(contents), "security.operator_token_regenerated") || strings.Contains(string(contents), oldToken) || strings.Contains(string(contents), newToken) {
		t.Fatal("operator regeneration audit log missing safe event data")
	}
}

func TestAdminNavigationRoutesAreServed(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "navigation-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	var savedI2PSettings map[string]any
	handler := New(Options{
		Store: store, Version: "1.0.0", BackupAdmin: &backupAdminStub{}, Updates: &testUpdateOperations{},
		ServerSettings: map[string]any{"i2p.enabled": false, "i2p.binary": "", "i2p.sam_address": "", "update.branch": "stable", "update.auto_install": false, "update.defer_days": 0, "update.cli_min_version": "", "update.agent_min_version": ""},
		SaveServerSettings: func(values map[string]any) error {
			savedI2PSettings = values
			return nil
		},
	})
	for _, route := range []string{
		"settings", "ssl", "email", "scheduler", "logs", "logs/audit", "backup", "updates", "info", "metrics",
		"security", "security/auth", "security/policy", "security/tokens", "security/firewall", "security/blocked-ips", "security/locked-accounts", "admins", "network", "network/tor", "network/i2p", "network/geoip", "notifications", "web", "web/robots", "web/well-known",
	} {
		t.Run(route, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/administration/"+route, nil)
			request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "navigation-session"})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="admin-page admin-shell`) {
				t.Fatalf("admin route response = %d", response.Code)
			}
			if route == "settings" && (!strings.Contains(response.Body.String(), "Server Settings") || !strings.Contains(response.Body.String(), `name="server.mode"`)) {
				t.Fatalf("server settings page did not render its fields: %s", response.Body.String())
			}
			if route == "ssl" && (!strings.Contains(response.Body.String(), "SSL/TLS") || !strings.Contains(response.Body.String(), `name="ssl.letsencrypt.challenge"`) || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("SSL page did not render its settings: %s", response.Body.String())
			}
			if route == "metrics" && (!strings.Contains(response.Body.String(), "Enable metrics") || !strings.Contains(response.Body.String(), "Include system metrics") || !strings.Contains(response.Body.String(), "Prometheus scrape URL") || !strings.Contains(response.Body.String(), `placeholder="xxxxx"`) || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("metrics page did not render its settings: %s", response.Body.String())
			}
			if route == "network" && (!strings.Contains(response.Body.String(), "Editable settings") || !strings.Contains(response.Body.String(), `name="proxy.ip_header"`) || !strings.Contains(response.Body.String(), "DNS listener") || !strings.Contains(response.Body.String(), "HTTP proxy listener") || !strings.Contains(response.Body.String(), "SOCKS5 listener") || !strings.Contains(response.Body.String(), "outbound I2P destinations fail closed") || strings.Contains(response.Body.String(), `name="dns.`) || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("network page did not render its settings form: %s", response.Body.String())
			}
			if route == "network/tor" && (!strings.Contains(response.Body.String(), "Tor is not installed") || !strings.Contains(response.Body.String(), "Stopped") || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("Tor page did not render the no-binary status: %s", response.Body.String())
			}
			if route == "network/i2p" && (!strings.Contains(response.Body.String(), "I2P configuration") || !strings.Contains(response.Body.String(), "disabled by configuration") || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("I2P page did not render the disabled status: %s", response.Body.String())
			}
			if route == "security" && !strings.Contains(response.Body.String(), "Regenerate operator token") {
				t.Fatalf("security page did not render operator token controls: %s", response.Body.String())
			}
			if route == "security/policy" && (!strings.Contains(response.Body.String(), `name="policy"`) || !strings.Contains(response.Body.String(), "Disclosure policy")) {
				t.Fatalf("disclosure policy page did not render its editor: %s", response.Body.String())
			}
			if route == "security/tokens" && (strings.Contains(response.Body.String(), "Create token") || !strings.Contains(response.Body.String(), "profile token") || !strings.Contains(response.Body.String(), "Rotate") || !strings.Contains(response.Body.String(), "Revoke") || strings.Contains(response.Body.String(), "workflow is not available")) {
				t.Fatalf("administrator token page did not render token management: %s", response.Body.String())
			}
			if route == "security/blocked-ips" && (!strings.Contains(response.Body.String(), "Active blocks") || !strings.Contains(response.Body.String(), "Add a block") || !strings.Contains(response.Body.String(), "Bulk unblock")) {
				t.Fatalf("blocked IP page did not render its management controls: %s", response.Body.String())
			}
			if route == "security/locked-accounts" && (!strings.Contains(response.Body.String(), "Active locks") || !strings.Contains(response.Body.String(), "No accounts are currently locked")) {
				t.Fatalf("locked account page did not render its empty state: %s", response.Body.String())
			}
			if route == "web/robots" && (!strings.Contains(response.Body.String(), `name="allow"`) || !strings.Contains(response.Body.String(), `name="deny"`) || !strings.Contains(response.Body.String(), "Preview")) {
				t.Fatalf("robots page did not render its editor and preview: %s", response.Body.String())
			}
			if route == "web/well-known" && (!strings.Contains(response.Body.String(), "Supported entries") || !strings.Contains(response.Body.String(), "/.well-known/security.txt") || !strings.Contains(response.Body.String(), "/.well-known/llms.txt") || !strings.Contains(response.Body.String(), "/.well-known/change-password") || !strings.Contains(response.Body.String(), "Expires:") || !strings.Contains(response.Body.String(), "Generated")) {
				t.Fatalf("well-known overview did not render resource status and preview: %s", response.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/tor", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"stopped"`) || !strings.Contains(response.Body.String(), `"installed":false`) {
		t.Fatalf("Tor status API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/i2p", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"disabled"`) || !strings.Contains(response.Body.String(), `"provider":"none"`) {
		t.Fatalf("I2P status API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/i2p", strings.NewReader(`{"enabled":true,"binary":"","sam_address":"127.0.0.1:7656"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required":true`) || savedI2PSettings["i2p.enabled"] != true || savedI2PSettings["i2p.sam_address"] != "127.0.0.1:7656" {
		t.Fatalf("I2P settings PATCH = %d %s, saved=%#v", response.Code, response.Body.String(), savedI2PSettings)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/i2p/validate", strings.NewReader(`{"sam_address":"bad address"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "sam_address must be host:port or empty") {
		t.Fatalf("invalid I2P settings validation = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/restart", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"TOR_UNAVAILABLE"`) {
		t.Fatalf("unavailable Tor action API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/status", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "navigation-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unregistered admin status page response = %d, want %d", response.Code, http.StatusNotFound)
	}
}

func TestAdminMetricsSettingsAndTokenRotation(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "metrics-admin", "metrics@example.test", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "metrics-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	apiToken, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	newToken := "mtr_0123456789abcdefghijklmnopqrstuv"
	newLokiToken := "mtr_1123456789abcdefghijklmnopqrstuv"
	handler := New(Options{
		Store: store, MetricsEnabled: true, MetricsRootEnabled: true,
		MetricsPrometheusToken: "mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		MetricsGrafanaToken:    "mtr_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		MetricsLokiToken:       "mtr_cccccccccccccccccccccccccccccccc",
		ServerSettings: map[string]any{
			"metrics.enabled": true, "metrics.root.enabled": true, "metrics.include_system": true,
			"metrics.include_runtime": true, "metrics.allow_unauthenticated": false,
		},
		SaveServerSettings: func(values map[string]any) error { saved = values; return nil },
		SaveMetricsToken: func(service, value string) (string, error) {
			if value != "" || (service != "prometheus" && service != "loki") {
				t.Fatalf("metrics token update = service %q, value length %d", service, len(value))
			}
			if service == "loki" {
				return newLokiToken, nil
			}
			return newToken, nil
		},
	})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/metrics", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "metrics-session"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Enable metrics") || !strings.Contains(response.Body.String(), "Loki status token") || !strings.Contains(response.Body.String(), "/server/metrics/grafana") || !strings.Contains(response.Body.String(), "Prometheus root alias") || !strings.Contains(response.Body.String(), `<li>metrics-admin</li>`) || strings.Contains(response.Body.String(), "mtr_aaaaaaaa") {
		t.Fatalf("metrics admin page = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "Status unavailable") {
		t.Fatal("admin shell retained its placeholder server status")
	}

	form := url.Values{"csrf_token": {"metrics-csrf"}, "token_service": {"prometheus"}, "token": {""}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "metrics-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "metrics-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), newToken) {
		t.Fatalf("metrics token rotation = %d %s", response.Code, response.Body.String())
	}

	form = url.Values{
		"csrf_token":              {"metrics-csrf"},
		"metrics.enabled_present": {"1"}, "metrics.root.enabled_present": {"1"},
		"metrics.include_system_present": {"1"}, "metrics.include_runtime_present": {"1"},
		"metrics.allow_unauthenticated_present": {"1"},
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "metrics-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "metrics-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || saved["metrics.enabled"] != false || saved["metrics.root.enabled"] != false {
		t.Fatalf("metrics settings save = %d, settings %#v", response.Code, saved)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/metrics", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "metrics-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Prometheus scrape URL:") || !strings.Contains(response.Body.String(), "/server/metrics</code>") {
		t.Fatalf("metrics page did not show the active scrape path: %d %s", response.Code, response.Body.String())
	}
	for _, path := range []string{"/server/metrics", "/metrics"} {
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("disabled metrics path %s returned %d", path, response.Code)
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+apiToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "mtr_aaaaaaaa") || !strings.Contains(response.Body.String(), `"tokens":{"grafana":"xxxxx","loki":"xxxxx","prometheus":"xxxxx"}`) || !strings.Contains(response.Body.String(), `"root":{"enabled":false}`) {
		t.Fatalf("metrics settings API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"settings":{"enabled":true,"root":{"enabled":true},"allow_unauthenticated":true},"regenerate_tokens":["prometheus","loki"]}`))
	request.Header.Set("Authorization", "Bearer "+apiToken)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), newToken) || !strings.Contains(response.Body.String(), newLokiToken) || !strings.Contains(response.Body.String(), `"allow_unauthenticated":true`) {
		t.Fatalf("metrics settings API PATCH = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(`{"settings":{"allow_unauthenticated":false}}`))
	request.Header.Set("Authorization", "Bearer "+apiToken)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics authentication restore = %d %s", response.Code, response.Body.String())
	}
	for _, credential := range []struct {
		value string
		want  int
	}{{"mtr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", http.StatusUnauthorized}, {newToken, http.StatusOK}} {
		request = httptest.NewRequest(http.MethodGet, "/metrics", nil)
		request.Header.Set("Authorization", "Bearer "+credential.value)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != credential.want {
			t.Errorf("metrics token result = %d, want %d", response.Code, credential.want)
		}
	}
	for _, credential := range []struct {
		value string
		want  int
	}{{"mtr_cccccccccccccccccccccccccccccccc", http.StatusUnauthorized}, {newLokiToken, http.StatusOK}} {
		request = httptest.NewRequest(http.MethodGet, "/server/metrics/loki", nil)
		request.Header.Set("Authorization", "Bearer "+credential.value)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != credential.want {
			t.Errorf("Loki status token result = %d, want %d", response.Code, credential.want)
		}
		if credential.want == http.StatusOK && !strings.Contains(response.Body.String(), `"last_failure_code":null`) {
			t.Fatalf("Loki status response = %d %s", response.Code, response.Body.String())
		}
	}
}

func TestAdminServerSettingsAPIReadsAndWritesConfiguration(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "settings-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  address: \"[::]\"\n  mode: production\n  port: \"64001\"\ndns:\n  enabled: true\n  address: \"[::]\"\n  port: 53\nproxy:\n  trusted: []\n  ip_header: auto\n"), 0600); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{
		Store: store, ConfigDir: configDir, AdminPath: "administration", Version: "1.0.0",
		DNSListenerEnabled: true, DNSListenerAddress: "[::]", DNSListenerPort: "53",
		DNSOverTLSListenerEnabled: true, TLSListenerEnabled: true,
		ServerSettings:     map[string]any{"server.address": "[::]", "server.mode": "production", "server.port": "64001", "proxy.ip_header": "auto", "proxy.trusted": []string{}},
		SaveServerSettings: func(values map[string]any) error { return config.WriteServerSettings(configDir, nil, values) },
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"mode":"production"`) || strings.Contains(response.Body.String(), `"proxy"`) {
		t.Fatalf("settings GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/settings", strings.NewReader(`{"server":{"mode":"debug"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("settings PATCH = %d %s", response.Code, response.Body.String())
	}
	contents, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "mode: debug") {
		t.Fatalf("server.yml was not updated: %s", contents)
	}
	if !strings.Contains(string(contents), "dns:") || !strings.Contains(string(contents), "port: 53") {
		t.Fatalf("server settings update changed DNS configuration: %s", contents)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `"mode":"production"`) {
		t.Fatalf("live mode changed before restart: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"proxy"`) {
		t.Fatalf("server settings GET exposed network settings = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated network overview API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"listeners"`) || !strings.Contains(response.Body.String(), `"protocol":"https"`) || !strings.Contains(response.Body.String(), `"protocol":"dns"`) || !strings.Contains(response.Body.String(), `"dot_port":"853"`) || !strings.Contains(response.Body.String(), `"transport":["udp","tcp","tls"]`) || !strings.Contains(response.Body.String(), `"protocol":"http-proxy"`) || !strings.Contains(response.Body.String(), `"protocol":"socks5"`) || !strings.Contains(response.Body.String(), `"trusted_proxies"`) {
		t.Fatalf("network overview API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var openAPIDocument map[string]any
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &openAPIDocument) != nil || !strings.Contains(response.Body.String(), `"/api/{api_version}/server/healthz"`) || !strings.Contains(response.Body.String(), `"/dns-query"`) || strings.Contains(response.Body.String(), "/api/v1/server/administration/") || strings.Contains(response.Body.String(), `"AdminBearer"`) {
		t.Fatalf("OpenAPI route visibility = %d %s", response.Code, response.Body.String())
	}
	openAPIPaths, ok := openAPIDocument["paths"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI paths are missing: %#v", openAPIDocument["paths"])
	}
	healthOperations, ok := openAPIPaths["/api/{api_version}/server/healthz"].(map[string]any)
	if !ok {
		t.Fatalf("canonical health route is missing: %#v", openAPIPaths)
	}
	healthOperation, ok := healthOperations["get"].(map[string]any)
	if !ok || healthOperation["operationId"] != "getServerHealthz" {
		t.Fatalf("canonical health route is missing its generated operationId: %#v", healthOperations)
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"trusted_proxies":{"client_ip_header":"X-Client-Address","additional":["198.51.100.1"]}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"client_ip_header":"x-client-address"`) || !strings.Contains(response.Body.String(), `"restart_required":false`) {
		t.Fatalf("network update API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"port":64002}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"restart_required":true`) {
		t.Fatalf("network listener update API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"dns":{"allowed_sources":["192.0.2.0/24"]}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("DNS settings unexpectedly accepted by the Network API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"trusted_proxies":{"additional":["not-an-ip"]}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `entry 0`) {
		t.Fatalf("invalid network proxy API = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"trusted_proxies":{"additional":null}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "must be an array") {
		t.Fatalf("null trusted proxy list API = %d %s", response.Code, response.Body.String())
	}
	networkForm := url.Values{
		"csrf_token": {"network-csrf"}, "proxy.ip_header": {"X-Client-Address"},
		"proxy.trusted": {"203.0.113.0/24"},
		"address":       {"127.0.0.1"}, "port": {"64004"},
	}
	invalidNetworkForm := url.Values{"csrf_token": {"network-csrf"}, "proxy.trusted": {"lb.internal.example"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/network", strings.NewReader(invalidNetworkForm.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "settings-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "network-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "must be an IP address or CIDR") {
		t.Fatalf("invalid network form proxy = %d %s", response.Code, response.Body.String())
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/network", strings.NewReader(networkForm.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "settings-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "network-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/network?saved=1&restart_required=1") {
		t.Fatalf("network settings form = %d location %q body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/network?saved=1&restart_required=1", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "settings-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Listener address or port changes take effect after a server restart") {
		t.Fatalf("network restart notice = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/settings", strings.NewReader(`{"proxy":{"ip_header":"x-client-address"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("network setting unexpectedly accepted by Server Settings API = %d %s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {"settings-csrf"}, "server.mode": {"development"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "settings-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "settings-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/settings") {
		t.Fatalf("settings form POST = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	contents, err = os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "mode: development") {
		t.Fatalf("settings form did not update server.yml: %s", contents)
	}
}

func TestAdminRobotsSettingsPageAPIAndPreview(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "robots-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\nweb:\n  robots:\n    allow: [/public]\n    deny: [/private]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{
		Store: store, ConfigDir: configDir, AdminPath: "administration",
		RobotsAllow: []string{"/public"}, RobotsDeny: []string{"/private"},
		SaveServerSettings: func(values map[string]any) error { return config.WriteServerSettings(configDir, nil, values) },
	})
	path := "/api/v1/server/administration/web/robots"
	request := httptest.NewRequest(http.MethodGet, path, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated robots API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"allow":["/public"]`) || !strings.Contains(response.Body.String(), `"deny":["/private"]`) {
		t.Fatalf("robots API GET = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"web":{"robots":{"allow":["/"],"deny":["/blocked"]}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"allow":["/"]`) {
		t.Fatalf("robots API PATCH = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"web":{"robots":{"allow":["/valid\nDisallow: /injected"]}}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("robots API accepted a directive injection: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Allow: /\n") || !strings.Contains(response.Body.String(), "Disallow: /blocked\n") {
		t.Fatalf("public robots.txt after API update = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, path+"/preview", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "Disallow: /blocked\n") {
		t.Fatalf("robots preview = %d %s %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/web/robots", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "robots-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "robots-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="allow"`) || !strings.Contains(response.Body.String(), "robots.txt") {
		t.Fatalf("robots admin page = %d %s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {"robots-csrf"}, "allow": {"/public-home"}, "deny": {"/private-home"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/web/robots", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "robots-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "robots-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/web/robots?saved=1") {
		t.Fatalf("robots form POST = %d location %q body %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	contents, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(contents), "/public-home") || !strings.Contains(string(contents), "/private-home") {
		t.Fatalf("robots settings were not persisted: %v %s", err, contents)
	}
}

func TestAdminOwnPreferencesArePrivateAndPersistent(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "preferences-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodGet, "/server/administration/steward/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "preferences-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="date_format"`) || !strings.Contains(response.Body.String(), `value="dark" selected`) {
		t.Fatalf("preferences page response = %d; body missing expected controls or defaults", response.Code)
	}

	values := url.Values{
		"csrf_token": {"csrf-value"}, "theme": {"light"}, "font_size": {"large"},
		"reduce_motion": {"false", "true"}, "date_format": {"DD/MM/YYYY"}, "time_format": {"24h"},
	}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/steward/preferences", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "preferences-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "csrf-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/steward/preferences") {
		t.Fatalf("preference save response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	preferences, err := store.AdminPreferences(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if preferences.Theme != "light" || preferences.FontSize != "large" || !preferences.ReduceMotion || preferences.DateFormat != "DD/MM/YYYY" || preferences.TimeFormat != "24h" {
		t.Fatalf("saved preferences = %#v", preferences)
	}

	apiRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/steward/preferences", strings.NewReader(`{"theme":"auto"}`))
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"theme":"auto"`) || !strings.Contains(apiResponse.Body.String(), `"font_size":"large"`) {
		t.Fatalf("partial preference API update response = %d, body %s", apiResponse.Code, apiResponse.Body.String())
	}
	apiRequest = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/steward/preferences", strings.NewReader(`{"unknown":true}`))
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	apiRequest.Header.Set("Content-Type", "application/json")
	apiResponse = httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown preference API field response = %d, want %d", apiResponse.Code, http.StatusBadRequest)
	}

	request = httptest.NewRequest(http.MethodGet, "/server/administration/other/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "preferences-session"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("another admin preference page response = %d, want %d", response.Code, http.StatusNotFound)
	}
}

func TestRenderAdminPageUsesIsolatedShellAndEscapesData(t *testing.T) {
	response := httptest.NewRecorder()
	RenderAdminPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil), AdminPageData{
		Title:       `<img src=x onerror=alert(1)>`,
		ProjectName: "Casanon",
		Username:    `<script>alert(1)</script>`,
		ActiveNav:   "settings",
		Version:     "1.0.0",
		AssetStamp:  "1.0.0-test123",
		AdminPath:   "../admin",
		CSRFToken:   "csrf-test-value",
		Status:      "healthy",
		Content:     template.HTML(`<h1 class="page-title">Server settings</h1>`),
	})
	if response.Code != http.StatusOK {
		t.Fatalf("admin page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, fragment := range []string{
		`class="theme-dark"`,
		`<nav id="admin-navigation" class="nav-panel admin-sidebar-disclosure" aria-label="Admin navigation">`,
		`<input type="checkbox" id="nav-toggle" class="nav-checkbox"`,
		`<a class="skip-link admin-nav-skip-mobile" href="#admin-navigation">Skip to navigation</a>`,
		`<label for="nav-toggle" class="nav-toggle">`,
		`<label for="nav-toggle" class="nav-overlay" aria-hidden="true"></label>`,
		`<main id="main-content" class="site-main admin-content-column" tabindex="-1">`,
		`<footer class="admin-footer">`,
		`class="admin-footer-version"><a href="/server/administration/info">Casanon 1.0.0</a>`,
		`class="status-indicator status-ok" title="All systems operational"`,
		`Healthy</span>`,
		`<link rel="manifest" href="/manifest.json">`,
		`href="/static/css/common.css?v=1.0.0-test123"`,
		`href="/static/css/runtime.css?v=1.0.0-test123"`,
		`href="/static/css/components.css?v=1.0.0-test123"`,
		`href="/static/css/admin.css?v=1.0.0-test123"`,
		`/server/administration/settings`,
		`href="/server/administration/database"`,
		`&lt;img src=x onerror=alert(1)&gt;`,
		`&lt;script&gt;alert(1)&lt;/script&gt;`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("admin page is missing expected shell content %q", fragment)
		}
	}
	if strings.Contains(body, "readthedocs.io") {
		t.Error("admin page links to a documentation host that is not configured")
	}
	if strings.Contains(body, `<img src=x`) || strings.Contains(body, `<script>alert(1)</script>`) {
		t.Error("admin page rendered an unescaped value")
	}
	if strings.Contains(body, `class="site-header"`) || strings.Contains(body, `class="site-footer"`) {
		t.Error("admin page rendered public chrome")
	}
	mainPosition := strings.Index(body, `<main id="main-content"`)
	navigationPosition := strings.Index(body, `<nav id="admin-navigation" class="nav-panel`)
	footerPosition := strings.Index(body, `<footer class="admin-footer">`)
	overlayPosition := strings.Index(body, `class="nav-overlay"`)
	if mainPosition < 0 || footerPosition <= mainPosition || navigationPosition <= footerPosition || overlayPosition <= navigationPosition {
		t.Error("admin drawer and scrim must follow main content and footer in the body")
	}
	if !strings.Contains(body, `<details class="admin-nav-group" open>`) {
		t.Error("active admin navigation group is not expanded by default")
	}
}

func TestRenderAdminPageFooterReflectsHealthStatus(t *testing.T) {
	for _, test := range []struct {
		status string
		class  string
		label  string
	}{
		{status: "healthy", class: "ok", label: "Healthy"},
		{status: "degraded", class: "warning", label: "Degraded"},
		{status: "unhealthy", class: "error", label: "Issues"},
	} {
		t.Run(test.status, func(t *testing.T) {
			response := httptest.NewRecorder()
			RenderAdminPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/info", nil), AdminPageData{Status: test.status})
			body := response.Body.String()
			if !strings.Contains(body, `class="status-indicator status-`+test.class+`"`) || !strings.Contains(body, `</span> `+test.label+`</span>`) {
				t.Fatalf("footer did not reflect %q health status: %s", test.status, body)
			}
		})
	}
}

func TestAdminStylesheetIsServed(t *testing.T) {
	response := httptest.NewRecorder()
	New(Options{Version: "1.0.0"}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/admin.css", nil))
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("admin stylesheet response = %d, content type %q", response.Code, response.Header().Get("Content-Type"))
	}
	for _, fragment := range []string{".admin-page", ".nav-panel", ".nav-overlay", "--drawer-width", "--z-drawer", "clip-path", "prefers-reduced-motion", "[dir=\"rtl\"]"} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("admin stylesheet is missing drawer contract fragment %q", fragment)
		}
	}
	commonCSS := httptest.NewRecorder()
	New(Options{Version: "1.0.0"}).ServeHTTP(commonCSS, httptest.NewRequest(http.MethodGet, "/static/css/common.css", nil))
	for _, fragment := range []string{"--z-raised: 10", "--z-overlay: 300", "--z-drawer: 350", "--z-modal: 400", "--z-toast: 500"} {
		if !strings.Contains(commonCSS.Body.String(), fragment) {
			t.Errorf("shared stylesheet is missing z-index token %q", fragment)
		}
	}
}

func TestAdminErrorPageDoesNotRefreshBuildStamp(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/administration/settings", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_build", Value: "old-build"})
	response := httptest.NewRecorder()
	RenderAdminPage(response, request, AdminPageData{StatusCode: http.StatusUnprocessableEntity, Title: "Settings", AssetStamp: "1.2.3-current", AdminPath: "administration", Status: "Status unavailable", Content: template.HTML(`<p>Invalid settings</p>`)})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("error page status = %d", response.Code)
	}
	if response.Header().Get("Clear-Site-Data") != "" || strings.Contains(response.Header().Get("Set-Cookie"), "casanon_build=") {
		t.Fatalf("error page refreshed build state: %#v", response.Header())
	}
}

func TestLoginUsesSharedPublicShell(t *testing.T) {
	response := httptest.NewRecorder()
	New(Options{Version: "1.0.0"}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("login page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, fragment := range []string{`class="site-header"`, `href="/" aria-label="Casanon home"`, `class="site-footer"`, `action="/server/auth/login"`, `name="csrf_token"`} {
		if !strings.Contains(body, fragment) {
			t.Errorf("login page is missing shared shell content %q", fragment)
		}
	}
}

func TestInvalidLoginRendersGenericServerPage(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store})
	loginPage := httptest.NewRecorder()
	handler.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	var csrfCookie *http.Cookie
	for _, cookie := range loginPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("login page did not issue a login CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "username": {"missing-steward"}, "password": {"invalid-password"}}
	request := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid login status = %d, want 401", response.Code)
	}
	for _, fragment := range []string{`<main`, `role="alert"`, "Invalid credentials."} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("invalid login page is missing %q", fragment)
		}
	}
	if got := response.Header().Get("Content-Type"); !strings.Contains(got, "text/html") {
		t.Errorf("invalid login content type = %q, want HTML", got)
	}
	if !strings.Contains(response.Body.String(), `value="`+csrfCookie.Value+`"`) {
		t.Error("invalid login page did not retain its valid CSRF token")
	}
}

func TestOperatorTokenLoginCreatesPrimaryAdminSession(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	const operatorToken = "adm_0123456789abcdefghijklmnopqrstuv"
	handler := New(Options{Store: store, Version: "1.0.0", OperatorToken: operatorToken})
	loginPage := httptest.NewRecorder()
	handler.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	var csrfCookie *http.Cookie
	for _, cookie := range loginPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("login page did not issue a login CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "server_token": {operatorToken}}
	request := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration") {
		t.Fatalf("operator token login = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	var sessionCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "casanon_admin_session" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil {
		t.Fatal("operator token login did not create an admin session")
	}
	actual, err := store.AdminForSession(ctx, sessionCookie.Value)
	if err != nil || actual.ID != admin.ID {
		t.Fatalf("operator session admin = %q, err %v", actual.Username, err)
	}
}

func TestLoginRejectsMixedOperatorAndAccountCredentials(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, OperatorToken: "adm_0123456789abcdefghijklmnopqrstuv"})
	loginPage := httptest.NewRecorder()
	handler.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	var csrfCookie *http.Cookie
	for _, cookie := range loginPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("login page did not issue a login CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "server_token": {"adm_0123456789abcdefghijklmnopqrstuv"}, "username": {"steward"}, "password": {"password"}}
	request := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), form.Get("server_token")) {
		t.Fatalf("mixed login response = %d, token was echoed", response.Code)
	}
}

func TestLoginLocksAccountAfterFiveFailedAttempts(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	hash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store})
	loginPage := httptest.NewRecorder()
	handler.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil))
	var csrf string
	var csrfCookie *http.Cookie
	for _, cookie := range loginPage.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
			csrfCookie = cookie
		}
	}
	if csrf == "" || csrfCookie == nil {
		t.Fatal("login page did not issue a CSRF cookie")
	}
	for attempt := 1; attempt <= 5; attempt++ {
		values := url.Values{"username": {"steward"}, "password": {"incorrect password"}, "csrf_token": {csrf}}
		request := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrfCookie)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		wantStatus := http.StatusUnauthorized
		if attempt == 5 {
			wantStatus = http.StatusTooManyRequests
		}
		if response.Code != wantStatus {
			t.Fatalf("attempt %d status = %d, want %d", attempt, response.Code, wantStatus)
		}
	}
	locked, err := store.AdminLoginLocked(ctx, admin.ID)
	if err != nil || !locked {
		t.Fatalf("admin lock state = %t, err=%v", locked, err)
	}
}

func TestClientIPIsCanonicalAndUnmapped(t *testing.T) {
	for _, test := range []struct {
		remote string
		want   string
	}{
		{remote: "192.0.2.1:8080", want: "192.0.2.1"},
		{remote: "[2001:DB8::1]:443", want: "2001:db8::1"},
		{remote: "[fe80::1%eth0]:443", want: "fe80::1"},
		{remote: "[::ffff:192.0.2.1]:8080", want: "192.0.2.1"},
		{remote: "tor:16909060", want: "tor:16909060"},
	} {
		t.Run(test.remote, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = test.remote
			if got := clientIP(request); got != test.want {
				t.Fatalf("client IP = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAccessLogFormatsClientIPAndSuppressesSuccessfulHealthChecks(t *testing.T) {
	var logs bytes.Buffer
	handler := accessLogMiddleware(&logs, "apache", "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/server/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("created"))
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if logs.Len() != 0 {
		t.Fatalf("successful health request was logged: %s", logs.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/records?secret=hidden", nil)
	request.RemoteAddr = "[2001:DB8::1]:443"
	request.Header.Set("User-Agent", "test-agent")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	line := logs.String()
	for _, want := range []string{"2001:db8::1", `"POST /records HTTP/1.1" 201 7`, `"test-agent"`} {
		if !strings.Contains(line, want) {
			t.Fatalf("access log %q does not contain %q", line, want)
		}
	}
	if strings.Contains(line, "secret=hidden") {
		t.Fatalf("access log included a query string: %s", line)
	}
}

func TestAccessLogIncludesFailedHealthChecks(t *testing.T) {
	var logs bytes.Buffer
	handler := accessLogMiddleware(&logs, "json", "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if !strings.Contains(logs.String(), `"status":503`) || !strings.Contains(logs.String(), `"ip":"127.0.0.1"`) {
		t.Fatalf("failed health request missing from access log: %s", logs.String())
	}
}

func TestAccessLogNginxAndCustomFormats(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test/items?view=full", nil)
	request.RemoteAddr = "192.0.2.4:1234"
	request.Header.Set("User-Agent", "test-agent")
	request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey, "req-123"))
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	nginx := (&accessLog{format: "nginx"}).formatRequest(request, http.StatusOK, 12, time.Millisecond, now)
	if !strings.Contains(nginx, `"GET /items HTTP/1.1" 200 12`) {
		t.Fatalf("Nginx access log = %q", nginx)
	}
	custom := (&accessLog{format: "custom", custom: "{request_id} {remote_ip} {method} {path} {query} {status} {bytes}"}).formatRequest(request, http.StatusAccepted, 3, time.Millisecond, now)
	if custom != "req-123 192.0.2.4 GET /items view=full 202 3" {
		t.Fatalf("custom access log = %q", custom)
	}
}

func TestCustomAccessLogRedactsDNSWireQueries(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test/dns-query?dns=AAABAAABAAAAAAAB", nil)
	line := (&accessLog{format: "custom", custom: "{path} {query}"}).formatRequest(request, http.StatusOK, 12, time.Millisecond, time.Now())
	if line != "/dns-query [redacted]" {
		t.Fatalf("custom DNS access log = %q", line)
	}
}

func TestAdminLogViewerAPIsAndClearPolicy(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, admin, "logs-session", "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(root, "logs")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	access := "{\"time\":\"2026-01-02T03:04:05Z\",\"path\":\"/first\",\"token\":\"sensitive-token-123\"}\n{\"time\":\"2026-01-02T03:05:05Z\",\"path\":\"/second\"}\n"
	if err := os.WriteFile(filepath.Join(logDir, "requests.log"), []byte(access), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "audit.log"), []byte("audit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, LogDir: logDir, LogFiles: map[string]string{"access": "requests.log"}, AdminPath: "administration", Version: "1.0.0"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type":"access"`) {
		t.Fatalf("logs list = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access?limit=1&q=first", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `\"path\":\"/first\"`) || strings.Contains(response.Body.String(), "sensitive-token-123") {
		t.Fatalf("log entries = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access?limit=1", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"next_cursor":"MQ"`) || !strings.Contains(response.Body.String(), `\"path\":\"/second\"`) {
		t.Fatalf("first log page = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access?limit=1&cursor=MQ", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `\"path\":\"/first\"`) {
		t.Fatalf("second log page = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/logs/access/download", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Disposition") != "attachment; filename=requests.log" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("log download = %d headers=%v", response.Code, response.Header())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/logs/access?limit=1&cursor=MQ", nil)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "logs-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "logs-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Logs") || !strings.Contains(response.Body.String(), `name="type"`) || !strings.Contains(response.Body.String(), "&lt; Prev") || !strings.Contains(response.Body.String(), "Page 2 of 2") || strings.Contains(response.Body.String(), "sensitive-token-123") {
		t.Fatalf("log viewer page = %d %s", response.Code, response.Body.String())
	}
	form := url.Values{"csrf_token": {"logs-csrf"}, "confirm": {"CLEAR"}}
	request = sameOriginTestRequest(http.MethodPost, "/server/administration/logs/access/clear", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "logs-session"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "logs-csrf"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !hasServerFlashRedirect(response.Header().Get("Location"), "/server/administration/logs/access") {
		t.Fatalf("log clear form = %d location=%q", response.Code, response.Header().Get("Location"))
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/logs/audit", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("audit clear = %d %s, want 403", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/logs/access", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("access clear = %d %s", response.Code, response.Body.String())
	}
	contents, err := os.ReadFile(filepath.Join(logDir, "requests.log"))
	if err != nil || len(contents) != 0 {
		t.Fatalf("access log after clear = %q, err=%v", contents, err)
	}
}

func TestSameOriginRequestRequiresOriginOrReferer(t *testing.T) {
	tests := []struct {
		name    string
		origin  string
		referer string
		want    bool
	}{
		{name: "same origin", origin: "http://example.com", want: true},
		{name: "same origin referer", referer: "http://example.com/preferences", want: true},
		{name: "cross origin", origin: "https://attacker.example", want: false},
		{name: "unknown origin", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://example.com/server/preferences", nil)
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.referer != "" {
				request.Header.Set("Referer", test.referer)
			}
			if got := sameOriginRequest(request); got != test.want {
				t.Fatalf("sameOriginRequest() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestSameOriginRequestRequiresMatchingScheme(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "http://example.com/server/preferences", nil)
	request.Header.Set("Origin", "https://example.com")
	if sameOriginRequest(request) {
		t.Fatal("HTTPS origin was accepted for an HTTP request")
	}
	request = httptest.NewRequest(http.MethodPost, "https://example.com/server/preferences", nil)
	request.Header.Set("Origin", "https://example.com")
	if !sameOriginRequest(request) {
		t.Fatal("matching HTTPS origin was rejected")
	}
}

func TestSafeConsentReturnPath(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		ref  string
		want string
	}{
		{name: "relative redirect with query", url: "http://example.com/server/consent?redirect=%2Fserver%2Fprivacy%3Fsection%3Dcookies", want: "/server/privacy?section=cookies"},
		{name: "reject protocol relative redirect", url: "http://example.com/server/consent?redirect=%2F%2Fevil.example", want: "/"},
		{name: "same origin referer", url: "http://example.com/server/consent", ref: "http://example.com/server/help?topic=proxy", want: "/server/help?topic=proxy"},
		{name: "reject external referer", url: "http://example.com/server/consent", ref: "http://evil.example/server/help", want: "/"},
		{name: "reject mismatched scheme", url: "http://example.com/server/consent", ref: "https://example.com/server/help", want: "/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.url, nil)
			request.Header.Set("Referer", test.ref)
			if got := safeConsentReturnPath(request); got != test.want {
				t.Fatalf("safe return path = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRequestLimitUsesConfiguredBodySize(t *testing.T) {
	s := &Server{options: Options{MaxActiveRequests: 2, MaxBodySize: 3}}
	handler := s.requestLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("four")))
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRequestLimitRejectsBeyondConfiguredConcurrency(t *testing.T) {
	s := &Server{options: Options{MaxActiveRequests: 1, MaxBodySize: 1024}}
	started := make(chan struct{})
	release := make(chan struct{})
	handler := s.requestLimit(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}))
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/work", nil))
		close(firstDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first request did not enter the handler")
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/work", nil))
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" {
		t.Fatalf("second request response = %d, Retry-After %q; want 503 and 1", second.Code, second.Header().Get("Retry-After"))
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first request did not finish after release")
	}
}

func TestMetricsRequiresTokenAndExportsConfiguredHistogramBuckets(t *testing.T) {
	handler := New(Options{
		MetricsEnabled:         true,
		MetricsRootEnabled:     true,
		MetricsPrometheusToken: "prom-secret",
		MetricsIncludeSystem:   true,
		MetricsDataDir:         t.TempDir(),
		MetricsDurationBuckets: []float64{0.01, 1},
		MetricsSizeBuckets:     []float64{10, 100},
	})
	request := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	login := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=admin&password=invalid"))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(httptest.NewRecorder(), login)

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metrics status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	scrape := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	scrape.Header.Set("Authorization", "Bearer prom-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, scrape)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized metrics status = %d, want %d", response.Code, http.StatusOK)
	}
	for _, expected := range []string{
		"casanon_http_request_duration_seconds_bucket{method=\"GET\",path=\"/server/help\",le=\"0.01\"}",
		"casanon_http_request_duration_seconds_bucket{method=\"GET\",path=\"/server/help\",le=\"+Inf\"} 1",
		"casanon_http_request_size_bytes_bucket{method=\"GET\",path=\"/server/help\",le=\"10\"} 1",
		"casanon_system_cpu_usage_percent",
		"casanon_system_memory_total_bytes",
		"casanon_system_disk_total_bytes",
		"casanon_auth_attempts_total{method=\"password\",status=\"failed\"} 1",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("metrics output missing %q", expected)
		}
	}
}

func TestMetricsGrafanaDashboardCoversExportedMetricFamilies(t *testing.T) {
	handler := New(Options{MetricsEnabled: true, MetricsGrafanaToken: "grafana-secret", MetricsIncludeSystem: true, MetricsIncludeRuntime: true})
	request := httptest.NewRequest(http.MethodGet, "/server/metrics/grafana", nil)
	request.Header.Set("Authorization", "Bearer grafana-secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Grafana dashboard status = %d, want %d", response.Code, http.StatusOK)
	}
	var dashboard map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
		t.Fatalf("decode Grafana dashboard: %v", err)
	}
	if dashboard["schemaVersion"] != float64(42) {
		t.Fatalf("Grafana schema version = %v, want 42", dashboard["schemaVersion"])
	}
	panels, ok := dashboard["panels"].([]any)
	if !ok {
		t.Fatal("Grafana dashboard panels are missing")
	}
	titles := make(map[string]bool, len(panels))
	for _, raw := range panels {
		panel, ok := raw.(map[string]any)
		if ok {
			titles[fmt.Sprint(panel["title"])] = true
		}
	}
	for _, title := range []string{"Request rate", "HTTP request duration p95", "Authentication attempts", "CPU usage", "Go goroutines"} {
		if !titles[title] {
			t.Errorf("Grafana dashboard is missing panel %q", title)
		}
	}
}
