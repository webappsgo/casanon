package geoip

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateAddressesAreNotLookedUp(t *testing.T) {
	manager := NewManager(ManagerOptions{})
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "fc00::1", "::1"} {
		if _, err := manager.Country(context.Background(), net.ParseIP(value)); err == nil {
			t.Errorf("Country(%s) succeeded without a database", value)
		}
	}
}

type geoIPRoundTripper func(*http.Request) (*http.Response, error)

func (roundTripper geoIPRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTripper(request)
}

func TestCountryRejectsCancelledContextAndMissingDatabase(t *testing.T) {
	manager := NewManager(ManagerOptions{Directory: t.TempDir()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := manager.Country(ctx, net.ParseIP("8.8.8.8")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Country with cancelled context error = %v, want context.Canceled", err)
	}
	if _, err := manager.Country(context.Background(), net.ParseIP("8.8.8.8")); err == nil {
		t.Fatal("Country succeeded without a loaded database")
	}
}

func TestUpdateKeepsGeoIPDirectoryPrivateAndReportsFailures(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "geoip")
	manager := NewManager(ManagerOptions{
		Directory: directory,
		Client: &http.Client{Transport: geoIPRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
		})},
	})
	if err := manager.Update(context.Background()); err == nil {
		t.Fatal("Update succeeded when every upstream returned 503")
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("GeoIP directory mode = %04o, want 0700", info.Mode().Perm())
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed update left temporary artifacts: %v", entries)
	}
}

func TestStatesKeepMissingAndInvalidDatabasesDegraded(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "country.last_updated"), []byte("not-a-time"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "user-country.mmdb"), []byte("invalid database"), 0600); err != nil {
		t.Fatal(err)
	}
	states := NewManager(ManagerOptions{Directory: directory}).States(time.Now())
	if len(states) != len(databaseSpecs) {
		t.Fatalf("States returned %d entries, want %d", len(states), len(databaseSpecs))
	}
	for _, state := range states {
		if state.Status != "degraded" {
			t.Errorf("database %q status = %q, want degraded", state.File, state.Status)
		}
	}
}

func TestLoadReportsMissingDatabases(t *testing.T) {
	manager := NewManager(ManagerOptions{Directory: t.TempDir()})
	if err := manager.Load(); err == nil {
		t.Fatal("Load succeeded without any database files")
	}
}

func TestDefaultPolicyAndCachedStateCopy(t *testing.T) {
	policy := DefaultPolicy()
	if policy.UnknownBehavior != "allow" || policy.TorBehavior != "allow" || policy.DenyCountries == nil || policy.AllowCountries == nil || policy.ContentRestrictions == nil || policy.Presets == nil {
		t.Fatalf("default GeoIP policy = %+v", policy)
	}
	manager := NewManager(ManagerOptions{Directory: t.TempDir()})
	first := manager.CachedStates()
	if len(first) != len(databaseSpecs) {
		t.Fatalf("cached state count = %d, want %d", len(first), len(databaseSpecs))
	}
	first[0].Status = "changed"
	if second := manager.CachedStates(); second[0].Status != "degraded" {
		t.Fatalf("cached state mutation escaped its copy: %q", second[0].Status)
	}
	manager.WarnUnavailable(errors.New("test lookup unavailable"))
	manager.WarnUnavailable(errors.New("repeat lookup unavailable"))
}
