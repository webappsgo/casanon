package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/blocklist"
)

func TestBlocklistMiddlewareBlocksAndAllowlistBypasses(t *testing.T) {
	list, err := blocklist.Parse(blocklist.Source{ID: "blocked", Type: blocklist.IPSource, URL: "https://lists.example.test/ips.txt", Format: blocklist.CIDRFormat, Enabled: true}, []byte("198.51.100.0/24\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	catalog := NewBlocklistCatalog()
	catalog.Replace(list)
	s := &Server{
		options:          Options{BlocklistsEnabled: true, BlocklistsAction: "reject", BlocklistsRejectMessage: "Blocked", BlocklistsLogBlocked: false},
		blocklistCatalog: catalog,
		allowlistLookup:  allowlist.NewLookup([]allowlist.Entry{{CIDR: "198.51.100.7/32"}}),
	}
	handler := s.allowlistMiddleware(s.blocklistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for _, test := range []struct {
		remote string
		status int
		body   string
	}{
		{remote: "198.51.100.8:8000", status: http.StatusForbidden, body: "Blocked"},
		{remote: "198.51.100.7:8000", status: http.StatusNoContent},
		{remote: "203.0.113.8:8000", status: http.StatusNoContent},
	} {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = test.remote
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || test.body != "" && !strings.Contains(response.Body.String(), test.body) {
			t.Errorf("remote %q response = %d %q, want status %d containing %q", test.remote, response.Code, response.Body.String(), test.status, test.body)
		}
	}
}

func TestBlocklistBlockedCounterTracksRollingDay(t *testing.T) {
	catalog := NewBlocklistCatalog()
	now := time.Date(2026, time.December, 16, 12, 30, 0, 0, time.UTC)
	catalog.RecordBlocked(now.Add(-24*time.Hour - time.Minute))
	catalog.RecordBlocked(now.Add(-23 * time.Hour))
	catalog.RecordBlocked(now)
	if got := catalog.BlockedToday(now); got != 2 {
		t.Fatalf("blocked in rolling day = %d, want 2", got)
	}
}

func TestBlocklistDomainMiddlewareInspectsFormTargetsAndRestoresBody(t *testing.T) {
	list, err := blocklist.Parse(blocklist.Source{ID: "domains", Type: blocklist.DomainSource, URL: "https://lists.example.test/domains.txt", Format: blocklist.PlainFormat, Enabled: true}, []byte("blocked.example\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	catalog := NewBlocklistCatalog()
	catalog.Replace(list)
	s := &Server{options: Options{BlocklistsEnabled: true, BlocklistsAction: "reject", MaxBodySize: 1024}, blocklistCatalog: catalog}
	var nextBody string
	handler := s.blocklistMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		nextBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("email=user%40blocked.example"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "203.0.113.8:8000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("response status = %d, want %d", response.Code, http.StatusForbidden)
	}
	request = httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("email=user%40allowed.example"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "203.0.113.8:8000"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || nextBody != "email=user%40allowed.example" {
		t.Fatalf("allowed request = %d, body %q; want preserved body", response.Code, nextBody)
	}
}
