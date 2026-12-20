package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/storage"
)

func TestIPBlockMiddlewareEnforcesCIDRsAndAllowlistPrecedence(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	key, ip, cidr, err := storage.NormalizeIPBlock("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Hour)
	if err := store.CreateIPBlock(ctx, storage.IPBlock{IP: ip, CIDR: cidr, Type: "temporary", Reason: "test", BlockedAt: now, ExpiresAt: &expires, OffenseCount: 1}, key); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		options:         Options{Store: store, ServerSettings: map[string]any{"security.ip_block.enabled": true}, BlocklistsAction: "reject"},
		store:           store,
		ipBlockCache:    newIPBlockCache(store),
		allowlistLookup: allowlist.NewLookup([]allowlist.Entry{{CIDR: "198.51.100.8/32"}}),
	}
	handler := server.allowlistMiddleware(server.ipBlockMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	tests := []struct {
		name   string
		remote string
		status int
	}{
		{name: "blocked address in network", remote: "198.51.100.7:9000", status: http.StatusForbidden},
		{name: "allowlisted address bypasses block", remote: "198.51.100.8:9000", status: http.StatusNoContent},
		{name: "other address reaches handler", remote: "203.0.113.8:9000", status: http.StatusNoContent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/resource", nil)
			request.RemoteAddr = test.remote
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("response status = %d, want %d; body=%q", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestIPBlockMiddlewareRejectsWithConfiguredJSONMessage(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now().UTC()
	key, ip, cidr, err := storage.NormalizeIPBlock("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIPBlock(ctx, storage.IPBlock{IP: ip, Type: "permanent", Reason: "test", BlockedAt: now, OffenseCount: 1}, key); err != nil {
		t.Fatal(err)
	}
	if cidr != "" {
		t.Fatalf("host block CIDR = %q, want empty", cidr)
	}
	server := &Server{options: Options{ServerSettings: map[string]any{"security.ip_block.enabled": true}, BlocklistsAction: "reject", BlocklistsRejectMessage: "Denied"}, store: store, ipBlockCache: newIPBlockCache(store)}
	handler := server.ipBlockMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("blocked request reached handler") }))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil)
	request.RemoteAddr = "203.0.113.7:8000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || response.Body.String() == "" || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("API block response = %d, %q, content-type %q", response.Code, response.Body.String(), response.Header().Get("Content-Type"))
	}
}
