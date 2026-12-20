package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminBlockedIPsAPIWorkflow(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin := createInviteAPITestAdmin(t, store, "blocked-ip-admin", "blocked-ip@example.test")
	token, err := store.CreateAdminToken(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler := New(Options{Store: store, AdminPath: "administration"})
	base := "/api/v1/server/administration/security/blocked-ips"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, base, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d, want %d", unauthenticated.Code, http.StatusUnauthorized)
	}
	response := request(http.MethodGet, base, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"blocks":[]`) {
		t.Fatalf("empty list response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base, `{"ip":"198.51.100.9","reason":"abuse","duration":"1h"}`)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"type":"temporary"`) {
		t.Fatalf("create response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base, `{"ip":"198.51.100.9"}`)
	if response.Code != http.StatusConflict {
		t.Fatalf("duplicate create status = %d, want %d: %s", response.Code, http.StatusConflict, response.Body.String())
	}
	response = request(http.MethodGet, base+"/198.51.100.9", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "abuse") {
		t.Fatalf("detail response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPatch, base+"/198.51.100.9", `{"extend":"2h"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("extend response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPatch, base+"/198.51.100.9", `{"permanent":true}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"type":"permanent"`) {
		t.Fatalf("make permanent response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base, `{"ip":"203.0.113.0/24"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("CIDR create response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base+"/bulk", `{"action":"unblock","ips":["198.51.100.9","203.0.113.0/24","192.0.2.10"]}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"unblocked":2`) || !strings.Contains(response.Body.String(), `"not_found":["192.0.2.10/32"]`) {
		t.Fatalf("bulk unblock response = %d: %s", response.Code, response.Body.String())
	}
	response = request(http.MethodPost, base+"/bulk", `{"action":"delete","ips":["192.0.2.1"]}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid bulk action status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	response = request(http.MethodPost, base, `{"ip":"bad"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid address status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	response = request(http.MethodDelete, base+"/192.0.2.8", "")
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing delete status = %d, want %d", response.Code, http.StatusNotFound)
	}
	response = request(http.MethodGet, base+"/not-an-ip", "")
	if response.Code != http.StatusNotFound {
		t.Fatalf("invalid detail status = %d, want %d", response.Code, http.StatusNotFound)
	}
	response = request(http.MethodGet, base+"/export?format=csv", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV export response = %d, Content-Type=%q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	response = request(http.MethodGet, base+"/export?format=json", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("JSON export response = %d, Content-Type=%q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	response = request(http.MethodPut, base, `{}`)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
}

func TestParseIPBlockDuration(t *testing.T) {
	tests := []struct {
		value string
		want  time.Duration
		valid bool
	}{
		{value: "1m", want: time.Minute, valid: true},
		{value: "24h", want: 24 * time.Hour, valid: true},
		{value: "365d", want: 365 * 24 * time.Hour, valid: true},
		{value: "0m"},
		{value: "1s"},
		{value: "366d"},
		{value: "999999999999999999999d"},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			got, err := parseIPBlockDuration(test.value)
			if test.valid {
				if err != nil || got != test.want {
					t.Fatalf("parseIPBlockDuration(%q) = %s, %v; want %s", test.value, got, err, test.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("parseIPBlockDuration(%q) = %s, want error", test.value, got)
			}
		})
	}
}
