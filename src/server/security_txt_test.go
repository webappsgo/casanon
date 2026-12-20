package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/i2p"
	"github.com/webappsgo/casanon/src/tor"
)

func TestSecurityTxtUsesRequestOriginAndValidExpiry(t *testing.T) {
	handler := New(Options{TrustedProxies: []string{"192.0.2.0/24"}})
	request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	request.Header.Set("X-Forwarded-Host", "security.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.RemoteAddr = "192.0.2.15:443"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("GET security.txt = %d, %q", response.Code, response.Header().Get("Content-Type"))
	}
	body := response.Body.String()
	for _, expected := range []string{
		"Contact: https://github.com/webappsgo/casanon/security/advisories/new\n",
		"Policy: https://security.example.test/server/security/policy\n",
		"Expires: ",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("security.txt missing %q: %s", expected, body)
		}
	}
	var expiry string
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "Expires: ") {
			expiry = strings.TrimPrefix(line, "Expires: ")
		}
	}
	parsed, err := time.Parse(time.RFC3339, expiry)
	if err != nil || !parsed.After(time.Now().UTC()) {
		t.Fatalf("Expires = %q, parse error %v", expiry, err)
	}
}

func TestSecurityTxtI2PVariantOmitsClearnetContactsAndUsesI2POrigin(t *testing.T) {
	override := filepath.Join(t.TempDir(), "security.txt")
	if err := os.WriteFile(override, []byte("Contact: https://clearnet.example.test/report\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{
		SecurityTxtFile: override,
		ContactEnabled:  true,
		ContactSettings: map[string]any{"contact.security.email": "security@example.test"},
		ServerSettings:  map[string]any{"web.security.report_url": "https://github.com/webappsgo/casanon/security/advisories/new"},
		I2PEnabled:      true,
		I2PStatus: func() i2p.State {
			return i2p.State{Enabled: true, Running: true, State: "running", Hostname: "canonical.b32.i2p"}
		},
	})
	request := httptest.NewRequest(http.MethodGet, "http://alias.b32.i2p/.well-known/security.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("I2P security.txt = %d: %s", response.Code, body)
	}
	for _, forbidden := range []string{"github.com", "mailto:", "security@example.test", "alias.b32.i2p"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("I2P security.txt contains forbidden value %q: %s", forbidden, body)
		}
	}
	for _, expected := range []string{"http://canonical.b32.i2p/server/contact?security_id=", "http://canonical.b32.i2p/server/security/policy"} {
		if !strings.Contains(body, expected) {
			t.Errorf("I2P security.txt missing %q: %s", expected, body)
		}
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "http://alias.b32.i2p/api/v1/server/security", nil)
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	apiBody := apiResponse.Body.String()
	if apiResponse.Code != http.StatusOK || strings.Contains(apiBody, "github.com") || strings.Contains(apiBody, "clearnet.example.test") || strings.Contains(apiBody, "mailto:") || strings.Contains(apiBody, "security@example.test") || !strings.Contains(apiBody, "canonical.b32.i2p") {
		t.Fatalf("I2P security overview API has incorrect contacts or URLs: %d %s", apiResponse.Code, apiBody)
	}
}

func TestSecurityTxtTorVariantOmitsClearnetContact(t *testing.T) {
	handler := New(Options{
		TorExpose:       true,
		TorContactEmail: "onion-contact@example.test",
		ContactEnabled:  true,
		ContactSettings: map[string]any{"contact.security.email": "security@example.test"},
		ServerSettings:  map[string]any{"web.security.report_url": "https://github.com/webappsgo/casanon/security/advisories/new"},
		TorStatus: func() tor.State {
			return tor.State{Running: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
		},
	})
	request := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/.well-known/security.txt", nil)
	request.RemoteAddr = "tor:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, "security.example") || strings.Contains(body, "github.com/webappsgo/casanon") {
		t.Fatalf("Tor security.txt exposed clearnet data: status=%d body=%q", response.Code, body)
	}
	for _, expected := range []string{
		"Contact: http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/server/contact?security_id=",
		"Contact: mailto:onion-contact@example.test\n",
		"Policy: http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/server/security/policy\n",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("Tor security.txt missing %q: %s", expected, body)
		}
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/server/security", nil)
	pageRequest.RemoteAddr = "tor:1234"
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, pageRequest)
	pageBody := pageResponse.Body.String()
	if strings.Contains(pageBody, "github.com/webappsgo/casanon/security/advisories/new") || strings.Contains(pageBody, "mailto:security@example.test") || !strings.Contains(pageBody, "mailto:onion-contact@example.test") {
		t.Fatalf("Tor security overview has incorrect contacts: %s", pageBody)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/api/v1/server/security", nil)
	apiRequest.RemoteAddr = "tor:1234"
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	apiBody := apiResponse.Body.String()
	if apiResponse.Code != http.StatusOK || strings.Contains(apiBody, "github.com/webappsgo/casanon/security/advisories/new") || strings.Contains(apiBody, "security@example.test") || !strings.Contains(apiBody, "onion-contact@example.test") || !strings.Contains(apiBody, "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion") {
		t.Fatalf("Tor security overview API has incorrect contacts or URLs: %d %s", apiResponse.Code, apiBody)
	}
}

func TestSecurityTxtHeadAndUnsupportedMethods(t *testing.T) {
	handler := New(Options{})
	request := httptest.NewRequest(http.MethodHead, "/.well-known/security.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("HEAD security.txt = %d body %q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/.well-known/security.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST security.txt = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
}

func TestSecurityTxtOmitsUnsafeTorEmail(t *testing.T) {
	handler := New(Options{
		TorContactEmail: "security@example.test\nExpires: 2099-01-01T00:00:00Z",
		TorStatus: func() tor.State {
			return tor.State{Running: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
		},
	})
	request := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/.well-known/security.txt", nil)
	request.RemoteAddr = "tor:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "mailto:") || strings.Contains(response.Body.String(), "2099-") {
		t.Fatalf("unsafe Tor email was rendered in security.txt: %q", response.Body.String())
	}
}

func TestSecurityTxtUsesOperatorOverride(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "web", ".well-known", "security.txt")
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	const override = "Contact: https://security.example.test/report\nPolicy: https://security.example.test/policy\nExpires: 2030-01-01T00:00:00Z\n"
	if err := os.WriteFile(filename, []byte(override), 0600); err != nil {
		t.Fatal(err)
	}
	handler := New(Options{SecurityTxtFile: filename})
	request := httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != override {
		t.Fatalf("security.txt override = %d %q", response.Code, response.Body.String())
	}

	torHandler := New(Options{
		SecurityTxtFile: filename,
		TorStatus: func() tor.State {
			return tor.State{Running: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
		},
	})
	torRequest := httptest.NewRequest(http.MethodGet, "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion/.well-known/security.txt", nil)
	torRequest.RemoteAddr = "tor:1234"
	torResponse := httptest.NewRecorder()
	torHandler.ServeHTTP(torResponse, torRequest)
	if strings.Contains(torResponse.Body.String(), "security.example.test") || !strings.Contains(torResponse.Body.String(), ".onion") {
		t.Fatalf("Tor security.txt override leaked clearnet URLs: %q", torResponse.Body.String())
	}
}

func TestSecurityTxtMetadataReportsEffectiveSource(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "security.txt")
	server := &Server{options: Options{SecurityTxtFile: filename}}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	status, source := server.securityTxtMetadata(request)
	if status != "available" || source != "generated" {
		t.Fatalf("missing override metadata = %q, %q", status, source)
	}
	if err := os.WriteFile(filename, []byte("Contact: https://security.example.test/report\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status, source = server.securityTxtMetadata(request)
	if status != "available" || source != "operator file" {
		t.Fatalf("operator override metadata = %q, %q", status, source)
	}
}
