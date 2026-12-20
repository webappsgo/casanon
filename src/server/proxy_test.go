package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/tor"
)

func TestAlwaysTrustedProxyRangesAndListenSubnet(t *testing.T) {
	trust := newProxyTrust(nil, "192.0.2.25:8080")
	for _, address := range []string{
		"127.4.5.6",
		"::1",
		"10.4.5.6",
		"172.20.5.6",
		"192.168.4.5",
		"fc00::5",
		"169.254.10.20",
		"fe80::5",
		"192.0.2.200",
	} {
		if !trust.isTrustedAddress(netip.MustParseAddr(address)) {
			t.Errorf("always-trusted address %s was rejected", address)
		}
	}
	if trust.isTrustedAddress(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("unlisted public proxy was trusted")
	}
	if trust.isTrustedAddress(netip.MustParseAddr("::ffff:192.0.2.25")) != trust.isTrustedAddress(netip.MustParseAddr("192.0.2.25")) {
		t.Fatal("IPv4-mapped proxy address did not normalize to IPv4")
	}
}

func TestForwardedSchemeAndHostRequireOriginalTrustedPeer(t *testing.T) {
	trust := newProxyTrust([]string{"203.0.113.0/24"}, "10.0.0.2:8080")
	handler := proxyPeerMiddleware(trust, "auto", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(requestScheme(r) + " " + resolvedRequestOrigin(r)))
	}))
	for _, test := range []struct {
		name       string
		peer       string
		forwarded  string
		wantOrigin string
	}{
		{name: "trusted edge", peer: "203.0.113.7:443", forwarded: "https", wantOrigin: "https https://public.example"},
		{name: "untrusted peer", peer: "198.51.100.8:443", forwarded: "https", wantOrigin: "http http://app.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
			request.RemoteAddr = test.peer
			request.Header.Set("X-Forwarded-Proto", test.forwarded)
			request.Header.Set("X-Forwarded-Host", "public.example")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := strings.TrimSpace(response.Body.String()); got != test.wantOrigin {
				t.Fatalf("resolved origin = %q, want %q", got, test.wantOrigin)
			}
		})
	}
}

func TestBuildURLStripsDefaultPortsAndKeepsNonDefaultPorts(t *testing.T) {
	trust := newProxyTrust([]string{"203.0.113.0/24"}, "10.0.0.2:8080")
	for _, test := range []struct {
		name      string
		url       string
		clearHost bool
		want      string
	}{
		{name: "http default port", url: "http://example.com:80/path", want: "http://example.com/path"},
		{name: "https default port", url: "https://example.com:443/path", want: "https://example.com/path"},
		{name: "non-default port", url: "http://example.com:8080/path", want: "http://example.com:8080/path"},
		{name: "no host", url: "http://example.com/path", clearHost: true, want: "/path"},
		{name: "untrusted host", url: "http://example.com/path", want: "/path"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.url, nil)
			if test.name != "untrusted host" {
				request.RemoteAddr = "203.0.113.7:443"
				if !test.clearHost {
					request.Header.Set("X-Forwarded-Host", request.URL.Host)
					if port := request.URL.Port(); port != "" {
						request.Header.Set("X-Forwarded-Port", port)
					}
				}
			}
			var got string
			handler := proxyPeerMiddleware(trust, "auto", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = BuildURL(r, "/path")
			}))
			handler.ServeHTTP(httptest.NewRecorder(), request)
			if got != test.want {
				t.Fatalf("BuildURL = %q, want %q", got, test.want)
			}
		})
	}
}

func TestBuildURLUsesConfiguredDomainAndRejectsUnownedHost(t *testing.T) {
	t.Setenv("DOMAIN", "gateway.example,other.example")
	trust := newProxyTrust(nil, "10.0.0.2:8080")
	for _, test := range []struct {
		host string
		want string
	}{
		{host: "gateway.example:8080", want: "http://gateway.example:8080/path"},
		{host: "attacker.example", want: "http://gateway.example/path"},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/", nil)
		var got string
		handler := proxyPeerMiddleware(trust, "auto", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = BuildURL(r, "/path")
		}))
		handler.ServeHTTP(httptest.NewRecorder(), request)
		if got != test.want {
			t.Errorf("BuildURL with Host %q = %q, want %q", test.host, got, test.want)
		}
	}
}

func TestProxyTrustUsesOriginalPeerAfterRemoteAddressRewrite(t *testing.T) {
	trust := newProxyTrust([]string{"203.0.113.0/24"}, "10.0.0.2:8080")
	handler := proxyPeerMiddleware(trust, "auto", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "198.51.100.8:443"
		_, _ = w.Write([]byte(requestScheme(r)))
	}))
	request := httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
	request.RemoteAddr = "203.0.113.7:443"
	request.Header.Set("X-Forwarded-Proto", "https")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := strings.TrimSpace(response.Body.String()); got != "https" {
		t.Fatalf("scheme after peer rewrite = %q, want https", got)
	}
}

func TestForwardedSchemeValuesAreValidated(t *testing.T) {
	for _, test := range []struct {
		header string
		value  string
		want   string
		valid  bool
	}{
		{header: "X-Forwarded-Proto", value: "HTTPS", want: "https", valid: true},
		{header: "X-Forwarded-Proto", value: "http, https", want: "http", valid: true},
		{header: "X-Forwarded-Ssl", value: "on", want: "https", valid: true},
		{header: "Front-End-Https", value: "off", want: "http", valid: true},
		{header: "X-Forwarded-Proto", value: "javascript", valid: false},
	} {
		got, valid := forwardedScheme(test.header, test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("forwardedScheme(%q, %q) = %q, %t; want %q, %t", test.header, test.value, got, valid, test.want, test.valid)
		}
	}
}

func TestTorRequestsUseHTTPURLsAndSecureCookies(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
	request.RemoteAddr = "tor:16909060"
	request.Host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion:80"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "clearnet.example")
	var gotScheme, gotOrigin string
	var gotSecure bool
	handler := torRequestMiddleware(func() tor.State {
		return tor.State{Running: true, OnionHostname: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"}
	}, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotScheme = requestScheme(r)
		gotOrigin = resolvedRequestOrigin(r)
		gotSecure = secureCookie(r)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if gotScheme != "http" || gotOrigin != "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion" || !gotSecure {
		t.Fatalf("Tor request values: scheme=%q origin=%q secure_cookie=%t", gotScheme, gotOrigin, gotSecure)
	}

	request.Host = "spoofed.onion"
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if gotScheme != "http" || gotOrigin != "http://spoofed.onion" || gotSecure {
		t.Fatalf("unmatched onion request was classified as Tor: scheme=%q origin=%q secure_cookie=%t", gotScheme, gotOrigin, gotSecure)
	}
}

func TestClientAddressWalksOnlyTrustedProxyChains(t *testing.T) {
	tests := []struct {
		name    string
		trusted []string
		peer    string
		header  string
		pinned  string
		value   string
		want    string
	}{
		{name: "direct peer ignores header", peer: "198.51.100.8:443", header: "X-Forwarded-For", value: "203.0.113.9", want: "198.51.100.8"},
		{name: "trusted peer with no listed proxy hops", trusted: []string{"203.0.113.0/24"}, peer: "203.0.113.7:443", header: "X-Forwarded-For", value: "1.2.3.4, 198.51.100.7", want: "198.51.100.7"},
		{name: "skip trusted intermediate", trusted: []string{"203.0.113.0/24", "198.51.100.7"}, peer: "203.0.113.7:443", header: "X-Forwarded-For", value: "192.0.2.9, 198.51.100.7", want: "192.0.2.9"},
		{name: "invalid nearest hop falls back to peer", trusted: []string{"203.0.113.0/24"}, peer: "203.0.113.7:443", header: "X-Forwarded-For", value: "192.0.2.9, unknown", want: "203.0.113.7"},
		{name: "RFC 7239 quoted IPv6 port", trusted: []string{"203.0.113.0/24"}, peer: "203.0.113.7:443", header: "Forwarded", value: `for="[2001:DB8::5]:4711";proto=https`, want: "2001:db8::5"},
		{name: "pinned header ignores alternatives", trusted: []string{"203.0.113.0/24"}, peer: "203.0.113.7:443", header: "X-Real-IP", pinned: "x-real-ip", value: "192.0.2.3", want: "192.0.2.3"},
		{name: "custom pinned header", trusted: []string{"203.0.113.0/24"}, peer: "203.0.113.7:443", header: "X-Client-Address", pinned: "x-client-address", value: "192.0.2.4", want: "192.0.2.4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trust := newProxyTrust(test.trusted, "10.0.0.2:8080")
			header := test.pinned
			if header == "" {
				header = "auto"
			}
			handler := proxyPeerMiddleware(trust, header, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(clientIP(r)))
			}))
			request := httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
			request.RemoteAddr = test.peer
			request.Header.Set(test.header, test.value)
			if test.pinned != "" {
				request.Header.Set("X-Forwarded-For", "192.0.2.99")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := strings.TrimSpace(response.Body.String()); got != test.want {
				t.Fatalf("client IP = %q, want %q", got, test.want)
			}
		})
	}
}

func TestProxySettingsUpdateChangesClientIPResolutionImmediately(t *testing.T) {
	trust := newProxyTrust(nil, "10.0.0.2:8080")
	handler := proxyPeerMiddleware(trust, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(clientIP(r)))
	}))
	request := httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
	request.RemoteAddr = "203.0.113.7:443"
	request.Header.Set("X-Real-IP", "192.0.2.3")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := strings.TrimSpace(response.Body.String()); got != "203.0.113.7" {
		t.Fatalf("untrusted peer client IP = %q", got)
	}

	trust.updateSettings([]string{"203.0.113.0/24"}, "x-real-ip")
	request = httptest.NewRequest(http.MethodGet, "http://app.example/", nil)
	request.RemoteAddr = "203.0.113.7:443"
	request.Header.Set("X-Real-IP", "192.0.2.3")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := strings.TrimSpace(response.Body.String()); got != "192.0.2.3" {
		t.Fatalf("updated proxy client IP = %q, want 192.0.2.3", got)
	}
}
