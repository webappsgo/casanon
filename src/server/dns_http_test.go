package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	resolverdns "github.com/webappsgo/casanon/src/dns"
)

type dnsBackendFunc func(context.Context, []byte) ([]byte, error)

func (f dnsBackendFunc) Exchange(ctx context.Context, packet []byte) ([]byte, error) {
	return f(ctx, packet)
}

func TestDNSQueryServesGETAndPOSTWireMessages(t *testing.T) {
	resolver := resolverdns.New(resolverdns.Options{Clearnet: dnsBackendFunc(func(_ context.Context, packet []byte) ([]byte, error) {
		response := append([]byte(nil), packet...)
		binary.BigEndian.PutUint16(response[2:4], 0x8180)
		return response, nil
	})})
	handler := New(Options{DNSResolver: resolver})
	query := dnsWireQuery("example.com")
	for _, test := range []struct {
		name    string
		request *http.Request
	}{
		{
			name:    "GET",
			request: httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(query), nil),
		},
		{
			name: "POST",
			request: func() *http.Request {
				request := httptest.NewRequest(http.MethodPost, "/dns-query", strings.NewReader(string(query)))
				request.Header.Set("Content-Type", "application/dns-message; charset=binary")
				return request
			}(),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, test.request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/dns-message" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("DoH response = %d, headers %v", response.Code, response.Header())
			}
			if !bytes.Equal(response.Body.Bytes()[12:], query[12:]) {
				t.Fatalf("response question differs: %x", response.Body.Bytes())
			}
			if binary.BigEndian.Uint16(response.Body.Bytes()[2:4])&0x800f != 0x8000 {
				t.Fatalf("response flags = %04x, want response bit and NOERROR", binary.BigEndian.Uint16(response.Body.Bytes()[2:4]))
			}
		})
	}
}

func TestDNSQueryRejectsUnavailableResolverAndInvalidRequests(t *testing.T) {
	tests := []struct {
		name    string
		handler http.Handler
		request *http.Request
		status  int
	}{
		{
			name:    "resolver unavailable",
			handler: New(Options{}),
			request: httptest.NewRequest(http.MethodGet, "/dns-query?dns=AAABAAABAAAAAAAB", nil),
			status:  http.StatusServiceUnavailable,
		},
		{
			name:    "missing query",
			handler: New(Options{DNSResolver: resolverdns.New(resolverdns.Options{})}),
			request: httptest.NewRequest(http.MethodGet, "/dns-query", nil),
			status:  http.StatusBadRequest,
		},
		{
			name:    "invalid query encoding",
			handler: New(Options{DNSResolver: resolverdns.New(resolverdns.Options{})}),
			request: httptest.NewRequest(http.MethodGet, "/dns-query?dns=not%2Bbase64", nil),
			status:  http.StatusBadRequest,
		},
		{
			name:    "oversized query",
			handler: New(Options{DNSResolver: resolverdns.New(resolverdns.Options{})}),
			request: httptest.NewRequest(http.MethodGet, "/dns-query?dns="+strings.Repeat("A", base64.RawURLEncoding.EncodedLen(maxDNSMessageBytes)+1), nil),
			status:  http.StatusRequestEntityTooLarge,
		},
		{
			name:    "wrong media type",
			handler: New(Options{DNSResolver: resolverdns.New(resolverdns.Options{})}),
			request: httptest.NewRequest(http.MethodPost, "/dns-query", strings.NewReader("query")),
			status:  http.StatusUnsupportedMediaType,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler.ServeHTTP(response, test.request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d; body = %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestDNSQueryReturnsWireFormatSERVFAILWhenNoBackendIsAvailable(t *testing.T) {
	handler := New(Options{DNSResolver: resolverdns.New(resolverdns.Options{})})
	query := dnsWireQuery("example.com")
	request := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(query))
	request.Header.Set("Content-Type", "application/dns-message")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/dns-message" {
		t.Fatalf("DoH response = %d, content type %q", response.Code, response.Header().Get("Content-Type"))
	}
	if len(response.Body.Bytes()) < 4 || binary.BigEndian.Uint16(response.Body.Bytes()[2:4])&0x000f != 2 {
		t.Fatalf("DNS response flags = %x, want SERVFAIL", response.Body.Bytes())
	}
}

func TestDNSQueryEnforcesSourceRanges(t *testing.T) {
	ranges, err := resolverdns.ParseSourceRanges([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	resolver := resolverdns.New(resolverdns.Options{SourceRanges: ranges, Clearnet: dnsBackendFunc(func(_ context.Context, packet []byte) ([]byte, error) {
		response := append([]byte(nil), packet...)
		binary.BigEndian.PutUint16(response[2:4], 0x8180)
		return response, nil
	})})
	handler := New(Options{DNSResolver: resolver, DNSAllowClient: resolver.AllowsSource})
	request := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(dnsWireQuery("example.com")), nil)
	request.RemoteAddr = "198.51.100.4:50000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("rejected DoH status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func dnsWireQuery(name string) []byte {
	packet := make([]byte, 12)
	binary.BigEndian.PutUint16(packet[:2], 0x1234)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	return append(packet, 0, 0, 1, 0, 1)
}
