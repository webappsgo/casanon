package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type dialerFunc func(context.Context, string, string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

type hijackWriter struct {
	header http.Header
	conn   net.Conn
	status int
	body   strings.Builder
}

func (w *hijackWriter) Header() http.Header {
	return w.header
}

func (w *hijackWriter) Write(data []byte) (int, error) {
	return w.body.Write(data)
}

func (w *hijackWriter) WriteHeader(status int) {
	w.status = status
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	reader := bufio.NewReader(w.conn)
	writer := bufio.NewWriter(w.conn)
	return w.conn, bufio.NewReadWriter(reader, writer), nil
}

func TestRouteForHostUsesExactFinalOverlayLabel(t *testing.T) {
	for _, test := range []struct {
		host string
		want Network
	}{
		{host: "service.onion", want: NetworkTor},
		{host: "SERVICE.ONION.", want: NetworkTor},
		{host: "node.i2p", want: NetworkI2P},
		{host: "node.i2p.", want: NetworkI2P},
		{host: "onion.example", want: NetworkTor},
		{host: "node.i2p.example", want: NetworkTor},
		{host: "example.com", want: NetworkTor},
	} {
		if got := RouteForHost(test.host); got != test.want {
			t.Errorf("RouteForHost(%q) = %q, want %q", test.host, got, test.want)
		}
	}
}

func TestProxyRejectsDisallowedSourceBeforeRouting(t *testing.T) {
	proxy := New(Options{
		AllowedSource: func(remote string) bool { return remote == "198.51.100.7:1234" },
	})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "192.0.2.8:4567"
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("disallowed source status = %d, want 403", response.Code)
	}
}

func TestForwardHTTPUsesOnlyInjectedNetworkDialer(t *testing.T) {
	for _, test := range []struct {
		host    string
		network Network
	}{
		{host: "example.com", network: NetworkTor},
		{host: "service.onion", network: NetworkTor},
		{host: "node.i2p", network: NetworkI2P},
	} {
		t.Run(test.host, func(t *testing.T) {
			var selected Network
			var destination string
			makeDialer := func(route Network) Dialer {
				return dialerFunc(func(_ context.Context, network, address string) (net.Conn, error) {
					selected = route
					destination = address
					client, peer := net.Pipe()
					go func() {
						defer func() { _ = peer.Close() }()
						request, err := http.ReadRequest(bufio.NewReader(peer))
						if err != nil {
							return
						}
						_, _ = io.Copy(io.Discard, request.Body)
						_, _ = io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					}()
					if network != "tcp" || address != net.JoinHostPort(test.host, "80") {
						_ = client.Close()
						t.Errorf("dial destination = %s %s", network, address)
					}
					return client, nil
				})
			}
			p := New(Options{Tor: makeDialer(NetworkTor), I2P: makeDialer(NetworkI2P)})
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/resource?x=1", nil)
			response := httptest.NewRecorder()
			p.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Body.String() != "ok" {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			if selected != test.network || destination != net.JoinHostPort(test.host, "80") {
				t.Fatalf("selected route = %q %q", selected, destination)
			}
		})
	}
}

func TestForwardHTTPDoesNotLeakProxyCredentialsOrForwardingHeaders(t *testing.T) {
	var received *http.Request
	dial := dialerFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer func() { _ = peer.Close() }()
			received, _ = http.ReadRequest(bufio.NewReader(peer))
			if received != nil {
				_, _ = io.Copy(io.Discard, received.Body)
				_, _ = io.WriteString(peer, "HTTP/1.1 204 No Content\r\n\r\n")
			}
		}()
		return client, nil
	})
	p := New(Options{Tor: dial})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.Header.Set("Proxy-Authorization", "Basic secret")
	request.Header.Set("Forwarded", "for=192.0.2.5")
	request.Header.Set("X-Forwarded-For", "192.0.2.5")
	request.Header.Set("X-Real-IP", "192.0.2.5")
	request.Host = "attacker.example"
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if received == nil {
		t.Fatal("upstream received no request")
	}
	for _, name := range []string{"Proxy-Authorization", "Forwarded", "X-Forwarded-For", "X-Real-IP"} {
		if value := received.Header.Get(name); value != "" {
			t.Errorf("upstream received %s = %q", name, value)
		}
	}
	if received.Host != "example.com" {
		t.Errorf("upstream Host = %q, want request-target authority", received.Host)
	}
}

func TestForwardHTTPRejectsInvalidAndOversizedRequestsBeforeDial(t *testing.T) {
	dialed := false
	p := New(Options{
		Tor: dialerFunc(func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, io.EOF
		}),
		MaxRequestBytes: 3,
	})
	for _, test := range []struct {
		name    string
		request *http.Request
		status  int
	}{
		{
			name:    "origin form",
			request: httptest.NewRequest(http.MethodGet, "/relative", nil),
			status:  http.StatusBadRequest,
		},
		{
			name:    "unsupported scheme",
			request: httptest.NewRequest(http.MethodGet, "https://example.com/", nil),
			status:  http.StatusBadRequest,
		},
		{
			name:    "oversized body",
			request: httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("four")),
			status:  http.StatusRequestEntityTooLarge,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			p.ServeHTTP(response, test.request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
		})
	}
	if dialed {
		t.Fatal("invalid request triggered an upstream dial")
	}
}

func TestForwardHTTPBoundsUnknownLengthRequestBodyWhileStreaming(t *testing.T) {
	p := New(Options{
		MaxRequestBytes: 3,
		Tor: dialerFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
			client, peer := net.Pipe()
			go func() {
				defer func() { _ = peer.Close() }()
				request, err := http.ReadRequest(bufio.NewReader(peer))
				if err == nil {
					_, _ = io.Copy(io.Discard, request.Body)
				}
			}()
			return client, nil
		}),
	})
	request := httptest.NewRequest(http.MethodPost, "http://example.com/", strings.NewReader("four"))
	request.ContentLength = -1
	request.TransferEncoding = []string{"chunked"}
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d; body = %q", response.Code, http.StatusRequestEntityTooLarge, response.Body.String())
	}
}

func TestForwardHTTPUsesBoundedHeaderError(t *testing.T) {
	p := New(Options{MaxHeaderBytes: 1})
	request := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusRequestHeaderFieldsTooLarge)
	}
}

func TestMissingNetworkDialerFailsClosed(t *testing.T) {
	p := New(Options{Tor: dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("must not be called")
	})})
	request := httptest.NewRequest(http.MethodGet, "http://node.i2p/", nil)
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), "must not be called") {
		t.Fatalf("response = %d %q", response.Code, response.Body.String())
	}
}

func TestConnectUsesSelectedOverlayAndBridgesBytes(t *testing.T) {
	clientConn, proxyConn := net.Pipe()
	var selected Network
	dial := dialerFunc(func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "node.i2p:443" {
			return nil, fmt.Errorf("unexpected dial target %s %s", network, address)
		}
		selected = NetworkI2P
		proxySide, targetSide := net.Pipe()
		go func() {
			defer func() { _ = targetSide.Close() }()
			payload := make([]byte, 5)
			if _, err := io.ReadFull(targetSide, payload); err == nil && string(payload) == "hello" {
				_, _ = io.WriteString(targetSide, "world")
			}
		}()
		return proxySide, nil
	})
	p := New(Options{I2P: dial})
	request := httptest.NewRequest(http.MethodConnect, "http://proxy.example/", nil)
	request.URL = &url.URL{Host: "node.i2p:443"}
	request.Host = "node.i2p:443"
	writer := &hijackWriter{header: make(http.Header), conn: proxyConn}
	finished := make(chan struct{})
	go func() {
		p.ServeHTTP(writer, request)
		close(finished)
	}()
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(clientConn)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, "200 Connection Established") {
		t.Fatalf("CONNECT status = %q, error = %v", status, err)
	}
	if line, err := reader.ReadString('\n'); err != nil || line != "\r\n" {
		t.Fatalf("CONNECT header terminator = %q, error = %v", line, err)
	}
	if _, err := io.WriteString(clientConn, "hello"); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 5)
	if _, err := io.ReadFull(reader, response); err != nil || string(response) != "world" {
		t.Fatalf("tunnel response = %q, error = %v", response, err)
	}
	if selected != NetworkI2P {
		t.Fatalf("selected route = %q, want %q", selected, NetworkI2P)
	}
	_ = clientConn.Close()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT handler did not close after the client disconnected")
	}
}

func TestConnectRejectsInvalidAuthorityWithoutDial(t *testing.T) {
	clientConn, proxyConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = proxyConn.Close() }()
	dialed := false
	p := New(Options{Tor: dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, io.EOF
	})})
	request := httptest.NewRequest(http.MethodConnect, "http://proxy.example/", nil)
	request.URL = &url.URL{Host: "example.com:not-a-port"}
	request.Host = "example.com:not-a-port"
	writer := &hijackWriter{header: make(http.Header), conn: proxyConn}
	p.ServeHTTP(writer, request)
	if dialed {
		t.Fatal("invalid CONNECT authority triggered an upstream dial")
	}
	if writer.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body = %q", writer.status, http.StatusBadRequest, writer.body.String())
	}
}

func TestConnectDoesNotFallBackWhenOverlayDialerIsMissing(t *testing.T) {
	clientConn, proxyConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = proxyConn.Close() }()
	torDialed := false
	p := New(Options{Tor: dialerFunc(func(context.Context, string, string) (net.Conn, error) {
		torDialed = true
		return nil, io.EOF
	})})
	request := httptest.NewRequest(http.MethodConnect, "http://proxy.example/", nil)
	request.URL = &url.URL{Host: "node.i2p:443"}
	request.Host = "node.i2p:443"
	writer := &hijackWriter{header: make(http.Header), conn: proxyConn}
	p.ServeHTTP(writer, request)
	if torDialed || writer.status != http.StatusBadGateway {
		t.Fatalf("Tor dialed = %t; CONNECT status = %d, want no fallback and %d", torDialed, writer.status, http.StatusBadGateway)
	}
}
