package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxConcurrent       = 128
	defaultMaxHeaderBytes      = 64 << 10
	defaultMaxRequestBytes     = 10 << 20
	defaultMaxResponseHeader   = 64 << 10
	maxMaxConcurrent           = 65536
	maxMaxHeaderBytes          = 1 << 20
	maxMaxRequestBytes         = 64 << 20
	maxMaxResponseHeaderBytes  = 1 << 20
	defaultIdleConnectionLimit = 128
)

// Network is the overlay selected for a destination host.
type Network string

const (
	NetworkTor Network = "tor"
	NetworkI2P Network = "i2p"
)

// Dialer opens a destination connection through the network represented by
// its field in Options. Implementations must never fall back to direct egress.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Options configures isolated destination dialers and bounded request handling.
// Tor handles both .onion and clearnet hosts; I2P handles .i2p hosts.
type Options struct {
	Tor           Dialer
	I2P           Dialer
	AllowedSource func(string) bool

	MaxConcurrent      int
	MaxHeaderBytes     int
	MaxRequestBytes    int64
	MaxResponseHeaders int64
}

// Proxy is an HTTP forward proxy with no direct-network fallback.
type Proxy struct {
	options   Options
	transport *http.Transport
	semaphore chan struct{}
	closeOnce sync.Once
}

// New creates an HTTP forward proxy. Missing network dialers fail closed with
// a gateway error instead of using the host's default resolver or route.
func New(options Options) *Proxy {
	options.MaxConcurrent = boundedInt(options.MaxConcurrent, defaultMaxConcurrent, maxMaxConcurrent)
	options.MaxHeaderBytes = boundedInt(options.MaxHeaderBytes, defaultMaxHeaderBytes, maxMaxHeaderBytes)
	options.MaxRequestBytes = boundedInt64(options.MaxRequestBytes, defaultMaxRequestBytes, maxMaxRequestBytes)
	options.MaxResponseHeaders = boundedInt64(options.MaxResponseHeaders, defaultMaxResponseHeader, maxMaxResponseHeaderBytes)
	proxy := &Proxy{options: options, semaphore: make(chan struct{}, options.MaxConcurrent)}
	proxy.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            proxy.dialContext,
		MaxIdleConns:           defaultIdleConnectionLimit,
		MaxIdleConnsPerHost:    defaultIdleConnectionLimit,
		MaxConnsPerHost:        options.MaxConcurrent,
		IdleConnTimeout:        90 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: options.MaxResponseHeaders,
	}
	return proxy
}

// CloseIdleConnections closes pooled upstream connections.
func (p *Proxy) CloseIdleConnections() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
	})
}

// RouteForHost returns the egress network for a DNS name. Only a final label
// of onion or i2p selects an overlay; all other names use Tor.
func RouteForHost(host string) Network {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch {
	case strings.HasSuffix(host, ".onion"):
		return NetworkTor
	case strings.HasSuffix(host, ".i2p"):
		return NetworkI2P
	default:
		return NetworkTor
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p == nil || r == nil {
		http.Error(w, "Proxy is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if p.options.AllowedSource != nil && !p.options.AllowedSource(r.RemoteAddr) {
		http.Error(w, "Proxy access is denied.", http.StatusForbidden)
		return
	}
	if !withinHeaderLimit(r, p.options.MaxHeaderBytes) {
		http.Error(w, "Request headers are too large.", http.StatusRequestHeaderFieldsTooLarge)
		return
	}
	select {
	case p.semaphore <- struct{}{}:
		defer func() { <-p.semaphore }()
	case <-r.Context().Done():
		return
	default:
		http.Error(w, "Proxy is busy.", http.StatusServiceUnavailable)
		return
	}

	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	p.forwardHTTP(w, r)
}

func (p *Proxy) forwardHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || !r.URL.IsAbs() || !strings.EqualFold(r.URL.Scheme, "http") || r.URL.Opaque != "" {
		http.Error(w, "An absolute-form HTTP URL is required.", http.StatusBadRequest)
		return
	}
	if r.ContentLength > p.options.MaxRequestBytes {
		http.Error(w, "The request body is too large.", http.StatusRequestEntityTooLarge)
		return
	}
	_, err := destinationAuthority(r.URL, "80", false)
	if err != nil {
		http.Error(w, "The destination is invalid.", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	clonedURL := *r.URL
	out.URL = &clonedURL
	out.RequestURI = ""
	out.Host = r.URL.Host
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Forwarded")
	out.Header.Del("X-Forwarded-For")
	out.Header.Del("X-Real-IP")
	out.Header.Del("X-Client-IP")
	if r.Body == nil || r.Body == http.NoBody {
		out.Body = http.NoBody
		out.ContentLength = 0
	} else {
		out.Body = http.MaxBytesReader(w, r.Body, p.options.MaxRequestBytes)
	}
	out.TransferEncoding = nil

	proxy := httputil.ReverseProxy{
		Transport: p.transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			targetURL := *request.In.URL
			request.Out.URL = &targetURL
			request.Out.Host = targetURL.Host
			request.Out.Header.Del("Proxy-Authorization")
			request.Out.Header.Del("Forwarded")
			request.Out.Header.Del("X-Forwarded-For")
			request.Out.Header.Del("X-Real-IP")
			request.Out.Header.Del("X-Client-IP")
		},
		ErrorHandler: func(response http.ResponseWriter, _ *http.Request, err error) {
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				http.Error(response, "The request body is too large.", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(response, "The upstream request failed.", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, out)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Connection tunneling is unavailable.", http.StatusInternalServerError)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "CONNECT requests cannot include a body.", http.StatusBadRequest)
		return
	}
	authority := r.URL.Host
	if authority == "" {
		authority = r.Host
	}
	address, err := destinationAuthority(&url.URL{Host: authority}, "", true)
	if err != nil {
		http.Error(w, "The destination is invalid.", http.StatusBadRequest)
		return
	}
	upstream, err := p.dialContext(r.Context(), "tcp", address)
	if err != nil {
		http.Error(w, "The upstream connection failed.", http.StatusBadGateway)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := io.WriteString(buffered, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	if err := buffered.Flush(); err != nil {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	bridge(r.Context(), client, buffered.Reader, upstream)
}

func (p *Proxy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("unsupported proxy transport")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, errors.New("invalid proxy destination")
	}
	var dialer Dialer
	switch RouteForHost(host) {
	case NetworkI2P:
		dialer = p.options.I2P
	case NetworkTor:
		dialer = p.options.Tor
	}
	if dialer == nil {
		return nil, errors.New("destination network is unavailable")
	}
	return dialer.DialContext(ctx, network, address)
}

// DialContext opens a destination using the proxy's overlay routing policy.
func (p *Proxy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p == nil {
		return nil, errors.New("proxy is unavailable")
	}
	return p.dialContext(ctx, network, address)
}

func destinationAuthority(target *url.URL, defaultPort string, requirePort bool) (string, error) {
	if target == nil || target.User != nil || target.Host == "" || strings.ContainsAny(target.Host, "\r\n\t ") {
		return "", errors.New("invalid authority")
	}
	host := target.Hostname()
	if host == "" {
		return "", errors.New("missing host")
	}
	port := target.Port()
	if port == "" {
		if strings.HasSuffix(target.Host, ":") || requirePort {
			return "", errors.New("port is required")
		}
		port = defaultPort
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", errors.New("invalid port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(portNumber, 10)), nil
}

func withinHeaderLimit(r *http.Request, limit int) bool {
	size := len(r.Method) + len(r.RequestURI) + len(r.Host)
	for name, values := range r.Header {
		size += len(name)
		for _, value := range values {
			size += len(value)
			if size > limit {
				return false
			}
		}
		if size > limit {
			return false
		}
	}
	return size <= limit
}

func bridge(ctx context.Context, client net.Conn, bufferedClient io.Reader, upstream net.Conn) {
	var closeBoth sync.Once
	closeConnections := func() {
		closeBoth.Do(func() {
			_ = client.Close()
			_ = upstream.Close()
		})
	}
	stopCancellation := context.AfterFunc(ctx, closeConnections)
	defer stopCancellation()
	defer closeConnections()

	done := make(chan struct{}, 2)
	copyStream := func(destination net.Conn, source io.Reader) {
		_, err := io.Copy(destination, source)
		if closeWriter, ok := destination.(interface{ CloseWrite() error }); ok {
			if closeErr := closeWriter.CloseWrite(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			closeConnections()
		}
		done <- struct{}{}
	}
	go copyStream(upstream, bufferedClient)
	go copyStream(client, upstream)
	<-done
	<-done
}

func boundedInt(value, fallback, maximum int) int {
	if value <= 0 {
		return fallback
	}
	if value > maximum {
		return maximum
	}
	return value
}

func boundedInt64(value, fallback, maximum int64) int64 {
	if value <= 0 {
		return fallback
	}
	if value > maximum {
		return maximum
	}
	return value
}

var _ http.Handler = (*Proxy)(nil)
