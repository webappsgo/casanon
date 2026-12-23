package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/ratelimit"
	serverbanner "github.com/webappsgo/casanon/src/server/banner"
	"github.com/webappsgo/casanon/src/storage"
)

func TestRateLimitPolicyLoadsConfiguredLimits(t *testing.T) {
	settings, err := config.ReadRateLimitSettings(writeConfigForRateLimitTest(t))
	if err != nil {
		t.Fatalf("ReadRateLimitSettings(): %v", err)
	}
	limits, err := rateLimitPolicy(settings)
	if err != nil {
		t.Fatalf("rateLimitPolicy(): %v", err)
	}
	if limits[ratelimit.Read] != (ratelimit.Limit{Requests: 240, Window: 2 * time.Minute}) {
		t.Fatalf("read limit = %+v", limits[ratelimit.Read])
	}
	if limits[ratelimit.AuthPrefix].Requests != 35 || limits[ratelimit.AuthGlobal].Requests != 2000 {
		t.Fatalf("authentication limits = prefix:%+v global:%+v", limits[ratelimit.AuthPrefix], limits[ratelimit.AuthGlobal])
	}
}

func writeConfigForRateLimitTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	contents := "limit:\n  read:\n    requests: 240\n    window: 120\n  auth_failures:\n    prefix_requests: 35\n    global_requests: 2000\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOperatorTokenBannerShowsOnlyNewToken(t *testing.T) {
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	first := serverbanner.Build(serverbanner.ServerBannerInfo{AppName: "casanon", Version: "test", AdminToken: token})
	if !strings.Contains(first.Groups[0][3].Plain, token) {
		t.Error("first-run banner did not display the generated operator token")
	}
	second := serverbanner.Build(serverbanner.ServerBannerInfo{AppName: "casanon", Version: "test"})
	if len(second.Groups[0]) != 4 {
		t.Fatalf("startup banner line count = %d, want 4", len(second.Groups[0]))
	}
	for _, line := range second.Groups[0] {
		if strings.Contains(line.Plain, token) {
			t.Error("startup banner displayed an existing operator token")
		}
	}
}

func TestCertificateHostnamePrefersConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "https://www.example.test:443/path,example.test")
	if got := certificateHostname(config.ServerConfig{FQDN: "internal.example.test"}); got != "www.example.test" {
		t.Fatalf("certificate hostname = %q, want www.example.test", got)
	}
	t.Setenv("DOMAIN", "")
	if got := certificateHostname(config.ServerConfig{FQDN: "internal.example.test."}); got != "internal.example.test" {
		t.Fatalf("fallback certificate hostname = %q, want internal.example.test", got)
	}
}

func TestRunServesHTTPSWithConfiguredCertificate(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	projectTempDir := os.Getenv("PROJECT_TMP_DIR")
	if projectTempDir == "" {
		t.Fatal("PROJECT_TMP_DIR is required for certificate test files")
	}
	runsDir := filepath.Join(projectTempDir, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		t.Fatal(err)
	}
	testDir, err := os.MkdirTemp(runsDir, "casanon-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(testDir) })
	sslDir := filepath.Join(testDir, "ssl", "local", "localhost")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(sslDir, "cert.pem")
	privateKeyPath := filepath.Join(sslDir, "key.pem")
	if err := os.WriteFile(certificatePath, certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, privateKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	configDir := testDir
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", Mode: "development", Version: "test",
			ConfigDir: configDir, DataDir: filepath.Join(testDir, "data"), FQDN: "localhost", DNSEnabled: false,
			SSLEnabled: true, SSLCert: "local/localhost/cert.pem", SSLKey: "local/localhost/key.pem",
		}, listener)
	}()
	roots := x509.NewCertPool()
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	roots.AddCert(certificate)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost",
		}},
	}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(time.Second)
	var response *http.Response
	for {
		response, err = client.Get("https://" + listener.Addr().String() + "/server/healthz")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("HTTPS request failed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		cancel()
		t.Fatalf("HTTPS health status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	for _, test := range []struct {
		name   string
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{name: "hybrid", want: tls.X25519MLKEM768},
		{name: "classical", curves: []tls.CurveID{tls.X25519}, want: tls.X25519},
	} {
		t.Run(test.name, func(t *testing.T) {
			connection, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", listener.Addr().String(), &tls.Config{
				MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost", CurvePreferences: test.curves,
			})
			if dialErr != nil {
				t.Fatalf("TLS dial: %v", dialErr)
			}
			defer func() {
				if err := connection.Close(); err != nil {
					t.Errorf("close connection: %v", err)
				}
			}()
			if got := connection.ConnectionState().CurveID; got != test.want {
				t.Fatalf("negotiated TLS group = %v, want %v", got, test.want)
			}
		})
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HTTPS server returned an error during shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HTTPS server did not shut down")
	}
}

func TestOpenAccessLoggerCreatesPrivateConfiguredFile(t *testing.T) {
	dir := t.TempDir()
	closer, writer, err := openAccessLogger(dir, "requests.log")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, "request\n"); err != nil {
		t.Fatal(err)
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "requests.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("access log mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(filepath.Join(dir, "requests.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "request\n" {
		t.Fatalf("access log contents = %q", contents)
	}
}

func TestRunServesAndShutsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dataDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", Mode: "development", Version: "test", DataDir: dataDir,
		}, listener)
	}()
	client := &http.Client{Timeout: 2 * time.Second}
	var response *http.Response
	for attempt := 0; attempt < 20; attempt++ {
		response, err = client.Get("http://" + listener.Addr().String() + "/server/healthz")
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		cancel()
		t.Fatalf("health status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRunServesHTTPProxyAndFailsClosedWithoutTor(t *testing.T) {
	logDir := t.TempDir()
	webListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = webListener.Close()
		t.Fatal(err)
	}
	proxyPort := strconv.Itoa(proxyProbe.Addr().(*net.TCPAddr).Port)
	_ = proxyProbe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", Mode: "development", Version: "test",
			DataDir:          logDir,
			LogDir:           logDir,
			HTTPProxyEnabled: true, HTTPProxyAddress: "127.0.0.1", HTTPProxyPort: proxyPort,
		}, webListener)
	}()
	defer cancel()
	proxyURL, err := url.Parse("http://127.0.0.1:" + proxyPort)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	defer client.CloseIdleConnections()
	deadline := time.Now().Add(time.Second)
	var response *http.Response
	for {
		response, err = client.Get("http://example.com/")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTP proxy did not become ready: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("HTTP proxy status without Tor = %d, want fail-closed 502", response.StatusCode)
	}
	accessLog, err := os.ReadFile(filepath.Join(logDir, "access.log"))
	if err != nil {
		t.Fatalf("read proxy access log: %v", err)
	}
	if !strings.Contains(string(accessLog), `"GET / HTTP/1.1" 502`) {
		t.Fatalf("proxy request was not recorded in the access log: %s", accessLog)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRunServesSOCKSListenerAndFailsClosedWithoutTor(t *testing.T) {
	webListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = webListener.Close()
		t.Fatal(err)
	}
	socksPort := strconv.Itoa(socksProbe.Addr().(*net.TCPAddr).Port)
	_ = socksProbe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	dataDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", Mode: "development", Version: "test",
			DataDir: dataDir, SOCKSEnabled: true, SOCKSAddress: "127.0.0.1", SOCKSPort: socksPort,
		}, webListener)
	}()
	defer cancel()
	var client net.Conn
	deadline := time.Now().Add(time.Second)
	for {
		client, err = net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", socksPort), 100*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SOCKS listener did not become ready: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting response = %v, error = %v", greeting, err)
	}
	request := []byte{5, 1, 0, 3, 11}
	request = append(request, "example.com"...)
	request = append(request, 0, 80)
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var connectReply [10]byte
	if _, err := io.ReadFull(client, connectReply[:]); err != nil || connectReply[1] == 0 {
		t.Fatalf("SOCKS CONNECT unexpectedly succeeded without Tor: %v, error = %v", connectReply, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRunServesDNSOverUDPAndTCP(t *testing.T) {
	udpProbe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udpProbe.LocalAddr().(*net.UDPAddr).Port
	tcpProbe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		_ = udpProbe.Close()
		t.Fatal(err)
	}
	_ = udpProbe.Close()
	_ = tcpProbe.Close()

	webListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dataDir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", DataDir: dataDir, DNSEnabled: true,
			DNSAddress: "127.0.0.1", DNSPort: strconv.Itoa(port),
			Mode: "development", Version: "test",
		}, webListener)
	}()
	defer cancel()
	webClient := &http.Client{Timeout: 100 * time.Millisecond}
	webDeadline := time.Now().Add(time.Second)
	for {
		response, requestErr := webClient.Get("http://" + webListener.Addr().String() + "/server/healthz")
		if requestErr == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			break
		}
		if time.Now().After(webDeadline) {
			t.Fatalf("web server did not become ready before DNS requests: %v", requestErr)
		}
		time.Sleep(10 * time.Millisecond)
	}

	udpClient, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = udpClient.SetDeadline(time.Now().Add(time.Second))
	if _, err := udpClient.Write([]byte{0x12, 0x34}); err != nil {
		_ = udpClient.Close()
		t.Fatal(err)
	}
	udpResponse := make([]byte, 12)
	if _, err := io.ReadFull(udpClient, udpResponse); err != nil {
		_ = udpClient.Close()
		t.Fatalf("read UDP DNS response: %v", err)
	}
	_ = udpClient.Close()
	if binary.BigEndian.Uint16(udpResponse[:2]) != 0x1234 || binary.BigEndian.Uint16(udpResponse[2:4])&0x000f != 1 {
		t.Fatalf("UDP DNS response = %x, want matching ID and FORMERR", udpResponse)
	}

	tcpClient, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	_ = tcpClient.SetDeadline(time.Now().Add(time.Second))
	if _, err := tcpClient.Write([]byte{0, 2, 0x12, 0x34}); err != nil {
		_ = tcpClient.Close()
		t.Fatal(err)
	}
	var frame [2]byte
	if _, err := io.ReadFull(tcpClient, frame[:]); err != nil {
		_ = tcpClient.Close()
		t.Fatalf("read TCP DNS frame: %v", err)
	}
	tcpResponse := make([]byte, binary.BigEndian.Uint16(frame[:]))
	if _, err := io.ReadFull(tcpClient, tcpResponse); err != nil {
		_ = tcpClient.Close()
		t.Fatalf("read TCP DNS response: %v", err)
	}
	_ = tcpClient.Close()
	if binary.BigEndian.Uint16(tcpResponse[:2]) != 0x1234 || binary.BigEndian.Uint16(tcpResponse[2:4])&0x000f != 1 {
		t.Fatalf("TCP DNS response = %x, want matching ID and FORMERR", tcpResponse)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server returned %v during shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRunServesDNSOverTLSWithConfiguredCertificate(t *testing.T) {
	projectTempDir := os.Getenv("PROJECT_TMP_DIR")
	if projectTempDir == "" {
		t.Fatal("PROJECT_TMP_DIR is required for certificate test files")
	}
	runsDir := filepath.Join(projectTempDir, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		t.Fatal(err)
	}
	testDir, err := os.MkdirTemp(runsDir, "casanon-dot-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(testDir) })
	sslDir := filepath.Join(testDir, "ssl", "local", "localhost")
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sslDir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	udpProbe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	tcpProbe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort)))
	if err != nil {
		_ = udpProbe.Close()
		t.Fatal(err)
	}
	_ = udpProbe.Close()
	_ = tcpProbe.Close()
	dotProbe, err := net.Listen("tcp", "127.0.0.1:853")
	if err != nil {
		t.Fatalf("DNS-over-TLS standard port is unavailable for integration test: %v", err)
	}
	_ = dotProbe.Close()
	webListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{
			Address: "127.0.0.1", Port: "0", Mode: "development", Version: "test",
			ConfigDir: testDir, DataDir: filepath.Join(testDir, "data"), FQDN: "localhost", DNSEnabled: true, DNSAddress: "127.0.0.1", DNSPort: strconv.Itoa(dnsPort),
			SSLCert: "local/localhost/cert.pem", SSLKey: "local/localhost/key.pem",
		}, webListener)
	}()
	defer cancel()
	roots := x509.NewCertPool()
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(certificate)
	var client *tls.Conn
	deadline := time.Now().Add(time.Second)
	for {
		client, err = tls.DialWithDialer(&net.Dialer{Timeout: 250 * time.Millisecond}, "tcp", "127.0.0.1:853", &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost"})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("DNS-over-TLS handshake failed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Write([]byte{0, 2, 0x12, 0x34}); err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	var frame [2]byte
	if _, err := io.ReadFull(client, frame[:]); err != nil {
		_ = client.Close()
		t.Fatalf("read DoT response frame: %v", err)
	}
	response := make([]byte, binary.BigEndian.Uint16(frame[:]))
	if _, err := io.ReadFull(client, response); err != nil {
		_ = client.Close()
		t.Fatalf("read DoT response: %v", err)
	}
	_ = client.Close()
	if binary.BigEndian.Uint16(response[:2]) != 0x1234 || binary.BigEndian.Uint16(response[2:4])&0x000f != 1 {
		t.Fatalf("DoT DNS response = %x, want matching ID and FORMERR", response)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server returned %v during shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRandomPortIsAvailableAndInRange(t *testing.T) {
	port, err := randomPort("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	value, err := net.ResolveTCPAddr("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	if value.Port < 64000 || value.Port > 64999 {
		t.Fatalf("port = %d, outside the required range", value.Port)
	}
}

func TestRunInitializesDatabaseAndPendingSetup(t *testing.T) {
	root := t.TempDir()
	port, err := randomPort("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	cfg := config.ServerConfig{
		Address: "127.0.0.1", Port: port, Mode: "development", Version: "test",
		ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"),
	}
	go func() {
		done <- runForTest(ctx, &cfg)
	}()
	setupPath := filepath.Join(root, "config", "setup_token.txt")
	client := &http.Client{Timeout: time.Second}
	deadline := time.After(5 * time.Second)
	for {
		if _, err := os.Stat(setupPath); err == nil {
			response, requestErr := client.Get("http://127.0.0.1:" + port + "/server/healthz")
			if requestErr == nil {
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				cancel()
				break
			}
		}
		select {
		case <-deadline:
			t.Fatal("Run did not create the pending setup token")
		case err := <-done:
			t.Fatalf("Run returned before setup initialization: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned an error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
	for _, path := range []string{
		setupPath,
		filepath.Join(root, "data", "db", "server.db"),
		filepath.Join(root, "data", "db", "users.db"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if path == filepath.Join(root, "config", "setup_token.txt") && info.Mode().Perm() != 0600 {
			t.Fatalf("setup token mode = %04o, want 0600", info.Mode().Perm())
		}
	}
	logInfo, err := os.Stat(filepath.Join(root, "data", "logs", "scheduler.log"))
	if err != nil {
		t.Fatalf("scheduler log was not created: %v", err)
	}
	if logInfo.Mode().Perm() != 0600 {
		t.Fatalf("scheduler log mode = %04o, want 0600", logInfo.Mode().Perm())
	}
	store, err := storage.Open(context.Background(), filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := store.SchedulerTasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 11 {
		t.Fatalf("registered scheduler tasks = %d, want 11", len(tasks))
	}
	for _, taskID := range []string{"update_check", "ip_block_cleanup", "security_cleanup", "geoip_update", "blocklist_update", "database_check", "health_probe", "keyserver_retry", "session_cleanup", "token_cleanup", "ssl_renewal"} {
		found := false
		for _, task := range tasks {
			if task.ID == taskID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("registered scheduler tasks omit %q", taskID)
		}
	}
}

func TestCertificateHealthStatusUsesExpiryWindow(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		expires time.Time
		want    string
	}{
		{name: "missing", want: "error"},
		{name: "expired", expires: now.Add(-time.Second), want: "error"},
		{name: "expires soon", expires: now.Add(6 * 24 * time.Hour), want: "degraded"},
		{name: "healthy", expires: now.Add(8 * 24 * time.Hour), want: "ok"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := certificateHealthStatus(test.expires, now); got != test.want {
				t.Fatalf("certificate health = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunRemovesStaleSetupTokenAfterPrimaryActivation(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(context.Background(), "steward", "steward@example.net", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(context.Background(), admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	setupPath := filepath.Join(configDir, "setup_token.txt")
	store, err = storage.Open(context.Background(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureSetupToken(setupPath); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	port, err := randomPort("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	cfg := config.ServerConfig{
		Address: "127.0.0.1", Port: port, Mode: "development", Version: "test",
		ConfigDir: configDir, DataDir: dataDir,
	}
	go func() {
		done <- runForTest(ctx, &cfg)
	}()
	deadline := time.After(5 * time.Second)
	for {
		if _, err := os.Lstat(setupPath); os.IsNotExist(err) {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Run returned before stale setup token cleanup: %v", err)
		case <-deadline:
			t.Fatal("Run did not remove the stale setup token")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned an error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop after cancellation")
	}
}
