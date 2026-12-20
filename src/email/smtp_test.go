package email

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestMessageUsesRFC5322AlternativeParts(t *testing.T) {
	transport, err := NewTransport(Config{Host: "mail.example.test", Port: 587, TLS: "auto", FromName: "Casanon Café", FromEmail: "no-reply@example.test", FQDN: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	data, from, recipient, err := transport.message(Message{To: "user@example.test", Subject: "Résumé", Text: "Plain text", HTML: "<p>Plain text</p>"})
	if err != nil {
		t.Fatal(err)
	}
	contents := string(data)
	for _, expected := range []string{"From:", "=?UTF-8?", "To: user@example.test\r\n", "Subject: =?UTF-8?", "Date:", "Message-ID: <", "MIME-Version: 1.0", "Auto-Submitted: auto-generated", "multipart/alternative", "Content-Type: text/plain; charset=UTF-8", "Content-Type: text/html; charset=UTF-8", "Plain text", "<p>Plain text</p>"} {
		if !strings.Contains(contents, expected) {
			t.Errorf("message missing %q: %s", expected, contents)
		}
	}
	if from != "no-reply@example.test" || recipient != "user@example.test" {
		t.Fatalf("envelope addresses = %q, %q", from, recipient)
	}
	message, err := mail.ReadMessage(strings.NewReader(strings.ReplaceAll(contents, "\r\n", "\n")))
	if err != nil {
		t.Fatalf("parse generated message: %v", err)
	}
	if got := message.Header.Get("Subject"); !strings.Contains(got, "?=") {
		t.Errorf("non-ASCII subject was not RFC 2047 encoded: %q", got)
	}
	decodedSubject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil || decodedSubject != "Résumé" {
		t.Errorf("decoded subject = %q, err %v", decodedSubject, err)
	}
	fromAddress, err := mail.ParseAddress(message.Header.Get("From"))
	if err != nil || fromAddress.Name != "Casanon Café" {
		t.Errorf("decoded From display name = %#v, err %v", fromAddress, err)
	}
	for _, line := range strings.Split(contents, "\r\n") {
		if len([]byte(line)) > 998 {
			t.Errorf("message line exceeds 998 octets: %d", len([]byte(line)))
		}
	}
}

func TestAutoTLSStartsWithEHLOThenUpgradesWhenOffered(t *testing.T) {
	certificate := testSMTPCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	observed := make(chan string, 1)
	serverDone := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		if _, err := fmt.Fprint(connection, "220 relay.example.test ESMTP\r\n"); err != nil {
			serverDone <- err
			return
		}
		command, err := reader.ReadString('\n')
		if err != nil {
			serverDone <- err
			return
		}
		observed <- command
		if _, err := fmt.Fprint(connection, "250-relay.example.test\r\n250-STARTTLS\r\n250 HELP\r\n"); err != nil {
			serverDone <- err
			return
		}
		command, err = reader.ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(command), "STARTTLS") {
			serverDone <- fmt.Errorf("expected STARTTLS, got %q: %w", command, err)
			return
		}
		if _, err := fmt.Fprint(connection, "220 Ready to start TLS\r\n"); err != nil {
			serverDone <- err
			return
		}
		secure := tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		if err := secure.Handshake(); err != nil {
			serverDone <- err
			return
		}
		reader = bufio.NewReader(secure)
		command, err = reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(strings.ToUpper(command), "EHLO ") {
			serverDone <- fmt.Errorf("expected post-TLS EHLO, got %q: %w", command, err)
			return
		}
		if _, err := fmt.Fprint(secure, "250 relay.example.test\r\n"); err != nil {
			serverDone <- err
			return
		}
		command, err = reader.ReadString('\n')
		if err == nil && strings.EqualFold(strings.TrimSpace(command), "QUIT") {
			_, err = fmt.Fprint(secure, "221 Bye\r\n")
		}
		serverDone <- err
	}()
	address := listener.Addr().(*net.TCPAddr)
	transport, err := NewTransport(Config{Host: "127.0.0.1", Port: address.Port, TLS: "auto", Timeout: 2 * time.Second})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = transport.Probe(ctx)
	cancel()
	if err != nil {
		t.Fatalf("SMTP probe with STARTTLS: %v", err)
	}
	if command := <-observed; !strings.HasPrefix(strings.ToUpper(command), "EHLO ") {
		t.Fatalf("first SMTP command was %q, want EHLO before STARTTLS", command)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("SMTP server protocol: %v", err)
	}
	_ = listener.Close()
}

func testSMTPCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "relay.example.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"relay.example.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestAutoTLSDoesNotSendTLSHelloBeforeEHLOOnPlainPorts(t *testing.T) {
	for _, port := range []int{25, 587} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		observed := make(chan string, 1)
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer func() { _ = connection.Close() }()
			_, _ = fmt.Fprint(connection, "220 relay.example.test ESMTP\r\n")
			command, readErr := bufio.NewReader(connection).ReadString('\n')
			if readErr != nil {
				return
			}
			observed <- command
			_, _ = fmt.Fprint(connection, "250-relay.example.test\r\n250 AUTH PLAIN\r\n")
			_, _ = bufio.NewReader(connection).ReadString('\n')
		}()
		address := listener.Addr().(*net.TCPAddr)
		transport, err := NewTransport(Config{Host: "127.0.0.1", Port: address.Port, Username: "relay-user", Password: "relay-password", TLS: "auto", Timeout: time.Second})
		if err != nil {
			_ = listener.Close()
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = transport.Probe(ctx)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
			t.Errorf("auto TLS on port %d error = %v, want STARTTLS refusal", port, err)
		}
		select {
		case command := <-observed:
			if !strings.HasPrefix(strings.ToUpper(command), "EHLO ") {
				t.Errorf("first SMTP bytes on port %d were not EHLO: %q", port, command)
			}
		case <-time.After(time.Second):
			t.Errorf("SMTP server on port %d received no EHLO", port)
		}
		_ = listener.Close()
		<-serverDone
	}
}

func TestMessageRejectsHeaderInjectionAndEmptyPlainText(t *testing.T) {
	transport, err := NewTransport(Config{Host: "mail.example.test", Port: 587, FromEmail: "no-reply@example.test", FQDN: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []Message{
		{To: "user@example.test\r\nBcc: attacker@example.test", Subject: "Hello", Text: "Body"},
		{To: "user@example.test", Subject: "Hello\nBcc: attacker@example.test", Text: "Body"},
		{To: "user@example.test", Subject: "Hello", Text: "  \n"},
	}
	for _, message := range cases {
		if _, _, _, err := transport.message(message); err == nil {
			t.Errorf("message accepted unsafe or empty input: %+v", message)
		}
	}
	unsafeName, err := NewTransport(Config{Host: "mail.example.test", Port: 587, FromName: "Casanon\r\nBcc: attacker@example.test", FromEmail: "no-reply@example.test", FQDN: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := unsafeName.message(Message{To: "user@example.test", Subject: "Hello", Text: "Body"}); err == nil {
		t.Fatal("message accepted a CR/LF in the sender display name")
	}
}

func TestSMTPPrivateAddressTLSVerificationPolicy(t *testing.T) {
	for _, host := range []string{"10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "127.0.0.1", "169.254.0.1", "::1", "fc00::1", "fe80::1"} {
		transport, err := NewTransport(Config{Host: host, Port: 465, TLS: "tls"})
		if err != nil {
			t.Fatal(err)
		}
		if !transport.tlsConfig().InsecureSkipVerify {
			t.Errorf("private address %q did not skip certificate name verification", host)
		}
	}
	for _, host := range []string{"8.8.8.8", "mail.example.test"} {
		transport, err := NewTransport(Config{Host: host, Port: 465, TLS: "tls"})
		if err != nil {
			t.Fatal(err)
		}
		if transport.tlsConfig().InsecureSkipVerify {
			t.Errorf("public address or hostname %q skipped certificate verification", host)
		}
	}
}

func TestSMTPImplicitTLSSelectionFollowsConfiguredModeAndPort(t *testing.T) {
	cases := []struct {
		name string
		port int
		mode string
		want bool
	}{
		{name: "auto on submission", port: 587, mode: "auto", want: false},
		{name: "auto on SMTP", port: 25, mode: "auto", want: false},
		{name: "auto on SMTPS", port: 465, mode: "auto", want: true},
		{name: "explicit TLS on SMTP", port: 25, mode: "tls", want: true},
		{name: "STARTTLS on SMTPS port", port: 465, mode: "starttls", want: false},
		{name: "plain mode", port: 465, mode: "none", want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			transport, err := NewTransport(Config{Host: "mail.example.test", Port: test.port, TLS: test.mode})
			if err != nil {
				t.Fatal(err)
			}
			if got := transport.implicitTLS(); got != test.want {
				t.Fatalf("implicitTLS() = %t, want %t", got, test.want)
			}
		})
	}
}
