package logging

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSyslogTargetDefaultsAndUnixSockets(t *testing.T) {
	tests := []struct {
		name, address, transport, network, target string
	}{
		{"udp default", "logs.example.test", "udp", "udp", "logs.example.test:514"},
		{"tcp default", "logs.example.test", "tcp", "tcp", "logs.example.test:514"},
		{"tls default", "logs.example.test", "tls", "tcp", "logs.example.test:6514"},
		{"explicit port", "logs.example.test:5514", "tcp", "tcp", "logs.example.test:5514"},
		{"ipv6 default", "[2001:db8::1]", "udp", "udp", "[2001:db8::1]:514"},
		{"unix datagram", "/run/syslog.sock", "udp", "unixgram", "/run/syslog.sock"},
		{"unix stream", "/run/syslog.sock", "tcp", "unix", "/run/syslog.sock"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			network, target, err := syslogTarget(test.address, test.transport)
			if err != nil || network != test.network || target != test.target {
				t.Fatalf("syslogTarget() = %q, %q, %v", network, target, err)
			}
		})
	}
	if _, _, err := syslogTarget("/run/syslog.sock", "tls"); err == nil {
		t.Fatal("TLS accepted a Unix socket")
	}
	for _, address := range []string{"", "host:0", "host:00", "host:000", "host:bad", "host/path", "host@evil"} {
		if _, _, err := syslogTarget(address, "tcp"); err == nil {
			t.Errorf("syslogTarget(%q) accepted an invalid address", address)
		}
	}
}

func TestSyslogFrameCountsUTF8Bytes(t *testing.T) {
	message := "<14>1 2026-12-23T00:00:00Z host casanon 1 - - café"
	frame := syslogFrame(message)
	if !strings.HasPrefix(frame, "51 ") || !strings.HasSuffix(frame, message) {
		t.Fatalf("octet-counted frame = %q", frame)
	}
}

func TestSyslogTCPUsesOctetCountedFrames(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	serverErrors := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErrors <- acceptErr
			return
		}
		defer connection.Close()
		reader := bufio.NewReader(connection)
		lengthText, readErr := reader.ReadString(' ')
		if readErr != nil {
			serverErrors <- readErr
			return
		}
		length, parseErr := strconv.Atoi(strings.TrimSpace(lengthText))
		if parseErr != nil {
			serverErrors <- parseErr
			return
		}
		message := make([]byte, length)
		if _, readErr = io.ReadFull(reader, message); readErr != nil {
			serverErrors <- readErr
			return
		}
		received <- string(message)
	}()
	sink := &SyslogSink{config: SyslogConfig{Transport: "tcp", AppName: "casanon"}, network: "tcp", target: listener.Addr().String(), facility: syslogFacilities["user"]}
	want := sink.format(syslogLine{level: slog.LevelInfo, message: "framed", time: time.Date(2026, time.December, 23, 0, 0, 0, 0, time.UTC)})
	if err := sink.sendOnce([]syslogLine{{level: slog.LevelInfo, message: "framed", time: time.Date(2026, time.December, 23, 0, 0, 0, 0, time.UTC)}}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != want {
			t.Fatalf("TCP syslog message = %q, want %q", got, want)
		}
	case err := <-serverErrors:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for framed syslog message")
	}
}

func TestSyslogTLSRequiresPeerVerificationAndTLS12ByDefault(t *testing.T) {
	configuration, err := syslogTLSConfig(SyslogConfig{TLSVerifyPeer: true}, "logs.example.test:6514")
	if err != nil {
		t.Fatal(err)
	}
	if configuration.MinVersion != tls.VersionTLS12 || configuration.ServerName != "logs.example.test" || configuration.InsecureSkipVerify {
		t.Fatalf("TLS defaults = %#v", configuration)
	}
}

func TestSyslogTLSFilesStayUnderSSLRootAndClientKeyMustBePrivate(t *testing.T) {
	root := t.TempDir()
	sslDir := filepath.Join(root, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside.pem", filepath.Join(root, "outside.pem")} {
		if _, err := syslogTLSFile(root, path); err == nil {
			t.Errorf("syslogTLSFile accepted path %q outside the ssl root", path)
		}
	}
	certificate := filepath.Join(sslDir, "client.pem")
	key := filepath.Join(sslDir, "client-key.pem")
	if err := os.WriteFile(certificate, []byte("not-used-before-key-mode-check"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("private"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := syslogTLSConfig(SyslogConfig{ConfigDir: root, TLSVerifyPeer: true, TLSClientCertFile: "client.pem", TLSClientKeyFile: "client-key.pem"}, "logs.example.test:6514")
	if err == nil || !strings.Contains(err.Error(), "mode 0600") {
		t.Fatalf("TLS client key permission error = %v", err)
	}
}

func TestSyslogFormatUsesRFC5424AndRedactsStructuredData(t *testing.T) {
	sink := &SyslogSink{config: SyslogConfig{AppName: "casanon", Secrets: []string{"top-secret"}}, facility: syslogFacilities["user"]}
	line := syslogLine{
		level: slog.LevelError, message: "request failed with top-secret",
		time:  time.Date(2026, time.December, 23, 12, 13, 14, 0, time.UTC),
		attrs: []slog.Attr{slog.String("event", "database.failed"), slog.String("reason", `bad"]`), slog.String("token", "top-secret")},
	}
	message := sink.format(line)
	if !strings.HasPrefix(message, `<11>1 2026-12-23T12:13:14Z `) || !strings.Contains(message, ` casanon `) || !strings.Contains(message, ` database.failed [casanon@32473 reason=`) {
		t.Fatalf("RFC 5424 header/structured data is malformed: %q", message)
	}
	if !strings.Contains(message, `bad\"\]`) || !strings.Contains(message, `[REDACTED]`) || strings.Contains(message, "top-secret") {
		t.Fatalf("syslog message leaked or failed to escape data: %q", message)
	}
}

func TestSyslogHandlerForwardsDebugOnlyWhenConfigured(t *testing.T) {
	for _, test := range []struct {
		name                      string
		forward, active, expected bool
	}{
		{name: "switch disabled", forward: false, active: true, expected: false},
		{name: "debug mode inactive", forward: true, active: false, expected: false},
		{name: "switch and debug mode active", forward: true, active: true, expected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			sink := &SyslogSink{config: SyslogConfig{Enabled: true, ForwardDebug: test.forward, DebugActive: test.active}, queue: make(chan syslogLine, 1)}
			logger := slog.New(sink.Handler(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelInfo})))
			logger.Debug("debug record")
			if got := len(sink.queue); (got > 0) != test.expected {
				t.Fatalf("queued debug record count = %d, switch = %t, active = %t", got, test.forward, test.active)
			}
		})
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestSyslogSinkDropsNewestWhenQueueIsFull(t *testing.T) {
	sink := &SyslogSink{config: SyslogConfig{Enabled: true}, queue: make(chan syslogLine, 1)}
	sink.queue <- syslogLine{message: "old"}
	sink.enqueue(syslogLine{message: "new", time: time.Now()})
	if sink.Dropped() != 1 || (<-sink.queue).message != "old" {
		t.Fatal("full queue did not retain the old record and count the drop")
	}
}

func TestSyslogHandlerPreservesInfoForLocalLogger(t *testing.T) {
	var local strings.Builder
	sink := &SyslogSink{config: SyslogConfig{Enabled: true, ForwardDebug: false}, queue: make(chan syslogLine, 1)}
	logger := slog.New(sink.Handler(slog.NewTextHandler(&local, nil)))
	logger.Info("ready")
	if !strings.Contains(local.String(), "msg=ready") || len(sink.queue) != 1 {
		t.Fatalf("local output %q, queue length %d", local.String(), len(sink.queue))
	}
}

func TestSyslogCloseDisabledSinkIsSafe(t *testing.T) {
	if err := (&SyslogSink{}).Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
