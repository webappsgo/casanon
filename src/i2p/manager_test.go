package i2p

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type deadlineErrorConn struct {
	bytes.Buffer
	deadlineErr error
}

func (c *deadlineErrorConn) Close() error                     { return nil }
func (c *deadlineErrorConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *deadlineErrorConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *deadlineErrorConn) SetDeadline(time.Time) error      { return c.deadlineErr }
func (c *deadlineErrorConn) SetReadDeadline(time.Time) error  { return c.deadlineErr }
func (c *deadlineErrorConn) SetWriteDeadline(time.Time) error { return c.deadlineErr }
func (c *deadlineErrorConn) Read([]byte) (int, error)         { return 0, errors.New("unexpected read") }

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

func TestSAMCommandFailsWhenDeadlineCannotBeSet(t *testing.T) {
	want := errors.New("deadline unavailable")
	conn := &deadlineErrorConn{deadlineErr: want}
	_, err := samCommand(conn, bufio.NewReader(conn), time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if !errors.Is(err, want) {
		t.Fatalf("SAM command error = %v, want deadline error", err)
	}
	if conn.Len() != 0 {
		t.Fatal("SAM command was written without an enforced deadline")
	}
}

func TestSAMProviderStartsEepsiteAndOpensI2PStreams(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	private := testPrivateDestination()
	backendReady := atomic.Bool{}
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveFakeSAM(connection, private, func() bool { return backendReady.Load() })
		}
	}()

	root := t.TempDir()
	manager, err := New(Config{
		Enabled: true, SAMAddress: listener.Addr().String(),
		ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "log"),
		OnBackendReady: func(net.Listener) { backendReady.Store(true) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := manager.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Close() }()
	if err := manager.Health(ctx); err != nil {
		t.Fatalf("I2P liveness probe: %v", err)
	}
	resolved, err := manager.LookupDestination(ctx, "sample.i2p")
	if err != nil || resolved != private {
		t.Fatalf("I2P naming lookup = %q, err = %v", resolved, err)
	}
	if _, err := manager.LookupDestination(ctx, "missing.i2p"); err != ErrUnknownName {
		t.Fatalf("unknown I2P name error = %v", err)
	}
	state := manager.Snapshot()
	if !state.Enabled || !state.Running || state.State != "running" || state.Provider != ProviderSAM || !strings.HasSuffix(state.Hostname, ".b32.i2p") {
		t.Fatalf("I2P state = %#v", state)
	}
	initialHostname := state.Hostname
	backend := manager.BackendListener()
	if backend == nil || backend.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatalf("backend listener = %v", backend)
	}
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	key, err := os.ReadFile(keyPath)
	if err != nil || string(key) != private {
		t.Fatalf("persisted key = %q, err = %v", key, err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("key file mode = %v, err = %v", keyInfo.Mode().Perm(), err)
	}
	hostname, err := os.ReadFile(filepath.Join(root, "data", "i2p", "site", "hostname"))
	if err != nil || strings.TrimSpace(string(hostname)) != state.Hostname {
		t.Fatalf("hostname file = %q, err = %v", hostname, err)
	}
	if err := manager.Restart(ctx); err != nil {
		t.Fatalf("restart I2P manager: %v", err)
	}
	if restarted := manager.Snapshot(); restarted.State != "running" || restarted.Hostname != initialHostname {
		t.Fatalf("I2P state after restart = %#v", restarted)
	}
}

func TestDestinationAddressUsesI2PBase64AndCertificateLength(t *testing.T) {
	private := testPrivateDestination()
	destination, err := destinationBytes(private)
	if err != nil {
		t.Fatal(err)
	}
	if len(destination) != 391 {
		t.Fatalf("destination length = %d, want 391", len(destination))
	}
	address := b32Address(destination)
	if len(address) != 60 || !strings.HasSuffix(address, ".b32.i2p") {
		t.Fatalf("destination address = %q", address)
	}
	decoded, err := i2pBase64.DecodeString(private)
	if err != nil || len(decoded) <= len(destination) || decoded[391] != 0xfb || decoded[392] != 0xff {
		t.Fatalf("I2P base64 round trip, length=%d, err=%v", len(decoded), err)
	}
}

func TestDisabledAndMissingProviderDoNotCreateBackend(t *testing.T) {
	manager, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(context.Background()); err != ErrDisabled {
		t.Fatalf("disabled start error = %v", err)
	}
	if manager.BackendListener() != nil {
		t.Fatal("disabled I2P allocated a backend listener")
	}

	root := t.TempDir()
	manager, err = New(Config{Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "log")})
	if err != nil {
		t.Fatal(err)
	}
	if state := manager.Snapshot(); state.State != "disabled" || state.Provider != ProviderNone {
		t.Fatalf("missing provider initial state = %+v", state)
	}
	if err := manager.Start(context.Background()); err != ErrNoProvider {
		t.Fatalf("missing provider error = %v", err)
	}
	if manager.BackendListener() != nil {
		t.Fatal("missing provider allocated a backend listener")
	}
}

func TestConfiguredI2PProviderIsStartingBeforeBackgroundStartup(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "i2pd")
	if err := os.WriteFile(binary, []byte("provider"), 0700); err != nil {
		t.Fatal(err)
	}
	manager, err := New(Config{
		Enabled: true, Binary: binary,
		ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "log"),
	})
	if err != nil {
		t.Fatal(err)
	}
	state := manager.Snapshot()
	if !state.Enabled || state.Running || state.State != "starting" || state.Provider != ProviderI2PD || state.BinaryPath != binary {
		t.Fatalf("configured provider initial state = %+v", state)
	}
}

func TestRemoveIdentityOnlyRemovesDestinationFiles(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "data", "i2p", "site")
	if err := os.MkdirAll(site, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"site-keys.dat", "hostname"} {
		if err := os.WriteFile(filepath.Join(site, name), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(site, "unrelated")
	if err := os.WriteFile(marker, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := New(Config{Enabled: true, ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "log")})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.removeIdentity(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("unrelated I2P data was removed: %v", err)
	}
	for _, name := range []string{"site-keys.dat", "hostname"} {
		if _, err := os.Stat(filepath.Join(site, name)); !os.IsNotExist(err) {
			t.Fatalf("identity file %s remains, error=%v", name, err)
		}
	}
}

func TestRegenerateRequiresAnAvailableProviderBeforeRemovingIdentity(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "data", "i2p", "site")
	if err := os.MkdirAll(site, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(site, "site-keys.dat")
	if err := os.WriteFile(keyPath, []byte(testPrivateDestination()), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := New(Config{
		Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: "127.0.0.1:1",
		ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), LogDir: filepath.Join(root, "log"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Regenerate(context.Background()); err != ErrNoProvider {
		t.Fatalf("regenerate without provider error = %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("existing destination key was removed without an available provider: %v", err)
	}
}

func TestMonitorRetryDelayContinuesAtTheCap(t *testing.T) {
	delay := 30 * time.Second
	for _, want := range []time.Duration{60 * time.Second, 120 * time.Second, 120 * time.Second, 120 * time.Second} {
		delay = nextMonitorRetryDelay(delay)
		if delay != want {
			t.Fatalf("next monitor retry delay = %s, want %s", delay, want)
		}
	}
}

func testPrivateDestination() string {
	data := make([]byte, 400)
	for index := range data {
		data[index] = byte(index)
	}
	binary.BigEndian.PutUint16(data[385:387], 4)
	data[391] = 0xfb
	data[392] = 0xff
	return i2pBase64.EncodeToString(data)
}

func serveFakeSAM(connection net.Conn, private string, backendReady func() bool) {
	defer func() { _ = connection.Close() }()
	reader := bufio.NewReader(connection)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "HELLO "):
			_, _ = io.WriteString(connection, "HELLO REPLY RESULT=OK VERSION=3.3\n")
		case strings.HasPrefix(line, "DEST GENERATE "):
			_, _ = io.WriteString(connection, "DEST REPLY PUB=public PRIV="+private+"\n")
		case strings.HasPrefix(line, "SESSION CREATE "):
			if strings.Contains(line, "DESTINATION=PRIV=") {
				_, _ = io.WriteString(connection, "SESSION STATUS RESULT=INVALID_KEY\n")
				return
			}
			_, _ = io.WriteString(connection, "SESSION STATUS RESULT=OK\n")
		case strings.HasPrefix(line, "STREAM FORWARD "):
			if !strings.Contains(line, "SILENT=true") || strings.Contains(line, "127.0.0.1") == false || !backendReady() {
				_, _ = io.WriteString(connection, "STREAM STATUS RESULT=I2P_ERROR\n")
				return
			}
			_, _ = io.WriteString(connection, "STREAM STATUS RESULT=OK\n")
		case strings.HasPrefix(line, "NAMING LOOKUP "):
			if strings.Contains(line, "NAME=missing.i2p") {
				_, _ = io.WriteString(connection, "NAMING REPLY RESULT=KEY_NOT_FOUND NAME=missing.i2p\n")
			} else {
				_, _ = io.WriteString(connection, "NAMING REPLY RESULT=OK NAME=sample.i2p VALUE="+private+"\n")
			}
		case line == "QUIT":
			_, _ = io.WriteString(connection, "QUIT REPLY RESULT=OK\n")
		default:
			return
		}
	}
}
