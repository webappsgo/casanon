package tor

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cretz/bine/control"
)

func TestTorStopProcessHelper(t *testing.T) {
	if os.Getenv("CASANON_TOR_STOP_HELPER") != "1" {
		return
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestStopDoesNotBlockOnEventControlReader(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverConnections := make(chan net.Conn, 2)
	go func() {
		for range 2 {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			serverConnections <- conn
		}
	}()
	commandSocket, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	eventSocket, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	commandServer := <-serverConnections
	eventServer := <-serverConnections
	defer func() { _ = commandServer.Close() }()
	defer func() { _ = eventServer.Close() }()
	go func() {
		text := textproto.NewConn(eventServer)
		for {
			line, readErr := text.ReadLine()
			if readErr != nil {
				return
			}
			if strings.HasPrefix(line, "SETEVENTS ") || line == "QUIT" {
				_ = text.PrintfLine("250 OK")
			}
			if line == "QUIT" {
				return
			}
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTorStopProcessHelper$")
	cmd.Env = append(os.Environ(), "CASANON_TOR_STOP_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	go func() {
		text := textproto.NewConn(commandServer)
		for {
			line, readErr := text.ReadLine()
			if readErr != nil {
				return
			}
			if line == "SIGNAL SHUTDOWN" {
				_ = cmd.Process.Kill()
			}
			if strings.HasPrefix(line, "SIGNAL ") || line == "QUIT" {
				_ = text.PrintfLine("250 OK")
			}
			if line == "QUIT" {
				return
			}
		}
	}()
	eventControl := control.NewConn(textproto.NewConn(eventSocket))
	if err := eventControl.AddEventListener(make(chan control.Event, 1), control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		t.Fatal(err)
	}
	eventContext, cancelEvents := context.WithCancel(context.Background())
	eventsDone := make(chan struct{})
	go func() {
		_ = eventControl.HandleEvents(eventContext)
		close(eventsDone)
	}()
	manager := &Manager{
		cmd: cmd, done: done, control: control.NewConn(textproto.NewConn(commandSocket)),
		controlSocket: commandSocket, eventsControl: eventControl, eventsSocket: eventSocket,
		cancelEvents: cancelEvents,
	}
	stopContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := manager.Stop(stopContext); err != nil {
		t.Fatal(err)
	}
	select {
	case <-eventsDone:
	case <-time.After(time.Second):
		t.Fatal("Tor event reader did not stop")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Tor child did not exit")
	}
}

func TestRenderTorrcKeepsHiddenServiceAndOutboundListenersIsolated(t *testing.T) {
	config := renderTorrc(Config{BackendPort: 64231, VirtualPort: 80, UseNetwork: true}, "/var/lib/casanon/tor")
	for _, expected := range []string{
		"ControlPort 127.0.0.1:auto",
		"DNSPort 127.0.0.1:auto",
		"SocksPort 127.0.0.1:auto",
		"SocksPolicy accept 127.0.0.1",
		"ExitRelay 0",
		"ExitPolicy reject *:*",
		"ORPort 0",
		"DirPort 0",
		"PublishServerDescriptor 0",
		"HiddenServiceVersion 3",
		"HiddenServicePort 80 127.0.0.1:64231",
		"HiddenServiceExportCircuitID haproxy",
	} {
		if !strings.Contains(config, expected) {
			t.Errorf("torrc missing %q", expected)
		}
	}
	for _, forbidden := range []string{"9050", "9051", "0.0.0.0:"} {
		if strings.Contains(config, forbidden) {
			t.Errorf("torrc contains non-isolated listener %q", forbidden)
		}
	}
}

func TestRenderTorrcDisablesOutboundListenerWhenUnused(t *testing.T) {
	config := renderTorrc(Config{BackendPort: 64231, VirtualPort: 80}, "/var/lib/casanon/tor")
	if !strings.Contains(config, "SocksPort 0\n") {
		t.Fatal("torrc did not disable the outbound SOCKS listener")
	}
	if strings.Contains(config, "SocksPolicy") {
		t.Fatal("torrc configured SOCKS policy while SOCKS was disabled")
	}
}

func TestRenderTorrcQuotesCompletePaths(t *testing.T) {
	config := renderTorrc(Config{BackendPort: 64231, VirtualPort: 80}, "/data/casanon/site data/tor")
	for _, expected := range []string{
		`DataDirectory "/data/casanon/site data/tor"`,
		`ControlPortWriteToFile "/data/casanon/site data/tor/control_port"`,
		`HiddenServiceDir "/data/casanon/site data/tor/site"`,
	} {
		if !strings.Contains(config, expected) {
			t.Errorf("torrc missing complete quoted path %q in:\n%s", expected, config)
		}
	}
}

func TestNewWritesPrivateTorConfigurationAndDataDirectories(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	if _, err := New(Config{
		Binary: os.Args[0], ConfigDir: configDir, DataDir: dataDir,
		BackendPort: 64231, VirtualPort: 80,
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(configDir, "tor"),
		filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "tor", "site"),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Errorf("directory %s mode = %04o, want 0700", path, info.Mode().Perm())
		}
	}
	torrc := filepath.Join(configDir, "tor", "torrc")
	info, err := os.Stat(torrc)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("torrc mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestNewRejectsIncompleteConfigurationAndUnresolvableBinary(t *testing.T) {
	root := t.TempDir()
	for _, cfg := range []Config{
		{DataDir: filepath.Join(root, "data"), BackendPort: 80, VirtualPort: 80},
		{ConfigDir: filepath.Join(root, "config"), BackendPort: 80, VirtualPort: 80},
		{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), BackendPort: 0, VirtualPort: 80},
		{ConfigDir: filepath.Join(root, "config"), DataDir: filepath.Join(root, "data"), BackendPort: 80, VirtualPort: 65536},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) accepted invalid config", cfg)
		}
	}
	cfg := Config{
		Binary: filepath.Join(root, "missing-tor"), ConfigDir: filepath.Join(root, "config"),
		DataDir: filepath.Join(root, "data"), BackendPort: 80, VirtualPort: 80,
	}
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "locate Tor binary") {
		t.Fatalf("New() with unavailable Tor binary error = %v", err)
	}
}

func TestWaitControlPortAcceptsOnlyValidLoopbackPortFile(t *testing.T) {
	root := t.TempDir()
	portFile := filepath.Join(root, "control_port")
	if err := os.WriteFile(portFile, []byte("PORT=127.0.0.1:9051\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := waitControlPort(context.Background(), portFile, make(chan error), time.Second)
	if err != nil || got != "127.0.0.1:9051" {
		t.Fatalf("waitControlPort() = %q, %v", got, err)
	}
	for _, content := range []string{"PORT=0.0.0.0:9051\n", "PORT=127.0.0.1:0\n", "PORT=127.0.0.1:65536\n", "PORT=127.0.0.1:9051"} {
		if err := os.WriteFile(portFile, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		_, err := waitControlPort(ctx, portFile, make(chan error), time.Second)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "not ready") {
			t.Errorf("waitControlPort(%q) error = %v, want readiness timeout", content, err)
		}
	}
	exited := make(chan error, 1)
	exited <- errors.New("process exited")
	if _, err := waitControlPort(context.Background(), filepath.Join(root, "missing"), exited, time.Second); err == nil || !strings.Contains(err.Error(), "exited before opening") {
		t.Fatalf("waitControlPort() after process exit error = %v", err)
	}
}

func TestWaitHostnameSkipsInvalidLinesAndHonorsCancellation(t *testing.T) {
	root := t.TempDir()
	hostnameFile := filepath.Join(root, "hostname")
	want := strings.Repeat("a", 56) + ".onion"
	if err := os.WriteFile(hostnameFile, []byte("invalid.onion\n"+want+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := waitHostname(context.Background(), hostnameFile); err != nil || got != want {
		t.Fatalf("waitHostname() = %q, %v", got, err)
	}
	if err := os.WriteFile(hostnameFile, []byte(strings.Repeat("a", 55)+".onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitHostname(ctx, hostnameFile); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitHostname() with invalid host and canceled context error = %v", err)
	}
}

func TestLimitedBufferRetainsOnlyTheNewestBytes(t *testing.T) {
	buffer := &limitedBuffer{limit: 5}
	if n, err := buffer.Write([]byte("abc")); n != 3 || err != nil {
		t.Fatalf("first write = %d, %v", n, err)
	}
	if n, err := buffer.Write([]byte("defghi")); n != 6 || err != nil {
		t.Fatalf("oversized write = %d, %v", n, err)
	}
	if got := buffer.String(); got != "efghi" {
		t.Fatalf("limited buffer = %q, want newest 5 bytes", got)
	}
}

func TestManagerSnapshotAccessorsAndStopBeforeStart(t *testing.T) {
	manager := &Manager{done: make(chan struct{}), state: State{
		Running: true, Bootstrapped: true, ControlAddress: "127.0.0.1:9051",
		SocksAddress: "127.0.0.1:9050", DNSAddress: "127.0.0.1:9053", OnionHostname: strings.Repeat("b", 56) + ".onion",
	}}
	if err := manager.Stop(context.Background()); err != nil {
		t.Fatalf("Stop before process start = %v", err)
	}
	state := manager.Snapshot()
	if !state.Running || !state.Bootstrapped || manager.ControlConnection() != state.ControlAddress || manager.SocksAddress() != state.SocksAddress || manager.DNSAddress() != state.DNSAddress || manager.OnionHostname() != state.OnionHostname {
		t.Fatalf("manager accessors diverged from snapshot: %+v", state)
	}
	select {
	case <-manager.Done():
		t.Fatal("Done was closed before the managed process exited")
	default:
	}
}
