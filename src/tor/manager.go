// Package tor manages the app-owned Tor process and its control connection.
package tor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
)

const (
	controlPortWait = 60 * time.Second
	bootstrapWait   = 180 * time.Second
	shutdownWait    = 5 * time.Second
)

var controlPortPattern = regexp.MustCompile(`^PORT=127\.0\.0\.1:([0-9]{1,5})\n$`)
var onionPattern = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

// Config describes one app-scoped Tor instance. ConfigDir and DataDir must be
// application-owned directories; BackendPort is the dedicated local listener.
type Config struct {
	Binary      string
	ConfigDir   string
	DataDir     string
	BackendPort int
	VirtualPort int
	UseNetwork  bool
}

// State is a snapshot of the managed process.
type State struct {
	Running        bool
	Bootstrapped   bool
	OnionHostname  string
	ControlAddress string
	SocksAddress   string
	DNSAddress     string
	LastError      string
}

// Manager owns exactly one Tor child process and its control connection.
type Manager struct {
	stopMu        sync.Mutex
	mu            sync.RWMutex
	cfg           Config
	cmd           *exec.Cmd
	control       *control.Conn
	controlSocket net.Conn
	eventsControl *control.Conn
	eventsSocket  net.Conn
	cancelEvents  context.CancelFunc
	state         State
	done          chan struct{}
	started       bool
}

// DetectBinary resolves an explicitly configured binary, or searches PATH.
func DetectBinary(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		path, err := exec.LookPath(explicit)
		if err != nil {
			return "", fmt.Errorf("locate Tor binary %q: %w", explicit, err)
		}
		return path, nil
	}
	path, err := exec.LookPath("tor")
	if err != nil {
		return "", fmt.Errorf("tor binary not found: %w", err)
	}
	return path, nil
}

// New prepares private app-scoped directories and writes the generated torrc.
func New(cfg Config) (*Manager, error) {
	if cfg.ConfigDir == "" || cfg.DataDir == "" {
		return nil, errors.New("tor config and data directories are required")
	}
	if cfg.BackendPort < 1 || cfg.BackendPort > 65535 {
		return nil, errors.New("tor backend port must be between 1 and 65535")
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		return nil, errors.New("tor virtual port must be between 1 and 65535")
	}
	binary, err := DetectBinary(cfg.Binary)
	if err != nil {
		return nil, err
	}
	cfg.Binary = binary
	configTor := filepath.Join(cfg.ConfigDir, "tor")
	dataTor := filepath.Join(cfg.DataDir, "tor")
	for _, dir := range []string{configTor, dataTor, filepath.Join(dataTor, "site")} {
		if err := privateDir(dir); err != nil {
			return nil, fmt.Errorf("prepare tor directory %s: %w", dir, err)
		}
	}
	torrc := filepath.Join(configTor, "torrc")
	if err := privateFile(torrc, []byte(renderTorrc(cfg, dataTor))); err != nil {
		return nil, fmt.Errorf("write tor configuration: %w", err)
	}
	return &Manager{cfg: cfg, done: make(chan struct{})}, nil
}

// Start starts Tor and waits for its loopback control port and valid onion
// hostname. The caller should invoke it in a goroutine to keep server startup
// non-blocking.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return errors.New("tor manager already started")
	}
	m.started = true
	m.mu.Unlock()
	dataTor := filepath.Join(m.cfg.DataDir, "tor")
	portFile := filepath.Join(dataTor, "control_port")
	_ = os.Remove(portFile)
	cmd := exec.Command(m.cfg.Binary, "-f", filepath.Join(m.cfg.ConfigDir, "tor", "torrc"))
	var logs limitedBuffer
	logs.limit = 32 * 1024
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		return m.fail(fmt.Errorf("start Tor: %w", err))
	}
	m.mu.Lock()
	m.cmd = cmd
	m.state.Running = true
	m.mu.Unlock()
	childDone := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		childDone <- err
		m.mu.Lock()
		m.state.Running = false
		if err != nil && m.state.LastError == "" {
			m.state.LastError = err.Error()
		}
		m.mu.Unlock()
		close(m.done)
	}()
	addr, err := waitControlPort(ctx, portFile, childDone, controlPortWait)
	if err != nil {
		_ = m.stop()
		return m.fail(withLogs(err, &logs))
	}
	controlSocket, err := dialControlSocket(ctx, addr)
	if err != nil {
		_ = m.stop()
		return m.fail(withLogs(err, &logs))
	}
	conn := control.NewConn(textproto.NewConn(controlSocket))
	m.mu.Lock()
	m.control = conn
	m.controlSocket = controlSocket
	m.state.ControlAddress = addr
	m.mu.Unlock()
	if err := conn.Authenticate(""); err != nil {
		_ = m.stop()
		return m.fail(withLogs(fmt.Errorf("authenticate Tor control connection: %w", err), &logs))
	}
	eventsSocket, err := dialControlSocket(ctx, addr)
	if err != nil {
		_ = m.stop()
		return m.fail(withLogs(fmt.Errorf("connect Tor event control port: %w", err), &logs))
	}
	eventsControl := control.NewConn(textproto.NewConn(eventsSocket))
	m.mu.Lock()
	m.eventsControl = eventsControl
	m.eventsSocket = eventsSocket
	m.mu.Unlock()
	if err := eventsControl.Authenticate(""); err != nil {
		_ = m.stop()
		return m.fail(withLogs(fmt.Errorf("authenticate Tor event control connection: %w", err), &logs))
	}
	events := make(chan control.Event, 32)
	if err := eventsControl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		_ = m.stop()
		return m.fail(fmt.Errorf("subscribe to Tor events: %w", err))
	}
	eventCtx, cancelEvents := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancelEvents = cancelEvents
	m.mu.Unlock()
	eventErr := make(chan error, 1)
	go func() {
		err := eventsControl.HandleEvents(eventCtx)
		eventErr <- err
		if eventCtx.Err() == nil {
			m.mu.Lock()
			m.state.LastError = fmt.Sprintf("Tor control event stream lost: %v", err)
			m.mu.Unlock()
		}
	}()
	if err := conn.SetConf(&control.KeyVal{Key: "DisableNetwork", Val: "0"}); err != nil {
		_ = m.stop()
		return m.fail(fmt.Errorf("enable Tor network: %w", err))
	}
	if m.cfg.UseNetwork {
		if values, e := conn.GetInfo("net/listeners/socks"); e == nil && len(values) > 0 {
			m.setSocksAddress(values[0].Val)
		}
	}
	if values, e := conn.GetInfo("net/listeners/dns"); e == nil && len(values) > 0 {
		m.mu.Lock()
		m.state.DNSAddress = values[0].Val
		m.mu.Unlock()
	}
	bootstrapCtx, cancel := context.WithTimeout(ctx, bootstrapWait)
	defer cancel()
	if err := waitBootstrap(bootstrapCtx, conn, events, eventErr); err != nil {
		_ = m.stop()
		return m.fail(withLogs(err, &logs))
	}
	hostname, err := waitHostname(bootstrapCtx, filepath.Join(dataTor, "site", "hostname"))
	if err != nil {
		_ = m.stop()
		return m.fail(withLogs(err, &logs))
	}
	m.mu.Lock()
	m.state.Bootstrapped = true
	m.state.OnionHostname = hostname
	m.mu.Unlock()
	return nil
}

// Snapshot returns the current process state.
func (m *Manager) Snapshot() State { m.mu.RLock(); defer m.mu.RUnlock(); return m.state }

// Done closes when the owned Tor process exits.
func (m *Manager) Done() <-chan struct{} { return m.done }

// ControlConnection returns the loopback address of the managed control port.
func (m *Manager) ControlConnection() string { return m.Snapshot().ControlAddress }

// SocksAddress returns Tor's loopback SOCKS listener address when enabled.
func (m *Manager) SocksAddress() string { return m.Snapshot().SocksAddress }

// OnionHostname returns the persistent hidden-service hostname when ready.
func (m *Manager) OnionHostname() string { return m.Snapshot().OnionHostname }

// Stop gracefully stops the owned Tor child and always waits for it to exit.
func (m *Manager) Stop(ctx context.Context) error {
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	m.mu.RLock()
	conn := m.control
	controlSocket := m.controlSocket
	eventsControl := m.eventsControl
	eventsSocket := m.eventsSocket
	cmd := m.cmd
	m.mu.RUnlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if conn != nil {
		if controlSocket != nil {
			_ = controlSocket.SetDeadline(time.Now().Add(2 * time.Second))
		}
		_ = conn.Signal("SHUTDOWN")
		if controlSocket != nil {
			_ = controlSocket.Close()
		} else {
			_ = conn.Close()
		}
	}
	m.mu.RLock()
	cancelEvents := m.cancelEvents
	m.mu.RUnlock()
	if cancelEvents != nil {
		cancelEvents()
	}
	if eventsSocket != nil {
		_ = eventsSocket.Close()
	} else if eventsControl != nil {
		_ = eventsControl.Close()
	}
	select {
	case <-m.done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-m.done
	case <-time.After(shutdownWait):
		_ = cmd.Process.Kill()
		<-m.done
	}
	m.mu.Lock()
	m.state.Running = false
	m.state.Bootstrapped = false
	m.control = nil
	m.controlSocket = nil
	m.eventsControl = nil
	m.eventsSocket = nil
	m.mu.Unlock()
	return nil
}

func (m *Manager) stop() error {
	return m.Stop(context.Background())
}

func (m *Manager) fail(err error) error {
	m.mu.Lock()
	m.state.LastError = err.Error()
	m.state.Running = false
	m.mu.Unlock()
	return err
}
func (m *Manager) setSocksAddress(addr string) {
	m.mu.Lock()
	m.state.SocksAddress = addr
	m.mu.Unlock()
}

func renderTorrc(cfg Config, dataTor string) string {
	config := []string{
		"DataDirectory " + torPath(dataTor),
		"ControlPort 127.0.0.1:auto",
		"ControlPortWriteToFile " + torPath(filepath.Join(dataTor, "control_port")),
		"DNSPort 127.0.0.1:auto",
		"CookieAuthentication 1",
		"DisableNetwork 1",
		"__OwningControllerProcess " + strconv.Itoa(os.Getpid()),
	}
	if cfg.UseNetwork {
		config = append(config, "SocksPort 127.0.0.1:auto", "SocksPolicy accept 127.0.0.1")
	} else {
		config = append(config, "SocksPort 0")
	}
	config = append(config, "SafeLogging 1", "ExitRelay 0", "ExitPolicy reject *:*", "ORPort 0", "DirPort 0", "PublishServerDescriptor 0", "HiddenServiceSingleHopMode 0",
		"MaxCircuitDirtiness 600", "MaxClientCircuitsPending 32", "LearnCircuitBuildTimeout 0", "CircuitBuildTimeout 60",
		"BandwidthRate 1 MB", "BandwidthBurst 2 MB", "AccountingStart month 1 00:00", "AccountingMax 100 GB",
		"VanguardsLiteEnabled 1", "FetchDirInfoEarly 1", "FetchDirInfoExtraEarly 1", "DisableDebuggerAttachment 1",
		"HiddenServiceDir "+torPath(filepath.Join(dataTor, "site")),
		"HiddenServiceVersion 3", "HiddenServiceNumIntroductionPoints 3", "HiddenServiceMaxStreams 100", "HiddenServiceMaxStreamsCloseCircuit 1",
		fmt.Sprintf("HiddenServicePort %d 127.0.0.1:%d", cfg.VirtualPort, cfg.BackendPort),
		"HiddenServiceExportCircuitID haproxy")
	return strings.Join(config, "\n") + "\n"
}

// DNSAddress returns Tor's private loopback DNSPort when available.
func (m *Manager) DNSAddress() string { return m.Snapshot().DNSAddress }

func torPath(path string) string { return strconv.Quote(path) }

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func privateFile(path string, content []byte) error {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

func waitControlPort(ctx context.Context, file string, exited <-chan error, timeout time.Duration) (string, error) {
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-exited:
			return "", fmt.Errorf("tor exited before opening control port: %v", err)
		default:
		}
		if data, err := os.ReadFile(file); err == nil {
			if match := controlPortPattern.FindSubmatch(data); match != nil {
				port, _ := strconv.Atoi(string(match[1]))
				if port >= 1 && port <= 65535 {
					return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
				}
			}
		}
		select {
		case <-deadline.Done():
			return "", fmt.Errorf("tor control port was not ready: %w", deadline.Err())
		case <-ticker.C:
		}
	}
}

func dialControlSocket(ctx context.Context, addr string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect to Tor control port: %w", err)
	}
	return conn, nil
}

func waitBootstrap(ctx context.Context, conn *control.Conn, events <-chan control.Event, eventErr <-chan error) error {
	if values, err := conn.GetInfo("status/bootstrap-phase"); err == nil {
		for _, value := range values {
			if strings.Contains(value.Val, "PROGRESS=100") {
				return nil
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("tor bootstrap did not complete: %w", ctx.Err())
		case err := <-eventErr:
			return fmt.Errorf("tor control event stream failed: %w", err)
		case event := <-events:
			if status, ok := event.(*control.StatusEvent); ok && status.Code() == control.EventCodeStatusClient && status.Arguments["PROGRESS"] == "100" {
				return nil
			}
			if desc, ok := event.(*control.HSDescEvent); ok && desc.Action == "UPLOADED" {
				continue
			}
		}
	}
}

func waitHostname(ctx context.Context, file string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if b, err := os.ReadFile(file); err == nil {
			scanner := bufio.NewScanner(strings.NewReader(string(b)))
			for scanner.Scan() {
				name := strings.TrimSpace(scanner.Text())
				if onionPattern.MatchString(name) {
					return name, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("tor hostname did not become available: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func withLogs(err error, logs *limitedBuffer) error {
	text := strings.TrimSpace(logs.String())
	if text == "" {
		return err
	}
	return fmt.Errorf("%w (Tor output: %s)", err, text)
}

type limitedBuffer struct {
	mu    sync.Mutex
	b     []byte
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if b.limit <= 0 {
		return n, nil
	}
	if len(p) >= b.limit {
		b.b = append(b.b[:0], p[len(p)-b.limit:]...)
		return n, nil
	}
	if overflow := len(b.b) + len(p) - b.limit; overflow > 0 {
		copy(b.b, b.b[overflow:])
		b.b = b.b[:len(b.b)-overflow]
	}
	b.b = append(b.b, p...)
	return n, nil
}
func (b *limitedBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return string(b.b) }
