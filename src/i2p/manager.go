// Package i2p manages the app-owned I2P eepsite and SAM connections.
package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	virtualPort      = 80
	signatureType    = 7
	bootstrapTimeout = 300 * time.Second
	shutdownTimeout  = 10 * time.Second
	monitorInterval  = 30 * time.Second
)

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")

var ErrDisabled = errors.New("i2p is disabled")
var ErrNoProvider = errors.New("no i2p provider is available")
var ErrUnknownName = errors.New("I2P name is unknown")

type Provider string

const (
	ProviderNone Provider = "none"
	ProviderI2PD Provider = "i2pd"
	ProviderSAM  Provider = "sam"
)

type Config struct {
	Enabled        bool
	Binary         string
	SAMAddress     string
	ConfigDir      string
	DataDir        string
	LogDir         string
	OnBackendReady func(net.Listener)
}

type State struct {
	Enabled    bool
	Running    bool
	State      string
	Provider   Provider
	BinaryPath string
	SAMAddress string
	Hostname   string
	Error      string
	StartedAt  time.Time
}

type Manager struct {
	lifecycleMu    sync.Mutex
	mu             sync.RWMutex
	cfg            Config
	state          State
	backend        net.Listener
	control        net.Conn
	forward        net.Conn
	sessionFailure chan error
	process        *exec.Cmd
	processDone    chan struct{}
	sessionID      string
	closed         bool
	generation     uint64
}

type samReply struct {
	topic  string
	action string
	values map[string]string
}

func New(cfg Config) (*Manager, error) {
	if cfg.Enabled && (cfg.ConfigDir == "" || cfg.DataDir == "" || cfg.LogDir == "") {
		return nil, errors.New("i2p config, data and log directories are required")
	}
	state := State{Enabled: cfg.Enabled, State: "disabled", Provider: ProviderNone}
	if cfg.Enabled {
		if binary, err := resolveI2PDBinary(cfg.Binary); err == nil {
			state.State = "starting"
			state.Provider = ProviderI2PD
			state.BinaryPath = binary
		} else if validSAMAddress(cfg.SAMAddress) {
			state.State = "starting"
			state.Provider = ProviderSAM
		}
	}
	return &Manager{cfg: cfg, state: state}, nil
}

func (m *Manager) Start(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.start(ctx)
}

func (m *Manager) start(ctx context.Context) error {
	if !m.cfg.Enabled {
		return ErrDisabled
	}
	if err := m.prepareDirectories(); err != nil {
		return err
	}
	binary, binaryErr := resolveI2PDBinary(m.cfg.Binary)
	provider := ProviderSAM
	if binaryErr == nil {
		provider = ProviderI2PD
	} else if !validSAMAddress(m.cfg.SAMAddress) {
		m.setState(State{Enabled: true, State: "no_provider", Provider: ProviderNone, Error: "no configured I2P provider is available"})
		return ErrNoProvider
	}
	m.setState(State{Enabled: true, State: "starting", Provider: provider, BinaryPath: binary})

	samAddress := m.cfg.SAMAddress
	if provider == ProviderI2PD {
		var err error
		samAddress, err = m.startI2PD(ctx, binary)
		if err != nil {
			m.fail(err)
			return err
		}
	} else if !samReachable(ctx, samAddress) {
		err := ErrNoProvider
		m.setState(State{Enabled: true, State: "no_provider", Provider: ProviderNone, Error: "no configured I2P provider is reachable"})
		return err
	}
	m.mu.Lock()
	m.state.SAMAddress = samAddress
	m.state.State = "building"
	m.mu.Unlock()
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		m.stopProcess()
		m.fail(fmt.Errorf("allocate I2P backend listener: %w", err))
		return err
	}
	m.mu.Lock()
	m.backend = backend
	m.mu.Unlock()
	if m.cfg.OnBackendReady != nil {
		m.cfg.OnBackendReady(backend)
	}
	keyPath := filepath.Join(m.cfg.DataDir, "i2p", "site", "site-keys.dat")
	address, err := m.startSAMSession(ctx, samAddress, keyPath, backend.Addr().(*net.TCPAddr).Port)
	if err != nil {
		if closeErr := m.close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close failed I2P startup: %w", closeErr))
		}
		m.fail(err)
		return err
	}
	if err := privateFile(filepath.Join(m.cfg.DataDir, "i2p", "site", "hostname"), []byte(address+"\n"), 0644); err != nil {
		startupErr := fmt.Errorf("write I2P public hostname: %w", err)
		if closeErr := m.close(); closeErr != nil {
			startupErr = errors.Join(startupErr, fmt.Errorf("close failed I2P startup: %w", closeErr))
		}
		m.fail(startupErr)
		return startupErr
	}
	m.mu.Lock()
	m.state = State{Enabled: true, Running: true, State: "running", Provider: provider, BinaryPath: binary, SAMAddress: samAddress, Hostname: address, StartedAt: time.Now()}
	m.generation++
	generation := m.generation
	m.mu.Unlock()
	go m.monitor(ctx, generation)
	return nil
}

func (m *Manager) BackendListener() net.Listener {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.backend
}

// LookupDestination resolves a hostname through the active router's SAM address book.
// The returned value is the I2P Base64 Destination and is not interpreted as an IP address.
func (m *Manager) LookupDestination(ctx context.Context, hostname string) (string, error) {
	if m == nil || ctx == nil {
		return "", errors.New("I2P resolver is unavailable")
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if !strings.HasSuffix(hostname, ".i2p") || len(hostname) > 255 || strings.ContainsAny(hostname, " \t\r\n\x00") {
		return "", errors.New("invalid I2P hostname")
	}
	state := m.Snapshot()
	if !state.Enabled || !state.Running || state.State != "running" {
		return "", errors.New("I2P provider is unavailable")
	}
	conn, reader, err := samDial(ctx, state.SAMAddress)
	if err != nil {
		return "", errors.New("I2P provider is unavailable")
	}
	defer func() { _ = conn.Close() }()
	reply, err := samCommandContext(ctx, conn, reader, 5*time.Second, "NAMING LOOKUP NAME=%s", hostname)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("SAM NAMING LOOKUP failed: %w", err)
	}
	if reply.topic != "NAMING" || reply.action != "REPLY" {
		return "", errors.New("SAM NAMING LOOKUP returned an invalid reply")
	}
	switch reply.values["RESULT"] {
	case "OK":
		value := reply.values["VALUE"]
		if value == "" {
			return "", errors.New("SAM NAMING LOOKUP returned an empty destination")
		}
		if _, err := destinationBytes(value); err != nil {
			return "", errors.New("SAM NAMING LOOKUP returned an invalid destination")
		}
		return value, nil
	case "KEY_NOT_FOUND":
		return "", ErrUnknownName
	default:
		return "", fmt.Errorf("SAM NAMING LOOKUP rejected with result %q", reply.values["RESULT"])
	}
}

func (m *Manager) Snapshot() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

func (m *Manager) Health(ctx context.Context) error {
	state := m.Snapshot()
	if !state.Enabled || state.State != "running" {
		if state.State == "no_provider" {
			return ErrNoProvider
		}
		return fmt.Errorf("I2P provider is %s", state.State)
	}
	m.mu.RLock()
	done := m.processDone
	sessionFailure := m.sessionFailure
	m.mu.RUnlock()
	if sessionFailure != nil {
		select {
		case failure := <-sessionFailure:
			err := fmt.Errorf("I2P SAM session lost: %w", failure)
			m.fail(err)
			return err
		default:
		}
	}
	if state.Provider == ProviderI2PD && done != nil {
		select {
		case <-done:
			err := errors.New("i2pd process exited")
			m.fail(err)
			return err
		default:
		}
	}
	conn, reader, err := samDial(ctx, state.SAMAddress)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m.fail(fmt.Errorf("SAM liveness probe failed: %w", err))
		return err
	}
	defer func() { _ = conn.Close() }()
	reply, err := samCommandContext(ctx, conn, reader, 10*time.Second, "QUIT")
	if err != nil || reply.topic != "QUIT" || reply.action != "REPLY" || reply.values["RESULT"] != "OK" {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
			err = errors.New("SAM liveness probe rejected")
		}
		m.fail(err)
		return err
	}
	return nil
}

func (m *Manager) monitor(ctx context.Context, generation uint64) {
	ticker := time.NewTicker(monitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !m.isGeneration(generation) {
			return
		}
		if err := m.Health(ctx); err == nil {
			continue
		} else if ctx.Err() != nil {
			return
		} else {
			slog.Warn("I2P provider health check failed", "error", err)
		}
		delay := 30 * time.Second
		for {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if !m.isGeneration(generation) {
				return
			}
			if err := m.Restart(ctx); err == nil {
				return
			}
			generation = m.currentGeneration()
			delay = nextMonitorRetryDelay(delay)
		}
	}
}

func nextMonitorRetryDelay(current time.Duration) time.Duration {
	const maximum = 120 * time.Second
	if current >= maximum/2 {
		return maximum
	}
	return current * 2
}

func (m *Manager) isGeneration(generation uint64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.generation == generation && !m.closed
}

func (m *Manager) currentGeneration() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.generation
}

func (m *Manager) Close() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.close()
}

func (m *Manager) Restart(ctx context.Context) error {
	return m.restartWithSettings(ctx, nil, nil, nil, false)
}

func (m *Manager) RestartWithSettings(ctx context.Context, enabled bool, binary, samAddress string) error {
	return m.restartWithSettings(ctx, &enabled, &binary, &samAddress, false)
}

func (m *Manager) Regenerate(ctx context.Context) error {
	return m.restartWithSettings(ctx, nil, nil, nil, true)
}

func (m *Manager) RegenerateWithSettings(ctx context.Context, enabled bool, binary, samAddress string) error {
	return m.restartWithSettings(ctx, &enabled, &binary, &samAddress, true)
}

func (m *Manager) restartWithSettings(ctx context.Context, enabled *bool, binary, samAddress *string, regenerate bool) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if regenerate {
		nextEnabled, nextBinary, nextSAM := m.cfg.Enabled, m.cfg.Binary, m.cfg.SAMAddress
		if enabled != nil {
			nextEnabled = *enabled
		}
		if binary != nil {
			nextBinary = *binary
		}
		if samAddress != nil {
			nextSAM = *samAddress
		}
		if !nextEnabled {
			return ErrDisabled
		}
		if _, binaryErr := resolveI2PDBinary(nextBinary); binaryErr != nil {
			if !validSAMAddress(nextSAM) || !samReachable(ctx, nextSAM) {
				return ErrNoProvider
			}
		}
	}
	if err := m.close(); err != nil {
		return err
	}
	if regenerate {
		if err := m.removeIdentity(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	if enabled != nil {
		m.cfg.Enabled = *enabled
	}
	if binary != nil {
		m.cfg.Binary = *binary
	}
	if samAddress != nil {
		m.cfg.SAMAddress = *samAddress
	}
	m.closed = false
	m.mu.Unlock()
	return m.start(ctx)
}

func (m *Manager) removeIdentity() error {
	for _, path := range []string{
		filepath.Join(m.cfg.DataDir, "i2p", "site", "site-keys.dat"),
		filepath.Join(m.cfg.DataDir, "i2p", "site", "hostname"),
	} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect I2P identity file %s: %w", path, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("I2P identity path %s is not a regular file", path)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove I2P identity file %s: %w", path, err)
		}
	}
	return nil
}

func (m *Manager) close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.generation++
	forward, control, backend := m.forward, m.control, m.backend
	m.forward, m.control, m.backend, m.sessionFailure = nil, nil, nil, nil
	m.sessionID = ""
	m.mu.Unlock()
	var result error
	for _, conn := range []net.Conn{forward, control} {
		if conn != nil {
			if err := conn.Close(); err != nil && result == nil {
				result = err
			}
		}
	}
	if backend != nil {
		if err := backend.Close(); err != nil && result == nil {
			result = err
		}
	}
	m.stopProcess()
	m.mu.Lock()
	if m.state.State != "error" && m.state.State != "no_provider" {
		m.state = State{Enabled: m.cfg.Enabled, State: "disabled", Provider: ProviderNone}
	}
	m.mu.Unlock()
	return result
}

func (m *Manager) prepareDirectories() error {
	for _, dir := range []string{
		filepath.Join(m.cfg.ConfigDir, "i2p"), filepath.Join(m.cfg.DataDir, "i2p"),
		filepath.Join(m.cfg.DataDir, "i2p", "site"),
	} {
		if err := privateDir(dir); err != nil {
			return fmt.Errorf("prepare I2P directory: %w", err)
		}
	}
	return nil
}

func (m *Manager) startI2PD(ctx context.Context, binary string) (string, error) {
	confDir := filepath.Join(m.cfg.ConfigDir, "i2p")
	dataDir := filepath.Join(m.cfg.DataDir, "i2p")
	confPath := filepath.Join(confDir, "i2pd.conf")
	tunConf := filepath.Join(confDir, "tunnels.conf")
	tunDir := filepath.Join(confDir, "tunnels.d")
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	reapStaleI2PD(pidPath, binary)
	samPort, err := unusedLoopbackPort()
	if err != nil {
		return "", err
	}
	if err := privateFile(confPath, []byte(i2pdConfig(samPort, filepath.Join(m.cfg.LogDir, "i2pd.log"), findCertificatesDir())), 0600); err != nil {
		return "", fmt.Errorf("write i2pd configuration: %w", err)
	}
	if err := privateFile(tunConf, nil, 0600); err != nil {
		return "", err
	}
	if err := os.MkdirAll(tunDir, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(tunDir, 0700); err != nil {
		return "", err
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunConf, "--tunnelsdir", tunDir, "--datadir", dataDir, "--pidfile", pidPath)
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start i2pd: %w", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	m.mu.Lock()
	m.process, m.processDone = cmd, done
	m.mu.Unlock()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(samPort))
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, _, dialErr := samDial(probeCtx, address)
		cancel()
		if dialErr == nil {
			_ = conn.Close()
			return address, nil
		}
		select {
		case <-done:
			return "", errors.New("i2pd exited before SAM became ready")
		case <-ctx.Done():
			m.stopProcess()
			return "", ctx.Err()
		case <-deadline.C:
			m.stopProcess()
			return "", errors.New("i2pd SAM port did not become ready within 60 seconds; see i2pd.log")
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (m *Manager) startSAMSession(ctx context.Context, address, keyPath string, backendPort int) (string, error) {
	control, reader, err := samDial(ctx, address)
	if err != nil {
		return "", fmt.Errorf("connect to SAM: %w", err)
	}
	priv, err := loadOrCreateDestination(control, reader, keyPath)
	if err != nil {
		_ = control.Close()
		return "", err
	}
	destination, err := destinationBytes(priv)
	if err != nil {
		_ = control.Close()
		return "", err
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	reply, err := samCommandContext(ctx, control, reader, bootstrapTimeout, "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=3 outbound.length=3 inbound.quantity=5 outbound.quantity=5", id, priv)
	if err != nil {
		_ = control.Close()
		return "", fmt.Errorf("SESSION CREATE: %w", err)
	}
	if reply.values["RESULT"] == "DUPLICATED_ID" {
		id += "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		reply, err = samCommandContext(ctx, control, reader, bootstrapTimeout, "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=3 outbound.length=3 inbound.quantity=5 outbound.quantity=5", id, priv)
	}
	if err != nil || reply.values["RESULT"] != "OK" {
		_ = control.Close()
		if err != nil {
			return "", fmt.Errorf("SESSION CREATE: %w", err)
		}
		return "", fmt.Errorf("SESSION CREATE rejected: %s", reply.values["RESULT"])
	}
	forward, forwardReader, err := samDial(ctx, address)
	if err != nil {
		_ = control.Close()
		return "", fmt.Errorf("connect SAM forwarding socket: %w", err)
	}
	reply, err = samCommand(forward, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backendPort)
	if err != nil || reply.values["RESULT"] != "OK" {
		_ = forward.Close()
		_ = control.Close()
		return "", errors.New("STREAM FORWARD failed")
	}
	m.mu.Lock()
	failure := make(chan error, 1)
	m.control, m.forward, m.sessionFailure, m.sessionID = control, forward, failure, id
	m.mu.Unlock()
	go m.watchSAMConnection(control, reader, failure)
	go m.watchSAMConnection(forward, forwardReader, failure)
	return b32Address(destination), nil
}

func (m *Manager) watchSAMConnection(conn net.Conn, reader *bufio.Reader, failure chan<- error) {
	_, err := reader.ReadByte()
	if err == nil {
		err = errors.New("unexpected SAM session data")
	}
	m.mu.RLock()
	active := !m.closed && (m.control == conn || m.forward == conn)
	m.mu.RUnlock()
	if active {
		select {
		case failure <- err:
		default:
		}
	}
}

func (m *Manager) setState(state State) {
	m.mu.Lock()
	m.state = state
	m.mu.Unlock()
}

func (m *Manager) fail(err error) {
	m.mu.Lock()
	m.state = State{Enabled: m.cfg.Enabled, State: "error", Provider: m.state.Provider, BinaryPath: m.state.BinaryPath, SAMAddress: m.state.SAMAddress, Error: err.Error()}
	m.mu.Unlock()
}

func (m *Manager) stopProcess() {
	m.mu.RLock()
	cmd, done := m.process, m.processDone
	m.mu.RUnlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		_ = cmd.Process.Kill()
		<-done
	}
	m.mu.Lock()
	m.process, m.processDone = nil, nil
	m.mu.Unlock()
}

func resolveI2PDBinary(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		path, err := exec.LookPath(explicit)
		if err != nil {
			return "", fmt.Errorf("configured i2pd binary not found: %w", err)
		}
		return path, nil
	}
	for _, candidate := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return exec.LookPath("i2pd")
}

func validSAMAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return false
	}
	number, err := strconv.Atoi(port)
	return err == nil && number > 0 && number <= 65535
}

func samReachable(ctx context.Context, address string) bool {
	conn, _, err := samDial(ctx, address)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReaderSize(conn, 4096)
	reply, err := samCommand(conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || reply.values["RESULT"] != "OK" {
		_ = conn.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("SAM HELLO rejected: %s", reply.values["RESULT"])
	}
	return conn, reader, nil
}

func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (*samReply, error) {
	return samCommandContext(context.Background(), conn, reader, timeout, format, args...)
}

func samCommandContext(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (*samReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set SAM command deadline: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	defer stopCancel()
	if _, err := fmt.Fprintf(conn, format+"\n", args...); err != nil {
		return nil, fmt.Errorf("SAM command write: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("SAM command read: %w", err)
	}
	return parseSAMReply(line), nil
}

func parseSAMReply(line string) *samReply {
	line = strings.TrimSpace(line)
	reply := &samReply{values: make(map[string]string)}
	if index := strings.Index(line, `MESSAGE="`); index >= 0 {
		end := strings.IndexByte(line[index+9:], '"')
		if end >= 0 {
			reply.values["MESSAGE"] = line[index+9 : index+9+end]
			line = strings.TrimSpace(line[:index] + " " + line[index+9+end+1:])
		}
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return reply
	}
	reply.topic, reply.action = fields[0], fields[1]
	for _, field := range fields[2:] {
		if key, value, ok := strings.Cut(field, "="); ok {
			reply.values[key] = value
		}
	}
	return reply
}

func loadOrCreateDestination(conn net.Conn, reader *bufio.Reader, keyPath string) (string, error) {
	info, err := os.Lstat(keyPath)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("I2P destination key is not a regular file")
		}
		if err := os.Chmod(keyPath, 0600); err != nil {
			return "", fmt.Errorf("secure I2P destination key: %w", err)
		}
		data, err := os.ReadFile(keyPath)
		if err != nil {
			return "", err
		}
		key := strings.TrimSpace(string(data))
		if _, err := destinationBytes(key); err != nil {
			return "", fmt.Errorf("invalid I2P destination key file %s: %w", keyPath, err)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	reply, err := samCommand(conn, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", signatureType)
	if err != nil {
		return "", err
	}
	key := reply.values["PRIV"]
	if _, err := destinationBytes(key); err != nil {
		return "", errors.New("DEST GENERATE returned an invalid private destination")
	}
	if err := writePrivateAtomic(keyPath, []byte(key), 0600); err != nil {
		return "", err
	}
	return key, nil
}

func destinationBytes(private string) ([]byte, error) {
	data, err := i2pBase64.DecodeString(private)
	if err != nil || len(data) < 387 {
		return nil, errors.New("private destination is malformed")
	}
	length := 387 + int(binary.BigEndian.Uint16(data[385:387]))
	if length > len(data) {
		return nil, errors.New("private destination is truncated")
	}
	return data[:length], nil
}

func b32Address(destination []byte) string {
	hash := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:])) + ".b32.i2p"
}

func i2pdConfig(samPort int, logPath, certsDir string) string {
	config := fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\n", logPath)
	if certsDir != "" {
		config += "certsdir = " + certsDir + "\n"
	}
	return config +
		"\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = " + strconv.Itoa(samPort) +
		"\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n"
}

func findCertificatesDir() string {
	for _, path := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/usr/local/share/i2pd/certificates"} {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			return path
		}
	}
	return ""
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

func privateFile(path string, contents []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return writePrivateAtomic(path, contents, mode)
}

func writePrivateAtomic(path string, contents []byte, mode fs.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".i2p-write-*")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer func() { _ = os.Remove(temp) }()
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	return nil
}

func unusedLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func reapStaleI2PD(pidPath, binary string) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid < 2 || pid == os.Getpid() {
		return
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	if err := process.Signal(syscall.Signal(0)); err != nil {
		return
	}
	// PID-file process identity is verified before signaling; an unrelated live
	// process is never terminated.
	if binary != "" && !processMatchesBinary(pid, binary) {
		return
	}
	_ = process.Signal(syscall.SIGTERM)
}

func processMatchesBinary(pid int, binary string) bool {
	if runtimeGOOS() != "linux" {
		return false
	}
	path, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return false
	}
	left, err1 := filepath.EvalSymlinks(path)
	right, err2 := filepath.EvalSymlinks(binary)
	return err1 == nil && err2 == nil && left == right
}

func runtimeGOOS() string { return runtime.GOOS }
