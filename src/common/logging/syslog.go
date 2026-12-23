package logging

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const syslogQueueSize = 10000
const syslogBatchSize = 100

var syslogFacilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5,
	"lpr": 6, "news": 7, "uucp": 8, "clock": 9, "authpriv": 10, "ftp": 11,
	"ntp": 12, "audit": 13, "alert": 14, "clock2": 15,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19,
	"local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

type SyslogConfig struct {
	Enabled, ForwardDebug, DebugActive, TLSVerifyPeer bool
	Address, Transport, AppName, Facility             string
	TLSCAFile, TLSClientCertFile, TLSClientKeyFile    string
	ConfigDir                                         string
	Secrets                                           []string
}

type SyslogSink struct {
	config   SyslogConfig
	target   string
	network  string
	facility int
	tls      *tls.Config
	queue    chan syslogLine
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	dropped  uint64
	lastDrop time.Time
	closed   bool
}

type syslogLine struct {
	level   slog.Level
	message string
	attrs   []slog.Attr
	time    time.Time
}

func NewSyslogSink(config SyslogConfig) (*SyslogSink, error) {
	if !config.Enabled {
		return &SyslogSink{config: config}, nil
	}
	config.Transport = strings.ToLower(strings.TrimSpace(config.Transport))
	if config.Transport == "" {
		config.Transport = "udp"
	}
	if config.Transport != "udp" && config.Transport != "tcp" && config.Transport != "tls" {
		return nil, errors.New("invalid log.syslog.transport")
	}
	if config.Facility == "" {
		config.Facility = "user"
	}
	facility, ok := syslogFacilities[strings.ToLower(config.Facility)]
	if !ok {
		return nil, errors.New("invalid log.syslog.facility")
	}
	if config.AppName == "" {
		config.AppName = "casanon"
	}
	config.AppName = syslogHeaderField(config.AppName, "casanon", 48)
	network, target, err := syslogTarget(config.Address, config.Transport)
	if err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if config.Transport == "tls" {
		tlsConfig, err = syslogTLSConfig(config, target)
		if err != nil {
			return nil, err
		}
	}
	sink := &SyslogSink{config: config, target: target, network: network, facility: facility, tls: tlsConfig, queue: make(chan syslogLine, syslogQueueSize), stop: make(chan struct{}), done: make(chan struct{})}
	go sink.run()
	return sink, nil
}

func syslogTarget(address, transport string) (string, string, error) {
	address = strings.TrimSpace(address)
	if address == "" || strings.ContainsAny(address, "\r\n\x00") {
		return "", "", errors.New("invalid log.syslog.address")
	}
	if strings.HasPrefix(address, "/") {
		if transport == "tls" || filepath.Clean(address) != address {
			return "", "", errors.New("invalid Unix socket for log.syslog.transport")
		}
		if transport == "udp" {
			return "unixgram", address, nil
		}
		return "unix", address, nil
	}
	if strings.ContainsAny(address, " /\\@?#") {
		return "", "", errors.New("invalid log.syslog.address")
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		if host == "" || port == "" {
			return "", "", errors.New("invalid log.syslog.address")
		}
		portNumber, err := strconv.ParseUint(port, 10, 16)
		if err != nil || portNumber == 0 {
			return "", "", errors.New("invalid log.syslog.address port")
		}
		return syslogNetwork(transport), net.JoinHostPort(host, port), nil
	} else if strings.Contains(address, ":") {
		if ip := net.ParseIP(strings.Trim(address, "[]")); ip != nil {
			return syslogNetwork(transport), net.JoinHostPort(ip.String(), syslogDefaultPort(transport)), nil
		}
		return "", "", errors.New("invalid log.syslog.address")
	}
	return syslogNetwork(transport), net.JoinHostPort(address, syslogDefaultPort(transport)), nil
}

func syslogNetwork(transport string) string {
	if transport == "udp" {
		return "udp"
	}
	return "tcp"
}

func syslogDefaultPort(transport string) string {
	if transport == "tls" {
		return "6514"
	}
	return "514"
}

func syslogTLSConfig(config SyslogConfig, target string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, errors.New("TLS syslog requires a network address")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.Trim(host, "[]")}
	if !config.TLSVerifyPeer {
		tlsConfig.InsecureSkipVerify = true
	}
	if config.TLSVerifyPeer && config.TLSCAFile != "" {
		caPath, err := syslogTLSFile(config.ConfigDir, config.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("invalid log.syslog.tls_ca_file")
		}
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read log.syslog.tls_ca_file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid log.syslog.tls_ca_file certificate bundle")
		}
		tlsConfig.RootCAs = roots
	}
	if (config.TLSClientCertFile == "") != (config.TLSClientKeyFile == "") {
		return nil, errors.New("log.syslog TLS client certificate and key must be configured together")
	}
	if config.TLSClientCertFile != "" {
		certPath, err := syslogTLSFile(config.ConfigDir, config.TLSClientCertFile)
		if err != nil {
			return nil, errors.New("invalid log.syslog.tls_client_cert_file")
		}
		keyPath, err := syslogTLSFile(config.ConfigDir, config.TLSClientKeyFile)
		if err != nil {
			return nil, errors.New("invalid log.syslog.tls_client_key_file")
		}
		keyInfo, err := os.Stat(keyPath)
		if err != nil {
			return nil, fmt.Errorf("stat log.syslog.tls_client_key_file: %w", err)
		}
		if !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm() != 0600 {
			return nil, errors.New("log.syslog.tls_client_key_file must be a regular file with mode 0600")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, errors.New("load log.syslog TLS client certificate")
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return tlsConfig, nil
}

func syslogTLSFile(configDir, configured string) (string, error) {
	if configured == "" || strings.ContainsAny(configured, "\\\x00") || filepath.IsAbs(configured) || filepath.VolumeName(configured) != "" || filepath.Clean(configured) != configured || configured == "." || configured == ".." || strings.HasPrefix(configured, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid TLS file path")
	}
	root := filepath.Join(configDir, "ssl")
	path := filepath.Join(root, configured)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("TLS file must be a regular file")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", errors.New("TLS file escapes config ssl directory")
	}
	return path, nil
}

func (s *SyslogSink) Handler(next slog.Handler) slog.Handler {
	return syslogHandler{next: next, sink: s}
}

func (s *SyslogSink) Dropped() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

func (s *SyslogSink) WriteAccess(line string) {
	if s == nil || !s.config.Enabled {
		return
	}
	s.enqueue(syslogLine{level: slog.LevelInfo, message: strings.TrimSpace(line), time: time.Now().UTC(), attrs: []slog.Attr{slog.String("stream", "access")}})
}

type SyslogWriter struct {
	Writer io.Writer
	Sink   *SyslogSink
}

func (w SyslogWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if err == nil {
		w.Sink.WriteAccess(string(data))
	}
	return n, err
}

func (s *SyslogSink) enqueue(line syslogLine) {
	if s == nil || !s.config.Enabled || line.level < slog.LevelInfo && (!s.config.ForwardDebug || !s.config.DebugActive) {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.dropped++
		s.mu.Unlock()
		return
	}
	select {
	case s.queue <- line:
		s.mu.Unlock()
	default:
		s.dropped++
		warn := time.Since(s.lastDrop) >= time.Minute
		if warn {
			s.lastDrop = time.Now()
		}
		s.mu.Unlock()
		if warn {
			_, _ = fmt.Fprintln(os.Stderr, "WARN remote syslog queue full; newest record dropped")
		}
	}
}

func (s *SyslogSink) Close(ctx context.Context) error {
	if s == nil || !s.config.Enabled {
		return nil
	}
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.stop)
	})
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SyslogSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]syslogLine, 0, syslogBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		lines := append([]syslogLine(nil), batch...)
		batch = batch[:0]
		s.send(lines)
	}
	for {
		select {
		case line := <-s.queue:
			batch = append(batch, line)
			if len(batch) >= syslogBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stop:
			for {
				select {
				case line := <-s.queue:
					batch = append(batch, line)
					if len(batch) >= syslogBatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *SyslogSink) send(lines []syslogLine) {
	for attempt := 0; attempt < 4; attempt++ {
		if err := s.sendOnce(lines); err == nil {
			return
		}
		if s.config.Transport == "udp" || attempt == 3 {
			return
		}
		time.Sleep(time.Duration(1<<attempt) * 250 * time.Millisecond)
	}
}

func (s *SyslogSink) sendOnce(lines []syslogLine) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connection, err := dialer.DialContext(ctx, s.network, s.target)
	if err != nil {
		return err
	}
	defer connection.Close()
	if s.config.Transport == "tls" {
		secure := tls.Client(connection, s.tls.Clone())
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		connection = secure
	}
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	for _, line := range lines {
		message := s.format(line)
		if s.config.Transport == "tcp" || s.config.Transport == "tls" || s.network == "unix" {
			frame := syslogFrame(message)
			if _, err := io.WriteString(connection, frame); err != nil {
				return err
			}
		} else if _, err := connection.Write([]byte(message)); err != nil {
			return err
		}
	}
	return nil
}

func syslogFrame(message string) string {
	return strconv.Itoa(len([]byte(message))) + " " + message
}

func (s *SyslogSink) format(line syslogLine) string {
	severity := 6
	switch {
	case line.level >= slog.LevelError:
		severity = 3
	case line.level >= slog.LevelWarn:
		severity = 4
	case line.level >= slog.LevelInfo:
		severity = 6
	default:
		severity = 7
	}
	pri := s.facility*8 + severity
	timestamp := line.time
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	messageID := "-"
	var params []string
	for _, attr := range line.attrs {
		if attr.Key == "event" {
			messageIDValue := redactLokiValue("event", attr.Value.Resolve().Any(), s.config.Secrets)
			messageID = syslogHeaderField(fmt.Sprint(messageIDValue), "-", 32)
			continue
		}
		value, ok := syslogAttributeValue(attr.Key, attr.Value.Resolve().Any(), s.config.Secrets)
		if !ok {
			continue
		}
		params = append(params, " "+syslogParamName(attr.Key)+`="`+syslogEscape(value)+`"`)
	}
	structuredData := "-"
	if len(params) > 0 {
		structuredData = "[casanon@32473" + strings.Join(params, "") + "]"
	}
	message, _ := redactLokiValue("msg", line.message, s.config.Secrets).(string)
	message = strings.ReplaceAll(message, "\x00", "�")
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s %s", pri, timestamp.UTC().Format(time.RFC3339Nano), syslogHeaderField(hostname, "-", 255), s.config.AppName, os.Getpid(), messageID, structuredData, message)
}

func syslogAttributeValue(key string, value any, secrets []string) (string, bool) {
	redacted := redactLokiValue(key, value, secrets)
	if text, ok := redacted.(string); ok {
		return text, true
	}
	encoded, err := json.Marshal(redacted)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func syslogHeaderField(value, fallback string, limit int) string {
	var clean strings.Builder
	for _, char := range value {
		if char >= '!' && char <= '~' && char != '[' && char != ']' && char != '"' && char != '=' {
			clean.WriteRune(char)
		}
	}
	value = clean.String()
	if value == "" {
		return fallback
	}
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

func syslogParamName(value string) string {
	var clean strings.Builder
	for _, char := range value {
		if char >= '!' && char <= '~' && char != '"' && char != '=' && char != ']' && char != '[' {
			clean.WriteRune(char)
		} else {
			clean.WriteByte('_')
		}
	}
	name := clean.String()
	if name == "" {
		return "value"
	}
	if len(name) > 32 {
		name = name[:32]
	}
	return name
}

func syslogEscape(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return strings.ReplaceAll(value, "]", `\]`)
}

type syslogHandler struct {
	next   slog.Handler
	sink   *SyslogSink
	attrs  []slog.Attr
	groups []string
}

func (h syslogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level) || h.sink.config.Enabled && h.sink.config.ForwardDebug && h.sink.config.DebugActive && level < slog.LevelInfo
}

func (h syslogHandler) Handle(ctx context.Context, record slog.Record) error {
	var err error
	if h.next.Enabled(ctx, record.Level) {
		err = h.next.Handle(ctx, record)
	}
	line := syslogLine{level: record.Level, message: record.Message, time: record.Time}
	line.attrs = append(line.attrs, h.attrs...)
	record.Attrs(func(attr slog.Attr) bool {
		line.attrs = append(line.attrs, groupLokiAttr(h.groups, attr))
		return true
	})
	h.sink.enqueue(line)
	return err
}

func (h syslogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	stored := append([]slog.Attr(nil), h.attrs...)
	for _, attr := range attrs {
		stored = append(stored, groupLokiAttr(h.groups, attr))
	}
	return syslogHandler{next: h.next.WithAttrs(attrs), sink: h.sink, attrs: stored, groups: append([]string(nil), h.groups...)}
}

func (h syslogHandler) WithGroup(name string) slog.Handler {
	groups := append([]string(nil), h.groups...)
	if name != "" {
		groups = append(groups, name)
	}
	return syslogHandler{next: h.next.WithGroup(name), sink: h.sink, attrs: append([]slog.Attr(nil), h.attrs...), groups: groups}
}
