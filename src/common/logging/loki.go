package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const lokiQueueSize = 10000
const lokiBatchSize = 1000

type LokiConfig struct {
	Enabled, ForwardDebug, DebugActive                           bool
	URL, Tenant, Token, Username, Password, Environment, Service string
	Secrets                                                      []string
}

type LokiStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

type LokiSink struct {
	config          LokiConfig
	client          *http.Client
	queue           chan lokiLine
	mu              sync.RWMutex
	state           string
	lastSuccess     *time.Time
	lastFailure     *string
	stop            chan struct{}
	done            chan struct{}
	stopOnce        sync.Once
	dropped         uint64
	pending         int
	lastDropWarning time.Time
}

type lokiLine struct {
	timestamp string
	line      string
	level     string
}
type lokiPayload struct {
	Streams []lokiStream `json:"streams"`
}
type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func NewLokiSink(config LokiConfig) (*LokiSink, error) {
	if !config.Enabled {
		return &LokiSink{config: config, state: "disabled"}, nil
	}
	u, addresses, err := validateLokiURL(context.Background(), config.URL, func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	})
	if err != nil {
		return nil, fmt.Errorf("invalid metrics.loki.url")
	}
	if config.Token != "" && (config.Username != "" || config.Password != "") {
		return nil, fmt.Errorf("configure either metrics.loki.token.push or Basic credentials")
	}
	if (config.Username == "") != (config.Password == "") {
		return nil, fmt.Errorf("metrics.loki.username and password must be set together")
	}
	if config.Service == "" {
		config.Service = "casanon"
	}
	client := newPinnedLokiClient(u, addresses)
	return newLokiSink(config, client), nil
}

type lokiLookupFunc func(context.Context, string) ([]netip.Addr, error)

func validateLokiURL(ctx context.Context, rawURL string, lookup lokiLookupFunc) (*url.URL, []netip.Addr, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.Path != "/loki/api/v1/push" || u.EscapedPath() != "/loki/api/v1/push" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, errors.New("invalid Loki push URL")
	}
	if port := u.Port(); port != "" {
		value, parseErr := strconv.Atoi(port)
		if parseErr != nil || value < 1 || value > 65535 {
			return nil, nil, errors.New("invalid Loki port")
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, nil, errors.New("invalid Loki host")
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !safeLokiAddress(ip) || u.Scheme == "http" && !trustedLokiHTTPAddress(ip) {
			return nil, nil, errors.New("loki target address is not allowed for its scheme")
		}
		return u, []netip.Addr{ip.Unmap()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := lookup(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, nil, errors.New("loki host did not resolve")
	}
	validated := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap().WithZone("")
		if !safeLokiAddress(address) || u.Scheme == "http" && !trustedLokiHTTPAddress(address) {
			return nil, nil, errors.New("loki host resolved to a prohibited address")
		}
		validated = append(validated, address)
	}
	return u, validated, nil
}

func safeLokiAddress(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if !address.IsValid() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	return !netip.MustParsePrefix("100.64.0.0/10").Contains(address) && (address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback())
}

func trustedLokiHTTPAddress(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	return address.IsPrivate() || address.IsLoopback()
}

func newPinnedLokiClient(u *url.URL, addresses []netip.Addr) *http.Client {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := lokiPort(u)
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
		targetHost, targetPort, err := net.SplitHostPort(target)
		if err != nil || strings.TrimSuffix(strings.ToLower(targetHost), ".") != host || targetPort != port {
			return nil, errors.New("loki transport target changed")
		}
		var last error
		for _, address := range addresses {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
			if dialErr == nil {
				return connection, nil
			}
			last = dialErr
		}
		return nil, &lokiPreSendError{cause: last}
	}}
	return &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func lokiPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

type lokiPreSendError struct{ cause error }

func (e *lokiPreSendError) Error() string { return "Loki connection failed before request delivery" }
func (e *lokiPreSendError) Unwrap() error { return e.cause }

func newLokiSink(config LokiConfig, client *http.Client) *LokiSink {
	if config.Service == "" {
		config.Service = "casanon"
	}
	sink := &LokiSink{config: config, client: client, queue: make(chan lokiLine, lokiQueueSize), state: "idle", stop: make(chan struct{}), done: make(chan struct{})}
	go sink.run()
	return sink
}

func (s *LokiSink) Status() LokiStatus {
	if s == nil {
		return LokiStatus{State: "disabled"}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return LokiStatus{Enabled: s.config.Enabled, State: s.state, QueueDepth: s.pending, LastSuccessAt: s.lastSuccess, LastFailureCode: s.lastFailure}
}

func (s *LokiSink) Handler(next slog.Handler) slog.Handler { return lokiHandler{next: next, sink: s} }

func (s *LokiSink) WriteAccess(line string) {
	if s == nil || !s.config.Enabled {
		return
	}
	record := slog.NewRecord(time.Now().UTC(), slog.LevelInfo, strings.TrimSpace(line), 0)
	record.AddAttrs(slog.String("stream", "access"))
	s.enqueue(record)
}

type LokiWriter struct {
	Writer io.Writer
	Sink   *LokiSink
}

func (w LokiWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if err == nil {
		w.Sink.WriteAccess(string(data))
	}
	return n, err
}

func (s *LokiSink) Close(ctx context.Context) error {
	if s == nil || !s.config.Enabled {
		return nil
	}
	s.stopOnce.Do(func() { close(s.stop) })
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *LokiSink) enqueue(record slog.Record) {
	if !s.config.Enabled || (record.Level < slog.LevelInfo && (!s.config.ForwardDebug || !s.config.DebugActive)) {
		return
	}
	attrs := make(map[string]any)
	record.Attrs(func(a slog.Attr) bool {
		if a.Key != "" {
			attrs[a.Key] = redactLokiValue(a.Key, a.Value.Resolve().Any(), s.config.Secrets)
		}
		return true
	})
	line := map[string]any{"time": record.Time.UTC().Format(time.RFC3339Nano), "level": lokiLevel(record.Level), "msg": redactLokiValue("msg", record.Message, s.config.Secrets)}
	for key, value := range attrs {
		line[key] = value
	}
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	entry := lokiLine{timestamp: fmt.Sprintf("%d", record.Time.UnixNano()), line: string(raw), level: lokiLevel(record.Level)}
	s.mu.Lock()
	if s.pending >= lokiQueueSize {
		s.dropped++
		s.lastFailure = stringPtr("queue_full")
		warn := time.Since(s.lastDropWarning) >= time.Minute
		if warn {
			s.lastDropWarning = time.Now()
		}
		s.mu.Unlock()
		if warn {
			_, _ = fmt.Fprintln(os.Stderr, "WARN Loki delivery queue full; newest record dropped")
		}
		return
	}
	select {
	case s.queue <- entry:
		s.pending++
		s.mu.Unlock()
	default:
		s.dropped++
		s.lastFailure = stringPtr("queue_full")
		warn := time.Since(s.lastDropWarning) >= time.Minute
		if warn {
			s.lastDropWarning = time.Now()
		}
		s.mu.Unlock()
		if warn {
			_, _ = fmt.Fprintln(os.Stderr, "WARN Loki delivery queue full; newest record dropped")
		}
	}
}

func lokiLevel(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return "debug"
	case level < slog.LevelWarn:
		return "info"
	case level < slog.LevelError:
		return "warn"
	default:
		return "error"
	}
}

func redactLokiValue(key string, value any, secrets []string) any {
	lower := strings.ToLower(key)
	if strings.Contains(lower, "password") || strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "credential") || strings.Contains(lower, "private_key") || strings.Contains(lower, "api_key") || strings.Contains(lower, "authorization") || strings.Contains(lower, "cookie") {
		return "[REDACTED]"
	}
	switch typed := value.(type) {
	case nil, bool, json.Number:
		return value
	case string:
		for _, secret := range secrets {
			if secret != "" {
				typed = strings.ReplaceAll(typed, secret, "[REDACTED]")
			}
		}
		return typed
	case error:
		return redactLokiValue("", typed.Error(), secrets)
	case []byte:
		return redactLokiValue(key, string(typed), secrets)
	case map[string]string:
		redacted := make(map[string]any, len(typed))
		for nestedKey, nestedValue := range typed {
			redacted[nestedKey] = redactLokiValue(nestedKey, nestedValue, secrets)
		}
		return redacted
	case map[string]any:
		redacted := make(map[string]any, len(typed))
		for nestedKey, nestedValue := range typed {
			redacted[nestedKey] = redactLokiValue(nestedKey, nestedValue, secrets)
		}
		return redacted
	case []slog.Attr:
		redacted := make(map[string]any, len(typed))
		for _, attr := range typed {
			redacted[attr.Key] = redactLokiValue(attr.Key, attr.Value.Resolve().Any(), secrets)
		}
		return redacted
	case []string:
		redacted := make([]any, len(typed))
		for index, nestedValue := range typed {
			redacted[index] = redactLokiValue("", nestedValue, secrets)
		}
		return redacted
	case []any:
		redacted := make([]any, len(typed))
		for index, nestedValue := range typed {
			redacted[index] = redactLokiValue("", nestedValue, secrets)
		}
		return redacted
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			return "[REDACTED]"
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var normalized any
		if decoder.Decode(&normalized) != nil {
			return "[REDACTED]"
		}
		return redactLokiValue(key, normalized, secrets)
	}
}

func (s *LokiSink) Dropped() uint64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dropped
}

func (s *LokiSink) run() {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]lokiLine, 0, lokiBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		count := len(batch)
		s.send(batch)
		s.mu.Lock()
		s.pending -= count
		s.mu.Unlock()
		batch = batch[:0]
	}
	for {
		select {
		case line := <-s.queue:
			batch = append(batch, line)
			if len(batch) >= lokiBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-s.stop:
			for {
				select {
				case line := <-s.queue:
					batch = append(batch, line)
					if len(batch) >= lokiBatchSize {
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

func (s *LokiSink) send(lines []lokiLine) {
	s.mu.Lock()
	s.state = "sending"
	s.mu.Unlock()
	labels := map[string]string{"service": s.config.Service}
	if s.config.Environment != "" {
		labels["environment"] = s.config.Environment
	}
	groups := map[string][][2]string{}
	for _, line := range lines {
		groups[line.level] = append(groups[line.level], [2]string{line.timestamp, line.line})
	}
	payload := lokiPayload{}
	for level, values := range groups {
		stream := map[string]string{}
		for key, value := range labels {
			stream[key] = value
		}
		stream["level"] = level
		payload.Streams = append(payload.Streams, lokiStream{Stream: stream, Values: values})
	}
	body, err := json.Marshal(payload)
	if err == nil {
		err = s.post(body)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.state = "error"
		s.lastFailure = stringPtr(lokiFailureCode(err))
		return
	}
	now := time.Now().UTC()
	s.lastSuccess = &now
	s.lastFailure = nil
	s.state = "idle"
}

func (s *LokiSink) post(body []byte) error {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		request, err := http.NewRequest(http.MethodPost, s.config.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		if s.config.Tenant != "" {
			request.Header.Set("X-Scope-OrgID", s.config.Tenant)
		}
		if s.config.Token != "" {
			request.Header.Set("Authorization", "Bearer "+s.config.Token)
		} else if s.config.Username != "" {
			request.SetBasicAuth(s.config.Username, s.config.Password)
		}
		response, err := s.client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				return nil
			}
			err = &statusError{code: response.StatusCode}
		}
		last = err
		var preSend *lokiPreSendError
		if !errors.As(err, &preSend) || attempt == 3 {
			break
		}
		backoff := time.Second * time.Duration(1<<attempt)
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
		minimum := backoff / 2
		time.Sleep(minimum + time.Duration(rand.Int64N(int64(backoff-minimum)+1)))
	}
	return last
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("http status %d", e.code) }
func lokiFailureCode(err error) string {
	if e, ok := err.(*statusError); ok {
		return fmt.Sprintf("http_%d", e.code)
	}
	return "network_error"
}
func stringPtr(value string) *string { return &value }

type lokiHandler struct {
	next   slog.Handler
	sink   *LokiSink
	attrs  []slog.Attr
	groups []string
}

func (h lokiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level) || h.sink.config.Enabled && h.sink.config.ForwardDebug && h.sink.config.DebugActive && level < slog.LevelInfo
}
func (h lokiHandler) Handle(ctx context.Context, record slog.Record) error {
	var err error
	if h.next.Enabled(ctx, record.Level) {
		err = h.next.Handle(ctx, record)
	}
	forwarded := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	forwarded.AddAttrs(h.attrs...)
	record.Attrs(func(attr slog.Attr) bool {
		forwarded.AddAttrs(groupLokiAttr(h.groups, attr))
		return true
	})
	h.sink.enqueue(forwarded)
	return err
}
func (h lokiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	stored := append([]slog.Attr(nil), h.attrs...)
	for _, attr := range attrs {
		stored = append(stored, groupLokiAttr(h.groups, attr))
	}
	return lokiHandler{next: h.next.WithAttrs(attrs), sink: h.sink, attrs: stored, groups: append([]string(nil), h.groups...)}
}
func (h lokiHandler) WithGroup(name string) slog.Handler {
	groups := append([]string(nil), h.groups...)
	if name != "" {
		groups = append(groups, name)
	}
	return lokiHandler{next: h.next.WithGroup(name), sink: h.sink, attrs: append([]slog.Attr(nil), h.attrs...), groups: groups}
}

func groupLokiAttr(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 || attr.Key == "" {
		return attr
	}
	attr.Key = strings.Join(groups, ".") + "." + attr.Key
	return attr
}
