package email

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type Manager struct {
	mu        sync.RWMutex
	config    Config
	transport *Transport
	available bool
}

func (m *Manager) Configure(ctx context.Context, config Config) error {
	m.setUnavailable(config, nil)
	if config.Host == "" {
		for _, host := range smtpCandidates(config.FQDN) {
			candidate := config
			candidate.Host = host
			transport, err := NewTransport(candidate)
			if err != nil {
				m.setUnavailable(config, nil)
				return err
			}
			if err := transport.Probe(ctx); err == nil {
				m.mu.Lock()
				m.config = candidate
				m.transport = transport
				m.available = true
				m.mu.Unlock()
				slog.Info("SMTP server detected", "host", host, "port", config.Port)
				return nil
			}
		}
		m.setUnavailable(config, nil)
		return errors.New("no SMTP server responded to the connection test")
	}
	transport, err := NewTransport(config)
	if err != nil {
		m.setUnavailable(config, nil)
		return err
	}
	if err := transport.Probe(ctx); err != nil {
		m.setUnavailable(config, transport)
		return fmt.Errorf("SMTP connection test failed: %w", err)
	}
	m.mu.Lock()
	m.config = config
	m.transport = transport
	m.available = true
	m.mu.Unlock()
	return nil
}

func (m *Manager) Available() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.available
}

func (m *Manager) Send(ctx context.Context, message Message) error {
	m.mu.RLock()
	transport, available := m.transport, m.available
	m.mu.RUnlock()
	if !available || transport == nil {
		return errors.New("SMTP transport is unavailable")
	}
	return transport.Send(ctx, message)
}

func (m *Manager) SendTest(ctx context.Context, recipient, appName, appURL string) error {
	return m.Send(ctx, Message{
		To: recipient, Subject: fmt.Sprintf("[TEST] %s email transport", appName),
		Text: fmt.Sprintf("This is a test message from %s.\n\nApplication: %s\nServer: %s\nTime: %s\n", appName, appName, appURL, time.Now().Format(time.RFC3339)),
		HTML: fmt.Sprintf("<p>This is a test message from %s.</p><dl><dt>Application</dt><dd>%s</dd><dt>Server</dt><dd>%s</dd><dt>Time</dt><dd>%s</dd></dl>", htmlEscape(appName), htmlEscape(appName), htmlEscape(appURL), time.Now().Format(time.RFC3339)),
	})
}

func (m *Manager) setUnavailable(config Config, transport *Transport) {
	m.mu.Lock()
	m.config = config
	m.transport = transport
	m.available = false
	m.mu.Unlock()
}

func smtpCandidates(fqdn string) []string {
	candidates := []string{"127.0.0.1", "172.17.0.1"}
	if gateway := defaultGatewayIPv4(); gateway != "" {
		candidates = append(candidates, gateway)
	}
	if fqdn != "" {
		candidates = append(candidates, fqdn)
	}
	if address := globalIPv4(); address != "" {
		candidates = append(candidates, address)
	}
	if fqdn != "" {
		candidates = append(candidates, "mail."+fqdn, "smtp."+fqdn)
	}
	return candidates
}

func globalIPv4() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addresses {
			prefix, err := netip.ParsePrefix(strings.Split(raw.String(), "%")[0])
			if err != nil {
				continue
			}
			address := prefix.Addr().Unmap()
			if address.Is4() && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() {
				return address.String()
			}
		}
	}
	return ""
}

func defaultGatewayIPv4() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		var raw uint32
		if _, err := fmt.Sscanf(fields[2], "%X", &raw); err != nil {
			continue
		}
		return net.IPv4(byte(raw), byte(raw>>8), byte(raw>>16), byte(raw>>24)).String()
	}
	return ""
}
