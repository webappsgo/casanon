package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const systemResolverTimeout = 5 * time.Second

type systemBackend struct {
	servers func() ([]string, error)
	dialer  *net.Dialer
}

// NewSystemBackend forwards ordinary DNS messages to the operating system's
// configured DNS servers. Overlay names must use their dedicated backends.
func NewSystemBackend() Backend {
	return systemBackend{servers: systemNameServers, dialer: &net.Dialer{Timeout: systemResolverTimeout}}
}

func (b systemBackend) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if ctx == nil || len(query) < 12 || len(query) > defaultMaxMessage {
		return nil, ErrMalformedQuery
	}
	servers, err := b.servers()
	if err != nil {
		return nil, fmt.Errorf("read system DNS servers: %w", err)
	}
	var failures []error
	for _, server := range servers {
		response, exchangeErr := b.exchange(ctx, server, query)
		if exchangeErr == nil {
			return response, nil
		}
		failures = append(failures, exchangeErr)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if len(failures) == 0 {
		return nil, errors.New("system resolver has no DNS servers")
	}
	return nil, errors.Join(failures...)
}

func (b systemBackend) exchange(ctx context.Context, server string, query []byte) ([]byte, error) {
	if b.dialer == nil {
		b.dialer = &net.Dialer{Timeout: systemResolverTimeout}
	}
	conn, err := b.dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, fmt.Errorf("dial system DNS server %s: %w", server, err)
	}
	defer func() { _ = conn.Close() }()
	stopOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopOnCancel()
	if err := setResolverDeadline(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("send DNS query to system server: %w", err)
	}
	response := make([]byte, defaultMaxMessage)
	n, err := conn.Read(response)
	if err != nil {
		return nil, fmt.Errorf("read DNS response from system server: %w", err)
	}
	response = response[:n]
	if len(response) < 4 || binary.BigEndian.Uint16(response[2:4])&0x0200 == 0 {
		return response, nil
	}
	return b.exchangeTCP(ctx, server, query)
}

func (b systemBackend) exchangeTCP(ctx context.Context, server string, query []byte) ([]byte, error) {
	conn, err := b.dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("dial system DNS server over TCP: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stopOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopOnCancel()
	if err := setResolverDeadline(ctx, conn); err != nil {
		return nil, err
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		return nil, fmt.Errorf("send TCP DNS query to system server: %w", err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, fmt.Errorf("read TCP DNS response length: %w", err)
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length < 12 {
		return nil, errors.New("system DNS server returned a truncated TCP response")
	}
	response := make([]byte, length)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, fmt.Errorf("read TCP DNS response: %w", err)
	}
	return response, nil
}

func setResolverDeadline(ctx context.Context, conn net.Conn) error {
	deadline := time.Now().Add(systemResolverTimeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set DNS exchange deadline: %w", err)
	}
	return nil
}

func parseNameserverList(values []string) []string {
	seen := make(map[string]struct{})
	servers := make([]string, 0, len(values))
	for _, value := range values {
		for _, candidate := range strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(value)) {
			ip := net.ParseIP(strings.Trim(candidate, "[]"))
			if ip == nil {
				continue
			}
			address := net.JoinHostPort(ip.String(), "53")
			if _, exists := seen[address]; exists {
				continue
			}
			seen[address] = struct{}{}
			servers = append(servers, address)
		}
	}
	return servers
}
