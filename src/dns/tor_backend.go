package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// NewTorDNSBackend forwards overlay DNS wire messages to the managed Tor
// DNSPort. The address must be Tor's private loopback listener.
func NewTorDNSBackend(address string) Backend { return localOverlayBackend{address: address} }

// NewDynamicTorDNSBackend reads the managed Tor DNSPort address per query so
// reconnects can replace the listener without rebuilding the resolver.
func NewDynamicTorDNSBackend(address func() string) Backend {
	return dynamicTorBackend{address: address}
}

type dynamicTorBackend struct{ address func() string }

func (b dynamicTorBackend) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if b.address == nil {
		return nil, errors.New("managed Tor DNSPort is unavailable")
	}
	return NewTorDNSBackend(b.address()).Exchange(ctx, query)
}

type localOverlayBackend struct{ address string }

func (b localOverlayBackend) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if ctx == nil || len(query) < 12 || len(query) > defaultMaxMessage || !loopbackAddress(b.address) {
		return nil, errors.New("managed Tor DNS backend requires a loopback address and valid query")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", b.address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := setResolverDeadline(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buffer := make([]byte, defaultMaxMessage)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, err
	}
	response := buffer[:n]
	if len(response) >= 4 && binary.BigEndian.Uint16(response[2:4])&0x0200 != 0 {
		return overlayTCP(ctx, b.address, query)
	}
	return response, nil
}

func overlayTCP(ctx context.Context, address string, query []byte) ([]byte, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := setResolverDeadline(ctx, conn); err != nil {
		return nil, err
	}
	frame := make([]byte, len(query)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length < 12 {
		return nil, errors.New("managed Tor DNSPort returned a truncated response")
	}
	response := make([]byte, length)
	_, err = io.ReadFull(conn, response)
	return response, err
}

func loopbackAddress(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
