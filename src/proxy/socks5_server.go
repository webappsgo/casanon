package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5MethodUnsupported  = 0xff
	socks5CommandUnsupported = 7
	socks5AddressUnsupported = 8
	socks5GeneralFailure     = 1
	socks5ConnectionDenied   = 2
	socks5NetworkUnreachable = 3
	socks5HostUnreachable    = 4
	socks5ConnectionRefused  = 5
	socks5TTLExpired         = 6
	socks5HandshakeTimeout   = 5 * time.Second
)

// SOCKS5Server handles one SOCKS5 client connection. It accepts only the
// unauthenticated CONNECT command and delegates every destination to Dialer.
type SOCKS5Server struct {
	Dialer        Dialer
	AllowedSource func(net.Addr) bool
}

// Serve accepts bounded SOCKS5 connections until the context is canceled.
func (s *SOCKS5Server) Serve(ctx context.Context, listener net.Listener, maxConcurrent int) error {
	if s == nil || s.Dialer == nil || ctx == nil || listener == nil {
		return errors.New("SOCKS5 server, context, dialer, and listener are required")
	}
	if maxConcurrent < 1 {
		maxConcurrent = 128
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	defer func() { _ = listener.Close() }()
	semaphore := make(chan struct{}, maxConcurrent)
	var workers sync.WaitGroup
	for {
		client, err := listener.Accept()
		if err != nil {
			workers.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("accept SOCKS5 connection failed")
		}
		if s.AllowedSource != nil && !s.AllowedSource(client.RemoteAddr()) {
			_ = client.Close()
			continue
		}
		select {
		case semaphore <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-semaphore }()
				_ = s.ServeConn(ctx, client)
			}()
		default:
			_ = client.Close()
		}
	}
}

// ServeConn negotiates a SOCKS5 connection and relays it to the selected
// destination. It closes both connections before returning.
func (s *SOCKS5Server) ServeConn(ctx context.Context, client net.Conn) error {
	if s == nil || s.Dialer == nil || client == nil {
		return errors.New("SOCKS5 service is unavailable")
	}
	if ctx == nil {
		return errors.New("SOCKS5 request context is unavailable")
	}
	defer func() { _ = client.Close() }()
	deadline := time.Now().Add(socks5HandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := client.SetDeadline(deadline); err != nil {
		return errors.New("could not set SOCKS5 handshake deadline")
	}
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil {
		return errors.New("SOCKS5 greeting is invalid")
	}
	if greeting[0] != socks5Version || greeting[1] == 0 {
		_ = socks5Write(client, []byte{socks5Version, socks5MethodUnsupported})
		return errors.New("SOCKS5 greeting is invalid")
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return errors.New("SOCKS5 greeting is truncated")
	}
	noAuth := false
	for _, method := range methods {
		if method == socks5AuthNone {
			noAuth = true
		}
	}
	if !noAuth {
		_ = socks5Write(client, []byte{socks5Version, socks5MethodUnsupported})
		return errors.New("SOCKS5 client does not offer supported authentication")
	}
	if err := socks5Write(client, []byte{socks5Version, socks5AuthNone}); err != nil {
		return errors.New("SOCKS5 method negotiation failed")
	}
	destination, command, err := readSOCKS5Request(client)
	if err != nil {
		_ = socks5Reply(client, socks5GeneralFailure)
		return err
	}
	if command != socks5CommandConnect {
		_ = socks5Reply(client, socks5CommandUnsupported)
		return errors.New("SOCKS5 command is unsupported")
	}
	upstream, err := s.Dialer.DialContext(ctx, "tcp", destination)
	if err != nil {
		_ = socks5Reply(client, socks5HostUnreachable)
		return errors.New("SOCKS5 destination connection failed")
	}
	defer func() { _ = upstream.Close() }()
	if err := socks5Reply(client, 0); err != nil {
		return errors.New("SOCKS5 success response failed")
	}
	if err := client.SetDeadline(time.Time{}); err != nil {
		return errors.New("could not clear SOCKS5 handshake deadline")
	}
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancellation()
	bridge(ctx, client, client, upstream)
	return nil
}

func readSOCKS5Request(reader io.Reader) (string, byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return "", 0, errors.New("SOCKS5 request is truncated")
	}
	if header[0] != socks5Version || header[2] != 0 {
		return "", 0, errors.New("SOCKS5 request is invalid")
	}
	var host string
	switch header[3] {
	case socks5AddressIPv4:
		var address [4]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return "", 0, errors.New("SOCKS5 IPv4 destination is truncated")
		}
		host = netip.AddrFrom4(address).String()
	case socks5AddressIPv6:
		var address [16]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return "", 0, errors.New("SOCKS5 IPv6 destination is truncated")
		}
		host = netip.AddrFrom16(address).String()
	case socks5AddressDomain:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil || length[0] == 0 {
			return "", 0, errors.New("SOCKS5 domain length is invalid")
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, name); err != nil {
			return "", 0, errors.New("SOCKS5 domain is truncated")
		}
		host = string(name)
		if strings.ContainsAny(host, "\x00\r\n\t /\\") {
			return "", 0, errors.New("SOCKS5 domain is invalid")
		}
		for _, char := range host {
			if char > 0x7f {
				return "", 0, errors.New("SOCKS5 domain must use ASCII")
			}
		}
		host = strings.ToLower(host)
	default:
		return "", 0, errors.New("SOCKS5 address type is unsupported")
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(reader, portBytes[:]); err != nil {
		return "", 0, errors.New("SOCKS5 destination port is truncated")
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if port == 0 {
		return "", 0, errors.New("SOCKS5 destination port is invalid")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), header[1], nil
}

func socks5Reply(writer io.Writer, code byte) error {
	return socks5Write(writer, []byte{socks5Version, code, 0, socks5AddressIPv4, 0, 0, 0, 0, 0, 0})
}
