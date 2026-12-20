package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	socks5Version        = 5
	socks5AuthNone       = 0
	socks5CommandConnect = 1
	socks5AddressIPv4    = 1
	socks5AddressDomain  = 3
	socks5AddressIPv6    = 4
)

// SOCKS5Dialer connects to a loopback SOCKS5 proxy and asks it to resolve and
// connect to the destination. It never resolves the destination locally.
type SOCKS5Dialer struct {
	proxyAddress string
	dialer       net.Dialer
}

// NewSOCKS5Dialer accepts only an IP-literal loopback proxy address.
func NewSOCKS5Dialer(proxyAddress string) (*SOCKS5Dialer, error) {
	host, port, err := net.SplitHostPort(proxyAddress)
	if err != nil {
		return nil, errors.New("SOCKS5 proxy address must be a loopback IP and port")
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.IsLoopback() {
		return nil, errors.New("SOCKS5 proxy address must be a loopback IP and port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, errors.New("SOCKS5 proxy port is invalid")
	}
	return &SOCKS5Dialer{proxyAddress: net.JoinHostPort(address.String(), strconv.FormatUint(portNumber, 10))}, nil
}

// DialContext establishes a SOCKS5 CONNECT stream without local destination DNS.
func (d *SOCKS5Dialer) DialContext(ctx context.Context, network, destination string) (net.Conn, error) {
	if d == nil || ctx == nil {
		return nil, errors.New("SOCKS5 dialer is unavailable")
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("SOCKS5 supports TCP destinations only")
	}
	request, err := socks5ConnectRequest(destination)
	if err != nil {
		return nil, err
	}
	connection, err := d.dialer.DialContext(ctx, "tcp", d.proxyAddress)
	if err != nil {
		return nil, errors.New("could not connect to the local SOCKS5 proxy")
	}
	stopCancellation := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancellation()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			_ = connection.Close()
			return nil, errors.New("could not set SOCKS5 handshake deadline")
		}
	}
	if err := socks5Write(connection, []byte{socks5Version, 1, socks5AuthNone}); err != nil {
		_ = connection.Close()
		return nil, errors.New("SOCKS5 method negotiation failed")
	}
	var methodReply [2]byte
	if _, err := io.ReadFull(connection, methodReply[:]); err != nil || methodReply[0] != socks5Version || methodReply[1] != socks5AuthNone {
		_ = connection.Close()
		return nil, errors.New("SOCKS5 proxy does not support unauthenticated connections")
	}
	if err := socks5Write(connection, request); err != nil {
		_ = connection.Close()
		return nil, errors.New("SOCKS5 connect request failed")
	}
	if err := socks5ReadReply(connection); err != nil {
		_ = connection.Close()
		return nil, err
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		_ = connection.Close()
		return nil, errors.New("could not clear SOCKS5 handshake deadline")
	}
	return connection, nil
}

func socks5ConnectRequest(destination string) ([]byte, error) {
	host, port, err := net.SplitHostPort(destination)
	if err != nil || host == "" {
		return nil, errors.New("SOCKS5 destination must include a host and port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, errors.New("SOCKS5 destination port is invalid")
	}
	request := []byte{socks5Version, socks5CommandConnect, 0}
	address, err := netip.ParseAddr(host)
	if err == nil {
		if address.Is4() {
			request = append(request, socks5AddressIPv4)
			request = append(request, address.AsSlice()...)
		} else {
			request = append(request, socks5AddressIPv6)
			request = append(request, address.AsSlice()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 || strings.ContainsAny(host, "\x00\r\n\t /\\") {
			return nil, errors.New("SOCKS5 destination hostname is invalid")
		}
		for _, character := range host {
			if character > 0x7f {
				return nil, errors.New("SOCKS5 destination hostname must use ASCII")
			}
		}
		request = append(request, socks5AddressDomain, byte(len(host)))
		request = append(request, host...)
	}
	request = append(request, byte(portNumber>>8), byte(portNumber))
	return request, nil
}

func socks5ReadReply(connection net.Conn) error {
	var reply [4]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil {
		return errors.New("SOCKS5 connect response is invalid")
	}
	if reply[0] != socks5Version || reply[2] != 0 {
		return errors.New("SOCKS5 connect response is invalid")
	}
	if reply[1] != 0 {
		return fmt.Errorf("SOCKS5 connection was rejected with status %d", reply[1])
	}
	switch reply[3] {
	case socks5AddressIPv4:
		_, err := io.CopyN(io.Discard, connection, 4+2)
		if err != nil {
			return errors.New("SOCKS5 connect response is truncated")
		}
	case socks5AddressIPv6:
		_, err := io.CopyN(io.Discard, connection, 16+2)
		if err != nil {
			return errors.New("SOCKS5 connect response is truncated")
		}
	case socks5AddressDomain:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			return errors.New("SOCKS5 connect response is truncated")
		}
		if _, err := io.CopyN(io.Discard, connection, int64(length[0])+2); err != nil {
			return errors.New("SOCKS5 connect response is truncated")
		}
	default:
		return errors.New("SOCKS5 connect response uses an invalid address type")
	}
	return nil
}

func socks5Write(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
