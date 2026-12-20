package app

import (
	"net"
	"strconv"
	"time"

	"github.com/pires/go-proxyproto"
)

type torCircuitListener struct {
	listener *proxyproto.Listener
}

type torCircuitAddress string

func (a torCircuitAddress) Network() string { return "tor" }
func (a torCircuitAddress) String() string  { return string(a) }

type torCircuitConn struct {
	*proxyproto.Conn
	address net.Addr
}

func (c *torCircuitConn) RemoteAddr() net.Addr { return c.address }

func newTorCircuitListener(listener net.Listener) net.Listener {
	return &torCircuitListener{listener: &proxyproto.Listener{
		Listener: listener, ReadHeaderTimeout: 5 * time.Second,
	}}
}

func (l *torCircuitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.listener.Accept()
		if err != nil {
			return nil, err
		}
		proxyConn, ok := conn.(*proxyproto.Conn)
		if !ok {
			_ = conn.Close()
			continue
		}
		header := proxyConn.ProxyHeader()
		if header == nil || header.Command != proxyproto.PROXY {
			_ = conn.Close()
			continue
		}
		source, _, ok := header.TCPAddrs()
		if !ok || source == nil || source.IP.To4() != nil || len(source.IP.To16()) != net.IPv6len {
			_ = conn.Close()
			continue
		}
		ip := source.IP.To16()
		circuit := uint32(ip[12])<<24 | uint32(ip[13])<<16 | uint32(ip[14])<<8 | uint32(ip[15])
		return &torCircuitConn{Conn: proxyConn, address: torCircuitAddress("tor:" + strconv.FormatUint(uint64(circuit), 10))}, nil
	}
}

func (l *torCircuitListener) Close() error   { return l.listener.Close() }
func (l *torCircuitListener) Addr() net.Addr { return l.listener.Addr() }
