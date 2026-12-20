package app

import (
	"context"
	"errors"
	"net"
	"sync"

	gatewayproxy "github.com/webappsgo/casanon/src/proxy"
)

type torDestinationDialer struct {
	tor *torRuntime
}

type acceptingListener struct {
	net.Listener
	once      sync.Once
	accepting chan struct{}
}

func (l *acceptingListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepting) })
	return l.Listener.Accept()
}

func (d torDestinationDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errors.New("proxy destination is invalid")
	}
	if gatewayproxy.RouteForHost(host) == gatewayproxy.NetworkI2P {
		return nil, errors.New("I2P destinations are not supported by the outbound proxy")
	}
	if d.tor == nil {
		return nil, errors.New("tor egress is unavailable")
	}
	dialer, err := gatewayproxy.NewSOCKS5Dialer(d.tor.SocksAddress())
	if err != nil {
		return nil, errors.New("tor egress is unavailable")
	}
	return dialer.DialContext(ctx, network, address)
}
