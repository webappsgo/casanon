package app

import (
	"net"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
)

func TestTorCircuitListenerUsesOnlyLow32BitsOfIPv6Source(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	listener := newTorCircuitListener(backend)
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.DialTimeout("tcp", backend.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	addr := backend.Addr().(*net.TCPAddr)
	ip := net.ParseIP("fdff:ffff:ffff:ffff:aaaa:bbbb:cccc:dddd").To16()
	ip[12], ip[13], ip[14], ip[15] = 1, 2, 3, 4
	header := proxyproto.HeaderProxyFromAddrs(1,
		&net.TCPAddr{IP: ip, Port: 9000},
		&net.TCPAddr{IP: net.ParseIP("::1"), Port: addr.Port},
	)
	if _, err := header.WriteTo(client); err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-accepted:
		defer func() { _ = conn.Close() }()
		if got := conn.RemoteAddr().String(); got != "tor:16909060" {
			t.Fatalf("Tor circuit address = %q, want tor:16909060", got)
		}
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("timed out accepting Tor circuit")
	}
}
