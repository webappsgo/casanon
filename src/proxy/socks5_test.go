package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSOCKS5DialerSendsDestinationHostnameToLoopbackProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverError := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverError <- err
			return
		}
		defer func() { _ = connection.Close() }()
		greeting := make([]byte, 3)
		if _, err := io.ReadFull(connection, greeting); err != nil {
			serverError <- err
			return
		}
		if string(greeting) != string([]byte{5, 1, 0}) {
			serverError <- io.ErrUnexpectedEOF
			return
		}
		if _, err := connection.Write([]byte{5, 0}); err != nil {
			serverError <- err
			return
		}
		requestHeader := make([]byte, 5)
		if _, err := io.ReadFull(connection, requestHeader); err != nil {
			serverError <- err
			return
		}
		if string(requestHeader[:4]) != string([]byte{5, 1, 0, socks5AddressDomain}) {
			serverError <- io.ErrUnexpectedEOF
			return
		}
		hostLength := int(requestHeader[4])
		hostAndPort := make([]byte, hostLength+2)
		if _, err := io.ReadFull(connection, hostAndPort); err != nil {
			serverError <- err
			return
		}
		if string(hostAndPort[:hostLength]) != "service.onion" || binary.BigEndian.Uint16(hostAndPort[hostLength:]) != 80 {
			serverError <- io.ErrUnexpectedEOF
			return
		}
		if _, err := connection.Write([]byte{5, 0, 0, socks5AddressIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
			serverError <- err
			return
		}
		_, err = connection.Write([]byte("connected"))
		serverError <- err
	}()

	dialer, err := NewSOCKS5Dialer(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connection, err := dialer.DialContext(context.Background(), "tcp", "service.onion:80")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	message := make([]byte, len("connected"))
	if _, err := io.ReadFull(connection, message); err != nil || string(message) != "connected" {
		t.Fatalf("SOCKS5 tunnel data = %q, error = %v", message, err)
	}
	if err := <-serverError; err != nil {
		t.Fatal(err)
	}
}

func TestSOCKS5DialerRequiresLoopbackAndValidDestination(t *testing.T) {
	for _, proxyAddress := range []string{"198.51.100.1:9050", "localhost:9050", "127.0.0.1:0", "bad"} {
		if _, err := NewSOCKS5Dialer(proxyAddress); err == nil {
			t.Errorf("NewSOCKS5Dialer(%q) unexpectedly succeeded", proxyAddress)
		}
	}
	dialer, err := NewSOCKS5Dialer("127.0.0.1:9050")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		network     string
		destination string
	}{
		{network: "udp", destination: "service.onion:53"},
		{network: "tcp", destination: "service.onion"},
		{network: "tcp", destination: "service.onion:0"},
		{network: "tcp", destination: "bad name:80"},
	} {
		if _, err := dialer.DialContext(context.Background(), test.network, test.destination); err == nil || strings.Contains(err.Error(), test.destination) {
			t.Errorf("DialContext(%q, %q) error = %v; expected a generic validation error", test.network, test.destination, err)
		}
	}
}
