package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

type socks5TestDialer struct {
	address string
	server  net.Conn
}

func (d *socks5TestDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.address = network + " " + address
	client, server := net.Pipe()
	d.server = server
	return client, nil
}

func TestSOCKS5ServerConnectRoutesDomainAndRelaysBothWays(t *testing.T) {
	client, serverConn := net.Pipe()
	dialer := &socks5TestDialer{}
	service := &SOCKS5Server{Dialer: dialer}
	serveDone := make(chan error, 1)
	go func() { serveDone <- service.ServeConn(context.Background(), serverConn) }()

	if _, err := client.Write([]byte{5, 1, socks5AuthNone}); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || response != [2]byte{5, socks5AuthNone} {
		t.Fatalf("method response = %v, error = %v", response, err)
	}
	request := []byte{5, socks5CommandConnect, 0, socks5AddressDomain, 11}
	request = append(request, "service.i2p"...)
	request = append(request, 0, 80)
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var connectReply [10]byte
	if _, err := io.ReadFull(client, connectReply[:]); err != nil || connectReply[1] != 0 {
		t.Fatalf("CONNECT reply = %v, error = %v", connectReply, err)
	}
	if dialer.address != "tcp service.i2p:80" {
		t.Fatalf("dial address = %q", dialer.address)
	}
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("request"))
	if _, err := io.ReadFull(dialer.server, got); err != nil || string(got) != "request" {
		t.Fatalf("upstream request = %q, error = %v", got, err)
	}
	if _, err := dialer.server.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len("response"))
	if _, err := io.ReadFull(client, got); err != nil || string(got) != "response" {
		t.Fatalf("client response = %q, error = %v", got, err)
	}
	_ = client.Close()
	_ = dialer.server.Close()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("SOCKS5 connection ended with error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 connection did not stop")
	}
}

func TestSOCKS5ServerRejectsUnsupportedAuthentication(t *testing.T) {
	client, serverConn := net.Pipe()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- (&SOCKS5Server{Dialer: &socks5TestDialer{}}).ServeConn(context.Background(), serverConn)
	}()
	if _, err := client.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || response != [2]byte{5, socks5MethodUnsupported} {
		t.Fatalf("authentication response = %v, error = %v", response, err)
	}
	_ = client.Close()
	if err := <-serveDone; err == nil {
		t.Fatal("unsupported authentication was accepted")
	}
}

func TestSOCKS5ServerServeRejectsDisallowedSourcesAndStops(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	service := &SOCKS5Server{
		Dialer: &socks5TestDialer{},
		AllowedSource: func(net.Addr) bool {
			return false
		},
	}
	done := make(chan error, 1)
	go func() { done <- service.Serve(ctx, listener, 2) }()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(time.Second))
	var response [1]byte
	if _, err := client.Read(response[:]); err == nil {
		_ = client.Close()
		cancel()
		t.Fatal("disallowed source was not closed")
	}
	_ = client.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SOCKS5 server returned %v after cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 server did not stop")
	}
}
