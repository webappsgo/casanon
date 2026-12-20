package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestSystemBackendForwardsDNSMessagesToConfiguredResolver(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	query := queryForName("example.test")
	want := successfulResponse(query)
	go func() {
		buffer := make([]byte, defaultMaxMessage)
		_, peer, readErr := server.ReadFrom(buffer)
		if readErr == nil {
			_, _ = server.WriteTo(want, peer)
		}
	}()
	backend := systemBackend{
		servers: func() ([]string, error) { return []string{server.LocalAddr().String()}, nil },
		dialer:  &net.Dialer{},
	}
	got, err := backend.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("system resolver response = %x, want %x", got, want)
	}
}

func TestSystemBackendRetriesTruncatedUDPOverTCP(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udp.Close() }()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmtPort(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcp.Close() }()
	query := queryForName("example.test")
	want := successfulResponse(query)
	truncated := append([]byte(nil), want...)
	binary.BigEndian.PutUint16(truncated[2:4], 0x8380)
	go func() {
		buffer := make([]byte, defaultMaxMessage)
		_, peer, readErr := udp.ReadFrom(buffer)
		if readErr == nil {
			_, _ = udp.WriteTo(truncated, peer)
		}
	}()
	go func() {
		connection, acceptErr := tcp.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		var size [2]byte
		if _, readErr := io.ReadFull(connection, size[:]); readErr != nil {
			return
		}
		request := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, readErr := io.ReadFull(connection, request); readErr != nil {
			return
		}
		response := make([]byte, 2+len(want))
		binary.BigEndian.PutUint16(response[:2], uint16(len(want)))
		copy(response[2:], want)
		_, _ = connection.Write(response)
	}()
	backend := systemBackend{
		servers: func() ([]string, error) { return []string{net.JoinHostPort("127.0.0.1", fmtPort(port))}, nil },
		dialer:  &net.Dialer{},
	}
	got, err := backend.Exchange(context.Background(), query)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TCP resolver response = %x, want %x", got, want)
	}
}

func TestParseNameserverListValidatesAndDeduplicatesAddresses(t *testing.T) {
	got := parseNameserverList([]string{"192.0.2.1, 2001:db8::1", "192.0.2.1", "resolver.example"})
	want := []string{"192.0.2.1:53", "[2001:db8::1]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseNameserverList() = %#v, want %#v", got, want)
	}
}

func TestSystemBackendHonorsContextCancellation(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	backend := systemBackend{
		servers: func() ([]string, error) { return []string{server.LocalAddr().String()}, nil },
		dialer:  &net.Dialer{},
	}
	started := time.Now()
	_, err = backend.Exchange(ctx, queryForName("example.test"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Exchange() error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Exchange() took %s after cancellation", elapsed)
	}
}

func fmtPort(port int) string {
	return strconv.Itoa(port)
}
