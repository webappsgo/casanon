package dns

import (
	"context"
	"net"
	"testing"
)

func TestTorDNSBackendRequiresLoopback(t *testing.T) {
	for _, address := range []string{"example.com:5353", "0.0.0.0:5353", "127.0.0.1:5353"} {
		backend := NewTorDNSBackend(address)
		_, err := backend.Exchange(context.Background(), make([]byte, 12))
		if address == "127.0.0.1:5353" {
			if err == nil {
				t.Fatal("unavailable local Tor DNSPort unexpectedly succeeded")
			}
		} else if err == nil {
			t.Fatalf("non-loopback address %q was accepted", address)
		}
	}
}

func TestTorDNSBackendRoundTripsUDPDNS(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	go func() {
		buffer := make([]byte, 512)
		n, peer, readErr := conn.ReadFrom(buffer)
		if readErr == nil {
			_, _ = conn.WriteTo(buffer[:n], peer)
		}
	}()
	query := make([]byte, 12)
	query[0], query[1] = 0x12, 0x34
	response, err := NewTorDNSBackend(conn.LocalAddr().String()).Exchange(context.Background(), query)
	if err != nil || len(response) != len(query) {
		t.Fatalf("Tor DNS exchange length=%d err=%v", len(response), err)
	}
}

func TestDynamicTorDNSBackendUsesCurrentAddress(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	go func() {
		buffer := make([]byte, 512)
		n, peer, readErr := conn.ReadFrom(buffer)
		if readErr == nil {
			_, _ = conn.WriteTo(buffer[:n], peer)
		}
	}()
	lookups := 0
	backend := NewDynamicTorDNSBackend(func() string {
		lookups++
		return conn.LocalAddr().String()
	})
	response, err := backend.Exchange(context.Background(), make([]byte, 12))
	if err != nil || len(response) != 12 {
		t.Fatalf("dynamic Tor DNS exchange length=%d err=%v", len(response), err)
	}
	if lookups != 1 {
		t.Fatalf("DNSPort address lookups = %d, want 1", lookups)
	}
}
