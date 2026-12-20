package app

import (
	"net"
	"testing"
)

func TestRandomLoopbackListenerBindsToLocalhost(t *testing.T) {
	listener, err := randomLoopbackListener()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() || address.Port < 64000 || address.Port > 64999 {
		t.Fatalf("Tor backend listener address = %v", listener.Addr())
	}
}
