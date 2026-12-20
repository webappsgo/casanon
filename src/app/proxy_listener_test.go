package app

import (
	"context"
	"strings"
	"testing"
)

func TestTorDestinationDialerRejectsI2PDestinationsWithoutTorFallback(t *testing.T) {
	dialer := torDestinationDialer{tor: &torRuntime{}}
	connection, err := dialer.DialContext(context.Background(), "tcp", "service.i2p:80")
	if connection != nil {
		t.Fatal("I2P destination unexpectedly returned a connection")
	}
	if err == nil || !strings.Contains(err.Error(), "I2P destinations are not supported") {
		t.Fatalf("I2P destination error = %v", err)
	}
}
