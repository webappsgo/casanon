package blocklist

import (
	"context"
	"testing"
)

func TestSourceURLRejectsPrivateLiteralAndAddressResolution(t *testing.T) {
	if _, err := ValidateSource(Source{ID: "internal", Type: IPSource, URL: "https://127.0.0.1/list"}); err == nil {
		t.Fatal("source validation accepted a loopback URL")
	}
	for _, address := range []string{"127.0.0.1:443", "10.0.0.1:443", "169.254.1.1:443", "100.64.0.1:443"} {
		if _, err := sourceURLAddressAllowed(context.Background(), address); err == nil {
			t.Errorf("sourceURLAddressAllowed(%q) succeeded for a prohibited address", address)
		}
	}
	if _, err := sourceURLAddressAllowed(context.Background(), "1.1.1.1:443"); err != nil {
		t.Fatalf("public literal rejected: %v", err)
	}
}
