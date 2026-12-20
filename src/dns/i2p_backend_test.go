package dns

import (
	"context"
	"errors"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestI2PBackendKnownDestinationReturnsNoData(t *testing.T) {
	clearnetCalled := false
	resolver := New(Options{
		Clearnet: backendFunc(func(_ context.Context, packet []byte) ([]byte, error) {
			clearnetCalled = true
			return successfulResponse(packet), nil
		}),
		I2P: NewI2PBackend(func(_ context.Context, name string) (string, error) {
			if name != "known.i2p" {
				t.Fatalf("lookup name = %q", name)
			}
			return "I2PDestinationBase64", nil
		}),
	})
	query := new(mdns.Msg)
	query.SetQuestion("known.i2p.", mdns.TypeA)
	query.SetEdns0(4096, true)
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	response, err := resolver.Resolve(context.Background(), packet)
	if err != nil || responseRCode(response) != mdns.RcodeSuccess || clearnetCalled {
		t.Fatalf("Resolve() = rcode %d, err %v, clearnet called %t; want NOERROR via I2P", responseRCode(response), err, clearnetCalled)
	}
	message := new(mdns.Msg)
	if err := message.Unpack(response); err != nil {
		t.Fatal(err)
	}
	if len(message.Answer) != 0 {
		t.Fatalf("answer = %#v, want NODATA", message.Answer)
	}
	if opt := message.IsEdns0(); opt == nil || opt.UDPSize() != defaultEDNSPayloadSize || !opt.Do() {
		t.Fatalf("response EDNS options = %#v, want server UDP size %d and DO bit", opt, defaultEDNSPayloadSize)
	}
}

func TestI2PBackendKnownDestinationDoesNotSynthesizeAAAA(t *testing.T) {
	resolver := New(Options{I2P: NewI2PBackend(func(_ context.Context, name string) (string, error) {
		if name != "known.i2p" {
			t.Fatalf("lookup name = %q", name)
		}
		return "I2PDestinationBase64", nil
	})})
	query := new(mdns.Msg)
	query.SetQuestion("known.i2p.", mdns.TypeAAAA)
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	response, err := resolver.Resolve(context.Background(), packet)
	if err != nil || responseRCode(response) != mdns.RcodeSuccess {
		t.Fatalf("Resolve() = rcode %d, err %v; want NOERROR", responseRCode(response), err)
	}
	message := new(mdns.Msg)
	if err := message.Unpack(response); err != nil {
		t.Fatal(err)
	}
	if len(message.Answer) != 0 {
		t.Fatalf("answer = %#v, want NODATA because I2P destinations are not IP addresses", message.Answer)
	}
}

func TestI2PBackendChecksEveryQuestion(t *testing.T) {
	lookups := make([]string, 0, 2)
	resolver := New(Options{I2P: NewI2PBackend(func(_ context.Context, name string) (string, error) {
		lookups = append(lookups, name)
		if name == "missing.i2p" {
			return "", ErrUnknownName
		}
		return "I2PDestinationBase64", nil
	})})
	query := new(mdns.Msg)
	query.Question = []mdns.Question{
		{Name: "first.i2p.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET},
		{Name: "missing.i2p.", Qtype: mdns.TypeAAAA, Qclass: mdns.ClassINET},
	}
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	response, err := resolver.Resolve(context.Background(), packet)
	if err != nil || responseRCode(response) != mdns.RcodeNameError {
		t.Fatalf("Resolve() = rcode %d, err %v; want NXDOMAIN", responseRCode(response), err)
	}
	if len(lookups) != 2 || lookups[0] != "first.i2p" || lookups[1] != "missing.i2p" {
		t.Fatalf("address-book lookups = %#v, want both question names", lookups)
	}
}

func TestI2PBackendUnknownNameReturnsNXDOMAIN(t *testing.T) {
	resolver := New(Options{I2P: NewI2PBackend(func(context.Context, string) (string, error) {
		return "", ErrUnknownName
	})})
	response, err := resolver.Resolve(context.Background(), queryForName("missing.i2p"))
	if err != nil || responseRCode(response) != mdns.RcodeNameError {
		t.Fatalf("Resolve() = rcode %d, err %v; want NXDOMAIN without backend failure", responseRCode(response), err)
	}
}

func TestI2PBackendUnavailableReturnsSERVFAIL(t *testing.T) {
	backendErr := errors.New("SAM unavailable")
	resolver := New(Options{I2P: NewI2PBackend(func(context.Context, string) (string, error) {
		return "", backendErr
	})})
	response, err := resolver.Resolve(context.Background(), queryForName("known.i2p"))
	if !errors.Is(err, backendErr) || responseRCode(response) != mdns.RcodeServerFailure {
		t.Fatalf("Resolve() = rcode %d, err %v; want SERVFAIL and underlying error", responseRCode(response), err)
	}
}

func TestI2PNamesNeverReachClearnetResolver(t *testing.T) {
	clearnetCalls := 0
	resolver := New(Options{
		Clearnet: backendFunc(func(_ context.Context, packet []byte) ([]byte, error) {
			clearnetCalls++
			return successfulResponse(packet), nil
		}),
		I2P: NewI2PBackend(func(context.Context, string) (string, error) { return "known-destination", nil }),
	})
	for _, name := range []string{"example.i2p", "node.I2P"} {
		if _, err := resolver.Resolve(context.Background(), queryForName(name)); err != nil {
			t.Fatalf("Resolve(%q): %v", name, err)
		}
	}
	if clearnetCalls != 0 {
		t.Fatalf("clearnet calls = %d, want 0", clearnetCalls)
	}
}

func TestBareOverlaySuffixDoesNotReachClearnet(t *testing.T) {
	clearnetCalls := 0
	resolver := New(Options{
		Clearnet: backendFunc(func(_ context.Context, packet []byte) ([]byte, error) {
			clearnetCalls++
			return successfulResponse(packet), nil
		}),
		I2P: NewI2PBackend(func(context.Context, string) (string, error) {
			t.Fatal("bare I2P suffix must not be looked up in the address book")
			return "", nil
		}),
	})
	response, err := resolver.Resolve(context.Background(), queryForName("i2p"))
	if err != nil || responseRCode(response) != mdns.RcodeNameError {
		t.Fatalf("Resolve(i2p.) = rcode %d, err %v; want NXDOMAIN", responseRCode(response), err)
	}
	if clearnetCalls != 0 {
		t.Fatalf("clearnet calls = %d, want 0", clearnetCalls)
	}
}
