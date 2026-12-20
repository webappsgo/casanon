package dns

import (
	"context"
	"errors"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"
)

// I2PLookup resolves a name using the local I2P address book. A successful
// result is the Base64 Destination; it is deliberately not converted to an IP.
type I2PLookup func(context.Context, string) (string, error)

type i2pBackend struct{ lookup I2PLookup }

// NewI2PBackend creates the address-book backend. Unknown names should return
// ErrUnknownName; other errors represent an unavailable or failed resolver.
func NewI2PBackend(lookup I2PLookup) Backend { return i2pBackend{lookup: lookup} }

func (b i2pBackend) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if b.lookup == nil {
		return nil, errors.New("I2P address-book resolver is unavailable")
	}
	parsed, err := parseQuery(query)
	if err != nil {
		return nil, fmt.Errorf("invalid I2P DNS query: %w", err)
	}
	for _, question := range parsed.questions {
		if routeForLabels(question.labels) != "i2p" {
			return nil, errors.New("I2P backend received a non-I2P name")
		}
	}
	lookedUp := make(map[string]struct{}, len(parsed.questions))
	for _, question := range parsed.questions {
		name := strings.Join(question.labels, ".")
		canonicalName := asciiLower(name)
		if canonicalName == "i2p" {
			return nil, ErrUnknownName
		}
		if _, found := lookedUp[canonicalName]; found {
			continue
		}
		lookedUp[canonicalName] = struct{}{}
		destination, lookupErr := b.lookup(ctx, name)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if strings.TrimSpace(destination) == "" {
			return nil, errors.New("I2P address book returned an empty destination")
		}
	}
	request := new(mdns.Msg)
	if err := request.Unpack(query); err != nil {
		return nil, fmt.Errorf("decode I2P DNS query: %w", err)
	}
	response := new(mdns.Msg).SetReply(request)
	response.Question = append([]mdns.Question(nil), request.Question...)
	response.RecursionAvailable = true
	if opt := request.IsEdns0(); opt != nil {
		response.SetEdns0(defaultEDNSPayloadSize, opt.Do())
	}
	packet, err := response.Pack()
	if err != nil {
		return nil, fmt.Errorf("encode I2P DNS response: %w", err)
	}
	return packet, nil
}
