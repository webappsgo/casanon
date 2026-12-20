package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	defaultMaxConcurrent   = 256
	defaultMaxMessage      = 65535
	defaultEDNSPayloadSize = 1232
	defaultTimeout         = 5 * time.Second
	maxQuestions           = 16
	maxRecords             = 512
	maxNameJumps           = 128
)

var (
	ErrMalformedQuery    = errors.New("malformed DNS query")
	ErrBusy              = errors.New("DNS resolver is at capacity")
	ErrBackendResponse   = errors.New("invalid DNS backend response")
	ErrUnknownName       = errors.New("DNS name is unknown")
	ErrBadEDNSVersion    = errors.New("unsupported EDNS version")
	ErrUnsupportedOpcode = errors.New("unsupported DNS opcode")
)

// Backend exchanges a DNS wire-format query for a wire-format response.
// Implementations own the transport and must honor the supplied context.
type Backend interface {
	Exchange(context.Context, []byte) ([]byte, error)
}

// Options selects an isolated resolver backend for each destination network.
// Each destination class uses only its configured backend; this package never
// falls back between clearnet and overlay resolvers.
type Options struct {
	Clearnet Backend
	Onion    Backend
	I2P      Backend

	// MaxConcurrent bounds simultaneous backend exchanges; nonpositive uses the default.
	MaxConcurrent int
	// MaxMessageBytes bounds inbound and backend DNS messages; nonpositive uses the default.
	MaxMessageBytes int
	// Timeout bounds each backend exchange; nonpositive uses the default.
	Timeout time.Duration
	// SourceRanges limits public clients; an empty list allows every source.
	SourceRanges []netip.Prefix
}

// AllowsSource reports whether a network address is within configured client ranges.
func (r *Resolver) AllowsSource(remote string) bool {
	if r == nil {
		return false
	}
	r.sourceMu.RLock()
	defer r.sourceMu.RUnlock()
	return sourceAllowed(r.sourceRanges, remote)
}

// SetSourceRanges atomically replaces the source policy; an empty list allows
// every source.
func (r *Resolver) SetSourceRanges(ranges []netip.Prefix) {
	if r == nil {
		return
	}
	r.sourceMu.Lock()
	r.sourceRanges = append([]netip.Prefix(nil), ranges...)
	r.sourceMu.Unlock()
}

// Resolver dispatches DNS wire messages to the resolver for the question name.
type Resolver struct {
	options      Options
	active       chan struct{}
	sourceMu     sync.RWMutex
	sourceRanges []netip.Prefix
}

type question struct {
	labels []string
	type_  uint16
	class  uint16
}

type parsedQuery struct {
	questions   []question
	questionEnd int
	opcode      uint16
}

// New creates a bounded, transport-neutral DNS resolver.
func New(options Options) *Resolver {
	if options.MaxConcurrent <= 0 {
		options.MaxConcurrent = defaultMaxConcurrent
	}
	if options.MaxConcurrent > 65536 {
		options.MaxConcurrent = 65536
	}
	if options.MaxMessageBytes <= 0 || options.MaxMessageBytes > defaultMaxMessage {
		options.MaxMessageBytes = defaultMaxMessage
	}
	if options.Timeout <= 0 {
		options.Timeout = defaultTimeout
	}
	return &Resolver{options: options, active: make(chan struct{}, options.MaxConcurrent), sourceRanges: append([]netip.Prefix(nil), options.SourceRanges...)}
}

// Resolve dispatches one query and returns a DNS response. Malformed input
// receives FORMERR. Backend, capacity, and deadline failures receive SERVFAIL;
// those cases also return an error for safe server-side diagnostics.
func (r *Resolver) Resolve(ctx context.Context, packet []byte) ([]byte, error) {
	if r == nil || ctx == nil {
		return nil, ErrMalformedQuery
	}
	if len(packet) > r.options.MaxMessageBytes {
		return errorResponse(packet, 1, nil), ErrMalformedQuery
	}
	parsed, err := parseQuery(packet)
	if err != nil {
		if errors.Is(err, ErrBadEDNSVersion) {
			return errorResponse(packet, 16, nil), fmt.Errorf("DNS EDNS version: %w", err)
		}
		if errors.Is(err, ErrUnsupportedOpcode) {
			return errorResponse(packet, 4, nil), err
		}
		return errorResponse(packet, 1, nil), fmt.Errorf("%w: %v", ErrMalformedQuery, err)
	}
	backend, err := backendFor(r.options, parsed.questions)
	if err != nil {
		return errorResponse(packet, 2, &parsed), err
	}
	select {
	case r.active <- struct{}{}:
		defer func() { <-r.active }()
	case <-ctx.Done():
		return errorResponse(packet, 2, &parsed), ctx.Err()
	default:
		return errorResponse(packet, 2, &parsed), ErrBusy
	}

	requestCtx, cancel := context.WithTimeout(ctx, r.options.Timeout)
	defer cancel()
	response, err := backend.Exchange(requestCtx, append([]byte(nil), packet...))
	if err != nil {
		if errors.Is(err, ErrUnknownName) {
			return errorResponse(packet, 3, &parsed), nil
		}
		return errorResponse(packet, 2, &parsed), fmt.Errorf("DNS backend exchange: %w", err)
	}
	if len(response) > r.options.MaxMessageBytes || validateResponse(packet, response, parsed) != nil {
		return errorResponse(packet, 2, &parsed), ErrBackendResponse
	}
	return append([]byte(nil), response...), nil
}

func backendFor(options Options, questions []question) (Backend, error) {
	var route string
	for _, question := range questions {
		current := routeForLabels(question.labels)
		if route != "" && route != current {
			return nil, errors.New("DNS query contains names requiring different networks")
		}
		route = current
	}
	var backend Backend
	switch route {
	case "onion":
		backend = options.Onion
	case "i2p":
		backend = options.I2P
	default:
		backend = options.Clearnet
	}
	if backend == nil {
		return nil, fmt.Errorf("DNS %s resolver is unavailable", route)
	}
	return backend, nil
}

func routeForLabels(labels []string) string {
	if len(labels) == 0 {
		return "clearnet"
	}
	last := asciiLower(labels[len(labels)-1])
	switch last {
	case "onion":
		return "onion"
	case "i2p":
		return "i2p"
	default:
		return "clearnet"
	}
}

func parseQuery(packet []byte) (parsedQuery, error) {
	if len(packet) < 12 {
		return parsedQuery{}, errors.New("header is truncated")
	}
	message := new(mdns.Msg)
	if err := message.Unpack(packet); err != nil {
		return parsedQuery{}, fmt.Errorf("DNS wire message is invalid: %w", err)
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 {
		return parsedQuery{}, errors.New("message is not a DNS query")
	}
	if message.Opcode != mdns.OpcodeQuery {
		return parsedQuery{}, ErrUnsupportedOpcode
	}
	qdcount := int(binary.BigEndian.Uint16(packet[4:6]))
	if message.Response || message.Opcode != mdns.OpcodeQuery || qdcount == 0 || qdcount > maxQuestions {
		return parsedQuery{}, errors.New("question count is outside the supported range")
	}
	if len(message.Question) != qdcount || len(message.Answer)+len(message.Ns)+len(message.Extra) > maxRecords {
		return parsedQuery{}, errors.New("DNS section counts exceed the supported range")
	}
	if opt := message.IsEdns0(); opt != nil && opt.Version() != 0 {
		return parsedQuery{}, ErrBadEDNSVersion
	}
	query := parsedQuery{questions: make([]question, 0, qdcount), opcode: flags & 0x7800}
	offset := 12
	for range qdcount {
		labels, next, err := readName(packet, offset)
		if err != nil {
			return parsedQuery{}, err
		}
		if next+4 > len(packet) {
			return parsedQuery{}, errors.New("question is truncated")
		}
		query.questions = append(query.questions, question{
			labels: labels,
			type_:  binary.BigEndian.Uint16(packet[next : next+2]),
			class:  binary.BigEndian.Uint16(packet[next+2 : next+4]),
		})
		offset = next + 4
	}
	query.questionEnd = offset
	if err := skipRecords(packet, offset); err != nil {
		return parsedQuery{}, err
	}
	return query, nil
}

func readName(packet []byte, offset int) ([]string, int, error) {
	if offset < 0 || offset >= len(packet) {
		return nil, 0, errors.New("name starts outside the message")
	}
	labels := make([]string, 0, 8)
	visited := make(map[int]struct{})
	position := offset
	end := -1
	nameLength := 0
	for jumps := 0; jumps < maxNameJumps; jumps++ {
		if position >= len(packet) {
			return nil, 0, errors.New("name is truncated")
		}
		length := int(packet[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(packet) {
				return nil, 0, errors.New("compression pointer is truncated")
			}
			target := ((length & 0x3f) << 8) | int(packet[position+1])
			if target >= len(packet) {
				return nil, 0, errors.New("compression pointer is outside the message")
			}
			if target >= position {
				return nil, 0, errors.New("compression pointer does not reference a prior name")
			}
			if _, found := visited[target]; found {
				return nil, 0, errors.New("compression pointer loop")
			}
			visited[target] = struct{}{}
			if end < 0 {
				end = position + 2
			}
			position = target
			continue
		}
		if length&0xc0 != 0 {
			return nil, 0, errors.New("unsupported extended label")
		}
		position++
		if length == 0 {
			if end < 0 {
				end = position
			}
			return labels, end, nil
		}
		if length > 63 || position+length > len(packet) {
			return nil, 0, errors.New("label is invalid or truncated")
		}
		nameLength += length + 1
		if nameLength > 255 {
			return nil, 0, errors.New("name exceeds the DNS wire limit")
		}
		labels = append(labels, string(packet[position:position+length]))
		position += length
	}
	return nil, 0, errors.New("name has too many compression jumps")
}

func skipRecords(packet []byte, offset int) error {
	if len(packet) < 12 {
		return errors.New("header is truncated")
	}
	records := int(binary.BigEndian.Uint16(packet[6:8])) +
		int(binary.BigEndian.Uint16(packet[8:10])) +
		int(binary.BigEndian.Uint16(packet[10:12]))
	if records > maxRecords {
		return errors.New("record count exceeds the supported limit")
	}
	for range records {
		_, next, err := readName(packet, offset)
		if err != nil {
			return err
		}
		if next+10 > len(packet) {
			return errors.New("resource record header is truncated")
		}
		length := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
		offset = next + 10 + length
		if offset > len(packet) {
			return errors.New("resource record data is truncated")
		}
	}
	if offset != len(packet) {
		return errors.New("message has trailing or uncounted data")
	}
	return nil
}

func validateResponse(request, response []byte, parsed parsedQuery) error {
	if len(response) < 12 {
		return errors.New("response header is truncated")
	}
	message := new(mdns.Msg)
	if err := message.Unpack(response); err != nil {
		return fmt.Errorf("DNS response wire message is invalid: %w", err)
	}
	if binary.BigEndian.Uint16(request[:2]) != binary.BigEndian.Uint16(response[:2]) {
		return errors.New("response ID differs from query ID")
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != parsed.opcode {
		return errors.New("response flags do not match the query")
	}
	if !message.Response || len(message.Answer)+len(message.Ns)+len(message.Extra) > maxRecords {
		return errors.New("response sections exceed the supported range")
	}
	qdcount := int(binary.BigEndian.Uint16(response[4:6]))
	if qdcount != len(parsed.questions) {
		return errors.New("response question count differs from query")
	}
	questions := make([]question, 0, qdcount)
	offset := 12
	for range qdcount {
		labels, next, err := readName(response, offset)
		if err != nil || next+4 > len(response) {
			return errors.New("response question is malformed")
		}
		questions = append(questions, question{
			labels: labels,
			type_:  binary.BigEndian.Uint16(response[next : next+2]),
			class:  binary.BigEndian.Uint16(response[next+2 : next+4]),
		})
		offset = next + 4
	}
	for index, question := range questions {
		want := parsed.questions[index]
		if !equalLabels(question.labels, want.labels) || question.type_ != want.type_ || question.class != want.class {
			return errors.New("response questions differ from query")
		}
	}
	return skipRecords(response, offset)
}

func equalLabels(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := 0; index < len(left); index++ {
		if !equalASCIIFold(left[index], right[index]) {
			return false
		}
	}
	return true
}

func asciiLower(value string) string {
	lowered := []byte(value)
	for index, character := range lowered {
		if character >= 'A' && character <= 'Z' {
			lowered[index] = character + ('a' - 'A')
		}
	}
	return string(lowered)
}

func equalASCIIFold(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := 0; index < len(left); index++ {
		leftCharacter := left[index]
		rightCharacter := right[index]
		if leftCharacter >= 'A' && leftCharacter <= 'Z' {
			leftCharacter += 'a' - 'A'
		}
		if rightCharacter >= 'A' && rightCharacter <= 'Z' {
			rightCharacter += 'a' - 'A'
		}
		if leftCharacter != rightCharacter {
			return false
		}
	}
	return true
}

func errorResponse(query []byte, rcode uint16, parsed *parsedQuery) []byte {
	if len(query) < 2 {
		return nil
	}
	request := new(mdns.Msg)
	if err := request.Unpack(query); err == nil {
		response := new(mdns.Msg).SetRcode(request, int(rcode))
		response.Question = append([]mdns.Question(nil), request.Question...)
		response.RecursionAvailable = true
		if opt := request.IsEdns0(); opt != nil {
			response.SetEdns0(defaultEDNSPayloadSize, false)
			response.IsEdns0().SetVersion(0)
		}
		if packet, err := response.Pack(); err == nil {
			return packet
		}
	}
	response := make([]byte, 12)
	copy(response[:2], query[:2])
	flags := uint16(0x8000) | (rcode & 0x000f)
	if len(query) >= 4 {
		queryFlags := binary.BigEndian.Uint16(query[2:4])
		flags |= queryFlags & (0x7800 | 0x0100)
	}
	flags |= 0x0080
	binary.BigEndian.PutUint16(response[2:4], flags)
	if parsed != nil && parsed.questionEnd >= 12 && parsed.questionEnd <= len(query) {
		response = append(response, query[12:parsed.questionEnd]...)
		binary.BigEndian.PutUint16(response[4:6], uint16(len(parsed.questions)))
	}
	return response
}

func truncateUDPResponse(query, response []byte) []byte {
	if len(response) == 0 {
		return response
	}
	limit := uint16(mdns.MinMsgSize)
	request := new(mdns.Msg)
	if err := request.Unpack(query); err == nil {
		if opt := request.IsEdns0(); opt != nil && opt.UDPSize() > limit {
			limit = opt.UDPSize()
		}
	}
	message := new(mdns.Msg)
	if err := message.Unpack(response); err != nil {
		return response
	}
	if len(response) <= int(limit) {
		return response
	}
	message.Truncate(int(limit))
	packet, err := message.Pack()
	if err != nil {
		return response
	}
	return packet
}
