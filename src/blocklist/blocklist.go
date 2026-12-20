// Package blocklist parses, matches, and atomically updates external blocklists.
package blocklist

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// SourceType identifies the values a blocklist source contains.
type SourceType string

const (
	// IPSource contains addresses and CIDR ranges.
	IPSource SourceType = "ip"
	// DomainSource contains exact hostnames and subdomain wildcard rules.
	DomainSource SourceType = "domain"
	// BuiltinID identifies the immutable FireHOL IPv4 source.
	BuiltinID = "firehol_level1"
	// BuiltinURL is the fixed upstream URL for BuiltinID.
	BuiltinURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
)

// Format selects the line layout used by a source.
type Format string

const (
	AutoFormat  Format = "auto"
	PlainFormat Format = "plain"
	CIDRFormat  Format = "cidr"
	HostsFormat Format = "hosts"
)

// Source configures one independently updated blocklist.
type Source struct {
	ID      string     `json:"id"`
	Type    SourceType `json:"type"`
	URL     string     `json:"url"`
	Format  Format     `json:"format"`
	Enabled bool       `json:"enabled"`
}

// Stats counts valid and skipped source entries.
type Stats struct {
	Loaded  int `json:"loaded"`
	Skipped int `json:"skipped"`
}

// List holds a parsed blocklist and its source metadata.
type List struct {
	Source     Source
	IPPrefixes []netip.Prefix
	Domains    []domainRule
	Stats      Stats
}

type domainRule struct {
	name     string
	wildcard bool
}

// Targets contains the submitted values checked by domain blocklists.
type Targets struct {
	Origin  string
	Referer string
	Emails  []string
	URLs    []string
}

// Match describes a blocklist source that matched a request value.
var sourceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

var reservedPrefixes = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)

// ValidateSource normalizes and validates an operator-defined source.
func ValidateSource(source Source) (Source, error) {
	if source.ID == "" || !sourceIDPattern.MatchString(source.ID) || source.ID == BuiltinID {
		return Source{}, errors.New("source id must match [a-z0-9][a-z0-9_-]{0,63} and cannot be firehol_level1")
	}
	if source.Type != IPSource && source.Type != DomainSource {
		return Source{}, errors.New("source type must be ip or domain")
	}
	parsed, err := url.Parse(strings.TrimSpace(source.URL))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return Source{}, errors.New("source URL must be an HTTPS URL without user information or a fragment")
	}
	if address, err := netip.ParseAddr(parsed.Hostname()); err == nil && !safeSourceAddress(address) {
		return Source{}, errors.New("source URL must not target a private, loopback, link-local, or reserved address")
	}
	switch source.Format {
	case "":
		source.Format = AutoFormat
	case AutoFormat, PlainFormat:
	case CIDRFormat, HostsFormat:
		if source.Type != IPSource {
			return Source{}, errors.New("cidr and hosts formats require an ip source")
		}
	default:
		return Source{}, errors.New("source format must be auto, plain, cidr, or hosts")
	}
	source.ID = strings.TrimSpace(source.ID)
	source.URL = parsed.String()
	return source, nil
}

func safeSourceAddress(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	shared := netip.MustParsePrefix("100.64.0.0/10")
	return !shared.Contains(address)
}

func sourceURLAddressAllowed(ctx context.Context, address string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, err
	}
	if literal, err := netip.ParseAddr(host); err == nil {
		if !safeSourceAddress(literal) {
			return netip.Addr{}, errors.New("source destination is not a public address")
		}
		return literal.Unmap().WithZone(""), nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addresses) == 0 {
		return netip.Addr{}, errors.New("source host has no addresses")
	}
	for _, candidate := range addresses {
		if !safeSourceAddress(candidate) {
			return netip.Addr{}, errors.New("source destination resolves to a private, loopback, link-local, or reserved address")
		}
	}
	return addresses[0].Unmap().WithZone(""), nil
}

// BuiltinSource returns the immutable FireHOL source descriptor.
func BuiltinSource() Source {
	return Source{ID: BuiltinID, Type: IPSource, URL: BuiltinURL, Format: PlainFormat, Enabled: true}
}

// Parse validates source contents and builds a deduplicated list of safe rules.
// trusted must contain the effective trusted-proxy ranges, including the
// configured listener subnet.
func Parse(source Source, contents []byte, trusted []string) (*List, error) {
	if source.ID == BuiltinID {
		if source.Type != IPSource || source.URL != BuiltinURL || source.Format != "" && source.Format != PlainFormat {
			return nil, errors.New("built-in firehol_level1 source is immutable")
		}
		source.Format = PlainFormat
	} else {
		validated, err := ValidateSource(source)
		if err != nil {
			return nil, err
		}
		source = validated
	}
	if source.Format == "" {
		source.Format = AutoFormat
	}
	trustedPrefixes, err := parsePrefixes(trusted)
	if err != nil {
		return nil, fmt.Errorf("trusted range: %w", err)
	}
	list := &List{Source: source}
	seenIP := make(map[netip.Prefix]struct{})
	seenDomain := make(map[domainRule]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(contents))
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line = trimComment(line)
		if line == "" {
			continue
		}
		var accepted bool
		switch source.Type {
		case IPSource:
			var prefix netip.Prefix
			var valid bool
			prefix, valid = parseIPLine(line, source.Format)
			if valid && !unsafePrefix(prefix, trustedPrefixes) {
				prefix = prefix.Masked()
				if _, exists := seenIP[prefix]; !exists {
					seenIP[prefix] = struct{}{}
					list.IPPrefixes = append(list.IPPrefixes, prefix)
					accepted = true
				}
			}
		case DomainSource:
			field := firstField(line)
			rule, valid := normalizeDomainRule(field)
			if valid {
				if _, exists := seenDomain[rule]; !exists {
					seenDomain[rule] = struct{}{}
					list.Domains = append(list.Domains, rule)
					accepted = true
				}
			}
		}
		if accepted {
			list.Stats.Loaded++
		} else {
			list.Stats.Skipped++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read blocklist: %w", err)
	}
	if list.Stats.Loaded == 0 {
		return nil, errors.New("blocklist contains no valid entries")
	}
	return list, nil
}

// MatchIP reports whether address is contained by any source prefix.
func (list *List) MatchIP(address netip.Addr) bool {
	if list == nil || !address.IsValid() {
		return false
	}
	address = address.Unmap().WithZone("")
	for _, prefix := range list.IPPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// MatchDomain reports whether domain matches an exact or wildcard rule.
func (list *List) MatchDomain(domain string) bool {
	if list == nil {
		return false
	}
	name, isIP, err := normalizeRequestHost(domain)
	if err != nil || isIP {
		return false
	}
	for _, rule := range list.Domains {
		if !rule.wildcard && name == rule.name || rule.wildcard && strings.HasSuffix(name, "."+rule.name) {
			return true
		}
	}
	return false
}

// MatchTargets checks Origin or Referer, submitted email domains, and target URLs.
func (list *List) MatchTargets(targets Targets) bool {
	if list == nil {
		return false
	}
	if list.Source.Type == IPSource {
		return false
	}
	referrer := targets.Origin
	if strings.TrimSpace(referrer) == "" {
		referrer = targets.Referer
	}
	if host, err := hostFromURL(referrer); err == nil && list.MatchDomain(host) {
		return true
	}
	for _, address := range targets.Emails {
		address = strings.TrimSpace(address)
		if parsed, err := mail.ParseAddress(address); err == nil {
			address = parsed.Address
		}
		at := strings.LastIndexByte(address, '@')
		if at <= 0 || at == len(address)-1 {
			continue
		}
		if list.MatchDomain(address[at+1:]) {
			return true
		}
	}
	for _, rawURL := range targets.URLs {
		if host, err := hostFromURL(rawURL); err == nil && list.MatchDomain(host) {
			return true
		}
	}
	return false
}

// MatchRequest dispatches to address or submitted-domain matching by source type.
func (list *List) MatchRequest(address netip.Addr, targets Targets) bool {
	if list == nil {
		return false
	}
	if list.Source.Type == IPSource {
		return list.MatchIP(address)
	}
	return list.MatchTargets(targets)
}

func parseIPLine(line string, format Format) (netip.Prefix, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return netip.Prefix{}, false
	}
	field := fields[0]
	if format == HostsFormat || format == AutoFormat && len(fields) > 1 && isBareIP(field) {
		address, err := netip.ParseAddr(strings.Trim(field, "[]"))
		if err != nil || address.Zone() != "" {
			return netip.Prefix{}, false
		}
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), true
	}
	if address, err := netip.ParseAddr(strings.Trim(field, "[]")); err == nil && address.Zone() == "" {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(field)
	if err != nil {
		return netip.Prefix{}, false
	}
	address := prefix.Addr().Unmap()
	bits := prefix.Bits()
	if prefix.Addr().Is4In6() {
		bits -= 96
		if bits < 0 {
			return netip.Prefix{}, false
		}
	}
	if bits > address.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, bits).Masked(), true
}

func normalizeDomainRule(raw string) (domainRule, bool) {
	value := strings.TrimSpace(raw)
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	if value == "" || strings.ContainsAny(value, ":/@?#[]") {
		return domainRule{}, false
	}
	value, err := normalizeDomainName(value)
	if err != nil {
		return domainRule{}, false
	}
	if wildcard {
		suffix, _ := publicsuffix.PublicSuffix(value)
		if suffix == value {
			return domainRule{}, false
		}
	}
	return domainRule{name: value, wildcard: wildcard}, true
}

func normalizeRequestHost(raw string) (string, bool, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", false, errors.New("empty host")
	}
	if strings.Contains(value, "://") || strings.HasPrefix(value, "//") {
		parsed, err := url.Parse(value)
		if err != nil {
			return "", false, err
		}
		if parsed.User != nil {
			value = parsed.Hostname()
		} else {
			value = parsed.Hostname()
		}
	} else if strings.Contains(value, "@") {
		parsed, err := url.Parse("//" + value)
		if err != nil {
			return "", false, err
		}
		value = parsed.Hostname()
	} else if addressPort, err := netip.ParseAddrPort(value); err == nil {
		value = addressPort.Addr().Unmap().WithZone("").String()
	} else if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return address.Unmap().WithZone("").String(), true, nil
	} else if strings.HasPrefix(value, "[") {
		return "", false, errors.New("invalid bracketed host")
	} else if strings.Count(value, ":") == 1 {
		if host, _, err := splitHostPort(value); err == nil {
			value = host
		}
	}
	if value == "" {
		return "", false, errors.New("empty host")
	}
	if address, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return address.Unmap().WithZone("").String(), true, nil
	}
	name, err := normalizeDomainName(value)
	return name, false, err
}

func hostFromURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("empty URL")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return "", errors.New("invalid URL")
	}
	return parsed.Hostname(), nil
}

func normalizeDomainName(value string) (string, error) {
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if value == "" || strings.Contains(value, "*") {
		return "", errors.New("invalid domain")
	}
	name, err := idna.Lookup.ToASCII(value)
	if err != nil || name == "" || len(name) > 253 {
		return "", errors.New("invalid domain")
	}
	name = strings.ToLower(name)
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errors.New("IP literals are not domain names")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid domain")
		}
	}
	return name, nil
}

func parsePrefixes(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			address, addressErr := netip.ParseAddr(strings.Trim(strings.TrimSpace(value), "[]"))
			if addressErr != nil {
				return nil, fmt.Errorf("invalid IP prefix %q", value)
			}
			address = address.Unmap().WithZone("")
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		address := prefix.Addr().Unmap().WithZone("")
		bits := prefix.Bits()
		if prefix.Addr().Is4In6() {
			bits -= 96
		}
		if bits < 0 || bits > address.BitLen() {
			return nil, fmt.Errorf("invalid IP prefix %q", value)
		}
		prefixes = append(prefixes, netip.PrefixFrom(address, bits).Masked())
	}
	return prefixes, nil
}

func unsafePrefix(candidate netip.Prefix, trusted []netip.Prefix) bool {
	candidate = candidate.Masked()
	for _, reserved := range reservedPrefixes {
		if prefixesOverlap(candidate, reserved) {
			return true
		}
	}
	for _, prefix := range trusted {
		if prefixesOverlap(candidate, prefix) {
			return true
		}
	}
	return false
}

func prefixesOverlap(first, second netip.Prefix) bool {
	return first.Addr().Is4() == second.Addr().Is4() && (first.Contains(second.Addr()) || second.Contains(first.Addr()))
}

func trimComment(line string) string {
	for index, character := range line {
		if character == '#' || character == ';' {
			return strings.TrimSpace(line[:index])
		}
	}
	return strings.TrimSpace(line)
}

func firstField(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func isBareIP(value string) bool {
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))
	return err == nil && address.Zone() == ""
}

func splitHostPort(value string) (string, string, error) {
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Hostname() == "" {
		return "", "", errors.New("invalid host port")
	}
	return parsed.Hostname(), parsed.Port(), nil
}

func mustPrefixes(values ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefixes = append(prefixes, netip.MustParsePrefix(value))
	}
	return prefixes
}
