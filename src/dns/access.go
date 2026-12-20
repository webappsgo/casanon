package dns

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

// ParseSourceRanges parses an operator supplied list of client IPs and CIDRs.
func ParseSourceRanges(values []string) ([]netip.Prefix, error) {
	if len(values) > 256 {
		return nil, errors.New("DNS source ranges may contain at most 256 entries")
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, errors.New("DNS source range cannot be empty")
		}
		if address, err := netip.ParseAddr(value); err == nil {
			if address.Zone() != "" {
				return nil, errors.New("DNS source range must not include an IPv6 zone")
			}
			address = address.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Zone() != "" {
			return nil, errors.New("DNS source range must be an IP address or CIDR")
		}
		address := prefix.Addr().Unmap()
		bits := prefix.Bits()
		if prefix.Addr().Is4In6() {
			if bits < 96 {
				return nil, errors.New("IPv4-mapped DNS CIDR has an invalid prefix length")
			}
			bits -= 96
		}
		prefix = netip.PrefixFrom(address, bits)
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, nil
}

func sourceAllowed(prefixes []netip.Prefix, remote string) bool {
	if len(prefixes) == 0 {
		return true
	}
	address, err := netip.ParseAddr(remote)
	if err != nil {
		host, _, splitErr := net.SplitHostPort(remote)
		if splitErr != nil {
			return false
		}
		address, err = netip.ParseAddr(strings.Trim(host, "[]"))
	}
	if err != nil {
		return false
	}
	address = address.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// SourceAllowed reports whether remote is in prefixes. An empty list permits
// every source.
func SourceAllowed(prefixes []netip.Prefix, remote string) bool {
	return sourceAllowed(prefixes, remote)
}
