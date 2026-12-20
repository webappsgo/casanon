//go:build windows

package dns

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

func systemNameServers() ([]string, error) {
	var size uint32
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, nil, &size)
	if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size == 0 {
		return nil, errors.New("read Windows DNS adapter configuration size")
	}
	buffer := make([]byte, size)
	addresses := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
	if err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, addresses, &size); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	var servers []string
	for adapter := addresses; adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp {
			continue
		}
		for dns := adapter.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if dns.Address.IP() == nil {
				continue
			}
			address := net.JoinHostPort(dns.Address.IP().String(), "53")
			if _, exists := seen[address]; !exists {
				seen[address] = struct{}{}
				servers = append(servers, address)
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("Windows has no usable configured DNS servers")
	}
	return servers, nil
}
