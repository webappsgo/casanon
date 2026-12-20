//go:build !windows

package dns

import (
	"bufio"
	"errors"
	"os"
	"strings"
)

func systemNameServers() ([]string, error) {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var values []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "nameserver" {
			values = append(values, fields[1])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	servers := parseNameserverList(values)
	if len(servers) == 0 {
		return nil, errors.New("/etc/resolv.conf has no usable nameserver entries")
	}
	return servers, nil
}
