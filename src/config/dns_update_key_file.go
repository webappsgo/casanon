package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var bindTSIGKeyPattern = regexp.MustCompile(`(?s)^\s*key\s+"([^"]+)"\s*\{\s*algorithm\s+([A-Za-z0-9.-]+)\s*;\s*secret\s+"([A-Za-z0-9+/=]+)"\s*;\s*\}\s*;?\s*$`)

// ReadDNSUpdateTSIGFile reads the configured, read-only RFC 2136 key file.
// A false configured result means no file was selected.
func ReadDNSUpdateTSIGFile(configDir string) (credentials map[string]string, path string, configured, groupReadable bool, err error) {
	values := make(map[string]any)
	files, err := serverConfigFiles(configDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", false, false, err
	}
	for _, file := range files {
		if mergeErr := mergeConfigFile(values, file); mergeErr != nil {
			continue
		}
	}
	letsencrypt := nestedMap(nestedMap(values, "ssl"), "letsencrypt")
	configuredPath := ""
	if raw, ok := letsencrypt["dns_credentials"].(map[string]any); ok {
		configuredPath, _ = raw["DNSUPDATE_TSIG_FILE"].(string)
	}
	configuredPath = strings.TrimSpace(configuredPath)
	if configuredPath == "" {
		return nil, "", false, false, nil
	}
	path = configuredPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, "ssl", path)
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, path, true, false, fmt.Errorf("read_failed: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, path, true, false, errors.New("not_regular_file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, path, true, false, fmt.Errorf("read_failed: %w", err)
	}
	credentials, err = parseDNSUpdateTSIGFile(contents)
	if err != nil {
		return nil, path, true, false, err
	}
	return credentials, path, true, info.Mode().Perm()&0044 != 0, nil
}

func parseDNSUpdateTSIGFile(contents []byte) (map[string]string, error) {
	text := strings.TrimSpace(string(contents))
	if strings.HasPrefix(text, "key ") {
		match := bindTSIGKeyPattern.FindStringSubmatch(text)
		if match == nil {
			return nil, errors.New("invalid_bind_key")
		}
		if err := validateTSIGSecret(match[3]); err != nil {
			return nil, err
		}
		algorithm, err := normalizeDNSUpdateTSIGAlgorithm(match[2], false)
		if err != nil {
			return nil, err
		}
		return map[string]string{"DNSUPDATE_TSIG_KEY": match[1], "DNSUPDATE_TSIG_SECRET": match[3], "DNSUPDATE_TSIG_ALGORITHM": algorithm}, nil
	}
	values := make(map[string]string)
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("unknown_format")
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(key, "dns_rfc2136_") {
			continue
		}
		if _, exists := values[key]; exists {
			return nil, errors.New("duplicate_key")
		}
		values[key] = value
	}
	if len(values) == 0 {
		return nil, errors.New("unknown_format")
	}
	name, secret, host := values["dns_rfc2136_name"], values["dns_rfc2136_secret"], values["dns_rfc2136_server"]
	if name == "" || secret == "" || host == "" {
		return nil, errors.New("missing_required_value")
	}
	if err := validateTSIGSecret(secret); err != nil {
		return nil, err
	}
	algorithmName, exists := values["dns_rfc2136_algorithm"]
	if !exists {
		return nil, errors.New("unsupported_algorithm")
	}
	algorithm, err := normalizeDNSUpdateTSIGAlgorithm(algorithmName, true)
	if err != nil {
		return nil, err
	}
	port := values["dns_rfc2136_port"]
	if port == "" {
		port = "53"
	}
	portNumber, err := strconv.Atoi(port)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if err != nil || portNumber < 1 || portNumber > 65535 || strings.ContainsAny(host, "[] \t\r\n") {
		return nil, errors.New("invalid_nameserver")
	}
	return map[string]string{
		"DNSUPDATE_TSIG_KEY":       name,
		"DNSUPDATE_TSIG_SECRET":    secret,
		"DNSUPDATE_TSIG_ALGORITHM": algorithm,
		"DNSUPDATE_NAMESERVER":     net.JoinHostPort(host, strconv.Itoa(portNumber)),
	}, nil
}

func normalizeDNSUpdateTSIGAlgorithm(value string, certbot bool) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if certbot {
		normalized = strings.TrimSuffix(normalized, ".")
		if !strings.HasPrefix(normalized, "hmac-") {
			normalized = "hmac-" + normalized
		}
		normalized += "."
	}
	switch normalized {
	case "hmac-sha224.", "hmac-sha1.", "hmac-sha256.", "hmac-sha384.", "hmac-sha512.":
		return normalized, nil
	default:
		return "", errors.New("unsupported_algorithm")
	}
}

func validateTSIGSecret(value string) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) == 0 {
		return errors.New("invalid_secret")
	}
	return nil
}
