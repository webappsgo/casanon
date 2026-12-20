package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

func (s *Server) adminNetworkAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.networkStatus()})
		return
	}
	if r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	values, err := parseNetworkPatch(r)
	if err != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if errors.Is(err, errInvalidNetworkJSON) || strings.HasPrefix(err.Error(), "unknown network field") {
			status = http.StatusBadRequest
			code = "INVALID_REQUEST"
		}
		writeJSON(w, status, apiError(code, err.Error()))
		return
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one network setting."))
		return
	}
	if err := validateNetworkSettings(values); err != nil {
		status := http.StatusUnprocessableEntity
		code := "VALIDATION_FAILED"
		if strings.HasPrefix(err.Error(), "unknown setting ") {
			status = http.StatusBadRequest
			code = "UNKNOWN_SETTING"
		}
		writeJSON(w, status, apiError(code, err.Error()))
		return
	}
	previous := s.serverSettings()
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Network settings cannot be saved in this process."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		status := http.StatusServiceUnavailable
		if strings.Contains(err.Error(), "overridden") {
			status = http.StatusConflict
		}
		writeJSON(w, status, apiError("SETTINGS_WRITE_FAILED", "Network settings could not be saved."))
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Saved trusted-proxy settings could not be applied."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"network":          s.networkStatus(),
			"restart_required": serverSettingsRequireRestart(previous, values),
		},
	})
}

var errInvalidNetworkJSON = errors.New("invalid network JSON")

func parseNetworkPatch(r *http.Request) (map[string]any, error) {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	var input map[string]json.RawMessage
	if err := decoder.Decode(&input); err != nil || input == nil {
		return nil, errInvalidNetworkJSON
	}
	if err := decodeExtraJSON(decoder); err != nil {
		return nil, errInvalidNetworkJSON
	}
	values := make(map[string]any)
	for key, raw := range input {
		switch key {
		case "address":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return nil, errors.New("address must be a string IP address")
			}
			values["server.address"] = value
		case "port":
			var text string
			if err := json.Unmarshal(raw, &text); err != nil {
				var number json.Number
				if json.Unmarshal(raw, &number) != nil {
					return nil, errors.New("port must be an integer or decimal string")
				}
				text = number.String()
			}
			values["server.port"] = text
		case "trusted_proxies":
			proxyValues, err := parseNetworkTrustedProxies(raw)
			if err != nil {
				return nil, err
			}
			for name, value := range proxyValues {
				values[name] = value
			}
		default:
			return nil, errors.New("unknown network field " + strconv.Quote(key))
		}
	}
	return values, nil
}

func parseNetworkTrustedProxies(raw json.RawMessage) (map[string]any, error) {
	var input map[string]json.RawMessage
	if err := json.Unmarshal(raw, &input); err != nil || input == nil {
		return nil, errors.New("trusted_proxies must be an object")
	}
	values := make(map[string]any, 2)
	for key, value := range input {
		switch key {
		case "additional":
			var entries []string
			if err := json.Unmarshal(value, &entries); err != nil || entries == nil {
				return nil, errors.New("trusted_proxies.additional must be an array of IP addresses or CIDRs")
			}
			normalized, err := normalizeNetworkProxyAddresses(entries)
			if err != nil {
				return nil, err
			}
			values["proxy.trusted"] = normalized
		case "client_ip_header":
			var header string
			if err := json.Unmarshal(value, &header); err != nil || !settingIsSupportedProxyHeader(header) {
				return nil, errors.New("trusted_proxies.client_ip_header must be auto or a valid HTTP header name of at most 64 characters")
			}
			values["proxy.ip_header"] = strings.ToLower(strings.TrimSpace(header))
		default:
			return nil, errors.New("unknown trusted_proxies field " + strconv.Quote(key))
		}
	}
	return values, nil
}

func normalizeNetworkProxyAddresses(entries []string) ([]string, error) {
	if len(entries) > 256 {
		return nil, errors.New("trusted_proxies.additional may contain at most 256 entries")
	}
	result := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for index, entry := range entries {
		if strings.TrimSpace(entry) != entry || entry == "" {
			return nil, errors.New("trusted_proxies.additional entry " + strconv.Itoa(index) + " must be an IP address or CIDR")
		}
		canonical := ""
		if address, err := netip.ParseAddr(entry); err == nil {
			canonical = address.WithZone("").Unmap().String()
		} else if prefix, err := netip.ParsePrefix(entry); err == nil {
			address := prefix.Addr().WithZone("").Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() {
				if bits < 96 {
					return nil, errors.New("trusted_proxies.additional entry " + strconv.Itoa(index) + " has an invalid IPv4-mapped CIDR")
				}
				bits -= 96
			}
			canonical = netip.PrefixFrom(address, bits).Masked().String()
		} else {
			return nil, errors.New("trusted_proxies.additional entry " + strconv.Itoa(index) + " must be an IP address or CIDR")
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	return result, nil
}

func (s *Server) networkStatus() map[string]any {
	settings := s.serverSettings()
	address := stringSetting(settings["server.address"], "[::]")
	port := stringSetting(settings["server.port"], "64001")
	header, trusted := s.proxySettings()
	protocol := "http"
	if s.options.TLSListenerEnabled {
		protocol = "https"
	}
	listener := map[string]any{"address": address, "port": port, "protocol": protocol}
	socksListener := map[string]any{
		"address":  s.options.SOCKSListenerAddress,
		"port":     s.options.SOCKSListenerPort,
		"protocol": "socks5",
		"enabled":  s.options.SOCKSListenerEnabled,
	}
	httpProxyListener := map[string]any{
		"address":  s.options.HTTPProxyListenerAddress,
		"port":     s.options.HTTPProxyListenerPort,
		"protocol": "http-proxy",
		"enabled":  s.options.HTTPProxyListenerEnabled,
	}
	dnsTransports := []string{}
	if s.options.DNSListenerEnabled {
		dnsTransports = append(dnsTransports, "udp", "tcp")
	}
	if s.options.DNSOverTLSListenerEnabled {
		dnsTransports = append(dnsTransports, "tls")
	}
	dnsListener := map[string]any{"address": stringSetting(s.options.DNSListenerAddress, "[::]"), "port": stringSetting(s.options.DNSListenerPort, "53"), "protocol": "dns", "transport": dnsTransports, "dot_port": "853", "enabled": s.options.DNSListenerEnabled}
	tlsState := "disabled"
	if s.options.TLSListenerEnabled {
		tlsState = "enabled"
	}
	feature := s.currentTorFeature()
	tor := map[string]any{"state": feature.State, "status": feature.Status, "installed": s.options.TorInstalled}
	if feature.Hostname != "" {
		tor["onion_address"] = feature.Hostname
	}
	i2pFeature := s.currentI2PFeature()
	i2p := map[string]any{"state": i2pFeature.State, "status": i2pFeature.Status, "enabled": i2pFeature.Enabled, "provider": i2pFeature.Provider}
	if i2pFeature.Hostname != "" {
		i2p["address"] = i2pFeature.Hostname
	}
	return map[string]any{
		"listeners":       []map[string]any{listener, dnsListener, httpProxyListener, socksListener},
		"tls":             map[string]any{"state": tlsState, "enabled": s.options.TLSListenerEnabled},
		"trusted_proxies": map[string]any{"additional": trusted, "client_ip_header": header},
		"tor":             tor,
		"i2p":             i2p,
	}
}

func stringSetting(value any, fallback string) string {
	text, ok := value.(string)
	if !ok || text == "" {
		return fallback
	}
	return text
}
