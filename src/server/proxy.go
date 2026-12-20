package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/tor"
	"golang.org/x/net/publicsuffix"
)

const trustedProxyRefreshInterval = 5 * time.Minute

type proxyContextKey string

const (
	proxyTrustContextKey     proxyContextKey = "proxy_trust"
	originalPeerContextKey   proxyContextKey = "original_peer"
	proxyHeaderContextKey    proxyContextKey = "proxy_header"
	torHostContextKey        proxyContextKey = "tor_host"
	i2pHostContextKey        proxyContextKey = "i2p_host"
	urlResolverContextKey    proxyContextKey = "url_resolver"
	urlObservationContextKey proxyContextKey = "url_observation"
)

var activeURLResolver atomic.Pointer[urlResolverState]
var unresolvedStartupURLWarning sync.Once

type urlResolverState struct {
	mu          sync.RWMutex
	store       *storage.Store
	settings    map[string]any
	learned     map[string]storage.LearnedOrigin
	persisted   map[string]storage.LearnedOrigin
	candidates  map[string][]time.Time
	mode        string
	projectName string
	listenAddr  string
	tlsEnabled  bool
}

func newURLResolverState(settings map[string]any, store *storage.Store, mode, projectName, listenAddr string, tlsEnabled bool) *urlResolverState {
	state := &urlResolverState{store: store, settings: urlDetectionDefaults(), learned: make(map[string]storage.LearnedOrigin), persisted: make(map[string]storage.LearnedOrigin), candidates: make(map[string][]time.Time), mode: mode, projectName: projectName, listenAddr: listenAddr, tlsEnabled: tlsEnabled}
	state.settings["server.baseurl"] = "/"
	for key, value := range settings {
		if _, known := state.settings[key]; known {
			state.settings[key] = value
		}
	}
	if store != nil {
		origins, err := store.ListLearnedOrigins(context.Background())
		if err != nil {
			slog.Warn("load learned URL origins", "error", err)
		} else {
			for _, origin := range origins {
				state.learned[origin.Host] = origin
				state.persisted[origin.Host] = origin
			}
		}
	}
	activeURLResolver.Store(state)
	return state
}

func (state *urlResolverState) updateSettings(settings map[string]any) {
	state.mu.Lock()
	defer state.mu.Unlock()
	for key, value := range settings {
		if _, known := state.settings[key]; known {
			state.settings[key] = value
		}
	}
}

func (state *urlResolverState) observeTrustedRequest(r *http.Request) {
	if state == nil || !requestTrust(r) {
		return
	}
	candidate := trustedForwardedHost(r)
	if candidate == "" {
		return
	}
	hostname := strings.ToLower(strings.TrimSuffix(requestHostName(candidate), "."))
	if !validLearnedHostname(hostname) {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.settings["url_detection.learning"] != true {
		return
	}
	explicit := configuredDomainNames()
	if len(explicit) >= 2 {
		return
	}
	if len(explicit) == 1 && !strings.HasSuffix(hostname, "."+explicit[0]) {
		return
	}
	window := 5 * time.Minute
	if configured, ok := state.settings["url_detection.sample_window"].(string); ok {
		if parsed, err := time.ParseDuration(configured); err == nil && parsed > 0 {
			window = parsed
		}
	}
	minimum := 3
	switch value := state.settings["url_detection.min_samples"].(type) {
	case int:
		minimum = value
	case int64:
		minimum = int(value)
	case float64:
		minimum = int(value)
	}
	now := time.Now().UTC()
	forwardedPort := ""
	if _, port, err := net.SplitHostPort(candidate); err == nil {
		forwardedPort = port
	}
	portScheme := trustedForwardedScheme(r)
	learnedKey := hostname
	isDefaultPort := portScheme == "http" && forwardedPort == "80" || portScheme == "https" && forwardedPort == "443"
	if forwardedPort != "" && !isDefaultPort {
		learnedKey = net.JoinHostPort(hostname, forwardedPort)
	}
	_, alreadyLearned := state.persisted[learnedKey]
	if !alreadyLearned {
		samples := state.candidates[hostname]
		kept := samples[:0]
		for _, sample := range samples {
			if now.Sub(sample) <= window {
				kept = append(kept, sample)
			}
		}
		kept = append(kept, now)
		state.candidates[hostname] = kept
		if len(kept) < minimum {
			return
		}
	}
	scheme := portScheme
	learned := storage.LearnedOrigin{Host: hostname, Scheme: scheme, FirstSeen: now, ObservedAt: now, Source: "trusted_proxy"}
	learned.Host = learnedKey
	if state.store != nil {
		if err := state.store.SaveLearnedOrigin(r.Context(), learnedKey, scheme, now); err != nil {
			slog.Warn("persist learned URL origin", "host", hostname, "error", err)
			return
		}
	}
	state.persisted[learnedKey] = learned
	if state.settings["url_detection.live_reload"] != true {
		return
	}
	state.learned[learnedKey] = learned
	if state.settings["url_detection.log_changes"] == true {
		slog.Info("learned URL origin", "host", hostname, "scheme", scheme)
	}
}

func trustedForwardedHost(r *http.Request) string {
	var selected string
	selectedHeader := ""
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		value := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])
		if !validRequestHost(value) {
			continue
		}
		if selected == "" {
			selected, selectedHeader = value, name
		} else if !strings.EqualFold(selected, value) {
			slog.Warn("conflicting trusted proxy host headers; using priority order", "selected_header", selectedHeader, "conflicting_header", name)
		}
	}
	return selected
}

func trustedForwardedScheme(r *http.Request) string {
	var selected, selectedHeader string
	for _, name := range []string{"X-Forwarded-Proto", "X-Forwarded-Ssl", "X-Url-Scheme", "Front-End-Https"} {
		value := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])
		resolved, valid := forwardedScheme(name, value)
		if !valid {
			continue
		}
		if selected == "" {
			selected, selectedHeader = resolved, name
		} else if selected != resolved {
			slog.Warn("conflicting trusted proxy scheme headers; using priority order", "selected_header", selectedHeader, "conflicting_header", name)
		}
	}
	return selected
}

func trustedForwardedPrefix(r *http.Request) string {
	for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		value := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])
		if value == "" || strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "\\?#\x00") && !strings.Contains(value, "..") {
			if value != "" {
				return normalizeURLPrefix(value)
			}
		}
	}
	return ""
}

func normalizeURLPrefix(value string) string {
	value = "/" + strings.Trim(value, "/")
	if value == "/" {
		return ""
	}
	return value
}

func validLearnedHostname(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || strings.ContainsAny(host, "_:%") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			isLetter := char >= 'a' && char <= 'z'
			isDigit := char >= '0' && char <= '9'
			if !isLetter && !isDigit && char != '-' {
				return false
			}
		}
	}
	return true
}

type proxyTrust struct {
	mu          sync.RWMutex
	refreshMu   sync.Mutex
	configured  []string
	ipHeader    string
	prefixes    []netip.Prefix
	listenAddr  string
	lastRefresh time.Time
}

func newProxyTrust(configured []string, listenAddr string) *proxyTrust {
	trust := &proxyTrust{configured: append([]string(nil), configured...), listenAddr: listenAddr}
	trust.prefixes = alwaysTrustedPrefixes(listenAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	trust.refresh(ctx)
	cancel()
	return trust
}

func (trust *proxyTrust) updateSettings(configured []string, header string) {
	if trust == nil {
		return
	}
	trust.mu.Lock()
	trust.configured = append([]string(nil), configured...)
	trust.ipHeader = header
	trust.lastRefresh = time.Time{}
	trust.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	trust.refresh(ctx)
	cancel()
}

func (trust *proxyTrust) header() string {
	if trust == nil {
		return "auto"
	}
	trust.mu.RLock()
	defer trust.mu.RUnlock()
	if trust.ipHeader == "" {
		return "auto"
	}
	return trust.ipHeader
}

func (trust *proxyTrust) refresh(ctx context.Context) {
	if trust == nil {
		return
	}
	trust.refreshMu.Lock()
	defer trust.refreshMu.Unlock()
	trust.mu.RLock()
	fresh := !trust.lastRefresh.IsZero() && time.Since(trust.lastRefresh) < trustedProxyRefreshInterval
	configured := append([]string(nil), trust.configured...)
	listenAddr := trust.listenAddr
	trust.mu.RUnlock()
	if fresh {
		return
	}
	staticPrefixes := alwaysTrustedPrefixes(listenAddr)
	resolvedPrefixes := make([]netip.Prefix, 0, len(configured))
	for _, entry := range configured {
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			resolvedPrefixes = append(resolvedPrefixes, prefix.Masked())
			continue
		}
		if address, err := netip.ParseAddr(entry); err == nil {
			address = address.WithZone("").Unmap()
			resolvedPrefixes = append(resolvedPrefixes, netip.PrefixFrom(address, address.BitLen()))
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addresses, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", entry)
		cancel()
		if err != nil {
			slog.Warn("trusted proxy DNS lookup failed", "host", entry, "error", err)
			continue
		}
		for _, address := range addresses {
			address = address.WithZone("").Unmap()
			resolvedPrefixes = append(resolvedPrefixes, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	allPrefixes := append(staticPrefixes, resolvedPrefixes...)
	sort.Slice(allPrefixes, func(i, j int) bool {
		if allPrefixes[i].Addr() == allPrefixes[j].Addr() {
			return allPrefixes[i].Bits() < allPrefixes[j].Bits()
		}
		return allPrefixes[i].Addr().Less(allPrefixes[j].Addr())
	})
	unique := allPrefixes[:0]
	for _, prefix := range allPrefixes {
		if len(unique) == 0 || unique[len(unique)-1] != prefix {
			unique = append(unique, prefix)
		}
	}
	trust.mu.Lock()
	trust.prefixes = append([]netip.Prefix(nil), unique...)
	trust.lastRefresh = time.Now()
	trust.mu.Unlock()
}

func (trust *proxyTrust) isTrustedPeer(r *http.Request) bool {
	address := requestPeerAddress(r)
	return trust.isTrustedAddress(address)
}

func (trust *proxyTrust) isTrustedAddress(address netip.Addr) bool {
	if trust == nil || !address.IsValid() {
		return false
	}
	address = address.WithZone("").Unmap()
	trust.mu.RLock()
	stale := time.Since(trust.lastRefresh) >= trustedProxyRefreshInterval
	trust.mu.RUnlock()
	if stale {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		trust.refresh(ctx)
		cancel()
	}
	trust.mu.RLock()
	defer trust.mu.RUnlock()
	for _, prefix := range trust.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func proxyPeerMiddleware(trust *proxyTrust, header string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), proxyTrustContextKey, trust)
		ctx = context.WithValue(ctx, originalPeerContextKey, r.RemoteAddr)
		ctx = context.WithValue(ctx, proxyHeaderContextKey, header)
		request := r.WithContext(ctx)
		if state, ok := ctx.Value(urlResolverContextKey).(*urlResolverState); ok {
			if observation, ok := ctx.Value(urlObservationContextKey).(*sync.Once); ok {
				observation.Do(func() { state.observeTrustedRequest(request) })
			}
		}
		next.ServeHTTP(w, request)
	})
}

func torRequestMiddleware(status func() tor.State, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.RemoteAddr, "tor:") && status != nil {
			state := status()
			if state.Running && state.OnionHostname != "" && strings.EqualFold(requestHostName(r.Host), state.OnionHostname) {
				ctx := context.WithValue(r.Context(), torHostContextKey, state.OnionHostname)
				r = r.WithContext(ctx)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func requestHostName(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.Trim(host, "[]")
}

func requestPeerAddress(r *http.Request) netip.Addr {
	peer := r.RemoteAddr
	if original, ok := r.Context().Value(originalPeerContextKey).(string); ok && original != "" {
		peer = original
	}
	host, _, err := net.SplitHostPort(peer)
	if err != nil {
		host = strings.Trim(peer, "[]")
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return address.WithZone("").Unmap()
}

func clientAddress(r *http.Request) netip.Addr {
	peer := requestPeerAddress(r)
	trust, _ := r.Context().Value(proxyTrustContextKey).(*proxyTrust)
	if trust == nil || !trust.isTrustedAddress(peer) {
		return peer
	}
	header := trust.header()
	if configured, ok := r.Context().Value(proxyHeaderContextKey).(string); ok && configured != "" {
		header = configured
	}
	var hops []string
	if header == "auto" {
		for _, name := range []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"} {
			for _, value := range r.Header.Values(name) {
				if strings.TrimSpace(value) != "" {
					header = name
					break
				}
			}
			if header != "auto" {
				break
			}
		}
	}
	switch strings.ToLower(header) {
	case "x-forwarded-for":
		for _, value := range r.Header.Values("X-Forwarded-For") {
			hops = append(hops, strings.Split(value, ",")...)
		}
	case "forwarded":
		for _, value := range r.Header.Values("Forwarded") {
			for _, element := range strings.Split(value, ",") {
				for _, parameter := range strings.Split(element, ";") {
					key, val, found := strings.Cut(strings.TrimSpace(parameter), "=")
					if found && strings.EqualFold(key, "for") {
						hops = append(hops, strings.Trim(strings.TrimSpace(val), `"`))
						break
					}
				}
			}
		}
	case "cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip":
		values := r.Header.Values(http.CanonicalHeaderKey(header))
		if len(values) > 0 {
			address, ok := parseForwardedAddress(values[0])
			if ok {
				return address
			}
		}
		return peer
	default:
		values := r.Header.Values(http.CanonicalHeaderKey(header))
		if len(values) == 0 {
			return peer
		}
		if address, ok := parseForwardedAddress(values[0]); ok {
			return address
		}
		return peer
	}
	if len(hops) == 0 {
		return peer
	}
	if len(hops) > 32 {
		hops = hops[len(hops)-32:]
	}
	nearest := peer
	for i := len(hops) - 1; i >= 0; i-- {
		address, ok := parseForwardedAddress(hops[i])
		if !ok {
			return nearest
		}
		nearest = address
		if !trust.isTrustedAddress(address) {
			return address
		}
	}
	return nearest
}

func parseForwardedAddress(value string) (netip.Addr, bool) {
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else {
		value = strings.Trim(value, "[]")
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, false
	}
	return address.WithZone("").Unmap(), true
}

func alwaysTrustedPrefixes(listenAddr string) []netip.Prefix {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host = strings.Trim(listenAddr, "[]")
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return prefixes
	}
	address = address.WithZone("").Unmap()
	if address.IsUnspecified() {
		return prefixes
	}
	bits := 64
	if address.Is4() {
		bits = 24
	}
	prefixes = append(prefixes, netip.PrefixFrom(address, bits).Masked())
	return prefixes
}

func requestScheme(r *http.Request) string {
	if isTorRequest(r) || isI2PRequest(nil, r) {
		return "http"
	}
	if trust, ok := r.Context().Value(proxyTrustContextKey).(*proxyTrust); ok && trust.isTrustedPeer(r) {
		if scheme := trustedForwardedScheme(r); scheme != "" {
			return scheme
		}
	}
	if r.TLS != nil || strings.EqualFold(r.URL.Scheme, "https") {
		return "https"
	}
	return "http"
}

func (state *urlResolverState) shouldWarnHTTPLinks() bool {
	state.mu.RLock()
	origin, _ := state.settings["server.public_origin"].(string)
	state.mu.RUnlock()
	if origin != "" || state.schemeWithoutRequest() != "http" {
		return false
	}
	if state.store != nil {
		scheme, err := state.store.LatestLearnedOriginScheme(context.Background())
		if err != nil {
			slog.Warn("read learned proxy scheme for URL notice", "error", err)
			return true
		}
		return scheme != "https"
	}
	return true
}

func (state *urlResolverState) schemeWithoutRequest() string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	if origin, ok := state.settings["server.public_origin"].(string); ok && origin != "" {
		if parsed, err := url.Parse(origin); err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") {
			return parsed.Scheme
		}
	}
	port, _ := state.settings["server.port"].(string)
	sslEnabled, _ := state.settings["ssl.enabled"].(bool)
	if state.tlsEnabled || port == "443" || sslEnabled {
		return "https"
	}
	if state.store != nil {
		if scheme, err := state.store.LatestLearnedOriginScheme(context.Background()); err == nil && scheme != "" {
			return scheme
		}
	}
	return "http"
}

func (state *urlResolverState) startupHost() string {
	for _, entry := range strings.Split(os.Getenv("DOMAIN"), ",") {
		if host := normalizedDomainHost(entry); host != "" && validLearnedHostname(host) {
			return host
		}
	}
	if hostname, err := os.Hostname(); err == nil && !strings.EqualFold(hostname, "localhost") && validConfiguredHost(strings.ToLower(hostname), state.mode != "production", state.projectName) {
		return strings.ToLower(hostname)
	}
	if hostname := strings.ToLower(strings.TrimSpace(os.Getenv("HOSTNAME"))); hostname != "localhost" && validConfiguredHost(hostname, state.mode != "production", state.projectName) {
		return hostname
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var ipv6, ipv4 []netip.Addr
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, value := range addresses {
			prefix, err := netip.ParsePrefix(value.String())
			if err != nil {
				continue
			}
			address := prefix.Addr().Unmap()
			if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
				continue
			}
			if address.Is6() {
				ipv6 = append(ipv6, address)
			} else {
				ipv4 = append(ipv4, address)
			}
		}
	}
	if len(ipv6) > 0 {
		sort.Slice(ipv6, func(i, j int) bool { return ipv6[i].Less(ipv6[j]) })
		return ipv6[0].String()
	}
	if len(ipv4) > 0 {
		sort.Slice(ipv4, func(i, j int) bool { return ipv4[i].Less(ipv4[j]) })
		return ipv4[0].String()
	}
	return ""
}

func (state *urlResolverState) learnedHosts() []string {
	state.mu.RLock()
	defer state.mu.RUnlock()
	hosts := make([]string, 0, len(state.learned))
	for host := range state.learned {
		hostname, _, err := net.SplitHostPort(host)
		if err == nil {
			host = hostname
		}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts
}

func (state *urlResolverState) baseDomainAndWildcard() (string, string) {
	hosts := configuredDomainNames()
	hosts = append(hosts, state.learnedHosts()...)
	sort.Strings(hosts)
	unique := hosts[:0]
	for _, host := range hosts {
		if len(unique) == 0 || unique[len(unique)-1] != host {
			unique = append(unique, host)
		}
	}
	bases := make(map[string]int)
	strict := make(map[string]bool)
	for _, host := range unique {
		base, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err == nil {
			bases[base]++
			if host != base {
				strict[base] = true
			}
		}
	}
	for _, host := range unique {
		base, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err == nil && bases[base] >= 2 && strict[base] {
			return base, "*." + base
		}
	}
	if len(unique) > 0 {
		base, err := publicsuffix.EffectiveTLDPlusOne(unique[0])
		if err == nil {
			return base, ""
		}
		return unique[0], ""
	}
	return "", ""
}

func (state *urlResolverState) detectedDomains() []string {
	hosts := append(configuredDomainNames(), state.learnedHosts()...)
	sort.Strings(hosts)
	result := hosts[:0]
	for _, host := range hosts {
		if len(result) == 0 || result[len(result)-1] != host {
			result = append(result, host)
		}
	}
	return result
}

func (state *urlResolverState) originAllowed(value string) bool {
	origin, err := url.Parse(value)
	if err != nil || origin.Host == "" || (origin.Scheme != "https" && origin.Scheme != "http") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(origin.Hostname(), "."))
	port := origin.Port()
	state.mu.RLock()
	publicOrigin, _ := state.settings["server.public_origin"].(string)
	learned := make(map[string]string, len(state.learned))
	for key, entry := range state.learned {
		learned[key] = entry.Scheme
	}
	state.mu.RUnlock()
	if publicOrigin != "" {
		if configured, parseErr := url.Parse(publicOrigin); parseErr == nil && normalizeOrigin(configured) == normalizeOrigin(origin) {
			return true
		}
	}
	for learnedHost, scheme := range learned {
		learnedName, learnedPort := learnedHost, ""
		if name, candidatePort, splitErr := net.SplitHostPort(learnedHost); splitErr == nil {
			learnedName, learnedPort = name, candidatePort
		}
		if host == learnedName && (learnedPort == "" || port == learnedPort) && (scheme == "" && origin.Scheme == "https" || scheme == origin.Scheme) {
			return true
		}
	}
	expectedPort := state.listenPort()
	if expectedPort == "80" && origin.Scheme == "http" || expectedPort == "443" && origin.Scheme == "https" {
		expectedPort = ""
	}
	if port != "" && expectedPort != port {
		return false
	}
	for _, domain := range configuredDomainNames() {
		if host == domain && origin.Scheme == state.schemeWithoutRequest() {
			return true
		}
	}
	base, wildcard := state.baseDomainAndWildcard()
	if wildcard != "" && host != base && strings.HasSuffix(host, "."+base) && origin.Scheme == state.schemeWithoutRequest() {
		return true
	}
	return false
}

func (state *urlResolverState) connectSources() []string {
	sources := make(map[string]struct{})
	defaultScheme := state.schemeWithoutRequest()
	for _, host := range configuredDomainNames() {
		sources[defaultScheme+"://"+host] = struct{}{}
	}
	state.mu.RLock()
	for host, origin := range state.learned {
		scheme := origin.Scheme
		if scheme == "" {
			scheme = "https"
		}
		sources[scheme+"://"+host] = struct{}{}
	}
	state.mu.RUnlock()
	result := make([]string, 0, len(sources))
	for source := range sources {
		result = append(result, source)
	}
	sort.Strings(result)
	return result
}

func isTorRequest(r *http.Request) bool {
	_, ok := r.Context().Value(torHostContextKey).(string)
	return ok
}

func isI2PHostRequest(r *http.Request) bool {
	_, ok := r.Context().Value(i2pHostContextKey).(string)
	return ok || strings.HasSuffix(strings.ToLower(requestHostName(r.Host)), ".i2p")
}

func secureCookie(r *http.Request) bool {
	return isTorRequest(r) || requestScheme(r) == "https"
}

func (s *Server) addOnionLocation(w http.ResponseWriter, r *http.Request, status int) {
	if !s.options.TorExpose || isTorRequest(r) || status < 200 || status >= 300 ||
		(r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		!strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") ||
		r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document" {
		return
	}
	feature := s.currentTorFeature()
	if !feature.Running || feature.Hostname == "" {
		return
	}
	torRequest := r.WithContext(context.WithValue(r.Context(), torHostContextKey, feature.Hostname))
	w.Header().Set("Onion-Location", BuildURL(torRequest, r.URL.RequestURI()))
}

func forwardedScheme(header, value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(strings.Split(value, ",")[0]))
	switch header {
	case "X-Forwarded-Proto", "X-Url-Scheme":
		if value == "https" || value == "http" {
			return value, true
		}
	case "X-Forwarded-Ssl", "Front-End-Https":
		switch value {
		case "on":
			return "https", true
		case "off":
			return "http", true
		}
	}
	return "", false
}

func resolvedRequestOrigin(r *http.Request) string {
	host := resolvedRequestHost(r)
	if !validRequestHost(host) {
		return ""
	}
	return requestScheme(r) + "://" + host
}

func GetURLVars(r *http.Request) (proto, fqdn, port string) {
	state, _ := r.Context().Value(urlResolverContextKey).(*urlResolverState)
	if observation, ok := r.Context().Value(urlObservationContextKey).(*sync.Once); ok && state != nil {
		observation.Do(func() { state.observeTrustedRequest(r) })
	}
	proto = requestScheme(r)
	host := ""
	if isTorRequest(r) {
		host = resolvedRequestHost(r)
	} else if i2pHost, ok := r.Context().Value(i2pHostContextKey).(string); ok {
		host = i2pHost
	} else if trust, ok := r.Context().Value(proxyTrustContextKey).(*proxyTrust); ok && trust.isTrustedPeer(r) {
		host = trustedForwardedHost(r)
	}
	if !validRequestHost(host) && validRequestHost(r.Host) && (configuredDomainHost(r.Host) || state != nil && state.ownsHost(requestHostName(r.Host))) {
		host = r.Host
	}
	if !validRequestHost(host) {
		for _, entry := range strings.Split(os.Getenv("DOMAIN"), ",") {
			if host = normalizedDomainHost(entry); host != "" {
				break
			}
		}
	}
	if !validRequestHost(host) {
		if state != nil {
			host = state.startupHost()
		}
		if !validRequestHost(host) {
			return proto, "", ""
		}
	}
	fqdn = host
	if name, value, err := net.SplitHostPort(host); err == nil {
		fqdn = name
		port = value
	}
	if !isTorRequest(r) && requestTrust(r) {
		for _, name := range []string{"X-Forwarded-Port", "X-Real-Port"} {
			candidate := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])
			if number, err := strconv.Atoi(candidate); err == nil && number > 0 && number <= 65535 {
				port = strconv.Itoa(number)
				break
			}
		}
	}
	if port == "" && state != nil && !isTorRequest(r) && !isI2PHostRequest(r) {
		port = state.listenPort()
	}
	portNumber, _ := strconv.Atoi(port)
	if isTorRequest(r) || isI2PHostRequest(r) || portNumber == 80 && proto == "http" || portNumber == 443 && proto == "https" {
		port = ""
	}
	return proto, fqdn, port
}

func (state *urlResolverState) ownsHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, domain := range configuredDomainNames() {
		if host == domain {
			return true
		}
	}
	state.mu.RLock()
	publicOrigin, _ := state.settings["server.public_origin"].(string)
	state.mu.RUnlock()
	if publicOrigin != "" {
		if parsed, err := url.Parse(publicOrigin); err == nil && strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	} else if len(configuredDomainNames()) == 0 {
		if hostname, err := os.Hostname(); err == nil && strings.EqualFold(hostname, host) {
			return true
		}
		if address, err := netip.ParseAddr(host); err == nil && isOwnInterfaceAddress(address) {
			return true
		}
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	_, learned := state.learned[host]
	return learned
}

func BuildStartupURL(requestPath string) (string, bool) {
	state := activeURLResolver.Load()
	if state == nil {
		return "", false
	}
	return state.buildStartupURL(requestPath)
}

func (s *Server) BuildStartupURL(requestPath string) (string, bool) {
	if s == nil || s.urlResolver == nil {
		return "", false
	}
	return s.urlResolver.buildStartupURL(requestPath)
}

func (state *urlResolverState) buildStartupURL(requestPath string) (string, bool) {
	state.mu.RLock()
	publicOrigin, _ := state.settings["server.public_origin"].(string)
	state.mu.RUnlock()
	if publicOrigin != "" {
		if origin, err := url.Parse(publicOrigin); err == nil && origin.IsAbs() && origin.Host != "" {
			return strings.TrimRight(origin.String(), "/") + state.startupPath(requestPath), true
		}
	}
	host := state.startupHost()
	if host == "" {
		unresolvedStartupURLWarning.Do(func() { slog.Warn("startup URL unresolved; set DOMAIN or configure a valid public origin") })
		return "", false
	}
	port := state.listenPort()
	scheme := state.schemeWithoutRequest()
	portNumber, _ := strconv.Atoi(port)
	if portNumber == 80 && scheme == "http" || portNumber == 443 && scheme == "https" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host + state.startupPath(requestPath), true
}

func (state *urlResolverState) startupPath(requestPath string) string {
	state.mu.RLock()
	prefix, _ := state.settings["server.baseurl"].(string)
	state.mu.RUnlock()
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return requestPath
	}
	return "/" + strings.Trim(strings.TrimRight(prefix, "/"), "/") + "/" + strings.TrimLeft(requestPath, "/")
}

func (state *urlResolverState) listenPort() string {
	if _, port, err := net.SplitHostPort(state.listenAddr); err == nil {
		return port
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	if port, ok := state.settings["server.port"].(string); ok && port != "" {
		return port
	}
	return ""
}

func GetBaseDomain() string {
	if state := activeURLResolver.Load(); state != nil {
		base, _ := state.baseDomainAndWildcard()
		return base
	}
	return ""
}

func GetWildcardDomain() string {
	if state := activeURLResolver.Load(); state != nil {
		_, wildcard := state.baseDomainAndWildcard()
		return wildcard
	}
	return ""
}

func configuredDomainHost(host string) bool {
	hostname := strings.ToLower(strings.TrimSuffix(requestHostName(host), "."))
	if hostname == "" {
		return false
	}
	for _, entry := range strings.Split(os.Getenv("DOMAIN"), ",") {
		if configured := normalizedDomainHost(entry); configured != "" && strings.EqualFold(hostname, configured) {
			return true
		}
	}
	return false
}

func BuildURL(r *http.Request, requestPath string) string {
	proto, fqdn, port := GetURLVars(r)
	if fqdn == "" {
		return resolvedURLPath(r, requestPath)
	}
	requestPath = resolvedURLPath(r, requestPath)
	if port != "" {
		fqdn = net.JoinHostPort(fqdn, port)
	}
	return fmt.Sprintf("%s://%s%s", proto, fqdn, requestPath)
}

func resolvedURLPath(r *http.Request, requestPath string) string {
	prefix := ""
	if requestTrust(r) {
		prefix = trustedForwardedPrefix(r)
	}
	if prefix == "" {
		if state, ok := r.Context().Value(urlResolverContextKey).(*urlResolverState); ok {
			state.mu.RLock()
			prefix, _ = state.settings["server.baseurl"].(string)
			state.mu.RUnlock()
		}
	}
	prefix = normalizeURLPrefix(prefix)
	if prefix == "" || requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/") {
		return requestPath
	}
	return prefix + "/" + strings.TrimLeft(requestPath, "/")
}

func BuildAbsoluteURL(r *http.Request, requestPath string) (string, bool) {
	_, fqdn, _ := GetURLVars(r)
	if fqdn == "" {
		return "", false
	}
	return BuildURL(r, requestPath), true
}

func requestTrust(r *http.Request) bool {
	trust, ok := r.Context().Value(proxyTrustContextKey).(*proxyTrust)
	return ok && trust.isTrustedPeer(r)
}

func resolvedRequestHost(r *http.Request) string {
	if onion, ok := r.Context().Value(torHostContextKey).(string); ok {
		return onion
	}
	if i2pHost, ok := r.Context().Value(i2pHostContextKey).(string); ok {
		return i2pHost
	}
	host := r.Host
	if trust, ok := r.Context().Value(proxyTrustContextKey).(*proxyTrust); ok && trust.isTrustedPeer(r) {
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			candidate := strings.TrimSpace(strings.Split(r.Header.Get(name), ",")[0])
			if validRequestHost(candidate) {
				host = candidate
				break
			}
		}
	}
	return host
}

func validRequestHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "\r\n/\\@?# \t") {
		return false
	}
	parsed, err := url.Parse("http://" + host)
	if err != nil || parsed.Host != host || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return false
		}
	}
	return true
}
