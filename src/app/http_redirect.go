package app

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

func redirectHTTPToHTTPS(next http.Handler, hostname, httpsPort string, ownHosts []string) http.Handler {
	allowedHosts := make(map[string]struct{}, len(ownHosts)+1)
	for _, host := range append(append([]string(nil), ownHosts...), hostname) {
		host = canonicalRequestHost(host)
		if host != "" {
			allowedHosts[host] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHost := canonicalRequestHost(r.Host)
		if r.TLS != nil || strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || isLoopbackRequest(r.RemoteAddr) || strings.HasSuffix(requestHost, ".onion") || strings.HasSuffix(requestHost, ".i2p") {
			next.ServeHTTP(w, r)
			return
		}
		if hostname == "" {
			http.Error(w, "HTTPS redirect host is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if _, ok := allowedHosts[requestHost]; !ok {
			requestHost = canonicalRequestHost(hostname)
		}
		if requestHost == "" {
			http.Error(w, "HTTPS redirect host is invalid.", http.StatusServiceUnavailable)
			return
		}
		if httpsPort != "" && httpsPort != "443" {
			requestHost = net.JoinHostPort(requestHost, httpsPort)
		}
		target := url.URL{Scheme: "https", Host: requestHost, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery, ForceQuery: r.URL.ForceQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}

func canonicalRequestHost(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.Trim(value, "[]")
	}
	return strings.ToLower(strings.TrimSuffix(value, "."))
}

func isLoopbackRequest(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}
