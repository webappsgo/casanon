package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
)

func (s *Server) geoIPMiddleware(next http.Handler) http.Handler {
	if s.options.GeoIPManager == nil || s.options.GeoIPPolicy == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		policy := s.geoIPPolicy()
		if isTorRequest(r) {
			if policy.Denies("TOR", true) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		address := clientAddress(r)
		if !address.IsValid() {
			if policy.Denies("UNKNOWN", false) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		ip := net.IP(address.AsSlice())
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			next.ServeHTTP(w, r)
			return
		}
		country, err := s.options.GeoIPManager.Country(r.Context(), ip)
		if err != nil {
			s.options.GeoIPManager.WarnUnavailable(err)
			next.ServeHTTP(w, r)
			return
		}
		if country == "" {
			country = "UNKNOWN"
		}
		if policy.Denies(country, false) {
			slog.Warn("request denied by GeoIP policy", "event", "geoip_block", "ip", address.String(), "country", country)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseGeoIPCountries(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
}
