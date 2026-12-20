package server

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

const maxDNSMessageBytes = 65535

func (s *Server) dnsQuery(w http.ResponseWriter, r *http.Request) {
	if s.options.DNSResolver == nil {
		http.Error(w, "DNS resolution is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if s.options.DNSAllowClient != nil && !s.options.DNSAllowClient(clientIP(r)) {
		http.Error(w, "DNS queries from this address are not allowed.", http.StatusForbidden)
		return
	}

	var packet []byte
	switch r.Method {
	case http.MethodGet:
		encoded := r.URL.Query().Get("dns")
		if encoded == "" {
			http.Error(w, "A DNS message is required.", http.StatusBadRequest)
			return
		}
		if len(encoded) > base64.RawURLEncoding.EncodedLen(maxDNSMessageBytes) {
			http.Error(w, "The DNS message is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(decoded) > maxDNSMessageBytes {
			http.Error(w, "The DNS message is invalid.", http.StatusBadRequest)
			return
		}
		packet = decoded
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, "application/dns-message") {
			http.Error(w, "Content-Type must be application/dns-message.", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDNSMessageBytes))
		if err != nil {
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				http.Error(w, "The DNS message is too large.", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "The DNS message could not be read.", http.StatusBadRequest)
			return
		}
		packet = body
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}

	response, _ := s.options.DNSResolver.Resolve(r.Context(), packet)
	if len(response) == 0 {
		http.Error(w, "The DNS message is invalid.", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}
