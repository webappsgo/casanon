package ssl

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const systemLetsEncryptRoot = "/etc/letsencrypt/live"

type certificateCandidate struct {
	certificate string
	privateKey  string
	source      string
}

// FindCertificate searches the configured certificate locations in AI.md order.
func FindCertificate(configDir, fqdn, systemRoot string, now time.Time) (tls.Certificate, string, error) {
	if strings.TrimSpace(fqdn) == "" {
		return tls.Certificate{}, "", errors.New("certificate hostname is unavailable")
	}
	if strings.ContainsAny(fqdn, `/\\`) || strings.Contains(fqdn, "..") {
		return tls.Certificate{}, "", errors.New("certificate hostname is invalid")
	}
	if systemRoot == "" {
		systemRoot = systemLetsEncryptRoot
	}
	configSSLDir := filepath.Join(configDir, "ssl")
	candidates := []certificateCandidate{
		{certificate: filepath.Join(systemRoot, "domain", "fullchain.pem"), privateKey: filepath.Join(systemRoot, "domain", "privkey.pem"), source: "system"},
		{certificate: filepath.Join(systemRoot, fqdn, "fullchain.pem"), privateKey: filepath.Join(systemRoot, fqdn, "privkey.pem"), source: "system"},
		{certificate: filepath.Join(configSSLDir, "letsencrypt", fqdn, "fullchain.pem"), privateKey: filepath.Join(configSSLDir, "letsencrypt", fqdn, "privkey.pem"), source: "app"},
		{certificate: filepath.Join(configSSLDir, "local", fqdn, "cert.pem"), privateKey: filepath.Join(configSSLDir, "local", fqdn, "key.pem"), source: "user"},
	}
	var failures []string
	for _, candidate := range candidates {
		certificate, err := LoadCertificate(candidate.certificate, candidate.privateKey, fqdn, now)
		if err == nil {
			return certificate, candidate.source, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, fmt.Sprintf("%s: %v", candidate.certificate, err))
		}
	}
	if len(failures) > 0 {
		return tls.Certificate{}, "", fmt.Errorf("no valid certificate found for %s (%s)", fqdn, strings.Join(failures, "; "))
	}
	checked := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		checked = append(checked, candidate.certificate)
	}
	return tls.Certificate{}, "", fmt.Errorf("no certificate found for %s; checked %s", fqdn, strings.Join(checked, ", "))
}

// LoadConfiguredCertificate honors the manual certificate before automatic lookup.
func LoadConfiguredCertificate(configDir, certPath, keyPath, fqdn, systemRoot string, now time.Time) (tls.Certificate, string, error) {
	if certPath != "" {
		resolvedCert, certErr := ResolveConfiguredPath(configDir, certPath)
		if certErr == nil {
			resolvedKey := ""
			if keyPath != "" {
				resolvedKey, certErr = ResolveConfiguredPath(configDir, keyPath)
			}
			if certErr == nil {
				certificate, loadErr := LoadCertificate(resolvedCert, resolvedKey, fqdn, now)
				if loadErr == nil {
					return certificate, "user", nil
				}
			}
		}
	}
	return FindCertificate(configDir, fqdn, systemRoot, now)
}

// LoadCertificate loads a PEM certificate and key and verifies its host and validity period.
func LoadCertificate(certPath, keyPath, fqdn string, now time.Time) (tls.Certificate, error) {
	if strings.TrimSpace(certPath) == "" {
		return tls.Certificate{}, errors.New("certificate path is empty")
	}
	if strings.TrimSpace(fqdn) == "" {
		return tls.Certificate{}, errors.New("certificate hostname is unavailable")
	}
	if keyPath == "" {
		keyPath = certPath
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load certificate and key: %w", err)
	}
	if len(certificate.Certificate) == 0 {
		return tls.Certificate{}, errors.New("certificate file contains no certificate")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	nameCertificate := *leaf
	if len(nameCertificate.DNSNames) == 0 && nameCertificate.Subject.CommonName != "" {
		nameCertificate.DNSNames = []string{nameCertificate.Subject.CommonName}
	}
	if err := nameCertificate.VerifyHostname(fqdn); err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate does not match %s: %w", fqdn, err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("certificate is not currently valid")
	}
	certificate.Leaf = leaf
	return certificate, nil
}

// ResolveConfiguredPath resolves a manual certificate path relative to configDir/ssl.
func ResolveConfiguredPath(configDir, configured string) (string, error) {
	if strings.TrimSpace(configured) == "" {
		return "", errors.New("certificate path is empty")
	}
	if filepath.IsAbs(configured) {
		return filepath.Clean(configured), nil
	}
	clean := filepath.Clean(configured)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("relative certificate path must remain inside the SSL directory")
	}
	return filepath.Join(configDir, "ssl", clean), nil
}
