package ssl

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFindCertificateUsesLookupPriorityAndSkipsInvalidCandidates(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	configDir := t.TempDir()
	systemRoot := filepath.Join(t.TempDir(), "live")
	paths := []struct {
		name        string
		certificate string
		key         string
		source      string
	}{
		{
			name: "literal system domain", certificate: filepath.Join(systemRoot, "domain", "fullchain.pem"),
			key: filepath.Join(systemRoot, "domain", "privkey.pem"), source: "system",
		},
		{
			name: "fqdn system directory", certificate: filepath.Join(systemRoot, "gateway.example.test", "fullchain.pem"),
			key: filepath.Join(systemRoot, "gateway.example.test", "privkey.pem"), source: "system",
		},
		{
			name: "app letsencrypt directory", certificate: filepath.Join(configDir, "ssl", "letsencrypt", "gateway.example.test", "fullchain.pem"),
			key: filepath.Join(configDir, "ssl", "letsencrypt", "gateway.example.test", "privkey.pem"), source: "app",
		},
		{
			name: "local directory", certificate: filepath.Join(configDir, "ssl", "local", "gateway.example.test", "cert.pem"),
			key: filepath.Join(configDir, "ssl", "local", "gateway.example.test", "key.pem"), source: "user",
		},
	}

	t.Run("each lookup location is selected", func(t *testing.T) {
		for index, path := range paths {
			t.Run(path.name, func(t *testing.T) {
				isolatedConfig := t.TempDir()
				isolatedRoot := filepath.Join(t.TempDir(), "live")
				candidate := candidateForLookupPath(path.name, isolatedConfig, isolatedRoot)
				writeTestCertificate(t, candidate.certificate, candidate.key, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
				certificate, source, err := FindCertificate(isolatedConfig, "gateway.example.test", isolatedRoot, now)
				if err != nil {
					t.Fatalf("FindCertificate returned an error: %v", err)
				}
				if len(certificate.Certificate) == 0 || source != paths[index].source {
					t.Fatalf("selected certificate source = %q, want %q", source, paths[index].source)
				}
			})
		}
	})

	for _, path := range paths {
		candidate := candidateForLookupPath(path.name, configDir, systemRoot)
		writeTestCertificate(t, candidate.certificate, candidate.key, "other.example.test", []string{"other.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	}
	valid := paths[3]
	validCandidate := candidateForLookupPath(valid.name, configDir, systemRoot)
	writeTestCertificate(t, validCandidate.certificate, validCandidate.key, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))

	certificate, source, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now)
	if err != nil {
		t.Fatalf("FindCertificate did not fall back after invalid higher-priority candidates: %v", err)
	}
	if len(certificate.Certificate) == 0 || source != "user" {
		t.Fatalf("fallback source = %q, want user", source)
	}
}

func TestFindCertificateSelectsEachCandidateInPriorityOrder(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	configDir := t.TempDir()
	systemRoot := filepath.Join(t.TempDir(), "live")
	paths := []struct {
		name   string
		source string
	}{
		{name: "literal system domain", source: "system"},
		{name: "fqdn system directory", source: "system"},
		{name: "app letsencrypt directory", source: "app"},
		{name: "local directory", source: "user"},
	}
	candidates := make([]struct{ certificate, key string }, len(paths))
	for index, path := range paths {
		candidate := candidateForLookupPath(path.name, configDir, systemRoot)
		candidates[index] = candidate
		writeTestCertificate(t, candidate.certificate, candidate.key, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	}
	for winner := 0; winner < len(paths); winner++ {
		certificate, source, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now)
		if err != nil {
			t.Fatalf("FindCertificate returned an error at priority %d: %v", winner+1, err)
		}
		if len(certificate.Certificate) == 0 || source != paths[winner].source {
			t.Fatalf("selected source at priority %d = %q, want %q", winner+1, source, paths[winner].source)
		}
		contents, err := os.ReadFile(candidates[winner].certificate)
		if err != nil {
			t.Fatalf("read expected certificate at priority %d: %v", winner+1, err)
		}
		block, _ := pem.Decode(contents)
		if block == nil || !bytes.Equal(certificate.Certificate[0], block.Bytes) {
			t.Fatalf("FindCertificate did not select candidate at priority %d", winner+1)
		}
		if err := os.Remove(candidates[winner].certificate); err != nil {
			t.Fatalf("remove certificate at priority %d: %v", winner+1, err)
		}
		if err := os.Remove(candidates[winner].key); err != nil {
			t.Fatalf("remove key at priority %d: %v", winner+1, err)
		}
	}
}

func TestFindCertificateMatchesSANOrCommonNameAndRejectsExpiredCertificates(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	configDir := t.TempDir()
	systemRoot := filepath.Join(t.TempDir(), "live")
	localDir := filepath.Join(configDir, "ssl", "local", "gateway.example.test")
	certPath := filepath.Join(localDir, "cert.pem")
	keyPath := filepath.Join(localDir, "key.pem")

	t.Run("SAN match", func(t *testing.T) {
		writeTestCertificate(t, certPath, keyPath, "unused.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
		if _, source, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now); err != nil || source != "user" {
			t.Fatalf("SAN certificate lookup = source %q, error %v", source, err)
		}
	})

	t.Run("common name match without SAN", func(t *testing.T) {
		writeTestCertificate(t, certPath, keyPath, "gateway.example.test", nil, now.Add(-time.Hour), now.Add(time.Hour))
		if _, source, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now); err != nil || source != "user" {
			t.Fatalf("CN certificate lookup = source %q, error %v", source, err)
		}
	})

	t.Run("mismatched host", func(t *testing.T) {
		writeTestCertificate(t, certPath, keyPath, "other.example.test", []string{"other.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
		if _, _, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now); err == nil {
			t.Fatal("FindCertificate accepted a certificate for another host")
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		writeTestCertificate(t, certPath, keyPath, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
		if _, _, err := FindCertificate(configDir, "gateway.example.test", systemRoot, now); err == nil || !strings.Contains(strings.ToLower(err.Error()), "expired") {
			t.Fatalf("expired certificate error = %v", err)
		}
	})
}

func TestLoadCertificateReadsEmbeddedOrSeparatePrivateKey(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	dir := t.TempDir()
	embeddedCert := filepath.Join(dir, "embedded.pem")
	separateCert := filepath.Join(dir, "certificate.pem")
	separateKey := filepath.Join(dir, "private-key.pem")
	writeTestCertificate(t, embeddedCert, embeddedCert, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	writeTestCertificate(t, separateCert, separateKey, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))

	for _, test := range []struct {
		name string
		cert string
		key  string
	}{
		{name: "embedded key", cert: embeddedCert},
		{name: "separate key", cert: separateCert, key: separateKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate, err := LoadCertificate(test.cert, test.key, "gateway.example.test", now)
			if err != nil {
				t.Fatalf("LoadCertificate returned an error: %v", err)
			}
			if len(certificate.Certificate) == 0 {
				t.Fatal("LoadCertificate returned no certificate chain")
			}
		})
	}
}

func TestLoadCertificateReportsMissingUnreadableOrMismatchedFiles(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.pem")
	keyPath := filepath.Join(dir, "private-key.pem")
	writeTestCertificate(t, certPath, keyPath, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))

	if _, err := LoadCertificate(filepath.Join(dir, "missing.pem"), "", "gateway.example.test", now); err == nil {
		t.Fatal("LoadCertificate accepted a missing certificate")
	}
	if _, err := LoadCertificate(certPath, filepath.Join(dir, "missing-key.pem"), "gateway.example.test", now); err == nil {
		t.Fatal("LoadCertificate accepted a missing private key")
	}
	if _, err := LoadCertificate(dir, "", "gateway.example.test", now); err == nil {
		t.Fatal("LoadCertificate accepted a certificate path that cannot be read as a file")
	}
	if _, err := LoadCertificate(certPath, dir, "gateway.example.test", now); err == nil {
		t.Fatal("LoadCertificate accepted a private-key path that cannot be read as a file")
	}

	otherCert := filepath.Join(dir, "other-certificate.pem")
	otherKey := filepath.Join(dir, "other-private-key.pem")
	writeTestCertificate(t, otherCert, otherKey, "gateway.example.test", []string{"gateway.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := LoadCertificate(certPath, otherKey, "gateway.example.test", now); err == nil {
		t.Fatal("LoadCertificate accepted a certificate and unrelated private key")
	}
}

func candidateForLookupPath(name, configDir, systemRoot string) struct{ certificate, key string } {
	switch name {
	case "literal system domain":
		return struct{ certificate, key string }{filepath.Join(systemRoot, "domain", "fullchain.pem"), filepath.Join(systemRoot, "domain", "privkey.pem")}
	case "fqdn system directory":
		return struct{ certificate, key string }{filepath.Join(systemRoot, "gateway.example.test", "fullchain.pem"), filepath.Join(systemRoot, "gateway.example.test", "privkey.pem")}
	case "app letsencrypt directory":
		return struct{ certificate, key string }{filepath.Join(configDir, "ssl", "letsencrypt", "gateway.example.test", "fullchain.pem"), filepath.Join(configDir, "ssl", "letsencrypt", "gateway.example.test", "privkey.pem")}
	default:
		return struct{ certificate, key string }{filepath.Join(configDir, "ssl", "local", "gateway.example.test", "cert.pem"), filepath.Join(configDir, "ssl", "local", "gateway.example.test", "key.pem")}
	}
}

func writeTestCertificate(t *testing.T, certPath, keyPath, commonName string, dnsNames []string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})
	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, append(certificatePEM, privateKeyPEM...), 0600); err != nil {
		t.Fatal(err)
	}
	if keyPath != certPath {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, privateKeyPEM, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
