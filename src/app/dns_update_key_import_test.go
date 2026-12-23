package app

import (
	"context"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

func TestStartupDNSUpdateKeyImportEncryptsAndAuditsChangedValues(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("security:\n  encryption_key: "+key+"\nssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_NAMESERVER: ns-explicit.example.test:5353\n"), 0600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(configDir, "ssl", "dns.conf")
	if err := os.WriteFile(keyFile, []byte("dns_rfc2136_server=ns-from-file.example.test\ndns_rfc2136_name=acme\ndns_rfc2136_secret=c2VjcmV0\ndns_rfc2136_algorithm=HMAC-SHA512\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: dns.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	imported := readStartupDNSUpdateKey(configDir)
	if imported.readErr != nil || !imported.configured || imported.path != keyFile {
		t.Fatalf("readStartupDNSUpdateKey() = %+v", imported)
	}
	store, err := storage.Open(ctx, filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	database, err := sql.Open("sqlite", filepath.Join(root, "data", "db", "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if err := applyStartupDNSUpdateKey(ctx, configDir, store, imported); err != nil {
		t.Fatal(err)
	}
	credentials, err := config.ReadLetsEncryptDNSCredentials(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if credentials["DNSUPDATE_TSIG_KEY"] != "acme" || credentials["DNSUPDATE_TSIG_ALGORITHM"] != "hmac-sha512." || credentials["DNSUPDATE_NAMESERVER"] != "ns-explicit.example.test:5353" {
		t.Fatalf("imported credentials = %#v", credentials)
	}
	secretFile, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || strings.Contains(string(secretFile), "c2VjcmV0") {
		t.Fatalf("DNS secret was not encrypted at rest: %s, %v", secretFile, err)
	}
	var actor, details string
	if err := database.QueryRowContext(ctx, `SELECT actor_type, details FROM audit_log WHERE action = 'config.updated'`).Scan(&actor, &details); err != nil {
		t.Fatal(err)
	}
	if actor != "system" || details != "DNSUPDATE_TSIG_ALGORITHM,DNSUPDATE_TSIG_KEY,DNSUPDATE_TSIG_SECRET" {
		t.Fatalf("config.updated actor/details = %q/%q", actor, details)
	}
	if err := applyStartupDNSUpdateKey(ctx, configDir, store, imported); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'config.updated'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("unchanged import audit count = %d, err %v", count, err)
	}
}
