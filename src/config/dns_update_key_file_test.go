package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseDNSUpdateTSIGKeyFormats(t *testing.T) {
	for _, test := range []struct {
		name string
		data string
		want map[string]string
		bad  string
	}{
		{
			name: "bind key",
			data: `key "acme" { algorithm hmac-sha256.; secret "c2VjcmV0"; };`,
			want: map[string]string{"DNSUPDATE_TSIG_KEY": "acme", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0", "DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256."},
		},
		{
			name: "certbot key",
			data: "# provider credentials\ndns_rfc2136_server = ns.example.test\ndns_rfc2136_port = 5353\ndns_rfc2136_name = acme\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA512\ndns_rfc2136_sign_query = true\nother = ignored\n",
			want: map[string]string{"DNSUPDATE_TSIG_KEY": "acme", "DNSUPDATE_TSIG_SECRET": "c2VjcmV0", "DNSUPDATE_TSIG_ALGORITHM": "hmac-sha512.", "DNSUPDATE_NAMESERVER": "ns.example.test:5353"},
		},
		{name: "certbot default MD5 is refused", data: "dns_rfc2136_server=ns.example.test\ndns_rfc2136_name=acme\ndns_rfc2136_secret=c2VjcmV0\n", bad: "unsupported_algorithm"},
		{name: "explicit MD5 is refused", data: "dns_rfc2136_server=ns.example.test\ndns_rfc2136_name=acme\ndns_rfc2136_secret=c2VjcmV0\ndns_rfc2136_algorithm=HMAC-MD5\n", bad: "unsupported_algorithm"},
		{name: "unknown format", data: "not a credentials file", bad: "unknown_format"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseDNSUpdateTSIGFile([]byte(test.data))
			if test.bad != "" {
				if err == nil || err.Error() != test.bad {
					t.Fatalf("parse error = %v, want %s", err, test.bad)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("parse result = %#v, %v; want %#v", got, err, test.want)
			}
		})
	}
}

func TestReadDNSUpdateTSIGFileUsesMergedConfigAndPreservesFile(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: key.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	contents := []byte("dns_rfc2136_server=ns.example.test\ndns_rfc2136_name=acme\ndns_rfc2136_secret=c2VjcmV0\ndns_rfc2136_algorithm=HMAC-SHA256\n")
	path := filepath.Join(root, "ssl", "key.conf")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	credentials, gotPath, configured, groupReadable, err := ReadDNSUpdateTSIGFile(root)
	if err != nil || !configured || groupReadable || gotPath != path || credentials["DNSUPDATE_NAMESERVER"] != "ns.example.test:53" {
		t.Fatalf("ReadDNSUpdateTSIGFile() = (%v, %q, %t, %t, %v)", credentials, gotPath, configured, groupReadable, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(contents) {
		t.Fatalf("key file changed: %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "50-dns.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: missing.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, gotPath, configured, _, err := ReadDNSUpdateTSIGFile(root); !configured || err == nil || filepath.Base(gotPath) != "missing.conf" {
		t.Fatalf("missing drop-in override = (%q, %t, %v)", gotPath, configured, err)
	}
}

func TestReadDNSUpdateTSIGFileRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: key.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target.conf")
	if err := os.WriteFile(target, []byte("key \"acme\" { algorithm hmac-sha256.; secret \"c2VjcmV0\"; };"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "ssl", "key.conf")); err != nil {
		t.Fatal(err)
	}
	if _, _, configured, _, err := ReadDNSUpdateTSIGFile(root); !configured || err == nil || err.Error() != "not_regular_file" {
		t.Fatalf("symlinked key file result = configured %t, err %v", configured, err)
	}
}

func TestLoadPreservesTSIGFilePathOutsideEncryptedCredentials(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ssl"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: key.conf\n      DNSUPDATE_NAMESERVER: ns.example.test:53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secrets.yml"), []byte("security:\n  encryption_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: legacy-duplicate.conf\n      DNSUPDATE_SECRET: c2VjcmV0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ssl", "key.conf"), []byte(`key "acme" { algorithm hmac-sha256.; secret "c2VjcmV0"; };`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", root}, BuildInfo{Version: "test"})
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	credentials, gotPath, configured, _, err := ReadDNSUpdateTSIGFile(cfg.ConfigDir)
	if err != nil || !configured || filepath.Base(gotPath) != "key.conf" || credentials["DNSUPDATE_TSIG_KEY"] != "acme" {
		t.Fatalf("ReadDNSUpdateTSIGFile() = (%v, %q, %t, %v)", credentials, gotPath, configured, err)
	}
	stored, err := ReadLetsEncryptDNSCredentials(cfg.ConfigDir)
	if err != nil || stored["DNSUPDATE_TSIG_FILE"] != "" || stored["DNSUPDATE_SECRET"] != "c2VjcmV0" {
		t.Fatalf("ReadLetsEncryptDNSCredentials() = (%v, %v)", stored, err)
	}
	configContents, err := os.ReadFile(filepath.Join(root, "server.yml"))
	if err != nil || !strings.Contains(string(configContents), "DNSUPDATE_TSIG_FILE: key.conf") {
		t.Fatalf("TSIG path was not retained in server.yml: %s, %v", configContents, err)
	}
	secretContents, err := os.ReadFile(filepath.Join(root, "secrets.yml"))
	if err != nil || strings.Contains(string(secretContents), "DNSUPDATE_TSIG_FILE") || strings.Contains(string(secretContents), "legacy-duplicate.conf") {
		t.Fatalf("TSIG path remained in secrets.yml: %s, %v", secretContents, err)
	}
}
