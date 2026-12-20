package blocklist

import (
	"net/netip"
	"testing"
)

func TestValidateSource(t *testing.T) {
	tests := []struct {
		name    string
		source  Source
		wantErr bool
	}{
		{name: "valid defaults", source: Source{ID: "feed_1", Type: IPSource, URL: "https://example.test/list"}},
		{name: "reserved id", source: Source{ID: BuiltinID, Type: IPSource, URL: "https://example.test/list"}, wantErr: true},
		{name: "invalid id", source: Source{ID: "../list", Type: IPSource, URL: "https://example.test/list"}, wantErr: true},
		{name: "http blocked", source: Source{ID: "feed", Type: IPSource, URL: "http://example.test/list"}, wantErr: true},
		{name: "userinfo blocked", source: Source{ID: "feed", Type: IPSource, URL: "https://user:pass@example.test/list"}, wantErr: true},
		{name: "domain hosts blocked", source: Source{ID: "feed", Type: DomainSource, URL: "https://example.test/list", Format: HostsFormat}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ValidateSource(test.source)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateSource() error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil && got.Format != AutoFormat {
				t.Fatalf("default format = %q, want %q", got.Format, AutoFormat)
			}
		})
	}
}

func TestParseIPSourceSkipsUnsafeAndMalformedEntries(t *testing.T) {
	source := Source{ID: "feed", Type: IPSource, URL: "https://example.test/list", Format: PlainFormat}
	contents := []byte(`
# comments are ignored
203.0.113.1 # trailing comment
10.2.0.0/16
100.64.0.0/10
198.51.100.1
bad-entry
`)
	list, err := Parse(source, contents, []string{"198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if list.Stats.Loaded != 1 || list.Stats.Skipped != 4 {
		t.Fatalf("stats = %+v, want loaded 1 skipped 4", list.Stats)
	}
	if !list.MatchIP(netip.MustParseAddr("203.0.113.1")) || list.MatchIP(netip.MustParseAddr("203.0.113.254")) {
		t.Fatal("entries must match exact address rules without broadening a host address")
	}
}

func TestParseHostsAndMappedIPv4(t *testing.T) {
	source := Source{ID: "hosts", Type: IPSource, URL: "https://example.test/list", Format: HostsFormat}
	list, err := Parse(source, []byte("203.0.113.7 blocked.test alias.test\n::ffff:198.51.100.7 host.test\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !list.MatchIP(netip.MustParseAddr("203.0.113.7")) || !list.MatchIP(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("hosts entries must match addresses and normalize mapped IPv4")
	}
	if list.Stats.Loaded != 2 {
		t.Fatalf("loaded = %d, want 2", list.Stats.Loaded)
	}
}

func TestParseCIDRAndTrustedOverlap(t *testing.T) {
	source := Source{ID: "ranges", Type: IPSource, URL: "https://example.test/list", Format: CIDRFormat}
	list, err := Parse(source, []byte("203.0.113.129/24\n2001:db8:1::/48\n"), []string{"2001:db8:1::1/128"})
	if err != nil {
		t.Fatal(err)
	}
	if !list.MatchIP(netip.MustParseAddr("203.0.113.4")) || list.MatchIP(netip.MustParseAddr("2001:db8:1::2")) {
		t.Fatal("CIDRs must be masked and any range overlapping a trusted prefix must be skipped")
	}
}

func TestDomainRulesUseIDNAAndLabelBoundaries(t *testing.T) {
	source := Source{ID: "domains", Type: DomainSource, URL: "https://example.test/list", Format: PlainFormat}
	list, err := Parse(source, []byte("bücher.example\n*.example.org\n*.com\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !list.MatchDomain("xn--bcher-kva.example") {
		t.Fatal("IDNA A-label did not match")
	}
	if !list.MatchDomain("a.example.org") || list.MatchDomain("example.org") || list.MatchDomain("notexample.org") {
		t.Fatal("wildcard must match subdomains at a label boundary only")
	}
	if list.Stats.Skipped != 1 {
		t.Fatalf("skipped = %d, want public-suffix wildcard skipped", list.Stats.Skipped)
	}
}

func TestDomainTargetSourcesExcludeRequestHost(t *testing.T) {
	source := Source{ID: "domains", Type: DomainSource, URL: "https://example.test/list", Format: PlainFormat}
	list, err := Parse(source, []byte("blocked.example\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if list.MatchTargets(Targets{Origin: "https://allowed.example", URLs: []string{"https://allowed.example/path"}}) {
		t.Fatal("URL target should be checked; test must use a nonmatching URL")
	}
	if !list.MatchTargets(Targets{Origin: "https://blocked.example", Referer: "https://allowed.example"}) {
		t.Fatal("Origin must be selected ahead of Referer")
	}
	if list.MatchTargets(Targets{Origin: "https://allowed.example", Referer: "https://blocked.example"}) {
		t.Fatal("Referer must be ignored when Origin is supplied")
	}
	if !list.MatchTargets(Targets{Emails: []string{"security@blocked.example"}}) {
		t.Fatal("email domain must be checked")
	}
	if !list.MatchTargets(Targets{URLs: []string{"https://blocked.example/path"}}) {
		t.Fatal("URL host must be checked")
	}
}

func TestIPAddressAndRequestHostNormalization(t *testing.T) {
	list, err := Parse(Source{ID: "domains", Type: DomainSource, URL: "https://example.test/list"}, []byte("example.org\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !list.MatchDomain("HTTPS://user:pass@EXAMPLE.org.:8443/path") {
		t.Fatal("host must normalize case, userinfo, trailing dot, and port")
	}
	if list.MatchDomain("https://192.0.2.1/path") {
		t.Fatal("IP literal must not match domain sources")
	}
}

func TestParseRejectsAnEmptyValidSet(t *testing.T) {
	_, err := Parse(Source{ID: "empty", Type: IPSource, URL: "https://example.test/list"}, []byte("10.0.0.1\ninvalid\n"), nil)
	if err == nil {
		t.Fatal("expected no-valid-entries error")
	}
}
