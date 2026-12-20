package blocklist

import "testing"

func TestWildcardRuleMatchesSubdomainsButNotApex(t *testing.T) {
	list, err := Parse(Source{ID: "domains", Type: DomainSource, URL: "https://lists.example.test/domains.txt", Format: PlainFormat, Enabled: true}, []byte("*.example.com\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if list.MatchDomain("example.com") {
		t.Fatal("wildcard rule matched the apex domain")
	}
	if !list.MatchDomain("www.example.com") || !list.MatchDomain("deep.www.example.com") {
		t.Fatal("wildcard rule did not match a subdomain")
	}
	if list.MatchDomain("notexample.com") {
		t.Fatal("wildcard rule matched outside the label boundary")
	}
}

func TestDomainSourceRejectsIPLiteralEntries(t *testing.T) {
	_, err := Parse(Source{ID: "domains", Type: DomainSource, URL: "https://lists.example.test/domains.txt", Format: PlainFormat}, []byte("192.0.2.1\n"), nil)
	if err == nil {
		t.Fatal("domain source accepted an IP literal instead of a hostname")
	}
}
