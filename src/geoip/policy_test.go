package geoip

import "testing"

func TestNormalizePolicy(t *testing.T) {
	policy, err := NormalizePolicy(Policy{
		DenyCountries:   []string{"cn", "RU", "CN"},
		UnknownBehavior: "allow",
		TorBehavior:     "block",
		Presets:         map[string][]string{"reviewed": {"us", "CA"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.DenyCountries) != 2 || policy.DenyCountries[0] != "CN" || policy.DenyCountries[1] != "RU" {
		t.Fatalf("normalized deny countries = %#v", policy.DenyCountries)
	}
	if got := policy.Presets["reviewed"]; len(got) != 2 || got[0] != "CA" || got[1] != "US" {
		t.Fatalf("normalized preset = %#v", got)
	}
}

func TestEvaluatePolicy(t *testing.T) {
	policy := Policy{DenyCountries: []string{"CN"}, AllowCountries: []string{"CN", "US"}, UnknownBehavior: "block", TorBehavior: "allow"}
	cases := []struct {
		name    string
		country string
		tor     bool
		want    bool
	}{
		{name: "allow overrides deny", country: "CN", want: false},
		{name: "allow list blocks other country", country: "CA", want: true},
		{name: "unknown policy", country: "UNKNOWN", want: true},
		{name: "tor policy overrides country", country: "CN", tor: true, want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := policy.Denies(test.country, test.tor); got != test.want {
				t.Fatalf("Denies(%q, %t) = %t, want %t", test.country, test.tor, got, test.want)
			}
		})
	}
}

func TestNormalizePolicyRejectsInvalidRules(t *testing.T) {
	for _, policy := range []Policy{
		{UnknownBehavior: "ignore"},
		{TorBehavior: "ignore"},
		{DenyCountries: []string{"USA"}},
		{AllowCountries: []string{"1A"}},
		{ContentRestrictions: map[string][]string{"bad-key": {"adult"}}},
		{ContentRestrictions: map[string][]string{"US": {"  "}}},
		{Presets: map[string][]string{"Bad Name": {"US"}}},
		{Presets: map[string][]string{"too-many": make([]string, 251)}},
		{Presets: map[string][]string{"bad-country": {"USA"}}},
	} {
		if _, err := NormalizePolicy(policy); err == nil {
			t.Errorf("NormalizePolicy(%+v) accepted an invalid rule", policy)
		}
	}
}

func TestDenyPolicyWithoutAllowList(t *testing.T) {
	policy := Policy{DenyCountries: []string{"CN"}, UnknownBehavior: "allow", TorBehavior: "block"}
	if !policy.Denies("cn", false) || policy.Denies("US", false) || policy.Denies("UNKNOWN", false) || !policy.Denies("US", true) {
		t.Fatal("GeoIP deny policy did not apply country, unknown, and Tor behavior")
	}
}
