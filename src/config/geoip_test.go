package config

import "testing"

func TestGeoIPSettingsValidation(t *testing.T) {
	cases := []struct {
		key   string
		value any
		valid bool
	}{
		{"geoip.deny_countries", []string{"CN", "RU"}, true},
		{"geoip.allow_countries", []string{"us"}, true},
		{"geoip.deny_countries", []string{"USA"}, false},
		{"geoip.unknown_behavior", "block", true},
		{"geoip.tor_behavior", "deny", false},
		{"geoip.presets", map[string][]string{"operator_review": {"CA", "US"}}, true},
		{"geoip.presets", map[string][]string{"Invalid Name": {"US"}}, false},
	}
	for _, test := range cases {
		t.Run(test.key, func(t *testing.T) {
			if got := settingIsUsable(test.key, test.value); got != test.valid {
				t.Fatalf("settingIsUsable(%q) = %t, want %t", test.key, got, test.valid)
			}
		})
	}
}
