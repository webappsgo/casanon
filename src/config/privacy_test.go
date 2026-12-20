package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadPrivacySettingsFallsThroughInvalidDropInValue(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	base := "privacy:\n  data:\n    sold: true\n  consent:\n    policy_version: base-1\n"
	if err := os.WriteFile(filepath.Join(root, "server.yml"), []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "server.d", "10-privacy.yml"), []byte("privacy:\n  data:\n    sold: yes\n  consent:\n    policy_version: invalid value!\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadPrivacySettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if settings["privacy.data.sold"] != true || settings["privacy.consent.policy_version"] != "base-1" {
		t.Fatalf("privacy fallback = %#v", settings)
	}
}

func TestPrivacySettingValidationEnforcesSchemaLimits(t *testing.T) {
	for _, test := range []struct {
		key   string
		value any
		valid bool
	}{
		{"privacy.data.sold", true, true},
		{"privacy.data.sold", "true", false},
		{"privacy.consent.policy_version", "v2.1-beta", true},
		{"privacy.consent.policy_version", "version/2", false},
		{"privacy.consent.policy_url", "//example.test/privacy", false},
		{"privacy.consent.policy_url", "https://example.test/privacy", true},
		{"privacy.consent.message", strings.Repeat("x", 2001), false},
		{"privacy.third_party.services", []any{map[string]any{"name": "x", "purpose": "y", "data_sent": "z", "policy_url": "http://example.test"}}, false},
	} {
		err := ValidatePrivacySetting(test.key, test.value)
		if (err == nil) != test.valid {
			t.Errorf("ValidatePrivacySetting(%s) error = %v, want valid=%t", test.key, err, test.valid)
		}
	}
}

func TestWritePrivacySettingsRejectsEntireInvalidUpdateBeforeWriting(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	original := []byte("privacy:\n  data:\n    sold: false\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	err := WritePrivacySettings(root, nil, map[string]any{"privacy.data.sold": true, "privacy.consent.policy_version": "bad/version"})
	if err == nil {
		t.Fatal("invalid privacy update was accepted")
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(original) {
		t.Fatalf("invalid update changed configuration: %s", after)
	}
}
