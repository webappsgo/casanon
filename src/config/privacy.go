package config

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

var privacyDefaults = map[string]any{
	"privacy.data.sold":             false,
	"privacy.data.stored_on_server": true,
	"privacy.data.sharing": []any{
		map[string]any{"condition": "analytics", "when": "Tracking configured (tracking.type set) AND user consents", "data": "Page views, browser type, country; the provider also receives the visitor's IP address, because the visitor's browser contacts it"},
		map[string]any{"condition": "email", "when": "SMTP configured for sending emails", "data": "Email address, message content"},
		map[string]any{"condition": "user_initiated", "when": "User explicitly shares content (social buttons, exports)", "data": "Whatever user chooses to share"},
	},
	"privacy.retention.period":                "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.",
	"privacy.retention.export_available":      true,
	"privacy.retention.deletion_available":    true,
	"privacy.consent.show_until_acknowledged": true,
	"privacy.consent.message":                 "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
	"privacy.consent.message_if_sold":         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
	"privacy.consent.policy_text":             "Privacy Policy", "privacy.consent.policy_url": "/server/privacy", "privacy.consent.policy_version": "1",
	"privacy.consent.buttons_decline": "Decline", "privacy.consent.buttons_accept": "I Agree", "privacy.consent.show_preferences": true, "privacy.consent.preferences_text": "Manage Preferences",
	"privacy.cookies.preferences_enabled": true, "privacy.cookies.analytics_enabled": true,
	"privacy.third_party.services": []any{},
}

// DefaultPrivacySettings returns a fresh copy of the built-in privacy settings.
func DefaultPrivacySettings() map[string]any {
	result := make(map[string]any, len(privacyDefaults))
	for key, value := range privacyDefaults {
		result[key] = clonePrivacyValue(value)
	}
	return result
}

func clonePrivacyValue(value any) any {
	switch typed := value.(type) {
	case []any:
		copy := make([]any, len(typed))
		for index := range typed {
			copy[index] = clonePrivacyValue(typed[index])
		}
		return copy
	case map[string]any:
		copy := make(map[string]any, len(typed))
		for key, entry := range typed {
			copy[key] = clonePrivacyValue(entry)
		}
		return copy
	default:
		return value
	}
}

// ReadPrivacySettings resolves each valid value from the highest configuration
// layer, falling through invalid scalar or list values to lower layers/defaults.
func ReadPrivacySettings(configDir string) (map[string]any, error) {
	files, err := serverConfigFiles(configDir)
	if err != nil {
		return nil, err
	}
	result := DefaultPrivacySettings()
	for _, path := range files {
		values, err := readSettingLayer(path)
		if err != nil {
			if path == files[0] {
				return nil, err
			}
			continue
		}
		for key := range privacyDefaults {
			value := settingValue(values, key)
			if value != nil && ValidatePrivacySetting(key, value) == nil {
				result[key] = value
			}
		}
	}
	return result, nil
}

// ValidatePrivacySetting validates one canonical privacy key and value.
func ValidatePrivacySetting(key string, value any) error {
	if _, ok := privacyDefaults[key]; !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	if _, ok := value.(bool); ok {
		switch key {
		case "privacy.data.sold", "privacy.data.stored_on_server", "privacy.retention.export_available", "privacy.retention.deletion_available", "privacy.consent.show_until_acknowledged", "privacy.consent.show_preferences", "privacy.cookies.preferences_enabled", "privacy.cookies.analytics_enabled":
			return nil
		}
	}
	text, isText := value.(string)
	if isText {
		limit := 0
		switch key {
		case "privacy.consent.message", "privacy.consent.message_if_sold", "privacy.retention.period":
			limit = 2000
		case "privacy.consent.buttons_decline", "privacy.consent.buttons_accept", "privacy.consent.preferences_text":
			limit = 40
		case "privacy.consent.policy_text":
			limit = 80
		case "privacy.consent.policy_version":
			if !privacyTextWithin(text, 32) || text == "" {
				break
			}
			for _, ch := range text {
				if (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && !strings.ContainsRune("._-", ch) {
					return fmt.Errorf("%s is invalid", key)
				}
			}
			return nil
		case "privacy.consent.policy_url":
			if strings.HasPrefix(text, "/") && !strings.HasPrefix(text, "//") && !strings.ContainsAny(text, "\r\n\\") {
				return nil
			}
			parsed, err := url.Parse(text)
			if err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" {
				return nil
			}
			return fmt.Errorf("%s must be a relative path or https URL", key)
		default:
			break
		}
		if limit > 0 && privacyTextWithin(text, limit) {
			return nil
		}
	}
	if key == "privacy.data.sharing" {
		return validatePrivacyRows(value, "condition", "when", "data", 20, 500)
	}
	if key == "privacy.third_party.services" {
		return validatePrivacyRows(value, "name", "purpose", "data_sent", 50, 200)
	}
	return fmt.Errorf("%s has an invalid value", key)
}

func validatePrivacyRows(value any, first, second, third string, countLimit, textLimit int) error {
	rows, ok := value.([]any)
	if !ok {
		if typed, valid := value.([]map[string]any); valid {
			rows = make([]any, len(typed))
			for i := range typed {
				rows[i] = typed[i]
			}
		} else {
			return fmt.Errorf("list value required")
		}
	}
	if len(rows) > countLimit {
		return fmt.Errorf("list exceeds %d entries", countLimit)
	}
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("list entries must be objects")
		}
		for _, key := range []string{first, second, third} {
			text, ok := row[key].(string)
			if !ok || !privacyTextWithin(text, textLimit) || strings.ContainsRune(text, '\x00') {
				return fmt.Errorf("%s must be text of at most %d characters", key, textLimit)
			}
		}
		policy, ok := row["policy_url"].(string)
		if first == "name" {
			if !ok || !strings.HasPrefix(policy, "https://") {
				return fmt.Errorf("policy_url must be https")
			}
			parsed, err := url.Parse(policy)
			if err != nil || parsed.Host == "" || parsed.User != nil {
				return fmt.Errorf("policy_url must be https")
			}
		}
	}
	return nil
}

func privacyTextWithin(value string, limit int) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit
}

// WritePrivacySettings validates the full submitted privacy object before any
// key is written, then persists each setting in its currently supplying file.
func WritePrivacySettings(configDir string, args []string, values map[string]any) error {
	if len(values) == 0 {
		return fmt.Errorf("at least one privacy setting is required")
	}
	for key, value := range values {
		if err := ValidatePrivacySetting(key, value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return WriteServerSettings(configDir, args, values)
}
