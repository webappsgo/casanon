package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

var authSettingsKeys = map[string]bool{
	"security.password.min_length":       true,
	"security.password.require_uppercase": true,
	"security.password.require_lowercase": true,
	"security.password.require_number":    true,
	"security.password.require_special":   true,
	"security.password.max_age_days":      true,
	"security.password.history_count":     true,
	"security.mfa.enabled":                true,
	"security.mfa.methods":                true,
}

type authProviderSummary struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Enabled     bool   `json:"enabled"`
}

func (s *Server) adminAuthSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.authSettingsSnapshot()})
	case http.MethodPatch:
		s.patchAdminAuthSettings(w, r, admin)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
	}
}

func (s *Server) authSettingsSnapshot() map[string]any {
	settings := map[string]any{
		"security.password.min_length":        8,
		"security.password.require_uppercase": false,
		"security.password.require_lowercase": false,
		"security.password.require_number":    false,
		"security.password.require_special":   false,
		"security.password.max_age_days":      0,
		"security.password.history_count":     0,
		"security.mfa.enabled":                false,
		"security.mfa.methods":                []string{"totp", "passkey"},
	}
	s.settingsMu.RLock()
	for key := range authSettingsKeys {
		if value, exists := s.options.ServerSettings[key]; exists {
			settings[key] = value
		}
	}
	s.settingsMu.RUnlock()
	providers := make(map[string]any, len(externalAuthFamilies))
	manager := s.options.ExternalAuth
	for _, family := range externalAuthFamilies {
		items := make([]authProviderSummary, 0)
		enabled := false
		if manager != nil {
			for _, provider := range manager.Providers(family) {
				items = append(items, authProviderSummary{Name: provider.Name, DisplayName: provider.DisplayName, Enabled: provider.Enabled})
			}
			enabled = manager.FamilyEnabled(family)
		}
		providers[family] = map[string]any{"enabled": enabled, "providers": items}
	}
	return map[string]any{"settings": nestedSettings(settings), "providers": providers}
}

func (s *Server) patchAdminAuthSettings(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.UseNumber()
	var input map[string]any
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one valid authentication settings object."))
		return
	}
	flat := flattenSettings(input)
	values := make(map[string]any, len(flat))
	for key, value := range flat {
		if !authSettingsKeys[key] {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "The request contains an unsupported authentication setting."))
			return
		}
		parsed, err := parseAuthSetting(key, value)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		values[key] = parsed
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one authentication setting."))
		return
	}
	methods, hasMethods := values["security.mfa.methods"].([]string)
	if !hasMethods {
		if existing, ok := s.authSettingsSnapshot()["settings"].(map[string]any); ok {
			if nested, ok := existing["security"].(map[string]any); ok {
				if mfa, ok := nested["mfa"].(map[string]any); ok {
					methods, _ = mfa["methods"].([]string)
				}
			}
		}
	}
	enabled, changesEnabled := values["security.mfa.enabled"].(bool)
	if changesEnabled && enabled && len(methods) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "At least one supported MFA method must be enabled."))
		return
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Authentication settings cannot be saved in this process."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Authentication settings could not be saved."))
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "Authentication settings were saved but could not be applied."))
		return
	}
	changed := make([]string, 0, len(values))
	for key := range values {
		changed = append(changed, key)
	}
	sort.Strings(changed)
	_ = s.store.RecordAdminAuditEvent(r.Context(), "security.password_policy_changed", fmt.Sprint(admin.ID), clientIP(r), admin.Username, "changed_fields="+strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.authSettingsSnapshot()})
}

func parseAuthSetting(key string, value any) (any, error) {
	switch key {
	case "security.password.require_uppercase", "security.password.require_lowercase", "security.password.require_number", "security.password.require_special", "security.mfa.enabled":
		if flag, ok := value.(bool); ok {
			return flag, nil
		}
		return nil, fmt.Errorf("%s must be a boolean", key)
	case "security.password.min_length", "security.password.max_age_days", "security.password.history_count":
		number, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(value)))
		min, max := 0, 0
		switch key {
		case "security.password.min_length":
			min, max = 8, 1024
		case "security.password.max_age_days":
			max = 3650
		case "security.password.history_count":
			max = 100
		}
		if err != nil || number < min || number > max {
			return nil, fmt.Errorf("%s must be an integer from %d to %d", key, min, max)
		}
		return number, nil
	case "security.mfa.methods":
		raw, ok := value.([]any)
		if !ok {
			if stringsList, isStrings := value.([]string); isStrings {
				return validAuthMethods(stringsList)
			}
			return nil, fmt.Errorf("%s must be an array", key)
		}
		methods := make([]string, 0, len(raw))
		for _, item := range raw {
			text, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s must contain only method names", key)
			}
			methods = append(methods, text)
		}
		return validAuthMethods(methods)
	default:
		return nil, fmt.Errorf("unsupported authentication setting %s", key)
	}
}

func validAuthMethods(methods []string) ([]string, error) {
	seen := make(map[string]bool, len(methods))
	for _, method := range methods {
		if method != "totp" && method != "passkey" || seen[method] {
			return nil, fmt.Errorf("security.mfa.methods must contain unique totp and/or passkey values")
		}
		seen[method] = true
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("security.mfa.methods must include at least one method")
	}
	return methods, nil
}
