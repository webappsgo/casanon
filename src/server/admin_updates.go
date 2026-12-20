package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

var updateSettingKeys = map[string]struct{}{
	"branch": {}, "auto_install": {}, "defer_days": {}, "cli_min_version": {}, "agent_min_version": {},
}

func (s *Server) adminUpdatesAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		if s.options.Updates == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATES_UNAVAILABLE", "Update operations are unavailable."))
			return
		}
		data, err := s.options.Updates.Snapshot(r.Context(), admin.ID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("UPDATE_STATUS_FAILED", "Update status is unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	var input struct {
		Update map[string]any `json:"update"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || input.Update == nil || len(input.Update) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a partial update settings object."))
		return
	}
	values := make(map[string]any, len(input.Update))
	for key, value := range input.Update {
		if _, known := updateSettingKeys[key]; !known {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "Unknown update setting: update."+key))
			return
		}
		if key == "branch" {
			if branch, ok := value.(string); ok {
				switch strings.ToLower(strings.TrimSpace(branch)) {
				case "daily", "rolling", "dev", "development":
					value = "devel"
				case "stable", "beta", "devel":
					value = strings.ToLower(strings.TrimSpace(branch))
				}
			}
		}
		values["update."+key] = value
	}
	if err := validateUpdateSettings(values); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	branch := s.options.ServerSettings["update.branch"]
	if changed, ok := values["update.branch"]; ok {
		branch = changed
	}
	if branch == "devel" {
		minimum, changed := values["update.agent_min_version"].(string)
		if !changed {
			minimum, _ = s.options.ServerSettings["update.agent_min_version"].(string)
		}
		if minimum != "" {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "update.agent_min_version must be empty on devel."))
			return
		}
	}
	if s.options.SaveServerSettings == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Update settings cannot be saved."))
		return
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("SETTINGS_WRITE_FAILED", "Update settings could not be saved."))
		return
	}
	if s.options.ServerSettings == nil {
		s.options.ServerSettings = make(map[string]any)
	}
	for key, value := range values {
		s.options.ServerSettings[key] = value
	}
	settings := map[string]any{"branch": valuesOrCurrent(values, s.options.ServerSettings, "update.branch"), "auto_install": valuesOrCurrent(values, s.options.ServerSettings, "update.auto_install"), "defer_days": valuesOrCurrent(values, s.options.ServerSettings, "update.defer_days"), "cli_min_version": valuesOrCurrent(values, s.options.ServerSettings, "update.cli_min_version"), "agent_min_version": valuesOrCurrent(values, s.options.ServerSettings, "update.agent_min_version")}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": map[string]any{"update": settings}}})
}

func valuesOrCurrent(changes, current map[string]any, key string) any {
	if value, ok := changes[key]; ok {
		return value
	}
	return current[key]
}

func validateUpdateSettings(values map[string]any) error {
	for key, value := range values {
		switch key {
		case "update.branch":
			branch, ok := value.(string)
			if !ok || (branch != "stable" && branch != "beta" && branch != "devel" && branch != "daily" && branch != "rolling" && branch != "dev" && branch != "development") {
				return fmt.Errorf("update.branch must be stable, beta, or devel")
			}
		case "update.auto_install":
			if _, ok := value.(bool); !ok {
				return errUpdateSetting(key)
			}
		case "update.defer_days":
			n, ok := value.(float64)
			if !ok || n < 0 || n > 365 || n != float64(int(n)) {
				return errUpdateSetting(key)
			}
		case "update.cli_min_version", "update.agent_min_version":
			if _, ok := value.(string); !ok {
				return errUpdateSetting(key)
			}
		}
	}
	return nil
}

func errUpdateSetting(key string) error { return fmt.Errorf("%s has an invalid value", key) }

func (s *Server) adminUpdatesCheckAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.Updates == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATES_UNAVAILABLE", "Update operations are unavailable."))
		return
	}
	data, err := s.options.Updates.Check(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, apiError("UPDATE_CHECK_FAILED", "The update check failed."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) adminUpdatesApplyAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.Updates == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATES_UNAVAILABLE", "Update operations are unavailable."))
		return
	}
	var input struct {
		Confirm string `json:"confirm"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil || input.Confirm != "UPDATE" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("CONFIRMATION_REQUIRED", "Type UPDATE to apply the staged release."))
		return
	}
	data, err := s.options.Updates.Apply(r.Context())
	if errors.Is(err, ErrUpdateNotElevated) {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "NOT_ELEVATED", "message": "Run the update command from an elevated prompt or an eligible user install.", "data": map[string]any{"manual_command": "casanon --update yes"}})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("UPDATE_APPLY_FAILED", "The update could not be applied."))
		return
	}
	if err := s.options.Updates.Restart(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "RESTART_FAILED", "message": "The update was staged but the server restart could not be requested.", "data": data})
		return
	}
	data["restart_requested"] = true
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": data})
}

func (s *Server) adminUpdatesDismissAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if s.options.Updates == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATES_UNAVAILABLE", "Update operations are unavailable."))
		return
	}
	var input struct {
		Version string `json:"version"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&input) != nil || strings.TrimSpace(input.Version) == "" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide the update version to dismiss."))
		return
	}
	if err := s.options.Updates.Dismiss(r.Context(), admin.ID, strings.TrimSpace(input.Version)); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("UPDATE_DISMISS_FAILED", "The update could not be dismissed."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"dismissed": true}})
}
