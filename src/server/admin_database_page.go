package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

type databaseSettingsRequest struct {
	values      map[string]any
	passwordSet bool
	tokenSet    bool
}

type databaseSettingsSaveResult struct {
	Saved           bool   `json:"saved"`
	RestartRequired bool   `json:"restart_required"`
	Driver          string `json:"driver"`
}

type databaseConnectionTestResult struct {
	OK bool `json:"ok"`
}

func (s *Server) adminDatabasePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	settings, err := s.readDatabaseSettings()
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.database.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		driver := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("driver")))
		if !validDatabaseDriver(driver) {
			driver, _ = settings["db.driver"].(string)
		}
		s.renderDatabasePage(w, r, admin, settings, driver, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, translateAdmin(r, "admin.database.error.method"), http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderDatabasePage(w, r, admin, settings, "", "The database settings could not be read.", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/server/"+s.adminPath+"/database/test" {
		input, err := databaseFormValues(r)
		if err == nil {
			err = validateDatabaseSettings(completeDatabaseSettings(input.values, settings))
		}
		if err == nil {
			err = s.testDatabaseConnection(r.Context(), completeDatabaseSettings(input.values, settings))
		}
		message := "Connection test succeeded. No settings were saved."
		if err != nil {
			message = "Connection test failed. Check the selected driver and connection settings."
		}
		s.renderDatabasePage(w, r, admin, settings, databaseString(input.values["db.driver"]), message, http.StatusOK)
		return
	}
	input, err := databaseFormValues(r)
	if err == nil {
		err = validateDatabaseSettings(completeDatabaseSettings(input.values, settings))
	}
	if err != nil {
		s.renderDatabasePage(w, r, admin, mergeDatabaseSettings(settings, input.values), databaseString(input.values["db.driver"]), err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := s.saveDatabaseSettings(r, admin, input); err != nil {
		s.renderDatabasePage(w, r, admin, mergeDatabaseSettings(settings, input.values), databaseString(input.values["db.driver"]), "Database settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/database?saved=1", http.StatusSeeOther)
}

func (s *Server) renderDatabasePage(w http.ResponseWriter, r *http.Request, admin storage.Admin, settings map[string]any, selectedDriver, message string, status int) {
	if selectedDriver == "" {
		selectedDriver, _ = settings["db.driver"].(string)
	}
	if selectedDriver == "" {
		selectedDriver = "sqlite"
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.database.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.database.lead")) + `</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.database.saved")) + `</p>`)
	}
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner" role="status">%s</p>`, html.EscapeString(databasePageMessage(r, message)))
	}
	activeDriver := s.options.DatabaseDriver
	if activeDriver == "" {
		activeDriver = "sqlite"
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p>%s <code translate="no">%s</code></p></section>`, html.EscapeString(translateAdmin(r, "admin.database.current")), html.EscapeString(translateAdmin(r, "admin.database.running_driver")), html.EscapeString(activeDriver))
	fmt.Fprintf(&body, `<form class="stack" method="get" action="/server/%s/database"><section class="section-card"><h2>%s</h2><div class="form-group"><label for="database-driver-choice">%s</label><select class="input" id="database-driver-choice" name="driver">`, html.EscapeString(s.adminPath), html.EscapeString(translateAdmin(r, "admin.database.choose_driver")), html.EscapeString(translateAdmin(r, "admin.database.driver")))
	for _, driver := range []string{"sqlite", "libsql", "postgres", "mysql", "mssql"} {
		selected := ""
		if driver == selectedDriver {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, driver, selected, html.EscapeString(driver))
	}
	fmt.Fprintf(&body, `</select></div><button class="btn btn-secondary" type="submit">%s</button></section></form>`, html.EscapeString(translateAdmin(r, "admin.database.choose_driver_action")))
	csrf := adminCSRFValue(r)
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/database"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="driver" value="%s"><section class="section-card stack"><h2>%s</h2>`, html.EscapeString(s.adminPath), html.EscapeString(csrf), html.EscapeString(selectedDriver), html.EscapeString(translateAdmin(r, "admin.database.settings")))
	urlValue := databaseString(settings["db.url"])
	urlIsSecret, _ := settings["db.url_secret"].(bool)
	if urlIsSecret {
		urlValue = ""
		help := strings.ReplaceAll(html.EscapeString(translateAdmin(r, "admin.database.url_secret_help")), "{file}", `<code translate="no">secrets.yml</code>`)
		body.WriteString(`<p class="field-help">` + help + `</p>`)
	}
	dbField(&body, "database-url", translateAdmin(r, "admin.database.connection_url"), "url", "text", urlValue, translateAdmin(r, "admin.database.connection_url_help"))
	if urlIsSecret {
		body.WriteString(`<input type="hidden" name="url_secret_unchanged" value="1">`)
	}
	if selectedDriver == "libsql" {
		dbField(&body, "database-token", "libSQL token", "token", "password", "", databaseSecretStatus(r, settings, "db.token_configured"))
	}
	if selectedDriver == "postgres" || selectedDriver == "mysql" || selectedDriver == "mssql" {
		dbField(&body, "database-host", translateAdmin(r, "admin.database.host"), "host", "text", databaseString(settings["db.host"]), "")
		dbField(&body, "database-port", translateAdmin(r, "admin.database.port"), "port", "number", databasePort(settings["db.port"]), translateAdmin(r, "admin.database.port_help"))
		dbField(&body, "database-name", translateAdmin(r, "admin.database.name"), "name", "text", databaseString(settings["db.name"]), "")
		dbField(&body, "database-username", translateAdmin(r, "admin.database.username"), "username", "text", databaseString(settings["db.username"]), "")
		dbField(&body, "database-password", translateAdmin(r, "admin.database.password"), "password", "password", "", databaseSecretStatus(r, settings, "db.password_configured"))
	fmt.Fprintf(&body, `<div class="form-group"><label for="database-ssl-mode">%s</label><select class="input" id="database-ssl-mode" name="ssl_mode">`, html.EscapeString(translateAdmin(r, "admin.database.ssl_mode")))
		for _, mode := range []string{"disable", "prefer", "require", "verify-ca", "verify-full"} {
			selected := ""
			if mode == databaseString(settings["db.sslmode"]) {
				selected = ` selected`
			}
		fmt.Fprintf(&body, `<option value="%s"%s translate="no">%s</option>`, mode, selected, mode)
		}
		body.WriteString(`</select></div>`)
		dbField(&body, "database-ssl-ca", translateAdmin(r, "admin.database.ssl_ca"), "ssl_ca", "text", databaseString(settings["db.ssl_ca"]), translateAdmin(r, "admin.database.ssl_ca_help"))
		dbField(&body, "database-ssl-cert", translateAdmin(r, "admin.database.ssl_cert"), "ssl_cert", "text", databaseString(settings["db.ssl_cert"]), translateAdmin(r, "admin.database.ssl_cert_help"))
		dbField(&body, "database-ssl-key", translateAdmin(r, "admin.database.ssl_key"), "ssl_key", "text", databaseString(settings["db.ssl_key"]), translateAdmin(r, "admin.database.ssl_key_help"))
	}
	if selectedDriver != "postgres" && selectedDriver != "mysql" && selectedDriver != "mssql" {
		for _, field := range []struct{ name, key string }{{"ssl_ca", "db.ssl_ca"}, {"ssl_cert", "db.ssl_cert"}, {"ssl_key", "db.ssl_key"}} {
			fmt.Fprintf(&body, `<input type="hidden" name="%s" value="%s">`, field.name, html.EscapeString(databaseString(settings[field.key])))
		}
	}
	if selectedDriver == "sqlite" {
		body.WriteString(`<p class="field-help">` + html.EscapeString(translateAdmin(r, "admin.database.sqlite_help")) + `</p>`)
	}
	fmt.Fprintf(&body, `<button class="btn btn-secondary" type="submit" formaction="/server/%s/database/test">%s</button><button class="btn btn-primary" type="submit">%s</button></section></form>`, html.EscapeString(s.adminPath), html.EscapeString(translateAdmin(r, "admin.database.test_connection")), html.EscapeString(translateAdmin(r, "admin.database.save")))
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: status, Title: translateAdmin(r, "admin.database.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "database", Status: translateAdmin(r, "admin.database.status"), Content: template.HTML(body.String())})
}

func dbField(body *strings.Builder, id, label, name, inputType, value, help string) {
	fmt.Fprintf(body, `<div class="form-group"><label for="%s">%s</label><input class="input" id="%s" name="%s" type="%s" value="%s">`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), html.EscapeString(inputType), html.EscapeString(value))
	if help != "" {
		fmt.Fprintf(body, `<p class="field-help">%s</p>`, html.EscapeString(help))
	}
	body.WriteString(`</div>`)
}

func databaseSecretStatus(r *http.Request, settings map[string]any, key string) string {
	configured, _ := settings[key].(bool)
	if configured {
		return translateAdmin(r, "admin.database.secret_unchanged")
	}
	return translateAdmin(r, "admin.database.secret_write_only")
}

func databasePageMessage(r *http.Request, message string) string {
	keys := map[string]string{
		"The database settings could not be read.": "form_error",
		"Database settings could not be saved.": "save_error",
		"Connection test succeeded. No settings were saved.": "test_succeeded",
		"Connection test failed. Check the selected driver and connection settings.": "test_failed",
		"port must be a whole number from 1 to 65535": "error.port",
		"driver must be sqlite, libsql, postgres, mysql, or mssql": "error.driver",
		"ssl_mode must be disable, prefer, require, verify-ca, or verify-full": "error.ssl_mode",
		"url is required for libSQL": "error.libsql_url",
		"host is required when url is empty": "error.host_required",
		"use either url or individual connection fields": "error.connection_choice",
		"url must use the selected driver's URL form or native form": "error.url_format",
		"provide a valid database settings object": "error.settings_object",
		"provide one database settings object": "error.single_settings_object",
	}
	if key, ok := keys[message]; ok {
		return translateAdmin(r, "admin.database."+key)
	}
	return translateAdmin(r, "admin.database.validation_error")
}

func databasePort(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func databaseFormValues(r *http.Request) (databaseSettingsRequest, error) {
	input := databaseSettingsRequest{values: make(map[string]any)}
	driver := strings.ToLower(strings.TrimSpace(r.FormValue("driver")))
	input.values["db.driver"] = driver
	for formName, settingName := range map[string]string{
		"url": "db.url", "host": "db.host", "name": "db.name", "username": "db.username", "ssl_mode": "db.sslmode",
		"ssl_ca": "db.ssl_ca", "ssl_cert": "db.ssl_cert", "ssl_key": "db.ssl_key",
	} {
		input.values[settingName] = strings.TrimSpace(r.FormValue(formName))
	}
	if r.FormValue("url_secret_unchanged") == "1" && databaseString(input.values["db.url"]) == "" {
		delete(input.values, "db.url")
	}
	port := strings.TrimSpace(r.FormValue("port"))
	if port != "" {
		parsed, err := strconv.ParseInt(port, 10, 32)
		if err != nil {
			return input, errors.New("port must be a whole number from 1 to 65535")
		}
		input.values["db.port"] = int64(parsed)
	} else {
		input.values["db.port"] = int64(0)
	}
	if password := r.FormValue("password"); password != "" {
		input.values["db.password"] = password
		input.passwordSet = true
	}
	if token := r.FormValue("token"); token != "" {
		input.values["db.token"] = token
		input.tokenSet = true
	}
	return input, nil
}

func (s *Server) adminDatabaseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	input, err := decodeDatabaseSettingsRequest(r)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if err := validateDatabaseSettings(input.values); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	if r.URL.Path == "/api/v1/server/"+s.adminPath+"/settings/database/test" {
		settings, err := s.readDatabaseSettings()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Database settings are unavailable."))
			return
		}
		if err := s.testDatabaseConnection(r.Context(), completeDatabaseSettings(input.values, settings)); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The database connection could not be verified."))
			return
		}
		writeJSON(w, http.StatusOK, apiEnvelope[databaseConnectionTestResult]{OK: true, Data: databaseConnectionTestResult{OK: true}})
		return
	}
	if err := s.saveDatabaseSettings(r, admin, input); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "Database settings could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, apiEnvelope[databaseSettingsSaveResult]{OK: true, Data: databaseSettingsSaveResult{Saved: true, RestartRequired: true, Driver: databaseString(input.values["db.driver"])}})
}

func decodeDatabaseSettingsRequest(r *http.Request) (databaseSettingsRequest, error) {
	var result databaseSettingsRequest
	result.values = make(map[string]any)
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	var raw map[string]json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return result, errors.New("provide a valid database settings object")
	}
	if err := decodeExtraJSON(decoder); err != nil {
		return result, errors.New("provide one database settings object")
	}
	known := map[string]string{"driver": "db.driver", "url": "db.url", "host": "db.host", "port": "db.port", "name": "db.name", "username": "db.username", "password": "db.password", "token": "db.token", "ssl_mode": "db.sslmode", "ssl_ca": "db.ssl_ca", "ssl_cert": "db.ssl_cert", "ssl_key": "db.ssl_key"}
	for key := range raw {
		if _, ok := known[key]; !ok {
			return result, fmt.Errorf("unknown database setting %q", key)
		}
	}
	for key, setting := range known {
		data, present := raw[key]
		if !present {
			if key == "password" || key == "token" {
				continue
			}
			return result, fmt.Errorf("%s is required", key)
		}
		if key == "password" || key == "token" {
			if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
				result.values[setting] = nil
				if key == "password" {
					result.passwordSet = true
				} else {
					result.tokenSet = true
				}
				continue
			}
			var value string
			if err := json.Unmarshal(data, &value); err != nil {
				return result, fmt.Errorf("%s must be a string or null", key)
			}
			if value == "" {
				continue
			}
			result.values[setting] = value
			if key == "password" {
				result.passwordSet = true
			} else {
				result.tokenSet = true
			}
			continue
		}
		if key == "port" {
			var value int64
			if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
				return result, errors.New("port must be a whole number from 1 to 65535")
			}
			if err := json.Unmarshal(data, &value); err != nil {
				return result, errors.New("port must be a whole number from 1 to 65535")
			}
			result.values[setting] = value
			continue
		}
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return result, fmt.Errorf("%s must be a string", key)
		}
		result.values[setting] = strings.TrimSpace(value)
	}
	return result, nil
}

func (s *Server) readDatabaseSettings() (map[string]any, error) {
	if s.options.ReadDatabaseSettings == nil {
		return map[string]any{
			"db.driver": "sqlite", "db.url": "", "db.host": "", "db.port": int64(0),
			"db.name": "", "db.username": "", "db.password": "", "db.token": "", "db.sslmode": "",
			"db.ssl_ca": "", "db.ssl_cert": "", "db.ssl_key": "",
			"db.password_configured": false, "db.token_configured": false, "db.url_secret": false,
		}, nil
	}
	return s.options.ReadDatabaseSettings()
}

func completeDatabaseSettings(input, current map[string]any) map[string]any {
	merged := make(map[string]any, len(current)+len(input))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range input {
		merged[key] = value
	}
	return merged
}

func mergeDatabaseSettings(current, input map[string]any) map[string]any {
	merged := make(map[string]any, len(current)+len(input))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range input {
		if key != "db.password" && key != "db.token" && key != "db.url" {
			merged[key] = value
		}
	}
	return merged
}

func validDatabaseDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

func validateDatabaseSettings(values map[string]any) error {
	driver := strings.ToLower(databaseString(values["db.driver"]))
	if !validDatabaseDriver(driver) {
		return errors.New("driver must be sqlite, libsql, postgres, mysql, or mssql")
	}
	for _, key := range []string{"db.url", "db.host", "db.name", "db.username", "db.sslmode"} {
		value, ok := values[key].(string)
		if !ok || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%s must be a valid string no longer than 4096 bytes", strings.TrimPrefix(key, "db."))
		}
	}
	port, ok := databasePortNumber(values["db.port"])
	if !ok || port < 0 || port > 65535 {
		return errors.New("port must be a whole number from 1 to 65535")
	}
	if port == 0 && values["db.port"] != int64(0) && values["db.port"] != 0 {
		return errors.New("port must be a whole number from 1 to 65535")
	}
	for _, key := range []string{"db.password", "db.token"} {
		if value, exists := values[key]; exists && value != nil {
			text, ok := value.(string)
			if !ok || len(text) > 4096 || strings.ContainsAny(text, "\x00\r\n") {
				return fmt.Errorf("%s must be a valid secret", strings.TrimPrefix(key, "db."))
			}
		}
	}
	if mode := databaseString(values["db.sslmode"]); mode != "" {
		valid := false
		for _, candidate := range []string{"disable", "prefer", "require", "verify-ca", "verify-full"} {
			valid = valid || mode == candidate
		}
		if !valid {
			return errors.New("ssl_mode must be disable, prefer, require, verify-ca, or verify-full")
		}
	}
	if urlValue := databaseString(values["db.url"]); urlValue != "" && strings.HasPrefix(strings.ToLower(urlValue), "jdbc:") {
		return errors.New("url must use the selected driver's URL form or native form")
	}
	if strings.HasPrefix(driver, "libsql") || driver == "turso" {
		if databaseString(values["db.url"]) == "" {
			return errors.New("url is required for libSQL")
		}
		if values["db.host"] != "" || databasePortValue(values["db.port"]) != "" || values["db.name"] != "" || values["db.username"] != "" {
			return errors.New("use either url or individual connection fields")
		}
	}
	if databaseString(values["db.url"]) == "" && driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3" && databaseString(values["db.host"]) == "" {
		return errors.New("host is required when url is empty")
	}
	return nil
}

func databasePortNumber(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	case float64:
		if typed != float64(int64(typed)) {
			return 0, false
		}
		return int64(typed), true
	case string:
		if typed == "" {
			return 0, true
		}
		parsed, err := strconv.ParseInt(typed, 10, 32)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func databasePortValue(value any) string {
	port, _ := databasePortNumber(value)
	if port == 0 {
		return ""
	}
	return strconv.FormatInt(port, 10)
}

func (s *Server) testDatabaseConnection(ctx context.Context, values map[string]any) error {
	if s.options.TestDatabaseConnection == nil {
		return errors.New("database connection testing is unavailable")
	}
	return s.options.TestDatabaseConnection(ctx, values)
}

func (s *Server) saveDatabaseSettings(r *http.Request, admin storage.Admin, input databaseSettingsRequest) error {
	if s.options.SaveDatabaseSettings == nil {
		return errors.New("database settings cannot be saved")
	}
	if err := s.options.SaveDatabaseSettings(input.values); err != nil {
		return err
	}
	keys := []string{"db.driver", "db.url", "db.host", "db.port", "db.name", "db.username", "db.sslmode", "db.ssl_ca", "db.ssl_cert", "db.ssl_key"}
	if input.passwordSet {
		keys = append(keys, "db.password")
	}
	if input.tokenSet {
		keys = append(keys, "db.token")
	}
	if err := s.store.RecordAuditEvent(r.Context(), "config.updated", fmt.Sprint(admin.ID), clientIP(r), "database", strings.Join(keys, ",")); err != nil {
		return err
	}
	return nil
}

func databaseString(value any) string {
	text, _ := value.(string)
	return text
}
