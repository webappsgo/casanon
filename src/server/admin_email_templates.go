package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

//go:embed template/email/defaults.txt
var embeddedEmailTemplates embed.FS

const maxEmailTemplateBytes = 64 << 10

var emailTemplateVariablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

type emailTemplateDefinition struct {
	Name         string
	Purpose      string
	Account      bool
	SpecificVars []string
}

var emailTemplateDefinitions = []emailTemplateDefinition{
	{Name: "user_welcome", Purpose: "Welcome message after a user account becomes usable.", Account: true, SpecificVars: []string{"login_url", "profile_url"}},
	{Name: "user_activation", Purpose: "One-use activation link for a new account.", Account: true, SpecificVars: []string{"activation_link", "expires"}},
	{Name: "admin_welcome", Purpose: "Initial server administrator setup completion.", Account: true, SpecificVars: []string{"admin_url", "admin_username", "project_name"}},
	{Name: "password_reset", Purpose: "Password reset requested by the account holder.", Account: true, SpecificVars: []string{"reset_link", "expires", "ip"}},
	{Name: "password_reset_admin", Purpose: "Password reset initiated by a Server Admin.", Account: true, SpecificVars: []string{"reset_link", "expires"}},
	{Name: "email_verify", Purpose: "Email address verification.", Account: true, SpecificVars: []string{"verify_link", "expires"}},
	{Name: "username_reminder", Purpose: "Username reminder for a matching account email.", Account: true, SpecificVars: []string{"login_url"}},
	{Name: "login_alert", Purpose: "Notice of a new account login.", Account: true, SpecificVars: []string{"ip", "location", "device", "time"}},
	{Name: "security_alert", Purpose: "Account security event alert.", Account: true, SpecificVars: []string{"event", "ip", "details"}},
	{Name: "mfa_reminder", Purpose: "Reminder to enable multi-factor authentication.", Account: true, SpecificVars: []string{"setup_link", "dismiss_link", "expires"}},
	{Name: "2fa_enabled", Purpose: "Confirmation that two-factor authentication was enabled.", Account: true, SpecificVars: []string{"method", "ip"}},
	{Name: "2fa_disabled", Purpose: "Warning that two-factor authentication was disabled.", Account: true, SpecificVars: []string{"method", "ip"}},
	{Name: "recovery_key_used", Purpose: "Notice that an account recovery key was used.", Account: true, SpecificVars: []string{"keys_remaining", "ip"}},
	{Name: "recovery_keys_low", Purpose: "Reminder to replace a low set of recovery keys.", Account: true, SpecificVars: []string{"keys_remaining", "security_link"}},
	{Name: "password_changed", Purpose: "Confirmation that an account password changed.", Account: true, SpecificVars: []string{"ip", "method"}},
	{Name: "token_regenerated", Purpose: "Notice that an account API token was regenerated.", Account: true, SpecificVars: []string{"ip", "security_link"}},
	{Name: "backup_complete", Purpose: "Successful server backup notification.", SpecificVars: []string{"filename", "size"}},
	{Name: "backup_failed", Purpose: "Server backup failure notification.", SpecificVars: []string{"error"}},
	{Name: "ssl_expiring", Purpose: "Urgent certificate expiration reminder.", SpecificVars: []string{"fqdn", "expires_in", "expiry_date"}},
	{Name: "ssl_renewed", Purpose: "Successful certificate renewal notification.", SpecificVars: []string{"fqdn", "valid_until"}},
	{Name: "ssl_renewal_failed", Purpose: "Certificate renewal failure notification.", SpecificVars: []string{"fqdn", "error", "expires_in", "expiry_date", "next_retry"}},
	{Name: "scheduler_error", Purpose: "Scheduled task failure notification.", SpecificVars: []string{"task_name", "error", "next_run"}},
	{Name: "disk_low", Purpose: "Low disk space notification.", SpecificVars: []string{"path", "used_percent", "free", "threshold_percent"}},
	{Name: "database_error", Purpose: "Database connection failure notification.", SpecificVars: []string{"error", "since"}},
	{Name: "database_recovered", Purpose: "Database recovery and mirror synchronization notification.", SpecificVars: []string{"since", "duration", "replayed", "conflicts"}},
	{Name: "startup", Purpose: "Server startup notification.", SpecificVars: []string{"hostname", "version", "mode", "timestamp"}},
	{Name: "shutdown", Purpose: "Server shutdown notification.", SpecificVars: []string{"hostname", "version", "mode", "timestamp", "reason"}},
	{Name: "update_available", Purpose: "Notification that an eligible update is available.", SpecificVars: []string{"current_version", "new_version", "channel"}},
	{Name: "update_installed", Purpose: "Successful server update notification.", SpecificVars: []string{"previous_version", "new_version"}},
	{Name: "update_failed", Purpose: "Server update installation failure notification.", SpecificVars: []string{"version", "stage", "reason"}},
	{Name: "update_staged", Purpose: "Notification that an update is staged for restart.", SpecificVars: []string{"version", "current_version"}},
	{Name: "breach_notification", Purpose: "Security incident notice to affected users.", Account: true, SpecificVars: []string{"breach_id", "breach_date", "breach_type", "affected_data", "breach_summary", "recommended_actions", "actions_taken", "contact_email", "dpo_contact", "regulatory_notice", "notification_deadline"}},
	{Name: "breach_admin_alert", Purpose: "Immediate security incident alert to Server Admins.", SpecificVars: []string{"breach_id", "severity", "breach_type", "breach_summary", "detection_method", "trigger", "source_ip", "affected_scope", "affected_users", "affected_data", "auto_actions", "compliance_requirements", "notify_deadline"}},
	{Name: "maintenance_entered", Purpose: "Maintenance entry notice for the configured admin contact.", SpecificVars: []string{"reason", "since"}},
	{Name: "self_healing_exhausted", Purpose: "Notice that automatic recovery needs operator action.", SpecificVars: []string{"reason", "attempts", "since"}},
	{Name: "maintenance_recovered", Purpose: "Notice that service has left maintenance mode.", SpecificVars: []string{"cause", "recovered_at", "status"}},
	{Name: "test", Purpose: "SMTP test message using sample template data.", SpecificVars: []string{"timestamp"}},
}

var emailGlobalVariables = []string{
	"app_name", "app_url", "fqdn", "onion_url", "onion_address", "i2p_url", "i2p_address",
	"admin_email", "recipient_email", "recipient_username", "timestamp", "year",
}

type emailTemplateContent struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

func emailTemplateDefinitionFor(name string) (emailTemplateDefinition, bool) {
	for _, definition := range emailTemplateDefinitions {
		if definition.Name == name {
			return definition, true
		}
	}
	return emailTemplateDefinition{}, false
}

func embeddedEmailTemplateMap() (map[string]string, error) {
	data, err := embeddedEmailTemplates.ReadFile("template/email/defaults.txt")
	if err != nil {
		return nil, fmt.Errorf("read embedded email templates: %w", err)
	}
	result := make(map[string]string, len(emailTemplateDefinitions))
	name := ""
	var content strings.Builder
	store := func() error {
		if name == "" {
			return nil
		}
		if _, exists := result[name]; exists {
			return fmt.Errorf("duplicate embedded email template %q", name)
		}
		result[name] = content.String()
		content.Reset()
		return nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "@@ ") {
			if err := store(); err != nil {
				return nil, err
			}
			name = strings.TrimSpace(strings.TrimPrefix(line, "@@ "))
			if _, ok := emailTemplateDefinitionFor(name); !ok {
				return nil, fmt.Errorf("unknown embedded email template %q", name)
			}
			continue
		}
		if name != "" {
			content.WriteString(line)
			content.WriteByte('\n')
		}
	}
	if err := store(); err != nil {
		return nil, err
	}
	if len(result) != len(emailTemplateDefinitions) {
		return nil, fmt.Errorf("embedded email template inventory has %d entries; expected %d", len(result), len(emailTemplateDefinitions))
	}
	return result, nil
}

func parseEmailTemplate(content string) (emailTemplateContent, error) {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	if len(content) > maxEmailTemplateBytes {
		return emailTemplateContent{}, errors.New("template content cannot exceed 65536 bytes")
	}
	lines := strings.Split(content, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "Subject:") {
		return emailTemplateContent{}, errors.New("invalid template syntax at line 1")
	}
	if strings.TrimSpace(strings.TrimPrefix(lines[0], "Subject:")) == "" {
		return emailTemplateContent{}, errors.New("subject cannot be empty")
	}
	if lines[1] != "---" {
		return emailTemplateContent{}, errors.New("invalid template syntax at line 2")
	}
	body := strings.TrimSuffix(strings.Join(lines[2:], "\n"), "\n")
	if strings.TrimSpace(body) == "" {
		return emailTemplateContent{}, errors.New("body cannot be empty")
	}
	return emailTemplateContent{Subject: strings.TrimSpace(strings.TrimPrefix(lines[0], "Subject:")), Body: body}, nil
}

func emailTemplateWarnings(definition emailTemplateDefinition, content emailTemplateContent) []string {
	warnings := make([]string, 0, 2)
	if len([]rune(content.Subject)) > 78 {
		warnings = append(warnings, "Subject is longer than 78 characters.")
	}
	if definition.Account && !strings.Contains(strings.ToLower(content.Body), "if you did not") {
		warnings = append(warnings, "Consider adding an unsolicited-message disclaimer.")
	}
	return warnings
}

func emailTemplateKnownVariables(definition emailTemplateDefinition) map[string]struct{} {
	known := make(map[string]struct{}, len(emailGlobalVariables)+len(definition.SpecificVars))
	for _, name := range emailGlobalVariables {
		known[name] = struct{}{}
	}
	for _, name := range definition.SpecificVars {
		known[name] = struct{}{}
	}
	return known
}

func validateEmailTemplate(name string, content string) (emailTemplateContent, []string, error) {
	definition, ok := emailTemplateDefinitionFor(name)
	if !ok {
		return emailTemplateContent{}, nil, errors.New("unknown email template")
	}
	parsed, err := parseEmailTemplate(content)
	if err != nil {
		return emailTemplateContent{}, nil, err
	}
	known := emailTemplateKnownVariables(definition)
	for lineNumber, line := range strings.Split(content, "\n") {
		for offset := 0; offset < len(line); {
			if line[offset] == '}' {
				return emailTemplateContent{}, nil, fmt.Errorf("invalid template syntax at line %d", lineNumber+1)
			}
			if line[offset] != '{' {
				offset++
				continue
			}
			end := strings.IndexByte(line[offset+1:], '}')
			if end < 0 {
				return emailTemplateContent{}, nil, fmt.Errorf("invalid template syntax at line %d", lineNumber+1)
			}
			end += offset + 1
			variable := line[offset+1 : end]
			if !emailTemplateVariablePattern.MatchString(line[offset:end+1]) || len(variable) == 0 {
				return emailTemplateContent{}, nil, fmt.Errorf("invalid template syntax at line %d", lineNumber+1)
			}
			if _, exists := known[variable]; !exists {
				return emailTemplateContent{}, nil, fmt.Errorf("unknown variable: {%s}. did you mean {%s}?", variable, suggestEmailTemplateVariable(variable, known))
			}
			offset = end + 1
		}
	}
	if definition.Account && !strings.Contains(content, "{recipient_email}") {
		return emailTemplateContent{}, nil, errors.New("account emails must include {recipient_email}")
	}
	return parsed, emailTemplateWarnings(definition, parsed), nil
}

func suggestEmailTemplateVariable(unknown string, known map[string]struct{}) string {
	if unknown == "foo" {
		return "fqdn"
	}
	best := "fqdn"
	bestDistance := len(unknown) + 1
	for candidate := range known {
		distance := emailTemplateEditDistance(unknown, candidate)
		if distance < bestDistance || distance == bestDistance && candidate < best {
			best, bestDistance = candidate, distance
		}
	}
	if bestDistance > 3 {
		return "fqdn"
	}
	return best
}

func emailTemplateEditDistance(left, right string) int {
	previous := make([]int, len(right)+1)
	for index := range previous {
		previous[index] = index
	}
	for leftIndex, leftCharacter := range left {
		current := make([]int, len(right)+1)
		current[0] = leftIndex + 1
		for rightIndex, rightCharacter := range right {
			cost := 0
			if leftCharacter != rightCharacter {
				cost = 1
			}
			current[rightIndex+1] = min(current[rightIndex]+1, previous[rightIndex+1]+1, previous[rightIndex]+cost)
		}
		previous = current
	}
	return previous[len(right)]
}

func emailTemplateWireContent(content emailTemplateContent) string {
	return "Subject: " + content.Subject + "\n---\n" + content.Body + "\n"
}

func (s *Server) emailTemplateFilePath(name string) (string, error) {
	if _, ok := emailTemplateDefinitionFor(name); !ok {
		return "", os.ErrNotExist
	}
	if s.options.ConfigDir == "" {
		return "", errors.New("email template storage is unavailable")
	}
	return filepath.Join(s.options.ConfigDir, "template", "email", name+".txt"), nil
}

func (s *Server) ensureEmailTemplateDirectory(create bool) (string, error) {
	configDir := s.options.ConfigDir
	if configDir == "" {
		return "", errors.New("email template storage is unavailable")
	}
	rootInfo, err := os.Lstat(configDir)
	if err != nil {
		return "", err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", errors.New("configuration directory is not a safe directory")
	}
	for _, relative := range []string{"template", filepath.Join("template", "email")} {
		path := filepath.Join(configDir, relative)
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) && create {
			if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return "", err
			}
			info, statErr = os.Lstat(path)
		}
		if errors.Is(statErr, os.ErrNotExist) && !create {
			return path, os.ErrNotExist
		}
		if statErr != nil {
			return "", statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", errors.New("email template directory is not safe")
		}
	}
	return filepath.Join(configDir, "template", "email"), nil
}

func (s *Server) loadEmailTemplate(name string) (string, string, error) {
	defaults, err := embeddedEmailTemplateMap()
	if err != nil {
		return "", "default", err
	}
	defaultContent := defaults[name]
	if defaultContent == "" {
		return "", "default", os.ErrNotExist
	}
	directory, err := s.ensureEmailTemplateDirectory(false)
	if errors.Is(err, os.ErrNotExist) {
		return defaultContent, "default", nil
	}
	if err != nil {
		return defaultContent, "default", err
	}
	path, err := s.emailTemplateFilePath(name)
	if err != nil {
		return defaultContent, "default", err
	}
	path = filepath.Join(directory, filepath.Base(path))
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaultContent, "default", nil
	}
	if err != nil {
		return defaultContent, "default", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxEmailTemplateBytes {
		return defaultContent, "default", errors.New("custom email template is not a safe regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return defaultContent, "default", err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxEmailTemplateBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return defaultContent, "default", readErr
	}
	if closeErr != nil {
		return defaultContent, "default", closeErr
	}
	content := string(data)
	if _, _, err := validateEmailTemplate(name, content); err != nil {
		return defaultContent, "default", err
	}
	return content, "custom", nil
}

func (s *Server) saveEmailTemplate(name, content string) error {
	if _, _, err := validateEmailTemplate(name, content); err != nil {
		return err
	}
	directory, err := s.ensureEmailTemplateDirectory(true)
	if err != nil {
		return err
	}
	path, err := s.emailTemplateFilePath(name)
	if err != nil {
		return err
	}
	path = filepath.Join(directory, filepath.Base(path))
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return errors.New("custom email template is not a safe regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.CreateTemp(directory, ".email-template-"+name+"-*")
	if err != nil {
		return err
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := io.WriteString(file, strings.ReplaceAll(content, "\r\n", "\n")); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	directoryHandle, err := os.Open(directory)
	if err == nil {
		err = directoryHandle.Sync()
		_ = directoryHandle.Close()
	}
	return err
}

func (s *Server) resetEmailTemplate(name string) error {
	directory, err := s.ensureEmailTemplateDirectory(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	path, err := s.emailTemplateFilePath(name)
	if err != nil {
		return err
	}
	path = filepath.Join(directory, filepath.Base(path))
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("custom email template is not a safe regular file")
	}
	return os.Remove(path)
}

func templateSampleData(s *Server, r *http.Request) map[string]string {
	fqdn := s.options.FQDN
	if fqdn == "" {
		fqdn = "example.test"
	}
	appURL, absolute := BuildAbsoluteURL(r, "/")
	if !absolute || appURL == "" {
		appURL = BuildURL(r, "/")
	}
	if appURL == "" {
		appURL = "https://" + fqdn
	}
	activationURL := appURL + "/server/auth/activate/sample-token"
	if fixedURL, ok := s.BuildStartupURL("/server/auth/activate/sample-token"); ok {
		activationURL = fixedURL
	}
	adminURL, absolute := BuildAbsoluteURL(r, "/server/"+s.adminPath)
	if !absolute || adminURL == "" {
		adminURL = BuildURL(r, "/server/"+s.adminPath)
	}
	if adminURL == "" {
		adminURL = appURL + "/server/" + s.adminPath
	}
	adminEmail := settingString(s.serverSettings(), "contact.admin.email")
	if adminEmail == "" {
		adminEmail = "admin@" + fqdn
	}
	return map[string]string{
		"app_name": "Casanon", "app_url": appURL, "fqdn": fqdn,
		"onion_url": "http://exampleexampleexample.onion", "onion_address": "exampleexampleexample.onion",
		"i2p_url": "http://example.b32.i2p", "i2p_address": "example.b32.i2p",
		"admin_email": adminEmail, "recipient_email": "user@example.test", "recipient_username": "sampleuser",
		"timestamp": time.Now().Format(time.RFC3339), "year": strconv.Itoa(time.Now().Year()),
		"login_url": appURL + "/server/auth/login", "profile_url": appURL + "/users/settings",
		"activation_link": activationURL, "admin_url": adminURL,
		"admin_username": "steward", "project_name": "casanon", "reset_link": appURL + "/server/auth/reset/sample-token",
		"expires": "24 hours", "verify_link": appURL + "/server/auth/verify/sample-token", "ip": "192.0.2.10",
		"location": "Example City", "device": "Example browser", "time": time.Now().Format(time.RFC3339),
		"event": "sign-in alert", "details": "A sample security event.", "method": "TOTP", "keys_remaining": "2",
		"security_link": appURL + "/users/security", "setup_link": appURL + "/server/auth/mfa-reminder/sample/setup",
		"dismiss_link": appURL + "/server/auth/mfa-reminder/sample/dismiss", "current_version": "1.0.0",
		"new_version": "1.1.0", "channel": "stable", "previous_version": "1.0.0", "version": "1.1.0",
		"stage": "checksum", "reason": "sample reason", "cause": "self_healing", "attempts": "3",
		"since": time.Now().Add(-time.Hour).Format(time.RFC3339), "recovered_at": time.Now().Format(time.RFC3339),
		"status": "healthy", "filename": "backup-2026-01-01.tar.gz", "size": "12 MB", "error": "Sample sanitized error",
		"expires_in": "7", "expiry_date": time.Now().Add(7 * 24 * time.Hour).Format("2006-01-02"),
		"valid_until": time.Now().Add(90 * 24 * time.Hour).Format("2006-01-02"), "next_retry": time.Now().Add(time.Hour).Format(time.RFC3339),
		"task_name": "database_check", "next_run": time.Now().Add(time.Minute).Format(time.RFC3339),
		"path": "/var/lib/casanon", "used_percent": "85", "free": "2 GB", "threshold_percent": "85",
		"duration": "5 minutes", "replayed": "3", "conflicts": "0", "hostname": fqdn, "mode": "production",
		"breach_id": "incident-sample", "breach_date": time.Now().Format(time.RFC3339), "breach_type": "unauthorized access",
		"affected_data": "account metadata", "breach_summary": "Sample incident summary.", "recommended_actions": "Review account activity.",
		"actions_taken": "Investigation started.", "contact_email": adminEmail, "dpo_contact": adminEmail,
		"regulatory_notice": "Contact the operator for applicable regulatory information.", "notification_deadline": "within 72 hours",
		"severity": "HIGH", "detection_method": "automated", "trigger": "brute_force", "source_ip": "192.0.2.10",
		"affected_scope": "sample account", "affected_users": "1", "auto_actions": "Rate limit applied.",
		"compliance_requirements": "Review applicable notification duties.", "notify_deadline": "within 72 hours",
	}
}

func renderEmailTemplate(name, content string, variables map[string]string) (emailTemplateContent, []string, error) {
	parsed, warnings, err := validateEmailTemplate(name, content)
	if err != nil {
		return emailTemplateContent{}, nil, err
	}
	keys := make([]string, 0, len(variables))
	for key := range variables {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	replacements := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		replacements = append(replacements, "{"+key+"}", variables[key])
	}
	rendered := emailTemplateContent{Subject: strings.NewReplacer(replacements...).Replace(parsed.Subject), Body: strings.NewReplacer(replacements...).Replace(parsed.Body)}
	if strings.ContainsAny(rendered.Subject, "\r\n") {
		return emailTemplateContent{}, nil, errors.New("rendered email subject contains a line break")
	}
	return rendered, warnings, nil
}

// RenderConfiguredEmailTemplate returns a validated custom template or its embedded default.
func RenderConfiguredEmailTemplate(configDir, name string, variables map[string]string) (string, string, error) {
	definition, ok := emailTemplateDefinitionFor(name)
	if !ok {
		return "", "", errors.New("unknown email template")
	}
	server := &Server{options: Options{ConfigDir: configDir}}
	content, _, _ := server.loadEmailTemplate(name)
	rendered, _, err := renderEmailTemplate(name, content, variables)
	if err != nil {
		return "", "", err
	}
	if definition.Account && !strings.Contains(content, "{recipient_email}") {
		return "", "", errors.New("account email template has no recipient_email variable")
	}
	return rendered.Subject, rendered.Body, nil
}

func (s *Server) emailTemplateList() ([]map[string]any, error) {
	items := make([]map[string]any, 0, len(emailTemplateDefinitions))
	for _, definition := range emailTemplateDefinitions {
		content, status, err := s.loadEmailTemplate(definition.Name)
		item := map[string]any{"name": definition.Name, "purpose": definition.Purpose, "account_email": definition.Account, "status": status, "variables": emailTemplateVariables(definition)}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			item["warning"] = "The custom template is invalid or unavailable; the embedded default is active."
		}
		if content == "" {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func emailTemplateVariables(definition emailTemplateDefinition) []string {
	all := append(append([]string(nil), emailGlobalVariables...), definition.SpecificVars...)
	sort.Strings(all)
	result := all[:0]
	for _, variable := range all {
		if len(result) == 0 || result[len(result)-1] != variable {
			result = append(result, variable)
		}
	}
	return result
}

func (s *Server) emailTemplateResource(name string) (map[string]any, error) {
	definition, ok := emailTemplateDefinitionFor(name)
	if !ok {
		return nil, os.ErrNotExist
	}
	content, status, loadErr := s.loadEmailTemplate(name)
	parsed, parseErr := parseEmailTemplate(content)
	if parseErr != nil {
		return nil, parseErr
	}
	resource := map[string]any{
		"name": name, "purpose": definition.Purpose, "account_email": definition.Account,
		"status": status, "subject": parsed.Subject, "body": parsed.Body, "content": content,
		"variables": emailTemplateVariables(definition), "warnings": emailTemplateWarnings(definition, parsed),
	}
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		resource["warning"] = "The custom template is invalid or unavailable; the embedded default is active."
	}
	return resource, nil
}

func (s *Server) adminEmailTemplatesAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	items, err := s.emailTemplateList()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("TEMPLATE_UNAVAILABLE", "The email template inventory is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"templates": items}})
}

func (s *Server) adminEmailTemplateAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if _, ok := emailTemplateDefinitionFor(name); !ok {
		writeJSON(w, http.StatusNotFound, apiError("TEMPLATE_NOT_FOUND", "The email template does not exist."))
		return
	}
	if r.Method == http.MethodGet {
		resource, err := s.emailTemplateResource(name)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("TEMPLATE_UNAVAILABLE", "The email template could not be loaded."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"template": resource}})
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PUT."))
		return
	}
	content, err := decodeEmailTemplateInput(w, r)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	if err := s.saveEmailTemplate(name, content); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	resource, err := s.emailTemplateResource(name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("TEMPLATE_UNAVAILABLE", "The saved email template could not be loaded."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"template": resource}})
}

func decodeEmailTemplateInput(w http.ResponseWriter, r *http.Request) (string, error) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEmailTemplateBytes+(16<<10)))
	decoder.DisallowUnknownFields()
	var input struct {
		Subject string `json:"subject"`
		Body    string `json:"body"`
		Content string `json:"content"`
	}
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		return "", errors.New("provide one valid template object")
	}
	if input.Content != "" {
		if input.Subject != "" || input.Body != "" {
			return "", errors.New("provide content or subject and body, not both")
		}
		return input.Content, nil
	}
	return "Subject: " + input.Subject + "\n---\n" + input.Body + "\n", nil
}

func (s *Server) adminEmailTemplateResetAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if _, ok := emailTemplateDefinitionFor(name); !ok {
		writeJSON(w, http.StatusNotFound, apiError("TEMPLATE_NOT_FOUND", "The email template does not exist."))
		return
	}
	if err := s.resetEmailTemplate(name); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("TEMPLATE_RESET_FAILED", "The custom template could not be removed."))
		return
	}
	resource, err := s.emailTemplateResource(name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("TEMPLATE_UNAVAILABLE", "The default email template could not be loaded."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"template": resource}})
}

type emailTemplateRequest struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

func (s *Server) templateContentWithRequest(name string, input emailTemplateRequest) (string, error) {
	content, _, err := s.loadEmailTemplate(name)
	if err != nil && content == "" {
		return "", err
	}
	if input.Subject == "" && input.Body == "" {
		return content, nil
	}
	parsed, err := parseEmailTemplate(content)
	if err != nil {
		return "", err
	}
	if input.Subject != "" {
		parsed.Subject = input.Subject
	}
	if input.Body != "" {
		parsed.Body = input.Body
	}
	return emailTemplateWireContent(parsed), nil
}

func (s *Server) adminEmailTemplatePreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	if _, ok := emailTemplateDefinitionFor(name); !ok {
		writeJSON(w, http.StatusNotFound, apiError("TEMPLATE_NOT_FOUND", "The email template does not exist."))
		return
	}
	var input emailTemplateRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEmailTemplateBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid preview request."))
		return
	}
	content, err := s.templateContentWithRequest(name, input)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	parsed, warnings, err := validateEmailTemplate(name, content)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	rendered, _, err := renderEmailTemplate(name, content, templateSampleData(s, r))
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"template": name, "subject": rendered.Subject, "body": rendered.Body, "warnings": warnings, "account_email": emailTemplateIsAccount(name), "source": "sample_data", "saved_subject": parsed.Subject}})
}

func emailTemplateIsAccount(name string) bool {
	definition, ok := emailTemplateDefinitionFor(name)
	return ok && definition.Account
}

func (s *Server) adminEmailTemplateTestAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if _, ok := emailTemplateDefinitionFor(name); !ok {
		writeJSON(w, http.StatusNotFound, apiError("TEMPLATE_NOT_FOUND", "The email template does not exist."))
		return
	}
	var input struct {
		To      string `json:"to"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEmailTemplateBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid template test request."))
		return
	}
	if !validEmailAddress(strings.TrimSpace(input.To)) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide a valid recipient email address."))
		return
	}
	content, err := s.templateContentWithRequest(name, emailTemplateRequest{Subject: input.Subject, Body: input.Body})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	rendered, _, err := renderEmailTemplate(name, content, templateSampleData(s, r))
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("TEMPLATE_INVALID", err.Error()))
		return
	}
	subject := "[TEST] " + rendered.Subject
	if !s.emailAvailable() || s.options.SendTemplateTestEmail == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("EMAIL_UNAVAILABLE", "Email delivery is unavailable."))
		return
	}
	if err := s.recordEmailTemplateTest(r, admin, name, input.To); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("AUDIT_UNAVAILABLE", "The template test could not be audited."))
		return
	}
	if err := s.options.SendTemplateTestEmail(r.Context(), strings.TrimSpace(input.To), subject, rendered.Body); err != nil {
		writeJSON(w, http.StatusBadGateway, apiError("EMAIL_DELIVERY_FAILED", "The SMTP server did not accept the test message."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"sent_to": strings.TrimSpace(input.To), "template": name, "subject": subject}})
}

func (s *Server) recordEmailTemplateTest(r *http.Request, admin storage.Admin, name, recipient string) error {
	if s.store == nil {
		return errors.New("audit storage is unavailable")
	}
	details, err := json.Marshal(map[string]string{"template": name, "recipient": maskEmail(recipient)})
	if err != nil {
		return err
	}
	return s.store.RecordAuditEvent(r.Context(), "email.template_test", strconv.FormatInt(admin.ID, 10), clientIP(r), name, string(details))
}

func (s *Server) emailTemplateListData() ([]map[string]any, error) {
	return s.emailTemplateList()
}

func (s *Server) templatePageData(name string) (emailTemplateContent, string, []string, error) {
	content, status, loadErr := s.loadEmailTemplate(name)
	if content == "" {
		return emailTemplateContent{}, status, nil, loadErr
	}
	parsed, warnings, validationErr := validateEmailTemplate(name, content)
	if validationErr != nil {
		return emailTemplateContent{}, "default", nil, validationErr
	}
	if loadErr != nil {
		warnings = append(warnings, "A custom override is invalid; the embedded default is active.")
	}
	return parsed, status, warnings, nil
}

func (s *Server) emailTemplateEditor(w http.ResponseWriter, r *http.Request, admin storage.Admin, name, message string, statusCode int, content emailTemplateContent, source string, warnings []string, preview *emailTemplateContent) {
	definition, ok := emailTemplateDefinitionFor(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if statusCode != http.StatusOK {
		w.WriteHeader(statusCode)
	}
	csrf := adminCSRFValue(r)
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Edit email template: %s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(name), html.EscapeString(definition.Purpose))
	if message != "" {
		role := "alert"
		className := "status-error"
		if statusCode == http.StatusOK {
			role, className = "status-success", "status-success"
		}
		fmt.Fprintf(&body, `<p class="status-banner %s" role="%s">%s</p>`, className, role, html.EscapeString(message))
	}
	fmt.Fprintf(&body, `<p>Current source: <strong>%s</strong>. Templates use plain <code>{variable}</code> substitution. Changes are active immediately.</p>`, html.EscapeString(source))
	for _, warning := range warnings {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="status">%s</p>`, html.EscapeString(warning))
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/email/templates/%s"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><div class="form-field"><label for="template-subject">Subject</label><input class="input" id="template-subject" name="subject" value="%s" required></div><div class="form-field"><label for="template-body">Plain-text body</label><textarea class="input" id="template-body" name="body" rows="18" required>%s</textarea></div></section><section class="section-card"><h2>Available variables</h2><p>Global variables are available to every template. Template-specific variables are listed with them.</p><ul class="template-variable-list">`, html.EscapeString(s.adminPath), url.PathEscape(name), html.EscapeString(csrf), html.EscapeString(content.Subject), html.EscapeString(content.Body))
	for _, variable := range emailTemplateVariables(definition) {
		fmt.Fprintf(&body, `<li><code>{%s}</code></li>`, html.EscapeString(variable))
	}
	fmt.Fprintf(&body, `</ul></section><section class="section-card"><div class="admin-actions"><button class="btn btn-primary" type="submit" name="action" value="save">Save template</button><button class="btn btn-secondary" type="submit" name="action" value="preview">Preview</button></div>`)
	if s.emailAvailable() {
		recipient := r.FormValue("to")
		if recipient == "" && s.options.AdminEmailAddresses != nil {
			if notification, primary, err := s.options.AdminEmailAddresses(r.Context(), admin.ID); err == nil {
				recipient = notification
				if recipient == "" {
					recipient = primary
				}
			}
		}
		fmt.Fprintf(&body, `<details><summary>Send a test message</summary><p>This sends a real email rendered with sample data. The subject is prefixed with [TEST].</p><label for="template-test-recipient">Recipient email address</label><input class="input" id="template-test-recipient" name="to" type="email" autocomplete="email" value="%s"><button class="btn btn-secondary" type="submit" name="action" value="test">Send test email</button></details>`, html.EscapeString(recipient))
	} else {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="status">Template test emails require working SMTP. <a href="/server/%s/email">Configure SMTP</a></p>`, html.EscapeString(s.adminPath))
	}
	body.WriteString(`</section></form>`)
	if preview != nil {
		fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="email-template-preview"><h2 id="email-template-preview">Preview using sample data</h2><h3>%s</h3><pre>%s</pre></section>`, html.EscapeString(preview.Subject), html.EscapeString(preview.Body))
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>Reset</h2><p>Remove this custom override and use the embedded default template.</p><form class="stack" method="post" action="/server/%s/email/templates/%s/reset"><input type="hidden" name="csrf_token" value="%s"><label for="template-reset-confirm">Type %s to confirm</label><input class="input" id="template-reset-confirm" name="confirm" value="" required><button class="btn btn-secondary" type="submit">Reset to default</button></form><p><a href="/server/%s/email/templates">Return to templates</a></p></section>`, html.EscapeString(s.adminPath), url.PathEscape(name), html.EscapeString(csrf), html.EscapeString(name), html.EscapeString(s.adminPath))
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: statusCode, Title: "Edit email template", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "email", Content: template.HTML(body.String())})
}

func (s *Server) adminEmailTemplatesPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	items, err := s.emailTemplateListData()
	if err != nil {
		http.Error(w, "The email template inventory is unavailable.", http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Email templates</h1><p class="page-lead">Defaults are embedded in Casanon. Valid custom templates take effect immediately; invalid overrides fall back to the embedded default.</p></header><section class="section-card"><h2>Email template inventory</h2><div class="table-wrapper"><table class="data-table"><caption>Available email templates</caption><thead><tr><th scope="col">Template</th><th scope="col">Purpose</th><th scope="col">Source</th><th scope="col">Action</th></tr></thead><tbody>`)
	for _, item := range items {
		name := item["name"].(string)
		fmt.Fprintf(&body, `<tr><th scope="row"><code>%s</code></th><td>%s</td><td>%s</td><td><a href="/server/%s/email/templates/%s">Edit</a></td></tr>`, html.EscapeString(name), html.EscapeString(item["purpose"].(string)), html.EscapeString(item["status"].(string)), html.EscapeString(s.adminPath), url.PathEscape(name))
	}
	body.WriteString(`</tbody></table></div><p>Email is sent only while the shared SMTP transport is available.</p></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Email templates", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "email", Content: template.HTML(body.String())})
}

func (s *Server) adminEmailTemplatePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if _, exists := emailTemplateDefinitionFor(name); !exists {
		http.NotFound(w, r)
		return
	}
	content, source, warnings, err := s.templatePageData(name)
	if err != nil && content.Subject == "" {
		http.Error(w, "The email template could not be loaded.", http.StatusServiceUnavailable)
		return
	}
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = "Template saved. Changes are active immediately."
	}
	if r.URL.Query().Get("reset") == "1" {
		message = "Custom template removed. The embedded default is active."
	}
	s.emailTemplateEditor(w, r, admin, name, message, http.StatusOK, content, source, warnings, nil)
}

func (s *Server) adminEmailTemplateSavePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if _, exists := emailTemplateDefinitionFor(name); !exists {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Provide valid template fields.", http.StatusBadRequest)
		return
	}
	input := emailTemplateContent{Subject: r.FormValue("subject"), Body: r.FormValue("body")}
	content := emailTemplateWireContent(input)
	switch r.FormValue("action") {
	case "preview":
		parsed, warnings, err := validateEmailTemplate(name, content)
		if err != nil {
			s.emailTemplateEditor(w, r, admin, name, err.Error(), http.StatusUnprocessableEntity, input, "unsaved", nil, nil)
			return
		}
		rendered, _, err := renderEmailTemplate(name, content, templateSampleData(s, r))
		if err != nil {
			s.emailTemplateEditor(w, r, admin, name, err.Error(), http.StatusUnprocessableEntity, input, "unsaved", warnings, nil)
			return
		}
		_ = parsed
		s.emailTemplateEditor(w, r, admin, name, "Preview generated from unsaved content.", http.StatusOK, input, "unsaved", warnings, &rendered)
	case "test":
		if !validEmailAddress(strings.TrimSpace(r.FormValue("to"))) {
			s.emailTemplateEditor(w, r, admin, name, "Enter a valid recipient email address.", http.StatusUnprocessableEntity, input, "unsaved", nil, nil)
			return
		}
		rendered, _, err := renderEmailTemplate(name, content, templateSampleData(s, r))
		if err != nil {
			s.emailTemplateEditor(w, r, admin, name, err.Error(), http.StatusUnprocessableEntity, input, "unsaved", nil, nil)
			return
		}
		if !s.emailAvailable() || s.options.SendTemplateTestEmail == nil {
			s.emailTemplateEditor(w, r, admin, name, "Email delivery is unavailable. Configure and test SMTP first.", http.StatusServiceUnavailable, input, "unsaved", nil, nil)
			return
		}
		if err := s.recordEmailTemplateTest(r, admin, name, r.FormValue("to")); err != nil {
			s.emailTemplateEditor(w, r, admin, name, "The template test could not be audited.", http.StatusInternalServerError, input, "unsaved", nil, nil)
			return
		}
		if err := s.options.SendTemplateTestEmail(r.Context(), strings.TrimSpace(r.FormValue("to")), "[TEST] "+rendered.Subject, rendered.Body); err != nil {
			s.emailTemplateEditor(w, r, admin, name, "The SMTP server did not accept the test message.", http.StatusBadGateway, input, "unsaved", nil, nil)
			return
		}
		s.emailTemplateEditor(w, r, admin, name, "Test email accepted for delivery to "+maskEmail(r.FormValue("to"))+".", http.StatusOK, input, "unsaved", nil, nil)
	case "save":
		if err := s.saveEmailTemplate(name, content); err != nil {
			s.emailTemplateEditor(w, r, admin, name, err.Error(), http.StatusUnprocessableEntity, input, "unsaved", nil, nil)
			return
		}
		http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/email/templates/"+url.PathEscape(name)+"?saved=1", http.StatusSeeOther)
	default:
		s.emailTemplateEditor(w, r, admin, name, "Choose Save, Preview, or Send test email.", http.StatusUnprocessableEntity, input, "unsaved", nil, nil)
	}
}

func (s *Server) adminEmailTemplateResetPage(w http.ResponseWriter, r *http.Request) {
	_, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if _, exists := emailTemplateDefinitionFor(name); !exists {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("confirm") != name {
		http.Error(w, "Confirm the reset action to restore the embedded template.", http.StatusUnprocessableEntity)
		return
	}
	if err := s.resetEmailTemplate(name); err != nil {
		http.Error(w, "The custom email template could not be removed.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/email/templates/"+url.PathEscape(name)+"?reset=1", http.StatusSeeOther)
}
