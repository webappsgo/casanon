package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/config"
	appssl "github.com/webappsgo/casanon/src/ssl"
	"github.com/webappsgo/casanon/src/storage"
)

var sslDomainPattern = regexp.MustCompile(`^(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$`)
var sslProviderPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var sslCredentialNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var sslSettingsKeys = []string{
	"ssl.enabled", "ssl.letsencrypt.enabled", "ssl.letsencrypt.email",
	"ssl.letsencrypt.staging", "ssl.letsencrypt.challenge", "ssl.letsencrypt.dns_provider",
	"ssl.letsencrypt.domains",
}

func sslSettings(settings map[string]any) map[string]any {
	result := make(map[string]any, len(sslSettingsKeys))
	for _, key := range sslSettingsKeys {
		if value, ok := settings[key]; ok && value != nil {
			result[key] = value
		}
	}
	return result
}

func sslDomains(value any) []string {
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		result := make([]string, 0, len(values))
		for _, item := range values {
			if domain, ok := item.(string); ok {
				result = append(result, domain)
			}
		}
		return result
	default:
		return []string{}
	}
}

func validateSSLSettings(values map[string]any) error {
	for key := range values {
		if !containsString(sslSettingsKeys, key) {
			return fmt.Errorf("setting %q is not writable", key)
		}
	}
	for _, key := range []string{"ssl.enabled", "ssl.letsencrypt.enabled", "ssl.letsencrypt.staging"} {
		if value, ok := values[key]; ok {
			if _, valid := value.(bool); !valid {
				return fmt.Errorf("%s must be a boolean", key)
			}
		}
	}
	for _, key := range []string{"ssl.letsencrypt.email", "ssl.letsencrypt.challenge", "ssl.letsencrypt.dns_provider"} {
		if value, ok := values[key]; ok {
			text, valid := value.(string)
			if !valid || len(text) > 320 || strings.ContainsAny(text, "\r\n\x00") {
				return fmt.Errorf("%s is invalid", key)
			}
		}
	}
	if value, ok := values["ssl.letsencrypt.email"]; ok && value != "" {
		if _, err := mail.ParseAddress(value.(string)); err != nil {
			return fmt.Errorf("ssl.letsencrypt.email is invalid")
		}
	}
	if value, ok := values["ssl.letsencrypt.challenge"]; ok && value != "http-01" && value != "tls-alpn-01" && value != "dns-01" {
		return fmt.Errorf("ssl.letsencrypt.challenge must be http-01, tls-alpn-01, or dns-01")
	}
	if value, ok := values["ssl.letsencrypt.dns_provider"]; ok && value != "" && !sslProviderPattern.MatchString(value.(string)) {
		return fmt.Errorf("ssl.letsencrypt.dns_provider is invalid")
	}
	if value, ok := values["ssl.letsencrypt.domains"]; ok {
		domains, valid := value.([]string)
		if !valid || len(domains) > 100 {
			return fmt.Errorf("ssl.letsencrypt.domains must contain at most 100 host names")
		}
		seen := make(map[string]struct{}, len(domains))
		for _, domain := range domains {
			domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
			name := strings.TrimPrefix(domain, "*.")
			if strings.Contains(name, "*") || !sslDomainPattern.MatchString(name) || strings.Contains(name, "..") {
				return fmt.Errorf("ssl.letsencrypt.domains contains an invalid host name")
			}
			key := strings.ToLower(domain)
			if _, exists := seen[key]; exists {
				return fmt.Errorf("ssl.letsencrypt.domains contains a duplicate host name")
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

func containsString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func readLetsEncryptDNSCredentials(configDir string) (map[string]string, error) {
	if strings.TrimSpace(configDir) == "" {
		return map[string]string{}, nil
	}
	return config.ReadLetsEncryptDNSCredentials(configDir)
}

func (s *Server) adminSSLPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings := s.serverSettings()
	dnsCredentials, err := readLetsEncryptDNSCredentials(s.options.ConfigDir)
	if err != nil {
		http.Error(w, "DNS credentials could not be read.", http.StatusServiceUnavailable)
		return
	}
	csrf := adminCSRFValue(r)
	boolField := func(key, label string) string {
		value, _ := settings[key].(bool)
		return fmt.Sprintf(`<input type="hidden" name="%s_present" value="1"><label class="checkbox-row"><input type="checkbox" name="%s" value="true" %s> %s</label>`, html.EscapeString(key), html.EscapeString(key), checked(value), html.EscapeString(label))
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">SSL/TLS</h1><p class="page-lead">Configure the HTTPS listener and certificate automation.</p></header>`)
	certificateSource := s.options.CertificateSource
	if certificateSource == "" {
		certificateSource = "none"
	}
	certificateExpiry := "Not available"
	if !s.options.CertificateExpiresAt.IsZero() {
		certificateExpiry = s.options.CertificateExpiresAt.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="ssl-certificate-heading"><h2 id="ssl-certificate-heading">Active certificate</h2><dl><dt>Source</dt><dd>%s</dd><dt>Expires</dt><dd>%s</dd></dl></section>`, html.EscapeString(certificateSource), html.EscapeString(certificateExpiry))
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/ssl"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>TLS listener</h2>%s<p>Changing the HTTPS listener requires a restart.</p></section><section class="section-card"><h2>Let's Encrypt</h2>%s<label for="ssl-email">Contact email</label><input class="input" id="ssl-email" type="email" name="ssl.letsencrypt.email" value="%s"><label for="ssl-challenge">Challenge</label><select class="input" id="ssl-challenge" name="ssl.letsencrypt.challenge">`, html.EscapeString(s.adminPath), html.EscapeString(csrf), boolField("ssl.enabled", "Enable HTTPS"), boolField("ssl.letsencrypt.enabled", "Use Let's Encrypt"), html.EscapeString(settingString(settings, "ssl.letsencrypt.email")))
	challenge := settingString(settings, "ssl.letsencrypt.challenge")
	for _, option := range []string{"http-01", "tls-alpn-01", "dns-01"} {
		selected := ""
		if challenge == option {
			selected = " selected"
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, option, selected, option)
	}
	fmt.Fprintf(&body, `</select><label for="ssl-provider">DNS provider</label><select class="input" id="ssl-provider" name="ssl.letsencrypt.dns_provider">`)
	provider := settingString(settings, "ssl.letsencrypt.dns_provider")
	for _, name := range appssl.DNSProviderNames() {
		selected := ""
		if name == provider {
			selected = " selected"
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, html.EscapeString(name), selected, html.EscapeString(name))
	}
	body.WriteString(`</select><fieldset class="section-card"><legend>DNS provider credentials</legend><p>Values are encrypted in secrets.yml. Leave a stored value blank to keep it. Provider validation constructs the Lego provider and does not change DNS.</p>`)
	credentialNames := make([]string, 0, len(dnsCredentials))
	knownCredentials := commonDNSCredentialNames(provider)
	knownSet := make(map[string]struct{}, len(knownCredentials)+len(dnsCredentials))
	for _, name := range knownCredentials {
		knownSet[name] = struct{}{}
	}
	for name := range dnsCredentials {
		knownSet[name] = struct{}{}
	}
	for name := range knownSet {
		credentialNames = append(credentialNames, name)
	}
	sort.Strings(credentialNames)
	for _, name := range credentialNames {
		placeholder := ""
		if _, stored := dnsCredentials[name]; stored {
			placeholder = ` placeholder="********"`
		}
		fmt.Fprintf(&body, `<label for="dns-credential-%s">%s</label><input class="input" id="dns-credential-%s" type="password" name="dns_credential_value" value="" autocomplete="new-password"%s><input type="hidden" name="dns_credential_name" value="%s">`, html.EscapeString(name), html.EscapeString(name), html.EscapeString(name), placeholder, html.EscapeString(name))
	}
	for index := 0; index < 12; index++ {
		fmt.Fprintf(&body, `<label for="dns-credential-new-%d">Credential variable %d</label><input class="input" id="dns-credential-new-%d" name="dns_credential_name" value=""><input class="input" type="password" name="dns_credential_value" value="" autocomplete="new-password">`, index, index+1, index)
	}
	body.WriteString(`<label class="checkbox-row"><input type="checkbox" name="clear_dns_credentials" value="true"> Clear all stored DNS credentials</label></fieldset>`)
	fmt.Fprintf(&body, `<label for="ssl-domains">Domains (one hostname per line; empty uses the resolved names)</label><textarea class="input" id="ssl-domains" name="ssl.letsencrypt.domains" rows="5">%s</textarea>%s<p>Certificate paths, keys and minimum TLS version are managed by configuration files.</p><button class="btn btn-primary" type="submit">Save SSL settings</button></section></form>`, html.EscapeString(strings.Join(sslDomains(settings["ssl.letsencrypt.domains"]), "\n")), boolField("ssl.letsencrypt.staging", "Use Let's Encrypt staging"))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "SSL/TLS", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "ssl", Content: template.HTML(body.String())})
}

func settingString(settings map[string]any, key string) string {
	value, _ := settings[key].(string)
	return value
}

func (s *Server) saveAdminSSLPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid SSL settings form.", http.StatusBadRequest)
		return
	}
	values := make(map[string]any)
	for _, key := range []string{"ssl.enabled", "ssl.letsencrypt.enabled", "ssl.letsencrypt.staging"} {
		if _, present := r.Form[key+"_present"]; present {
			values[key] = containsValue(r.Form[key], "true")
		}
	}
	for _, key := range []string{"ssl.letsencrypt.email", "ssl.letsencrypt.challenge", "ssl.letsencrypt.dns_provider"} {
		if _, present := r.Form[key]; present {
			values[key] = strings.TrimSpace(r.FormValue(key))
		}
	}
	if raw, present := r.Form["ssl.letsencrypt.domains"]; present {
		values["ssl.letsencrypt.domains"] = splitSettingLines(strings.Join(raw, "\n"))
	}
	dnsCredentials, err := readLetsEncryptDNSCredentials(s.options.ConfigDir)
	if err != nil {
		http.Error(w, "DNS credentials could not be read.", http.StatusServiceUnavailable)
		return
	}
	previousCredentials := cloneDNSCredentials(dnsCredentials)
	previousDNSProvider := settingString(sslSettings(s.serverSettings()), "ssl.letsencrypt.dns_provider")
	if containsValue(r.Form["clear_dns_credentials"], "true") {
		dnsCredentials = map[string]string{}
	} else {
		names, secrets := r.Form["dns_credential_name"], r.Form["dns_credential_value"]
		if len(names) != len(secrets) {
			http.Error(w, "DNS credential fields are incomplete.", http.StatusUnprocessableEntity)
			return
		}
		for index, name := range names {
			name, value := strings.TrimSpace(name), secrets[index]
			if name == "" && value == "" {
				continue
			}
			if !sslCredentialNamePattern.MatchString(name) || strings.ContainsRune(value, '\x00') {
				http.Error(w, "DNS credential variable is invalid.", http.StatusUnprocessableEntity)
				return
			}
			if value != "" {
				dnsCredentials[name] = value
			}
		}
	}
	if values["ssl.letsencrypt.challenge"] == "dns-01" || settingString(sslSettings(s.serverSettings()), "ssl.letsencrypt.challenge") == "dns-01" {
		providerName := settingString(sslSettings(s.serverSettings()), "ssl.letsencrypt.dns_provider")
		if value, ok := values["ssl.letsencrypt.dns_provider"].(string); ok {
			providerName = value
		}
		if providerName == "" {
			http.Error(w, "Choose a DNS provider for DNS-01.", http.StatusUnprocessableEntity)
			return
		}
		if err := appssl.ValidateDNSProvider(providerName, dnsCredentials); err != nil {
			http.Error(w, "DNS provider credentials are invalid: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	if len(values) == 0 && len(r.Form["dns_credential_name"]) == 0 && !containsValue(r.Form["clear_dns_credentials"], "true") {
		http.Error(w, "Provide at least one SSL setting.", http.StatusUnprocessableEntity)
		return
	}
	if err := validateSSLSettings(mergeSettings(sslSettings(s.serverSettings()), values)); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err := config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, dnsCredentials); err != nil {
		http.Error(w, "DNS credentials could not be saved.", http.StatusServiceUnavailable)
		return
	}
	currentDNSProvider := previousDNSProvider
	if value, ok := values["ssl.letsencrypt.dns_provider"].(string); ok {
		currentDNSProvider = value
	}
	if (!equalDNSCredentials(previousCredentials, dnsCredentials) || previousDNSProvider != currentDNSProvider) && s.store != nil {
		if err := s.store.DeleteAppSecret(r.Context(), "dns_validated_at"); err != nil {
			_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
			http.Error(w, "DNS credential validation state could not be updated.", http.StatusServiceUnavailable)
			return
		}
	}
	if len(values) > 0 && (s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil) {
		_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
		http.Error(w, "SSL settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	if len(values) > 0 {
		if err := s.applySavedSettings(values); err != nil {
			_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
			http.Error(w, "SSL settings were saved but could not be applied.", http.StatusInternalServerError)
			return
		}
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/ssl?saved=1", http.StatusSeeOther)
}

func cloneDNSCredentials(credentials map[string]string) map[string]string {
	copy := make(map[string]string, len(credentials))
	for name, value := range credentials {
		copy[name] = value
	}
	return copy
}

func equalDNSCredentials(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}

func commonDNSCredentialNames(provider string) []string {
	fields := map[string][]string{
		"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
		"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
		"digitalocean": {"DO_AUTH_TOKEN"},
		"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
		"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
		"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
		"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	}
	return fields[strings.ToLower(strings.TrimSpace(provider))]
}

func (s *Server) adminSSLAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		settings := nestedSettings(sslSettings(s.serverSettings()))
		ssl, _ := settings["ssl"].(map[string]any)
		if ssl == nil {
			ssl = make(map[string]any)
		}
		ssl["certificate_source"] = s.options.CertificateSource
		if ssl["certificate_source"] == "" {
			ssl["certificate_source"] = "none"
		}
		var expiresAt any
		if !s.options.CertificateExpiresAt.IsZero() {
			expiresAt = s.options.CertificateExpiresAt.UTC().Format(time.RFC3339)
		}
		ssl["expires_at"] = expiresAt
		credentials, err := readLetsEncryptDNSCredentials(s.options.ConfigDir)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SSL_SECRETS_UNAVAILABLE", "DNS credentials are unavailable."))
			return
		}
		maskedCredentials := make(map[string]string, len(credentials))
		for name := range credentials {
			maskedCredentials[name] = "********"
		}
		ssl["dns_credentials"] = maskedCredentials
		ssl["last_attempt_at"] = nil
		ssl["last_error_code"] = nil
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"ssl": ssl}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or PATCH."))
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var input struct {
		Settings       map[string]any    `json:"settings"`
		DNSCredentials map[string]string `json:"dns_credentials"`
	}
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil || (input.Settings == nil && input.DNSCredentials == nil) {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid SSL settings object."))
		return
	}
	if input.Settings == nil {
		input.Settings = map[string]any{}
	}
	values := flattenSettings(input.Settings)
	for key := range values {
		if !containsString(sslSettingsKeys, key) {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "The SSL setting is not writable."))
			return
		}
	}
	if domains, ok := values["ssl.letsencrypt.domains"].([]any); ok {
		converted := make([]string, 0, len(domains))
		for _, domain := range domains {
			text, valid := domain.(string)
			if !valid {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Domains must be a list of host names."))
				return
			}
			converted = append(converted, text)
		}
		values["ssl.letsencrypt.domains"] = converted
	}
	if len(values) == 0 && input.DNSCredentials == nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one SSL setting."))
		return
	}
	merged := mergeSettings(sslSettings(s.serverSettings()), values)
	if err := validateSSLSettings(merged); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
		return
	}
	previous := s.serverSettings()
	previousDNSProvider := settingString(sslSettings(previous), "ssl.letsencrypt.dns_provider")
	previousCredentials, err := readLetsEncryptDNSCredentials(s.options.ConfigDir)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SSL_SECRETS_UNAVAILABLE", "DNS credentials are unavailable."))
		return
	}
	credentialsToSave := previousCredentials
	if input.DNSCredentials != nil {
		credentialsToSave = input.DNSCredentials
	}
	if settingString(merged, "ssl.letsencrypt.challenge") == "dns-01" {
		providerName := settingString(merged, "ssl.letsencrypt.dns_provider")
		if providerName == "" {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Choose a DNS provider for DNS-01."))
			return
		}
		if err := appssl.ValidateDNSProvider(providerName, credentialsToSave); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "DNS provider credentials are invalid: "+err.Error()))
			return
		}
	}
	if input.DNSCredentials != nil {
		if err := config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, input.DNSCredentials); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SSL_SECRETS_WRITE_FAILED", "DNS credentials could not be saved."))
			return
		}
		currentDNSProvider := settingString(merged, "ssl.letsencrypt.dns_provider")
		if (!equalDNSCredentials(previousCredentials, input.DNSCredentials) || previousDNSProvider != currentDNSProvider) && s.store != nil {
			if err := s.store.DeleteAppSecret(r.Context(), "dns_validated_at"); err != nil {
				_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
				writeJSON(w, http.StatusServiceUnavailable, apiError("SSL_VALIDATION_STATE_WRITE_FAILED", "DNS credential validation state could not be updated."))
				return
			}
		}
	}
	if len(values) > 0 && (s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil) {
		if input.DNSCredentials != nil {
			_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
		}
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "SSL settings could not be saved."))
		return
	}
	if len(values) > 0 {
		if err := s.applySavedSettings(values); err != nil {
			if input.DNSCredentials != nil {
				_ = config.SaveLetsEncryptDNSCredentials(s.options.ConfigDir, previousCredentials)
			}
			writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_APPLY_FAILED", "SSL settings were saved but could not be applied."))
			return
		}
	}
	restartRequired := false
	if enabled, exists := values["ssl.enabled"]; exists {
		old, _ := previous["ssl.enabled"].(bool)
		restartRequired = enabled.(bool) != old
	}
	status := http.StatusOK
	if input.DNSCredentials != nil {
		status = http.StatusAccepted
	}
	if restartRequired {
		status = http.StatusAccepted
	}
	updated := nestedSettings(mergeSettings(previous, values))
	writeJSON(w, status, map[string]any{"ok": true, "data": map[string]any{"saved": true, "restart_required": restartRequired, "settings": map[string]any{"ssl": updated["ssl"]}}})
}

func (s *Server) adminSSLRenewAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use POST."))
		return
	}
	source := s.options.CertificateSource
	if source != "app" || s.options.RenewCertificate == nil {
		if source == "" {
			source = "none"
		}
		writeJSON(w, http.StatusConflict, apiError("CONFLICT", "The app cannot renew the "+source+" certificate."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	expiresAt, err := s.options.RenewCertificate(ctx)
	if err != nil {
		const errorClass = "ACME_RENEWAL_FAILED"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": map[string]any{"code": "RENEWAL_FAILED", "message": "Certificate renewal timed out.", "class": "TIMEOUT"}})
		} else {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": map[string]any{"code": "RENEWAL_FAILED", "message": "Certificate renewal failed.", "class": errorClass}})
		}
		if s.store != nil {
			_ = s.store.RecordSecurityEvent(context.Background(), "ssl.renewal_failed", fmt.Sprint(admin.ID), clientIP(r), "{\"class\":\""+errorClass+"\"}")
			s.notifyCertificateRenewal(context.Background(), "ssl_renewal_failed", "Certificate renewal failed", "The managed TLS certificate could not be renewed.")
		}
		return
	}
	if expiresAt.IsZero() {
		writeJSON(w, http.StatusBadGateway, apiError("RENEWAL_FAILED", "Renewal completed without a valid certificate expiry."))
		return
	}
	if s.store != nil {
		if err := s.store.RecordSecurityEvent(r.Context(), "ssl.renewed", fmt.Sprint(admin.ID), clientIP(r), "{}"); err != nil {
			slog.Error("record certificate renewal event", "error", err)
		}
		s.notifyCertificateRenewal(r.Context(), "ssl_renewed", "Certificate renewed", "The managed TLS certificate was renewed successfully.")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"renewed": true, "expires_at": expiresAt.UTC().Format(time.RFC3339)}})
}

func (s *Server) notifyCertificateRenewal(ctx context.Context, event, title, message string) {
	admins, err := s.store.EnabledAdmins(ctx)
	if err != nil {
		slog.Error("list administrators for certificate renewal notification", "event", event, "error", err)
		return
	}
	for _, admin := range admins {
		if err := s.createAdminNotificationForAdmin(ctx, storage.Admin{ID: admin.ID, Username: admin.Username, Role: admin.Role}, event, storage.AdminNotification{
			Type: map[string]string{"ssl_renewal_failed": "error", "ssl_renewed": "success"}[event], Title: title, Message: message, Link: "/server/" + s.adminPath + "/ssl",
		}); err != nil {
			slog.Error("create certificate renewal notification", "event", event, "admin_id", admin.ID, "error", err)
		}
	}
}

func mergeSettings(current, updates map[string]any) map[string]any {
	merged := make(map[string]any, len(current)+len(updates))
	for key, value := range current {
		merged[key] = value
	}
	for key, value := range updates {
		merged[key] = value
	}
	return merged
}
