package server

import (
	"context"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

var externalAuthFamilies = []string{"oidc", "ldap", "saml"}

// handleAdminAuthProvider serves the authenticated, no-JavaScript provider
// management pages. The caller has already authorized the administrator.
func (s *Server) handleAdminAuthProvider(w http.ResponseWriter, r *http.Request, admin storage.Admin, route string) bool {
	const root = "security/auth"
	if route != root && !strings.HasPrefix(route, root+"/") {
		return false
	}
	if s.options.ExternalAuth == nil {
		s.renderExternalAuthPage(w, r, admin, externalAuthOverviewData{Problem: authMessage(r, "unavailable")})
		return true
	}
	relative := strings.Trim(strings.TrimPrefix(route, root), "/")
	parts := strings.Split(relative, "/")
	if relative == "" {
		if r.Method != http.MethodGet {
			authMethodNotAllowed(w, r, http.MethodGet)
			return true
		}
		s.renderExternalAuthPage(w, r, admin, externalAuthOverviewData{Saved: r.URL.Query().Get("saved") == "1", Problem: authStatusProblem(r)})
		return true
	}
	family := parts[0]
	if !validExternalAuthFamily(family) {
		http.NotFound(w, r)
		return true
	}
	if len(parts) == 1 {
		if r.Method == http.MethodPost {
			s.handleExternalAuthFamilyAction(w, r, admin, family)
			return true
		}
		if r.Method != http.MethodGet {
			authMethodNotAllowed(w, r, http.MethodGet, http.MethodPost)
			return true
		}
		s.renderExternalAuthFamily(w, r, admin, family, "", auth.ExternalProvider{}, r.URL.Query().Get("saved") == "1", authStatusProblem(r))
		return true
	}
	if len(parts) == 2 && parts[1] == "new" {
		if r.Method == http.MethodPost {
			s.handleExternalAuthProviderAction(w, r, admin, family, "", true)
			return true
		}
		if r.Method != http.MethodGet {
			authMethodNotAllowed(w, r, http.MethodGet, http.MethodPost)
			return true
		}
		defaults := auth.ExternalProvider{Enabled: true, AutoRegister: false, UsernamePolicy: auth.UsernamePolicy{Mode: "prompt_on_first_login", AllowCustom: true}}
		defaults.OIDC.PKCE = true
		defaults.SAML.AutoGenerateCert = true
		s.renderExternalAuthFamily(w, r, admin, family, "new", defaults, false, "")
		return true
	}
	if len(parts) == 2 {
		name, err := url.PathUnescape(parts[1])
		if err != nil || strings.Contains(name, "/") {
			http.NotFound(w, r)
			return true
		}
		if r.Method == http.MethodPost {
			s.handleExternalAuthProviderAction(w, r, admin, family, name, false)
			return true
		}
		if r.Method != http.MethodGet {
			authMethodNotAllowed(w, r, http.MethodGet, http.MethodPost)
			return true
		}
		provider, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			http.NotFound(w, r)
			return true
		}
		s.renderExternalAuthFamily(w, r, admin, family, name, provider, r.URL.Query().Get("saved") == "1" || r.URL.Query().Get("tested") == "1", authStatusProblem(r))
		return true
	}
	http.NotFound(w, r)
	return true
}

func (s *Server) handleExternalAuthFamilyAction(w http.ResponseWriter, r *http.Request, admin storage.Admin, family string) {
	if !s.validExternalAuthAdminCSRF(r) {
		http.Error(w, authMessage(r, "csrf_error"), http.StatusForbidden)
		return
	}
	if r.FormValue("action") != "family_enable" && r.FormValue("action") != "family_disable" {
		http.Error(w, authMessage(r, "invalid_action"), http.StatusBadRequest)
		return
	}
	enabled := r.FormValue("action") == "family_enable"
	if err := s.options.ExternalAuth.SetFamilyEnabled(r.Context(), family, enabled); err != nil {
		s.renderExternalAuthFamily(w, r, admin, family, "", auth.ExternalProvider{}, false, authMessage(r, "save_error"))
		return
	}
	s.recordExternalAuthAudit(r, admin, "auth.provider_family.updated", family, "")
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/"+family+"?saved=1", http.StatusSeeOther)
}

func (s *Server) handleExternalAuthProviderAction(w http.ResponseWriter, r *http.Request, admin storage.Admin, family, name string, creating bool) {
	if !s.validExternalAuthAdminCSRF(r) {
		http.Error(w, authMessage(r, "csrf_error"), http.StatusForbidden)
		return
	}
	action := r.FormValue("action")
	if action == "" {
		action = "save"
	}
	if action == "save" {
		provider, err := externalAuthProviderFromForm(r, family, creating, name)
		if err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, nameOrNew(name), provider, false, authMessage(r, "validation_error"))
			return
		}
		if err := auth.ValidateProvider(family, provider); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, nameOrNew(name), provider, false, authMessage(r, "validation_error"))
			return
		}
		if !creating {
			if existing, found := s.options.ExternalAuth.Provider(family, name); found {
				provider = mergeExternalAuthSecrets(provider, existing, family)
				provider.Enabled = existing.Enabled
			}
		}
		if err := s.options.ExternalAuth.SaveProvider(r.Context(), family, provider); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, nameOrNew(name), provider, false, authMessage(r, "save_error"))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.updated", family, provider.Name)
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/"+family+"/"+url.PathEscape(provider.Name)+"?saved=1", http.StatusSeeOther)
		return
	}
	if name == "" {
		http.Error(w, authMessage(r, "invalid_action"), http.StatusBadRequest)
		return
	}
	switch action {
	case "test":
		provider, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			http.NotFound(w, r)
			return
		}
		if err := s.options.ExternalAuth.TestProvider(r.Context(), family, provider); err != nil {
			s.recordExternalAuthAudit(r, admin, "auth.provider.test_failed", family, name)
			s.renderExternalAuthFamily(w, r, admin, family, name, provider, false, authMessage(r, "test_error"))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.tested", family, name)
		s.renderExternalAuthFamily(w, r, admin, family, name, provider, false, authMessage(r, "test_success"))
	case "test_groups":
		provider, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			http.NotFound(w, r)
			return
		}
		matched := auth.AdminGroupDecision(splitAuthLines(r.FormValue("test_groups")), provider.AdminGroups)
		message := authMessage(r, "group_test_denied")
		if matched {
			message = authMessage(r, "group_test_granted")
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.group_mapping_tested", family, name)
		s.renderExternalAuthFamily(w, r, admin, family, name, provider, false, message)
	case "enable", "disable":
		enabled := action == "enable"
		if err := s.options.ExternalAuth.SetEnabled(r.Context(), family, name, enabled); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "save_error"))
			return
		}
		event := "auth.provider.disabled"
		if enabled {
			event = "auth.provider.enabled"
		}
		s.recordExternalAuthAudit(r, admin, event, family, name)
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/"+family+"/"+url.PathEscape(name)+"?saved=1", http.StatusSeeOther)
	case "delete":
		if r.FormValue("confirm_name") != name {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "delete_confirmation"))
			return
		}
		provider, found := s.options.ExternalAuth.Provider(family, name)
		if !found {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "delete_error"))
			return
		}
		if err := s.options.ExternalAuth.DeleteProvider(r.Context(), family, name); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "delete_error"))
			return
		}
		if family == "saml" || (family == "oidc" && provider.OIDC.RevokeSessionsOnDelete) {
			if s.store != nil {
				if _, err := s.store.DeleteSessionsBySource(r.Context(), family+":"+name); err != nil {
					s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "delete_error"))
					return
				}
			}
		}
		s.recordExternalAuthAudit(r, admin, "auth.provider.deleted", family, name)
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/"+family+"?saved=1", http.StatusSeeOther)
	case "certificate_regenerate":
		if family != "saml" {
			http.Error(w, authMessage(r, "invalid_action"), http.StatusBadRequest)
			return
		}
		if err := s.options.ExternalAuth.RegenerateSAMLCertificate(r.Context(), name); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "certificate_error"))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.saml.certificate_regenerated", family, name)
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/saml/"+url.PathEscape(name)+"?saved=1", http.StatusSeeOther)
	case "certificate_upload":
		if family != "saml" || r.ParseMultipartForm(1<<20) != nil {
			http.Error(w, authMessage(r, "invalid_action"), http.StatusBadRequest)
			return
		}
		certPEM, keyPEM := r.FormValue("sp_certificate"), r.FormValue("sp_private_key")
		if len(certPEM) > 1<<20 || len(keyPEM) > 1<<20 {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "certificate_error"))
			return
		}
		if err := s.options.ExternalAuth.UploadSAMLCertificate(r.Context(), name, certPEM, keyPEM); err != nil {
			s.renderExternalAuthFamily(w, r, admin, family, name, auth.ExternalProvider{}, false, authMessage(r, "certificate_error"))
			return
		}
		s.recordExternalAuthAudit(r, admin, "auth.saml.certificate_uploaded", family, name)
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/auth/saml/"+url.PathEscape(name)+"?saved=1", http.StatusSeeOther)
	default:
		http.Error(w, authMessage(r, "invalid_action"), http.StatusBadRequest)
	}
}

type externalAuthOverviewData struct {
	Saved   bool
	Problem string
}

func (s *Server) renderExternalAuthPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, data externalAuthOverviewData) {
	t := func(key string) string { return i18n.T(preferredLanguage(r), "admin.auth."+key) }
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(t("title")), html.EscapeString(t("overview_lead")))
	writeExternalAuthStatus(&body, data.Problem, data.Saved, t)
	body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(t("applies_to_title")) + `</h2><p>` + html.EscapeString(t("applies_to")) + `</p></section>`)
	if s.options.ExternalAuth == nil {
		body.WriteString(`<section class="section-card"><p>` + html.EscapeString(t("unavailable")) + `</p></section>`)
		s.renderAdminPage(w, r, admin, AdminPageData{Title: t("title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-auth", Status: t("unavailable"), Content: template.HTML(body.String())})
		return
	}
	for _, family := range externalAuthFamilies {
		providers := s.options.ExternalAuth.Providers(family)
		familyTitle := t(family)
		countLabel := t("provider_count")
		enabledLabel := t("enabled")
		disabledLabel := t("disabled")
		state := disabledLabel
		if s.options.ExternalAuth.FamilyEnabled(family) {
			state = enabledLabel
		}
		fmt.Fprintf(&body, `<section class="section-card"><header class="section-heading"><div><h2>%s</h2><p>%s: %d</p></div><a class="btn btn-secondary" href="/server/%s/security/auth/%s">%s</a></header><p>%s: <strong>%s</strong></p><form method="post" action="/server/%s/security/auth/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="family_%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(familyTitle), html.EscapeString(countLabel), len(providers), html.EscapeString(s.adminPath), family, html.EscapeString(t("manage")), html.EscapeString(t("family_status")), html.EscapeString(state), html.EscapeString(s.adminPath), family, html.EscapeString(adminCSRFValue(r)), map[bool]string{true: "disable", false: "enable"}[s.options.ExternalAuth.FamilyEnabled(family)], html.EscapeString(t(map[bool]string{true: "disable_family", false: "enable_family"}[s.options.ExternalAuth.FamilyEnabled(family)])))
		if len(providers) == 0 {
			fmt.Fprintf(&body, `<p class="empty-state">%s</p>`, html.EscapeString(t("empty_providers")))
		} else {
			body.WriteString(`<ul class="list-clean">`)
			for _, provider := range providers {
				status := disabledLabel
				if provider.Enabled {
					status = enabledLabel
				}
				fmt.Fprintf(&body, `<li><a href="/server/%s/security/auth/%s/%s">%s</a><span>%s · %s</span></li>`, html.EscapeString(s.adminPath), family, url.PathEscape(provider.Name), html.EscapeString(provider.DisplayName), html.EscapeString(provider.Name), html.EscapeString(status))
			}
			body.WriteString(`</ul>`)
		}
		fmt.Fprintf(&body, `<p><a class="btn btn-primary" href="/server/%s/security/auth/%s/new">%s</a></p></section>`, html.EscapeString(s.adminPath), family, html.EscapeString(t("add_provider")))
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: t("title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-auth", Status: t("status_loaded"), Content: template.HTML(body.String())})
}

func (s *Server) renderExternalAuthFamily(w http.ResponseWriter, r *http.Request, admin storage.Admin, family, selected string, provider auth.ExternalProvider, saved bool, problem string) {
	t := func(key string) string { return i18n.T(preferredLanguage(r), "admin.auth."+key) }
	familyLabel := t(family)
	list := s.options.ExternalAuth.Providers(family)
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><p><a href="/server/%s/security/auth">%s</a></p><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(s.adminPath), html.EscapeString(t("title")), html.EscapeString(familyLabel), html.EscapeString(t(family+"_lead")))
	writeExternalAuthStatus(&body, problem, saved, t)
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2>`, html.EscapeString(t("providers_heading")))
	if len(list) == 0 {
		fmt.Fprintf(&body, `<p class="empty-state">%s</p>`, html.EscapeString(t("empty_providers")))
	} else {
		body.WriteString(`<ul class="list-clean">`)
		for _, item := range list {
			status := t("disabled")
			if item.Enabled {
				status = t("enabled")
			}
			fmt.Fprintf(&body, `<li><a href="/server/%s/security/auth/%s/%s">%s</a><span>%s · %s</span></li>`, html.EscapeString(s.adminPath), family, url.PathEscape(item.Name), html.EscapeString(item.DisplayName), html.EscapeString(item.Name), html.EscapeString(status))
		}
		body.WriteString(`</ul>`)
	}
	fmt.Fprintf(&body, `<a class="btn btn-primary" href="/server/%s/security/auth/%s/new">%s</a></section>`, html.EscapeString(s.adminPath), family, html.EscapeString(t("add_provider")))
	if selected != "" {
		isNew := selected == "new"
		formAction := "/server/" + s.adminPath + "/security/auth/" + family + "/" + selected
		if isNew {
			formAction = "/server/" + s.adminPath + "/security/auth/" + family + "/new"
		}
		writeExternalAuthProviderForm(&body, r, s.adminPath, family, selected, formAction, provider, isNew, t)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: familyLabel, Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-auth", Status: t("status_loaded"), Content: template.HTML(body.String())})
}

func writeExternalAuthProviderForm(body *strings.Builder, r *http.Request, adminPath, family, selected, action string, provider auth.ExternalProvider, isNew bool, t func(string) string) {
	titleKey := "edit_provider"
	if isNew {
		titleKey = "new_provider"
	}
	fmt.Fprintf(body, `<form class="stack" method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="save"><section class="section-card"><h2>%s</h2>`, html.EscapeString(action), html.EscapeString(adminCSRFValue(r)), html.EscapeString(t(titleKey)))
	writeAuthTextField(body, "provider-name", "name", t("provider_name"), provider.Name, "text", true, isNew)
	writeAuthTextField(body, "provider-display-name", "display_name", t("display_name"), provider.DisplayName, "text", true, false)
	writeAuthTextField(body, "provider-admin-groups", "admin_groups", t("admin_groups"), strings.Join(provider.AdminGroups, "\n"), "textarea", false, false)
	writeAuthTextField(body, "provider-role-mapping", "role_mapping", t("role_mapping"), flattenRoleMapping(provider.RoleMapping), "textarea", false, false)
	writeAuthTextField(body, "provider-claims-mapping", "claims_mapping", t("claims_mapping"), flattenStringMap(provider.ClaimsMapping), "textarea", false, false)
	writeAuthTextField(body, "provider-username-mode", "username_mode", t("username_mode"), provider.UsernamePolicy.Mode, "username_mode", false, false)
	writeAuthCheck(body, "provider-username-custom", "allow_custom_username", t("allow_custom_username"), provider.UsernamePolicy.AllowCustom)
	body.WriteString(`<input type="hidden" name="auto_register" value="false">`)
	fmt.Fprintf(body, `<label class="checkbox-row"><input type="checkbox" name="auto_register" value="true"%s> %s</label>`, authChecked(provider.AutoRegister), html.EscapeString(t("auto_register")))
	switch family {
	case "oidc":
		writeAuthTextField(body, "oidc-issuer", "issuer", t("issuer"), provider.OIDC.Issuer, "url", true, false)
		writeAuthTextField(body, "oidc-client-id", "client_id", t("client_id"), provider.OIDC.ClientID, "text", true, false)
		writeAuthTextField(body, "oidc-client-secret", "client_secret", t("client_secret"), "", "password", false, false)
		writeAuthTextField(body, "oidc-scopes", "scopes", t("scopes"), strings.Join(provider.OIDC.Scopes, " "), "text", false, false)
		writeAuthTextField(body, "oidc-groups-claim", "groups_claim", t("groups_claim"), provider.OIDC.GroupsClaim, "text", false, false)
		writeAuthTextField(body, "oidc-clock-skew", "clock_skew", t("clock_skew"), provider.OIDC.ClockSkew.String(), "text", false, false)
		writeAuthTextField(body, "oidc-discovery-cache", "discovery_cache_ttl", t("discovery_cache_ttl"), provider.OIDC.DiscoveryCacheTTL.String(), "text", false, false)
		writeAuthCheck(body, "oidc-pkce", "pkce", t("pkce"), provider.OIDC.PKCE)
		writeAuthCheck(body, "oidc-rp-logout", "rp_initiated_logout", t("rp_initiated_logout"), provider.OIDC.RPInitiatedLogout)
		writeAuthCheck(body, "oidc-backchannel", "backchannel_logout", t("backchannel_logout"), provider.OIDC.BackchannelLogout)
	case "ldap":
		writeAuthTextField(body, "ldap-server", "server", t("ldap_server"), provider.LDAP.Server, "url", true, false)
		writeAuthTextField(body, "ldap-bind-dn", "bind_dn", t("bind_dn"), provider.LDAP.BindDN, "text", false, false)
		writeAuthTextField(body, "ldap-bind-password", "bind_password", t("bind_password"), "", "password", false, false)
		writeAuthTextField(body, "ldap-base-dn", "base_dn", t("base_dn"), provider.LDAP.BaseDN, "text", true, false)
		writeAuthTextField(body, "ldap-user-filter", "user_filter", t("user_filter"), provider.LDAP.UserFilter, "text", true, false)
		writeAuthTextField(body, "ldap-tls-mode", "tls_mode", t("tls_mode"), provider.LDAP.TLSMode, "tls_mode", true, false)
		writeAuthTextField(body, "ldap-attributes", "attributes", t("attributes"), flattenStringMap(provider.LDAP.Attributes), "textarea", false, false)
		writeAuthTextField(body, "ldap-failover", "failover_servers", t("failover_servers"), strings.Join(provider.LDAP.FailoverServers, "\n"), "textarea", false, false)
		writeAuthTextField(body, "ldap-connect-timeout", "connect_timeout", t("connect_timeout"), provider.LDAP.ConnectTimeout.String(), "text", false, false)
		writeAuthTextField(body, "ldap-request-timeout", "request_timeout", t("request_timeout"), provider.LDAP.RequestTimeout.String(), "text", false, false)
		writeAuthTextField(body, "ldap-page-size", "page_size", t("page_size"), fmt.Sprint(provider.LDAP.PageSize), "number", false, false)
		writeAuthCheck(body, "ldap-tls-verify", "tls_verify", t("tls_verify"), provider.LDAP.TLSVerify)
		writeAuthCheck(body, "ldap-follow-referrals", "follow_referrals", t("follow_referrals"), provider.LDAP.FollowReferrals)
		writeAuthCheck(body, "ldap-nested-groups", "nested_groups", t("nested_groups"), provider.LDAP.NestedGroups)
	case "saml":
		writeAuthTextField(body, "saml-metadata-url", "metadata_url", t("metadata_url"), provider.SAML.IDPMetadataURL, "url", false, false)
		writeAuthTextField(body, "saml-metadata-xml", "metadata_xml", t("metadata_xml"), provider.SAML.IDPMetadataXML, "textarea", false, false)
		writeAuthTextField(body, "saml-sp-entity-id", "sp_entity_id", t("sp_entity_id"), provider.SAML.SPEntityID, "url", false, false)
		writeAuthTextField(body, "saml-acs-url", "acs_url", t("acs_url"), provider.SAML.ACSURL, "url", false, false)
		writeAuthTextField(body, "saml-nameid-format", "nameid_format", t("nameid_format"), provider.SAML.NameIDFormat, "text", false, false)
		writeAuthTextField(body, "saml-attributes", "attributes", t("attributes"), flattenStringMap(provider.SAML.AttributeMapping), "textarea", false, false)
		writeAuthCheck(body, "saml-sign-requests", "sign_requests", t("sign_requests"), provider.SAML.SignRequests)
		writeAuthCheck(body, "saml-auto-cert", "auto_generate_cert", t("auto_generate_cert"), provider.SAML.AutoGenerateCert)
		writeAuthCheck(body, "saml-slo-enabled", "slo_enabled", t("slo_enabled"), provider.SAML.SLOEnabled)
		writeAuthCheck(body, "saml-idp-initiated", "allow_idp_initiated", t("allow_idp_initiated"), provider.SAML.AllowIDPInitiated)
		writeAuthTextField(body, "saml-idp-slo-url", "idp_slo_url", t("idp_slo_url"), provider.SAML.IDPSLOURL, "url", false, false)
		writeAuthTextField(body, "saml-clock-skew", "clock_skew", t("clock_skew"), provider.SAML.ClockSkew.String(), "text", false, false)
	}
	fmt.Fprintf(body, `<button class="btn btn-primary" type="submit">%s</button></section></form>`, html.EscapeString(t("save_provider")))
	if !isNew {
		body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(t("provider_actions")) + `</h2>`)
		writeProviderActionForm(body, adminPath, family, selected, adminCSRFValue(r), "test", t("test_provider"), "btn btn-secondary")
		if provider.Enabled {
			writeProviderActionForm(body, adminPath, family, selected, adminCSRFValue(r), "disable", t("disable_provider"), "btn btn-secondary")
		} else {
			writeProviderActionForm(body, adminPath, family, selected, adminCSRFValue(r), "enable", t("enable_provider"), "btn btn-secondary")
		}
		fmt.Fprintf(body, `<form class="stack" method="post" action="/server/%s/security/auth/%s/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="delete"><label for="auth-delete-confirm">%s</label><input class="input" id="auth-delete-confirm" name="confirm_name" autocomplete="off" required><button class="btn btn-danger" type="submit">%s</button></form>`, html.EscapeString(adminPath), family, url.PathEscape(selected), html.EscapeString(adminCSRFValue(r)), html.EscapeString(t("delete_confirm_label")), html.EscapeString(t("delete_provider")))
		if family == "saml" {
			fmt.Fprintf(body, `<p><a class="btn btn-secondary" href="/server/auth/saml/%s/metadata">%s</a></p>`, url.PathEscape(selected), html.EscapeString(t("download_metadata")))
			fmt.Fprintf(body, `<p>%s</p>`, html.EscapeString(t("saml_certificate_note")))
			writeProviderActionForm(body, adminPath, family, selected, adminCSRFValue(r), "certificate_regenerate", t("regenerate_certificate"), "btn btn-secondary")
			fmt.Fprintf(body, `<form class="stack" enctype="multipart/form-data" method="post" action="/server/%s/security/auth/saml/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="certificate_upload"><label for="saml-sp-certificate">%s</label><textarea class="input" id="saml-sp-certificate" name="sp_certificate" rows="5" required></textarea><label for="saml-sp-private-key">%s</label><textarea class="input" id="saml-sp-private-key" name="sp_private_key" rows="5" required autocomplete="off"></textarea><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(adminPath), url.PathEscape(selected), html.EscapeString(adminCSRFValue(r)), html.EscapeString(t("sp_certificate")), html.EscapeString(t("sp_private_key")), html.EscapeString(t("upload_certificate")))
		}
		body.WriteString(`</section>`)
		fmt.Fprintf(body, `<section class="section-card"><h2>%s</h2><form class="stack" method="post" action="/server/%s/security/auth/%s/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="test_groups"><label for="auth-groups-test">%s</label><textarea class="input" id="auth-groups-test" name="test_groups" rows="4"></textarea><p class="field-help">%s</p><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(t("group_test_title")), html.EscapeString(adminPath), family, url.PathEscape(selected), html.EscapeString(adminCSRFValue(r)), html.EscapeString(t("groups")), html.EscapeString(t("group_test_help")), html.EscapeString(t("test_group_mapping")))
	}
}

func externalAuthProviderFromForm(r *http.Request, family string, creating bool, existingName string) (auth.ExternalProvider, error) {
	if err := r.ParseForm(); err != nil {
		return auth.ExternalProvider{}, err
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if !creating {
		name = existingName
	}
	provider := auth.ExternalProvider{
		Name: name, DisplayName: strings.TrimSpace(r.FormValue("display_name")), Enabled: true,
		AutoRegister: containsValue(r.Form["auto_register"], "true"), AdminGroups: splitAuthLines(r.FormValue("admin_groups")),
		RoleMapping:    parseRoleMapping(r.FormValue("role_mapping")),
		UsernamePolicy: auth.UsernamePolicy{Mode: r.FormValue("username_mode"), AllowCustom: true},
	}
	if provider.UsernamePolicy.Mode == "" {
		provider.UsernamePolicy.Mode = "prompt_on_first_login"
	}
	switch family {
	case "oidc":
		provider.OIDC.Issuer = strings.TrimSpace(r.FormValue("issuer"))
		provider.OIDC.ClientID = strings.TrimSpace(r.FormValue("client_id"))
		provider.OIDC.ClientSecret = r.FormValue("client_secret")
		provider.OIDC.Scopes = strings.Fields(r.FormValue("scopes"))
		provider.OIDC.GroupsClaim = strings.TrimSpace(r.FormValue("groups_claim"))
		provider.OIDC.PKCE = containsValue(r.Form["pkce"], "true")
		provider.OIDC.ClockSkew = parseExternalDuration(r.FormValue("clock_skew"))
		provider.OIDC.DiscoveryCacheTTL = parseExternalDuration(r.FormValue("discovery_cache_ttl"))
		provider.OIDC.RPInitiatedLogout = containsValue(r.Form["rp_initiated_logout"], "true")
		provider.OIDC.BackchannelLogout = containsValue(r.Form["backchannel_logout"], "true")
	case "ldap":
		provider.LDAP.Server = strings.TrimSpace(r.FormValue("server"))
		provider.LDAP.BindDN = strings.TrimSpace(r.FormValue("bind_dn"))
		provider.LDAP.BindPassword = r.FormValue("bind_password")
		provider.LDAP.BaseDN = strings.TrimSpace(r.FormValue("base_dn"))
		provider.LDAP.UserFilter = strings.TrimSpace(r.FormValue("user_filter"))
		provider.LDAP.TLSMode = strings.TrimSpace(r.FormValue("tls_mode"))
		provider.LDAP.TLSVerify = containsValue(r.Form["tls_verify"], "true")
		provider.LDAP.Attributes = parseStringMap(r.FormValue("attributes"))
		provider.LDAP.FailoverServers = splitAuthLines(r.FormValue("failover_servers"))
		provider.LDAP.ConnectTimeout = parseExternalDuration(r.FormValue("connect_timeout"))
		provider.LDAP.RequestTimeout = parseExternalDuration(r.FormValue("request_timeout"))
		provider.LDAP.PageSize = uint32(parseExternalInt(r.FormValue("page_size")))
		provider.LDAP.FollowReferrals = containsValue(r.Form["follow_referrals"], "true")
		provider.LDAP.NestedGroups = containsValue(r.Form["nested_groups"], "true")
	case "saml":
		provider.SAML.IDPMetadataURL = strings.TrimSpace(r.FormValue("metadata_url"))
		provider.SAML.IDPMetadataXML = strings.TrimSpace(r.FormValue("metadata_xml"))
		provider.SAML.SPEntityID = strings.TrimSpace(r.FormValue("sp_entity_id"))
		provider.SAML.ACSURL = strings.TrimSpace(r.FormValue("acs_url"))
		provider.SAML.NameIDFormat = strings.TrimSpace(r.FormValue("nameid_format"))
		provider.SAML.AttributeMapping = parseStringMap(r.FormValue("attributes"))
		provider.SAML.SignRequests = containsValue(r.Form["sign_requests"], "true")
		provider.SAML.AutoGenerateCert = containsValue(r.Form["auto_generate_cert"], "true")
		provider.SAML.SLOEnabled = containsValue(r.Form["slo_enabled"], "true")
		provider.SAML.AllowIDPInitiated = containsValue(r.Form["allow_idp_initiated"], "true")
		provider.SAML.IDPSLOURL = strings.TrimSpace(r.FormValue("idp_slo_url"))
		provider.SAML.ClockSkew = parseExternalDuration(r.FormValue("clock_skew"))
	}
	provider.UsernamePolicy.AllowCustom = containsValue(r.Form["allow_custom_username"], "true")
	return provider, nil
}

func mergeExternalAuthSecrets(submitted, existing auth.ExternalProvider, family string) auth.ExternalProvider {
	switch family {
	case "oidc":
		if submitted.OIDC.ClientSecret == "" {
			submitted.OIDC.ClientSecret = existing.OIDC.ClientSecret
		}
	case "ldap":
		if submitted.LDAP.BindPassword == "" {
			submitted.LDAP.BindPassword = existing.LDAP.BindPassword
		}
	case "saml":
		submitted.SAML.SPPrivateKeyPEM = existing.SAML.SPPrivateKeyPEM
		submitted.SAML.SPCertificatePEM = existing.SAML.SPCertificatePEM
	}
	return submitted
}

func writeAuthTextField(body *strings.Builder, id, name, label, value, kind string, required, readonly bool) {
	if kind == "textarea" {
		fmt.Fprintf(body, `<div class="form-field"><label for="%s">%s</label><textarea class="input" id="%s" name="%s" rows="5"%s>%s</textarea></div>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), authRequired(required), html.EscapeString(value))
		return
	}
	if kind == "username_mode" || kind == "tls_mode" {
		var options []struct{ value, label string }
		if kind == "username_mode" {
			options = []struct{ value, label string }{{"prompt_on_first_login", "Prompt on first login"}, {"reject_if_conflict", "Reject if the username conflicts"}}
		} else {
			options = []struct{ value, label string }{{"starttls", "STARTTLS"}, {"ldaps", "LDAPS"}, {"none", "None (localhost only)"}}
		}
		fmt.Fprintf(body, `<div class="form-field"><label for="%s">%s</label><select class="input" id="%s" name="%s"%s>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), authRequired(required))
		for _, option := range options {
			selected := ""
			if value == option.value {
				selected = " selected"
			}
			fmt.Fprintf(body, `<option value="%s"%s>%s</option>`, option.value, selected, html.EscapeString(option.label))
		}
		body.WriteString(`</select></div>`)
		return
	}
	typeAttr := kind
	if typeAttr == "" {
		typeAttr = "text"
	}
	readOnlyAttr := ""
	if readonly {
		readOnlyAttr = " readonly"
	}
	fmt.Fprintf(body, `<div class="form-field"><label for="%s">%s</label><input class="input" id="%s" name="%s" type="%s" value="%s"%s%s></div>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), html.EscapeString(typeAttr), html.EscapeString(value), authRequired(required), readOnlyAttr)
}

func writeAuthCheck(body *strings.Builder, id, name, label string, checked bool) {
	fmt.Fprintf(body, `<input type="hidden" name="%s" value="false"><label class="checkbox-row"><input id="%s" type="checkbox" name="%s" value="true"%s> %s</label>`, html.EscapeString(name), html.EscapeString(id), html.EscapeString(name), authChecked(checked), html.EscapeString(label))
}

func writeProviderActionForm(body *strings.Builder, adminPath, family, name, csrf, action, label, buttonClass string) {
	fmt.Fprintf(body, `<form method="post" action="/server/%s/security/auth/%s/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="%s"><button class="%s" type="submit">%s</button></form>`, html.EscapeString(adminPath), family, url.PathEscape(name), html.EscapeString(csrf), action, buttonClass, html.EscapeString(label))
}

func writeExternalAuthStatus(body *strings.Builder, problem string, saved bool, t func(string) string) {
	if problem != "" {
		fmt.Fprintf(body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	} else if saved {
		fmt.Fprintf(body, `<p class="status-banner status-success" role="status">%s</p>`, html.EscapeString(t("saved")))
	}
}

func authStatusProblem(r *http.Request) string {
	key := r.URL.Query().Get("status")
	if key == "" {
		return ""
	}
	if key == "tested" {
		return authMessage(r, "test_success")
	}
	return authMessage(r, "save_error")
}

func authMessage(r *http.Request, key string) string {
	return i18n.T(preferredLanguage(r), "admin.auth."+key)
}

func validExternalAuthFamily(family string) bool {
	return family == "oidc" || family == "ldap" || family == "saml"
}

func authMethodNotAllowed(w http.ResponseWriter, r *http.Request, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) validExternalAuthAdminCSRF(r *http.Request) bool {
	return s.validAdminCSRF(r)
}

func (s *Server) recordExternalAuthAudit(r *http.Request, admin storage.Admin, action, family, provider string) {
	if s.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), authAuditTimeout)
	defer cancel()
	details := "family=" + family
	if provider != "" {
		details += " provider=" + provider
	}
	_ = s.store.RecordAdminAuditEvent(ctx, action, fmt.Sprint(admin.ID), clientIP(r), provider, details)
}

const authAuditTimeout = 2 * time.Second

func splitAuthLines(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

func flattenStringMap(values map[string]string) string {
	var body strings.Builder
	for key, value := range values {
		fmt.Fprintf(&body, "%s: %s\n", key, value)
	}
	return strings.TrimSpace(body.String())
}

func parseStringMap(value string) map[string]string {
	result := make(map[string]string)
	for _, line := range splitAuthLines(value) {
		key, item, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(key) != "" && strings.TrimSpace(item) != "" {
			result[strings.TrimSpace(key)] = strings.TrimSpace(item)
		}
	}
	return result
}

func flattenRoleMapping(values map[string][]string) string {
	var body strings.Builder
	for _, role := range []string{"admin", "moderator", "user"} {
		for _, group := range values[role] {
			fmt.Fprintf(&body, "%s: %s\n", role, group)
		}
	}
	return strings.TrimSpace(body.String())
}

func parseRoleMapping(value string) map[string][]string {
	result := make(map[string][]string)
	for _, line := range splitAuthLines(value) {
		role, group, ok := strings.Cut(line, ":")
		role, group = strings.TrimSpace(role), strings.TrimSpace(group)
		if ok && group != "" && (role == "admin" || role == "moderator" || role == "user") {
			result[role] = append(result[role], group)
		}
	}
	return result
}

func nameOrNew(name string) string {
	if name == "" {
		return "new"
	}
	return name
}

func authChecked(value bool) string {
	if value {
		return " checked"
	}
	return ""
}

func authRequired(value bool) string {
	if value {
		return " required"
	}
	return ""
}

func parseExternalDuration(value string) time.Duration {
	if strings.TrimSpace(value) == "" {
		return 0
	}
	duration, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || duration < 0 {
		return -1
	}
	return duration
}

func parseExternalInt(value string) int {
	var parsed int
	if _, err := fmt.Sscan(strings.TrimSpace(value), &parsed); err != nil || parsed < 0 {
		return 0
	}
	return parsed
}
