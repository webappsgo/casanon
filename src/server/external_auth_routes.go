package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

type pendingExternalLogin struct {
	identity auth.ExternalIdentity
	csrf     string
	expires  time.Time
}

func (s *Server) externalLoginOptions(r *http.Request) []ExternalLoginOption {
	if s.externalAuth == nil {
		return nil
	}
	options := make([]ExternalLoginOption, 0)
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if !s.externalAuth.FamilyEnabled(family) {
			continue
		}
		for _, provider := range s.externalAuth.Providers(family) {
			if !provider.Enabled {
				continue
			}
			label := provider.DisplayName
			if label == "" {
				label = provider.Name
			}
			path := "/server/auth/" + family + "/" + url.PathEscape(provider.Name)
			options = append(options, ExternalLoginOption{URL: path, Label: translateAdmin(r, "auth.external.continue") + " " + label})
		}
	}
	return options
}

func (s *Server) externalOIDCStart(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if !s.allowExternalLogin(w, r, "oidc:"+provider) {
		return
	}
	if s.externalAuth == nil {
		http.Error(w, "External authentication is unavailable.", http.StatusServiceUnavailable)
		return
	}
	callback := s.externalAuthBaseURL + "/server/auth/oidc/" + url.PathEscape(provider) + "/callback"
	redirect, _, err := s.externalAuth.BeginOIDC(r.Context(), provider, callback)
	if err != nil {
		http.Error(w, "The identity provider could not start sign-in.", http.StatusBadGateway)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Server) externalOIDCCallback(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if r.URL.Query().Get("error") != "" || s.externalAuth == nil {
		http.Error(w, "External sign-in could not be completed.", http.StatusUnauthorized)
		return
	}
	identity, err := s.externalAuth.CompleteOIDC(r.Context(), provider, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		http.Error(w, "External sign-in could not be completed.", http.StatusUnauthorized)
		return
	}
	s.finishExternalIdentity(w, r, identity)
}

func (s *Server) externalLDAPPage(w http.ResponseWriter, r *http.Request) {
	providerName := r.PathValue("provider")
	if !s.externalProviderAvailable("ldap", providerName) {
		http.NotFound(w, r)
		return
	}
	csrf, err := randomHex(32)
	if err != nil {
		http.Error(w, "The sign-in page could not be initialized.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_external_ldap_csrf", Value: csrf, Path: "/server/auth/ldap/" + providerName, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 600})
	var body strings.Builder
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/auth/ldap/%s"><input type="hidden" name="csrf_token" value="%s"><label for="external-username">Username</label><input class="input" id="external-username" name="username" autocomplete="username" required><label for="external-password">Password</label><input class="input" id="external-password" name="password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit">Sign in</button></form>`, html.EscapeString(providerName), html.EscapeString(csrf))
	s.renderPublicPage(w, r, PublicPage{Kind: "external-auth", Title: "Sign in with directory", Lead: "Use your directory account to sign in.", MainHTML: template.HTML(body.String())})
}

func (s *Server) externalLDAPLogin(w http.ResponseWriter, r *http.Request) {
	providerName := r.PathValue("provider")
	if !s.externalProviderAvailable("ldap", providerName) {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The sign-in request is invalid.", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie("casanon_external_ldap_csrf")
	if err != nil || !constantStringEqual(cookie.Value, r.FormValue("csrf_token")) {
		http.Error(w, "The sign-in request could not be verified.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || password == "" || !s.allowExternalLogin(w, r, "ldap:"+providerName) {
		return
	}
	identity, authErr := s.externalAuth.AuthenticateLDAP(r.Context(), providerName, username, password)
	r.Form.Set("password", "")
	if authErr != nil {
		http.Error(w, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	s.finishExternalIdentity(w, r, identity)
}

func (s *Server) externalSAMLStart(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if !s.allowExternalLogin(w, r, "saml:"+provider) {
		return
	}
	if s.externalAuth == nil {
		http.Error(w, "External authentication is unavailable.", http.StatusServiceUnavailable)
		return
	}
	callback := s.externalAuthBaseURL + "/server/auth/saml/" + url.PathEscape(provider) + "/acs"
	redirect, _, err := s.externalAuth.BeginSAML(r.Context(), provider, callback)
	if err != nil {
		http.Error(w, "The identity provider could not start sign-in.", http.StatusBadGateway)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Server) externalSAMLCallback(w http.ResponseWriter, r *http.Request) {
	provider := r.PathValue("provider")
	if s.externalAuth == nil {
		http.Error(w, "External authentication is unavailable.", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	identity, err := s.externalAuth.CompleteSAML(r.Context(), provider, r.FormValue("RelayState"), r)
	if err != nil {
		http.Error(w, "External sign-in could not be completed.", http.StatusUnauthorized)
		return
	}
	s.finishExternalIdentity(w, r, identity)
}

func (s *Server) externalSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if s.externalAuth == nil {
		http.NotFound(w, r)
		return
	}
	metadata, err := s.externalAuth.SAMLMetadata(r.PathValue("provider"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(metadata)
}

func (s *Server) allowExternalLogin(w http.ResponseWriter, r *http.Request, key string) bool {
	allowed, retry := s.loginLimiter.allow(clientIP(r), key, time.Now())
	if !allowed {
		rejectLoginRateLimit(w, r, retry)
		return false
	}
	return true
}

func (s *Server) externalProviderAvailable(family, name string) bool {
	if s.externalAuth == nil || !s.externalAuth.FamilyEnabled(family) {
		return false
	}
	provider, found := s.externalAuth.Provider(family, name)
	return found && provider.Enabled
}

func (s *Server) finishExternalIdentity(w http.ResponseWriter, r *http.Request, identity auth.ExternalIdentity) {
	family, providerName, found := strings.Cut(identity.Source, ":")
	if !found || !s.externalProviderAvailable(family, providerName) || s.store == nil {
		http.Error(w, "External sign-in is unavailable.", http.StatusServiceUnavailable)
		return
	}
	provider, _ := s.externalAuth.Provider(family, providerName)
	_, err := s.store.AdminByExternalIdentity(r.Context(), identity.Source, identity.ExternalID)
	if err == nil {
		admin, err := s.store.SyncExternalAdmin(r.Context(), identity.Source, identity.ExternalID, identity.Groups)
		if err != nil {
			http.Error(w, "External account synchronization is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if !auth.AdminGroupDecision(identity.Groups, provider.AdminGroups) {
			http.Error(w, "Your account is not authorized to administer this server.", http.StatusForbidden)
			return
		}
		s.continueExternalAdminLogin(w, r, admin, identity)
		return
	}
	if err != sql.ErrNoRows {
		http.Error(w, "External account synchronization is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if !auth.AdminGroupDecision(identity.Groups, provider.AdminGroups) {
		http.Error(w, "Your account is not authorized to administer this server.", http.StatusForbidden)
		return
	}
	s.beginExternalUsernameResolution(w, r, identity)
}

func (s *Server) beginExternalUsernameResolution(w http.ResponseWriter, r *http.Request, identity auth.ExternalIdentity) {
	preauth, err := randomHex(32)
	if err != nil {
		http.Error(w, "The account setup could not be initialized.", http.StatusInternalServerError)
		return
	}
	csrf, err := randomHex(32)
	if err != nil {
		http.Error(w, "The account setup could not be initialized.", http.StatusInternalServerError)
		return
	}
	hash := sha256.Sum256([]byte(preauth))
	s.externalPendingMu.Lock()
	now := time.Now()
	for key, pending := range s.externalPending {
		if now.After(pending.expires) {
			delete(s.externalPending, key)
		}
	}
	s.externalPending[hash] = pendingExternalLogin{identity: identity, csrf: csrf, expires: now.Add(5 * time.Minute)}
	s.externalPendingMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "casanon_external_preauth", Value: preauth, Path: "/server/auth/external", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 300})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}

func (s *Server) externalUsernamePage(w http.ResponseWriter, r *http.Request) {
	pending, key, ok := s.pendingExternalFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	_ = key
	candidate := normalizeExternalUsername(pending.identity.Username)
	if candidate == "" {
		candidate = normalizeExternalUsername(pending.identity.Email)
	}
	if candidate == "" {
		candidate = "admin"
	}
	candidate = s.availableExternalUsername(r, candidate)
	var body strings.Builder
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/auth/external/username"><input type="hidden" name="csrf_token" value="%s"><label for="external-admin-username">Local administrator username</label><input class="input" id="external-admin-username" name="username" autocomplete="username" value="%s" required minlength="3" maxlength="64"><label for="external-admin-email">Email address</label><input class="input" id="external-admin-email" name="email" type="email" autocomplete="email" value="%s"><label for="external-admin-password">Local fallback password</label><input class="input" id="external-admin-password" name="password" type="password" autocomplete="new-password" required minlength="12"><label for="external-admin-confirm">Confirm fallback password</label><input class="input" id="external-admin-confirm" name="confirm_password" type="password" autocomplete="new-password" required minlength="12"><button class="btn btn-primary" type="submit">Create administrator account</button></form>`, html.EscapeString(pending.csrf), html.EscapeString(candidate), html.EscapeString(pending.identity.Email))
	s.renderPublicPage(w, r, PublicPage{Kind: "external-auth", Title: "Set up your administrator account", Lead: "Choose a local username and fallback password. The password is stored locally and is not sent to your identity provider.", MainHTML: template.HTML(body.String())})
}

func (s *Server) externalUsernameSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The account setup request is invalid.", http.StatusBadRequest)
		return
	}
	pending, key, ok := s.pendingExternalFromRequest(r)
	if !ok || !constantStringEqual(pending.csrf, r.FormValue("csrf_token")) {
		http.Error(w, "The account setup request could not be verified.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password, confirmation := r.FormValue("password"), r.FormValue("confirm_password")
	emailAddress := strings.TrimSpace(r.FormValue("email"))
	if !validAdminUsername(username) || len(password) < 12 || len(password) > 1024 || password != confirmation {
		r.Form.Set("password", "")
		r.Form.Set("confirm_password", "")
		http.Error(w, "Choose a valid username and matching fallback passwords of at least 12 characters.", http.StatusUnprocessableEntity)
		return
	}
	if emailAddress != "" {
		parsed, err := mail.ParseAddress(emailAddress)
		if err != nil || parsed.Address != emailAddress {
			http.Error(w, "Provide a valid email address.", http.StatusUnprocessableEntity)
			return
		}
	}
	exists, err := s.store.AdminUsernameExists(r.Context(), username)
	if err != nil || exists {
		http.Error(w, "That username is unavailable. Choose another username.", http.StatusConflict)
		return
	}
	passwordHash, err := auth.HashPassword(password)
	r.Form.Set("password", "")
	r.Form.Set("confirm_password", "")
	if err != nil {
		http.Error(w, "The administrator account could not be created.", http.StatusServiceUnavailable)
		return
	}
	admin, err := s.store.CreateExternalAdmin(r.Context(), username, emailAddress, passwordHash, pending.identity.Source, pending.identity.ExternalID, pending.identity.Groups)
	if err != nil {
		http.Error(w, "The administrator account could not be created.", http.StatusConflict)
		return
	}
	s.externalPendingMu.Lock()
	delete(s.externalPending, key)
	s.externalPendingMu.Unlock()
	s.recordExternalLoginEvent(r, admin, "auth.external_admin.created", pending.identity.Source)
	http.SetCookie(w, &http.Cookie{Name: "casanon_external_preauth", Value: "", Path: "/server/auth/external", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.continueExternalAdminLogin(w, r, admin, pending.identity)
}

func (s *Server) pendingExternalFromRequest(r *http.Request) (pendingExternalLogin, [32]byte, bool) {
	cookie, err := r.Cookie("casanon_external_preauth")
	if err != nil || cookie.Value == "" {
		return pendingExternalLogin{}, [32]byte{}, false
	}
	key := sha256.Sum256([]byte(cookie.Value))
	s.externalPendingMu.Lock()
	pending, found := s.externalPending[key]
	if found && time.Now().After(pending.expires) {
		delete(s.externalPending, key)
		found = false
	}
	s.externalPendingMu.Unlock()
	return pending, key, found
}

func (s *Server) availableExternalUsername(r *http.Request, base string) string {
	base = normalizeExternalUsername(base)
	if base == "" {
		base = "admin"
	}
	for attempt := 0; attempt < 20; attempt++ {
		candidate := base
		if attempt > 0 {
			var suffix string
			for retry := 0; retry < 5; retry++ {
				value, err := rand.Int(rand.Reader, big.NewInt(9000))
				if err == nil {
					suffix = strconv.FormatInt(value.Int64()+1000, 10)
					break
				}
			}
			if suffix == "" {
				return ""
			}
			candidate = base + suffix
		}
		if len(candidate) > 64 {
			candidate = strings.TrimRight(candidate[:64], ".-_ ")
		}
		if !validAdminUsername(candidate) {
			continue
		}
		exists, err := s.store.AdminUsernameExists(r.Context(), candidate)
		if err == nil && !exists {
			return candidate
		}
	}
	return ""
}

func normalizeExternalUsername(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(value, "@"))
	if at := strings.IndexByte(value, '@'); at >= 0 {
		value = value[:at]
	}
	value = strings.ToLower(value)
	var normalized strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-' {
			normalized.WriteRune(character)
		}
	}
	return strings.Trim(normalized.String(), ".-_")
}

func (s *Server) createExternalAdminSession(w http.ResponseWriter, r *http.Request, admin storage.Admin, family, source, idpSID, idpSub, encryptedRefreshToken string, mfaUsed *bool) {
	session, err := randomHex(32)
	if err != nil {
		http.Error(w, "Unable to start the session.", http.StatusInternalServerError)
		return
	}
	if !s.csrfSecretReady() {
		http.Error(w, "Unable to start the session.", http.StatusInternalServerError)
		return
	}
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		http.Error(w, "Unable to start the session.", http.StatusInternalServerError)
		return
	}
	if err := s.store.CreateSessionWithOIDCIdentity(r.Context(), admin, session, clientIP(r), r.UserAgent(), family, source, idpSID, idpSub, encryptedRefreshToken); err != nil {
		http.Error(w, "Unable to start the session.", http.StatusInternalServerError)
		return
	}
	s.recordAdminLoginNotification(r, admin, family, mfaUsed)
	s.recordExternalLoginEvent(r, admin, "auth.external_admin.login", source)
	if err := setCSRFToken(s.csrfSecretSnapshot(), w, r); err != nil {
		http.Error(w, "Unable to start the session.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_admin_session", Value: session, Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 30 * 24 * 60 * 60})
	http.SetCookie(w, &http.Cookie{Name: "casanon_admin_csrf", Value: "", Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/server/"+s.adminPath, http.StatusSeeOther)
}

func (s *Server) recordExternalLoginEvent(r *http.Request, admin storage.Admin, action, source string) {
	if s.store == nil {
		return
	}
	_ = s.store.RecordAdminAuditEvent(r.Context(), action, strconv.FormatInt(admin.ID, 10), clientIP(r), admin.Username, "source="+source)
}
