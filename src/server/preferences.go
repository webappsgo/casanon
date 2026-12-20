package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const preferencesCSRFPath = "/server/preferences"

func (s *Server) renderPublicPage(w http.ResponseWriter, r *http.Request, content PublicPage) {
	s.renderPublicPageStatus(w, r, content, http.StatusOK)
}

func (s *Server) renderPublicPageStatus(w http.ResponseWriter, r *http.Request, content PublicPage, status int) {
	if !s.csrfSecretReady() {
		http.Error(w, "Page security could not be initialized.", http.StatusServiceUnavailable)
		return
	}
	csrf, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if err != nil {
		http.Error(w, "Page security could not be initialized.", http.StatusInternalServerError)
		return
	}
	content.Version = s.options.Version
	s.settingsMu.RLock()
	trackingCfg := trackingConfigFromSettings(s.options.ServerSettings)
	s.settingsMu.RUnlock()
	content.TrackingType, content.TrackingID, content.TrackingURL = trackingCfg.Type, trackingCfg.ID, trackingCfg.URL
	s.applyPageBranding(r, &content)
	content.AssetStamp = buildAssetStamp(s.options.Version, s.options.Commit)
	content.RuntimeAssetStamp = s.runtimeCSSAssetStamp()
	_, content.ToastDuration, content.ToastWarningDuration = s.runtimeCSSValues()
	content.ToastPosition = s.toastPosition()
	content.Announcements = s.activeAnnouncements(r)
	privacySettings := s.adminPrivacySettings()
	content.ConsentBannerEnabled, _ = privacySettings["privacy.consent.show_until_acknowledged"].(bool)
	content.ConsentDataSold, _ = privacySettings["privacy.data.sold"].(bool)
	content.CCPAControlVisible = content.ConsentDataSold
	content.CCPAOptedOut = ccpaOptOut(r)
	content.ConsentMessage, _ = privacySettings["privacy.consent.message"].(string)
	content.ConsentMessageIfSold, _ = privacySettings["privacy.consent.message_if_sold"].(string)
	content.ConsentPolicyText, _ = privacySettings["privacy.consent.policy_text"].(string)
	content.ConsentPolicyURL, _ = privacySettings["privacy.consent.policy_url"].(string)
	content.ConsentPolicyVersion, _ = privacySettings["privacy.consent.policy_version"].(string)
	content.ConsentDeclineText, _ = privacySettings["privacy.consent.buttons_decline"].(string)
	content.ConsentAcceptText, _ = privacySettings["privacy.consent.buttons_accept"].(string)
	content.ConsentPreferencesEnabled, _ = privacySettings["privacy.consent.show_preferences"].(bool)
	content.ConsentPreferencesText, _ = privacySettings["privacy.consent.preferences_text"].(string)
	content.BuildDate = humanBuildDate(s.options.BuildDate)
	tor := s.currentTorFeature()
	if s.options.TorExpose && tor.Enabled && tor.Running && tor.Hostname != "" {
		content.TorOnionAddress = tor.Hostname
	}
	i2p := s.currentI2PFeature()
	if s.options.I2PExpose && i2p.Enabled && i2p.Running && i2p.Hostname != "" {
		content.I2PAddress = i2p.Hostname
	}
	s.applyOperatorBranding(r, &content)
	s.addOnionLocation(w, r, status)
	RenderPublicPageStatus(w, r, content, csrf, status)
}

func issueCSRF(secret []byte, w http.ResponseWriter, r *http.Request) (string, error) {
	if cookie, err := r.Cookie("csrf_token"); err == nil && validCSRF(secret, cookie.Value, cookie.Value) {
		return cookie.Value, nil
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	token := signCSRF(secret, base64.RawURLEncoding.EncodeToString(nonce))
	http.SetCookie(w, &http.Cookie{
		Name: "csrf_token", Value: token, Path: "/",
		HttpOnly: false, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
	attachRequestCookie(r, "csrf_token", token)
	return token, nil
}

func setCSRFToken(secret []byte, w http.ResponseWriter, r *http.Request) error {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	token := signCSRF(secret, base64.RawURLEncoding.EncodeToString(nonce))
	http.SetCookie(w, &http.Cookie{
		Name: "csrf_token", Value: token, Path: "/",
		HttpOnly: false, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
	attachRequestCookie(r, "csrf_token", token)
	return nil
}

func attachRequestCookie(r *http.Request, name, value string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, cookie := range cookies {
		if cookie.Name != name {
			r.AddCookie(cookie)
		}
	}
	r.AddCookie(&http.Cookie{Name: name, Value: value})
}

func (s *Server) preferences(w http.ResponseWriter, r *http.Request) {
	s.renderPublicPage(w, r, PreferencesPage(s.options.Version, humanBuildDate(s.options.BuildDate)))
}

func (s *Server) savePreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginRequest(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if !s.csrfSecretReady() {
		http.Error(w, "Preferences are temporarily unavailable.", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	csrfCookie, err := r.Cookie("csrf_token")
	if err != nil || !s.csrfTokenValid(csrfCookie.Value, r.FormValue("csrf_token")) {
		s.logCSRFFailure(r, "token_validation_failed")
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if r.FormValue("action") == "reset" {
		for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "casanon_build"} {
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		}
		w.Header().Set("Clear-Site-Data", `"storage"`)
		http.Redirect(w, r, safeConsentReturnPath(r), http.StatusSeeOther)
		return
	}
	theme := r.FormValue("theme")
	validTheme := theme == "dark" || theme == "light" || theme == "auto"
	next := safeConsentReturnPath(r)
	consent, consentErr := r.Cookie("cookie_consent")
	previous := consentState{}
	if consentErr == nil {
		previous = decodeConsentCookie(consent.Value)
	}
	current := previous
	if r.FormValue("consent_form") == "1" {
		current = consentState{Essential: true, Preferences: r.FormValue("consent_preferences") == "on", Analytics: r.FormValue("consent_analytics") == "on", PolicyVersion: s.consentPolicyVersion(), Timestamp: time.Now().Unix()}
		settings := s.adminPrivacySettings()
		preferencesEnabled, _ := settings["privacy.cookies.preferences_enabled"].(bool)
		analyticsEnabled, _ := settings["privacy.cookies.analytics_enabled"].(bool)
		current.Preferences = current.Preferences && preferencesEnabled
		current.Analytics = current.Analytics && analyticsEnabled
		dataSold, _ := settings["privacy.data.sold"].(bool)
		if dataSold {
			if r.Header.Get("Sec-GPC") == "1" || r.FormValue("ccpa_opt_out") == "on" {
				current.Preferences, current.Analytics = false, false
				writeCCPAOptOutCookie(w, r, true)
			} else {
				writeCCPAOptOutCookie(w, r, false)
			}
		}
		if encoded, marshalErr := json.Marshal(current); marshalErr == nil {
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		} else {
			http.Error(w, "Consent could not be saved.", http.StatusInternalServerError)
			return
		}
	}
	if previous.Preferences && (!current.Preferences || (previous.Analytics && !current.Analytics)) {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	if previous.Preferences && !current.Preferences {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	}
	if !current.Essential || !current.Preferences {
		target, _ := url.Parse(next)
		query := target.Query()
		query.Set("consent_required", "1")
		target.RawQuery = query.Encode()
		http.Redirect(w, r, target.String(), http.StatusSeeOther)
		return
	}
	if validTheme {
		http.SetCookie(w, &http.Cookie{
			Name: "theme", Value: theme, Path: "/", MaxAge: 365 * 24 * 60 * 60, HttpOnly: true,
			Secure: secureCookie(r), SameSite: http.SameSiteLaxMode,
		})
	}
	if r.FormValue("lang") == "en" {
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "en", Path: "/", MaxAge: 365 * 24 * 60 * 60, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) saveConsent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginRequest(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if !s.csrfSecretReady() {
		http.Error(w, "Consent is temporarily unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The consent choice is invalid.", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil || !s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token")) {
		s.logCSRFFailure(r, "token_validation_failed")
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	state := consentState{Essential: true, PolicyVersion: s.consentPolicyVersion(), Timestamp: time.Now().Unix()}
	settings := s.adminPrivacySettings()
	preferencesEnabled, _ := settings["privacy.cookies.preferences_enabled"].(bool)
	analyticsEnabled, _ := settings["privacy.cookies.analytics_enabled"].(bool)
	previous := consentState{}
	if existing, err := r.Cookie("cookie_consent"); err == nil {
		previous = decodeConsentCookie(existing.Value)
	}
	switch r.FormValue("choice") {
	case "accept":
		state.Preferences = preferencesEnabled
		state.Analytics = analyticsEnabled
	case "decline":
	case "save":
		state.Preferences = r.FormValue("consent_preferences") == "on" && preferencesEnabled
		state.Analytics = r.FormValue("consent_analytics") == "on" && analyticsEnabled
	default:
		http.Error(w, "Choose accept, decline, or save.", http.StatusBadRequest)
		return
	}
	dataSold, _ := settings["privacy.data.sold"].(bool)
	if dataSold && r.Header.Get("Sec-GPC") == "1" {
		state.Preferences, state.Analytics = false, false
		writeCCPAOptOutCookie(w, r, true)
	}
	if previous.Preferences && (!state.Preferences || (previous.Analytics && !state.Analytics)) {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	if previous.Preferences && !state.Preferences {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		http.Error(w, "Consent could not be saved.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	next := safeConsentReturnPath(r)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) gpcOptOutMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-GPC") == "1" {
			settings := s.adminPrivacySettings()
			dataSold, _ := settings["privacy.data.sold"].(bool)
			if dataSold {
				ccpaCookie, ccpaErr := r.Cookie("ccpa_opt_out")
				consentCookie, consentErr := r.Cookie("cookie_consent")
				consent := consentState{}
				if consentErr == nil {
					consent = decodeConsentCookie(consentCookie.Value)
				}
				if ccpaErr != nil || ccpaCookie.Value != "true" || consent.Preferences || consent.Analytics {
					writeCCPAOptOutCookie(w, r, true)
					downgradeConsent(w, r, s.consentPolicyVersion())
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) saveCCPA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	settings := s.adminPrivacySettings()
	dataSold, _ := settings["privacy.data.sold"].(bool)
	if !dataSold {
		http.NotFound(w, r)
		return
	}
	if !sameOriginRequest(r) || !s.csrfSecretReady() {
		http.Error(w, "The privacy choice could not be verified.", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The privacy choice is invalid.", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil || !s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token")) {
		s.logCSRFFailure(r, "token_validation_failed")
		http.Error(w, "The privacy choice could not be verified.", http.StatusForbidden)
		return
	}
	optOut := r.FormValue("ccpa_opt_out") == "on" || r.Header.Get("Sec-GPC") == "1"
	writeCCPAOptOutCookie(w, r, optOut)
	if optOut {
		downgradeConsent(w, r, s.consentPolicyVersion())
	}
	http.Redirect(w, r, "/server/privacy#ccpa-opt-out", http.StatusSeeOther)
}

func ccpaOptOut(r *http.Request) bool {
	if r.Header.Get("Sec-GPC") == "1" {
		return true
	}
	cookie, err := r.Cookie("ccpa_opt_out")
	return err == nil && cookie.Value == "true"
}

func writeCCPAOptOutCookie(w http.ResponseWriter, r *http.Request, optedOut bool) {
	if optedOut {
		http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
}

func downgradeConsent(w http.ResponseWriter, r *http.Request, policyVersion string) {
	state := consentState{Essential: true, PolicyVersion: policyVersion, Timestamp: time.Now().Unix()}
	if encoded, err := json.Marshal(state); err == nil {
		http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
	}
}

type consentState struct {
	Essential     bool   `json:"essential"`
	Preferences   bool   `json:"preferences"`
	Analytics     bool   `json:"analytics"`
	PolicyVersion string `json:"policy_version,omitempty"`
	Timestamp     int64  `json:"timestamp"`
}

func (s *Server) consentPolicyVersion() string {
	value, _ := s.adminPrivacySettings()["privacy.consent.policy_version"].(string)
	return value
}

func safeConsentReturnPath(r *http.Request) string {
	redirect := r.FormValue("redirect")
	if redirect != "" && strings.HasPrefix(redirect, "/") && !strings.HasPrefix(redirect, "//") && !strings.HasPrefix(redirect, "/\\") && !strings.ContainsAny(redirect, "\r\n") {
		parsed, err := url.Parse(redirect)
		if err == nil && parsed.Scheme == "" && parsed.Host == "" && validLocalReturnPath(parsed.Path) {
			return parsed.RequestURI()
		}
	}
	if referer, err := url.Parse(r.Referer()); err == nil && strings.EqualFold(referer.Host, resolvedRequestHost(r)) && referer.Scheme == requestScheme(r) && validLocalReturnPath(referer.Path) {
		if referer.RawQuery != "" {
			return fmt.Sprintf("%s?%s", referer.Path, referer.RawQuery)
		}
		return referer.Path
	}
	return "/"
}

func preferencesConsentGranted(value string) bool {
	consent := decodeConsentCookie(value)
	return consent.Essential && consent.Preferences
}

func validConsentCookie(value string) bool {
	return decodeConsentCookie(value).Essential
}

func consentCategories(value string) (bool, bool) {
	consent := decodeConsentCookie(value)
	return consent.Essential && consent.Preferences, consent.Essential && consent.Analytics
}

func decodeConsentCookie(value string) consentState {
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return consentState{}
	}
	var consent consentState
	if err := json.Unmarshal([]byte(decoded), &consent); err != nil {
		return consentState{}
	}
	return consent
}

func signCSRF(secret []byte, nonce string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1|" + nonce))
	return nonce + "." + hex.EncodeToString(mac.Sum(nil))
}

func validCSRF(secret []byte, cookieToken, token string) bool {
	if !hmac.Equal([]byte(cookieToken), []byte(token)) {
		return false
	}
	nonce, signature, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	decodedNonce, nonceErr := base64.RawURLEncoding.DecodeString(nonce)
	actual, actualErr := hex.DecodeString(signature)
	if nonceErr != nil || actualErr != nil || len(decodedNonce) != 32 || len(actual) != sha256.Size || base64.RawURLEncoding.EncodeToString(decodedNonce) != nonce {
		return false
	}
	expected := hmac.New(sha256.New, secret)
	_, _ = expected.Write([]byte("csrf-v1|" + nonce))
	return hmac.Equal(actual, expected.Sum(nil))
}

func (s *Server) csrfTokenValid(cookieToken, token string) bool {
	s.csrfSecretMu.RLock()
	defer s.csrfSecretMu.RUnlock()
	if validCSRF(s.csrfSecret, cookieToken, token) {
		return true
	}
	return len(s.csrfPreviousSecret) == 32 && time.Now().Before(s.csrfPreviousUntil) && validCSRF(s.csrfPreviousSecret, cookieToken, token)
}

func (s *Server) validAdminCSRF(r *http.Request) bool {
	if r == nil || strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "bearer ") {
		return true
	}
	if r.ParseForm() != nil {
		s.logCSRFFailure(r, "invalid_form")
		return false
	}
	if _, err := r.Cookie("casanon_admin_session"); err == nil && sameOriginRequest(r) {
		return true
	}
	token := r.FormValue("csrf_token")
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	cookie, err := r.Cookie("csrf_token")
	if err == nil && s.csrfTokenValid(cookie.Value, token) {
		return true
	}
	s.logCSRFFailure(r, "token_validation_failed")
	return false
}

func (s *Server) logCSRFFailure(r *http.Request, reason string) {
	entry, err := json.Marshal(map[string]string{
		"action":   "security.csrf_failure",
		"ip":       clientIP(r),
		"endpoint": redactSensitiveTokenPath(r.URL.Path),
		"reason":   reason,
	})
	if err == nil {
		s.writeSecurityLog(entry)
	}
}

func sameOriginRequest(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	source := r.Header.Get("Origin")
	if source == "" {
		source = r.Referer()
	}
	if source == "" {
		return false
	}
	parsed, err := url.Parse(source)
	return err == nil && parsed.Host != "" && strings.EqualFold(parsed.Host, resolvedRequestHost(r)) && parsed.Scheme == requestScheme(r)
}

func validLocalReturnPath(path string) bool {
	switch path {
	case "/", "/server/about", "/server/privacy", "/server/terms", "/server/help", preferencesCSRFPath:
		return true
	default:
		return false
	}
}
