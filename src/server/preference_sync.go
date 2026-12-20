package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const preferenceSyncPath = "/server/preferences/sync"

var supportedPreferenceLanguages = map[string]string{
	"en": "en",
	"es": "es",
	"fr": "fr",
	"de": "de",
	"it": "it",
	"ar": "ar",
}

var casanonPreferenceKeys = map[string]struct{}{}
var preferenceKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var preferenceValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

type preferenceExport struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url,omitempty"`
	Code  string            `json:"code,omitempty"`
}

type preferenceResult struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

func (s *Server) preferenceSyncPage(w http.ResponseWriter, r *http.Request) {
	export := currentPreferenceExport(r)
	query := preferenceQuery(export)
	fullURL := preferenceImportURL(r, query)
	code := base64.RawURLEncoding.EncodeToString([]byte(query))
	accept := strings.ToLower(r.Header.Get("Accept"))
	switch {
	case strings.Contains(accept, "text/plain"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", fullURL, code)
	case strings.Contains(accept, "application/json"):
		writePreferenceJSON(w, http.StatusOK, preferenceExport{Theme: export.Theme, Lang: export.Lang, Prefs: export.Prefs, URL: fullURL, Code: code})
	default:
		if !s.csrfSecretReady() {
			http.Error(w, "Page security could not be initialized.", http.StatusServiceUnavailable)
			return
		}
		csrf, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
		if err != nil {
			http.Error(w, "Page security could not be initialized.", http.StatusInternalServerError)
			return
		}
		export.URL = fullURL
		export.Code = code
		page := PreferenceSyncPage(s.options.Version, humanBuildDate(s.options.BuildDate))
		page.AssetStamp = buildAssetStamp(s.options.Version, s.options.Commit)
		page.RuntimeAssetStamp = s.runtimeCSSAssetStamp()
		page.PreferenceURL = fullURL
		page.PreferenceCode = code
		RenderPublicPage(w, r, page, csrf)
	}
}

func (s *Server) preferenceSyncImport(w http.ResponseWriter, r *http.Request) {
	values := preferenceInput(r.URL.Query(), r.URL.Query().Get("code"))
	result := s.applyPreferenceValues(w, r, values)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writePreferenceJSON(w, http.StatusOK, result)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	target := preferenceRedirectPath(r, "/")
	if result.ConsentRequired {
		target = addConsentRequired(target)
	}
	redirectWithoutBody(w, target)
}

func (s *Server) preferenceSyncSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginRequest(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if !s.validPublicCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectWithoutBody(w, preferenceRedirectPath(r, preferenceSyncPath))
		return
	}
	values := preferenceInput(r.Form, r.Form.Get("code"))
	result := s.applyPreferenceValues(w, r, values)
	target := preferenceRedirectPath(r, preferenceSyncPath)
	if result.ConsentRequired {
		target = addConsentRequired(target)
	}
	redirectWithoutBody(w, target)
}

func (s *Server) preferenceAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		export := currentPreferenceExport(r)
		if r.URL.Path != "/api/v1/server/preferences/sync" {
			writePreferenceJSON(w, http.StatusOK, export)
			return
		}
		query := preferenceQuery(export)
		writePreferenceJSON(w, http.StatusOK, preferenceExport{
			Theme: export.Theme,
			Lang:  export.Lang,
			Prefs: export.Prefs,
			URL:   preferenceImportURL(r, query),
			Code:  base64.RawURLEncoding.EncodeToString([]byte(query)),
		})
	case http.MethodPost:
		values, _, err := readPreferencePost(r)
		if err != nil {
			writePreferenceAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "No valid preferences were supplied")
			return
		}
		if len(validatedPreferences(values)) == 0 {
			writePreferenceAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "No valid preferences were supplied")
			return
		}
		result := s.applyPreferenceValues(w, r, values)
		writePreferenceJSON(w, http.StatusOK, result)
	default:
		w.Header().Set("Allow", "GET, POST")
		writePreferenceAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (s *Server) preferenceImportAPI(w http.ResponseWriter, r *http.Request) {
	s.preferenceSyncImport(w, r)
}

func (s *Server) validPublicCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	return err == nil && s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token"))
}

func redirectWithoutBody(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func (s *Server) applyPreferenceValues(w http.ResponseWriter, r *http.Request, values url.Values) preferenceResult {
	result := preferenceResult{Prefs: map[string]string{}, Applied: []string{}, Ignored: []string{}}
	current := currentPreferenceExport(r)
	result.Theme, result.Lang, result.Prefs = current.Theme, current.Lang, current.Prefs
	valid := validatedPreferences(values)
	consent, err := r.Cookie("cookie_consent")
	if err != nil || !preferencesConsentGranted(consent.Value) {
		result.ConsentRequired = len(valid) > 0
		for name := range valid {
			result.Ignored = append(result.Ignored, name)
		}
	} else {
		for name, value := range valid {
			setPreferenceCookie(w, r, name, value)
			result.Applied = append(result.Applied, name)
			switch name {
			case "theme":
				result.Theme = value
			case "lang":
				result.Lang = value
			default:
				result.Prefs[strings.TrimPrefix(name, "casanon_pref_")] = value
			}
		}
	}
	for name := range values {
		if isPreferenceControl(name) {
			continue
		}
		if _, ok := valid[name]; !ok {
			result.Ignored = append(result.Ignored, name)
		}
	}
	sort.Strings(result.Applied)
	sort.Strings(result.Ignored)
	return result
}

func currentPreferenceExport(r *http.Request) preferenceExport {
	theme := "dark"
	if cookie, err := r.Cookie("theme"); err == nil {
		if value, ok := validatePreference("theme", cookie.Value); ok {
			theme = value
		}
	}
	lang := preferredLanguage(r)
	if cookie, err := r.Cookie("lang"); err == nil {
		if value, ok := validatePreference("lang", cookie.Value); ok {
			lang = value
		}
	}
	prefs := map[string]string{}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, "casanon_pref_") {
			if value, ok := validatePreference(cookie.Name, cookie.Value); ok {
				prefs[strings.TrimPrefix(cookie.Name, "casanon_pref_")] = value
			}
		}
	}
	return preferenceExport{Theme: theme, Lang: lang, Prefs: prefs}
}

func preferredLanguage(r *http.Request) string {
	if queryLanguage := r.URL.Query().Get("lang"); queryLanguage != "" {
		if language, ok := validatePreference("lang", queryLanguage); ok {
			return language
		}
	}
	type languageQuality struct {
		tag      string
		quality  float64
		position int
	}
	choices := make([]languageQuality, 0)
	for position, part := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		if len(fields) == 0 || strings.TrimSpace(fields[0]) == "" || fields[0] == "*" {
			continue
		}
		quality := 1.0
		for _, parameter := range fields[1:] {
			name, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.EqualFold(strings.TrimSpace(name), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					quality = 0
				} else {
					quality = parsed
				}
			}
		}
		choices = append(choices, languageQuality{tag: fields[0], quality: quality, position: position})
	}
	sort.SliceStable(choices, func(i, j int) bool {
		if choices[i].quality == choices[j].quality {
			return choices[i].position < choices[j].position
		}
		return choices[i].quality > choices[j].quality
	})
	for _, choice := range choices {
		if choice.quality == 0 {
			continue
		}
		if language, ok := validatePreference("lang", choice.tag); ok {
			return language
		}
	}
	return "en"
}

func preferenceQuery(export preferenceExport) string {
	values := url.Values{}
	values.Set("theme", export.Theme)
	values.Set("lang", export.Lang)
	keys := make([]string, 0, len(export.Prefs))
	for key := range export.Prefs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		values.Set("casanon_pref_"+key, export.Prefs[key])
	}
	return values.Encode()
}

func preferenceImportURL(r *http.Request, query string) string {
	origin := resolvedRequestOrigin(r)
	if origin == "" {
		return "/server/preferences/sync/import?" + query
	}
	return origin + "/server/preferences/sync/import?" + query
}

func preferenceInput(direct url.Values, code string) url.Values {
	values := url.Values{}
	code = strings.TrimSpace(code)
	if len(code) <= 2048 && code != "" {
		if index := strings.IndexByte(code, '?'); index >= 0 {
			code = code[index+1:]
		}
		query := code
		trimmedPadding := strings.TrimRight(code, "=")
		if !strings.Contains(trimmedPadding, "=") && !strings.Contains(code, "&") {
			if decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "=")); err == nil {
				query = string(decoded)
			} else {
				query = ""
			}
		}
		if parsed, err := url.ParseQuery(query); err == nil {
			values = parsed
		}
	}
	for key, entries := range direct {
		if key == "code" || key == "redirect" || isPreferenceControl(key) {
			continue
		}
		values[key] = append([]string(nil), entries...)
	}
	return limitPreferenceValues(values)
}

func limitPreferenceValues(values url.Values) url.Values {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	limited := url.Values{}
	for _, key := range keys {
		if len(limited) >= 32 {
			break
		}
		entries := values[key]
		if len(entries) == 0 {
			continue
		}
		value := entries[0]
		if len(value) > 64 {
			value = value[:65]
		}
		limited.Set(key, value)
	}
	return limited
}

func validatedPreferences(values url.Values) map[string]string {
	valid := map[string]string{}
	for name, entries := range values {
		if isPreferenceControl(name) || len(entries) == 0 {
			continue
		}
		if value, ok := validatePreference(name, entries[0]); ok {
			valid[name] = value
		}
	}
	return valid
}

func validatePreference(name, value string) (string, bool) {
	switch name {
	case "theme":
		return value, value == "dark" || value == "light" || value == "auto"
	case "lang":
		if canonical, ok := supportedPreferenceLanguages[strings.ToLower(value)]; ok {
			return canonical, true
		}
		if base, _, ok := strings.Cut(strings.ToLower(value), "-"); ok {
			canonical, supported := supportedPreferenceLanguages[base]
			return canonical, supported
		}
		return "", false
	default:
		if strings.HasPrefix(name, "casanon_pref_") {
			key := strings.TrimPrefix(name, "casanon_pref_")
			_, supported := casanonPreferenceKeys[key]
			if supported && preferenceKeyPattern.MatchString(key) && preferenceValuePattern.MatchString(value) {
				return value, true
			}
		}
		return "", false
	}
}

func isPreferenceControl(name string) bool {
	switch name {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out", "cookie_consent":
		return true
	default:
		return false
	}
}

func setPreferenceCookie(w http.ResponseWriter, r *http.Request, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteLaxMode})
}

func preferenceRedirectPath(r *http.Request, fallback string) string {
	redirect := r.FormValue("redirect")
	if validRelativePreferenceRedirect(redirect) {
		if parsed, err := url.Parse(redirect); err == nil && !preferenceSavePath(parsed.Path) {
			return redirect
		}
	}
	if referer, err := url.Parse(r.Referer()); err == nil && referer.Host != "" && strings.EqualFold(referer.Host, resolvedRequestHost(r)) && referer.Scheme == requestScheme(r) && !preferenceSavePath(referer.Path) {
		if validRelativePreferenceRedirect(referer.RequestURI()) {
			return referer.RequestURI()
		}
	}
	return fallback
}

func validRelativePreferenceRedirect(target string) bool {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return false
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || parsed.Path == "" {
		return false
	}
	return true
}

func preferenceSavePath(path string) bool {
	return path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/preferences/sync/import"
}

func addConsentRequired(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return "/?consent_required=1"
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.RequestURI()
}

func readPreferencePost(r *http.Request) (url.Values, bool, error) {
	contentType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if contentType == "application/json" {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return nil, false, err
		}
		values := url.Values{}
		for key, raw := range body {
			if value, ok := raw.(string); ok {
				values.Set(key, value)
			} else {
				values.Set(key, "")
			}
		}
		return values, len(body) > 0, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, false, err
	}
	values := url.Values{}
	supplied := false
	for key, entries := range r.PostForm {
		if isPreferenceControl(key) || key == "code" || key == "redirect" || key == "action" {
			continue
		}
		values[key] = entries
		supplied = true
	}
	return values, supplied, nil
}

func writePreferenceJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": value})
}

func writePreferenceAPIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": code, "message": message})
}
