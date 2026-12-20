package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

const maxBrandingImageSize = 256 << 10

var brandingImageKeys = map[string]string{
	"logo":     "branding.logo",
	"favicon":  "branding.favicon",
	"og_image": "seo.og_image",
}

var brandingSettingKinds = map[string]string{
	"branding.title":             "string",
	"branding.tagline":           "localized",
	"branding.description":       "localized",
	"branding.logo":              "image",
	"branding.favicon":           "image",
	"web.ui.theme":               "theme",
	"web.ui.accent":              "color",
	"seo.keywords":               "strings",
	"seo.author":                 "string",
	"seo.og_image":               "image",
	"seo.twitter_handle":         "handle",
	"seo.title_separator":        "string",
	"seo.meta_tags":              "meta_tags",
	"seo.canonical":              "https_url",
	"seo.noindex":                "bool",
	"seo.opengraph.enabled":      "bool",
	"seo.opengraph.type":         "string",
	"seo.opengraph.site_name":    "string",
	"seo.twitter.enabled":        "bool",
	"seo.twitter.card":           "twitter_card",
	"seo.twitter.creator":        "handle",
	"seo.verification.google":    "verification",
	"seo.verification.bing":      "verification",
	"seo.verification.yandex":    "verification",
	"seo.verification.baidu":     "verification",
	"seo.verification.pinterest": "verification",
	"seo.verification.facebook":  "verification",
	"seo.verification.custom":    "verification_custom",
}

func (s *Server) brandingSettings() map[string]any {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	settings := make(map[string]any, len(brandingSettingKinds))
	for key := range brandingSettingKinds {
		settings[key] = s.options.ServerSettings[key]
	}
	return settings
}

func (s *Server) applyPageBranding(r *http.Request, page *PublicPage) {
	settings := s.brandingSettings()
	page.BrandName = settingString(settings, "branding.title")
	if page.BrandName == "" {
		page.BrandName = s.options.ProjectName
		if page.BrandName == "" {
			page.BrandName = "Casanon"
		}
	}
	s.settingsMu.RLock()
	defaultLanguage := settingString(s.options.ServerSettings, "i18n.default_language")
	s.settingsMu.RUnlock()
	page.BrandTagline = localizedBrandingString(settings["branding.tagline"], preferredLanguage(r), defaultLanguage)
	page.MetaDescription = localizedBrandingString(settings["branding.description"], preferredLanguage(r), defaultLanguage)
	if page.MetaDescription == "" {
		page.MetaDescription = page.BrandTagline
		if page.MetaDescription == "" {
			page.MetaDescription = page.Description
		}
	}
	if page.Kind == "home" {
		if page.BrandTagline != "" && page.BrandTagline != page.BrandName {
			page.Title = page.BrandTagline
			page.Lead = page.BrandTagline
		} else if page.BrandTagline == page.BrandName && page.BrandTagline != "" {
			page.Title = i18n.T(preferredLanguage(r), "public.home")
			page.Lead = ""
		} else if page.Title == "" {
			page.Title = i18n.T(preferredLanguage(r), "public.home")
		}
	}
	page.TitleSeparator, _ = settings["seo.title_separator"].(string)
	if _, exists := settings["seo.title_separator"].(string); !exists {
		page.TitleSeparator = " - "
	}
	page.BrandLogo = s.brandingImageSource(settingString(settings, "branding.logo"))
	page.BrandFavicon = s.brandingImageSource(settingString(settings, "branding.favicon"))
	page.SEOAuthor = settingString(settings, "seo.author")
	page.SEOKeywords = stringSliceSetting(settings["seo.keywords"])
	page.SEOTwitterHandle = settingString(settings, "seo.twitter_handle")
	page.SEOOpenGraphEnabled = brandingBoolSetting(settings, "seo.opengraph.enabled", true)
	page.SEOOpenGraphType = settingString(settings, "seo.opengraph.type")
	if page.SEOOpenGraphType == "" {
		page.SEOOpenGraphType = "website"
	}
	page.SEOOpenGraphSiteName = settingString(settings, "seo.opengraph.site_name")
	if page.SEOOpenGraphSiteName == "" {
		page.SEOOpenGraphSiteName = page.BrandName
	}
	page.SEOTwitterEnabled = brandingBoolSetting(settings, "seo.twitter.enabled", true)
	page.SEOTwitterCard = settingString(settings, "seo.twitter.card")
	if page.SEOTwitterCard == "" {
		page.SEOTwitterCard = "summary_large_image"
	}
	page.SEOTwitterCreator = settingString(settings, "seo.twitter.creator")
	page.SEOImage = s.brandingOpenGraphImage(r, settingString(settings, "seo.og_image"))
	page.SEOMetaTags = brandingMetaTags(settings["seo.meta_tags"])
	page.SEOVerification = seoVerificationTags(settings)
	page.DefaultTheme = settingString(settings, "web.ui.theme")
	if page.DefaultTheme != "dark" && page.DefaultTheme != "light" && page.DefaultTheme != "auto" {
		page.DefaultTheme = "dark"
	}
	page.NoIndex = page.NoIndex || brandingBoolSetting(settings, "seo.noindex", false)
	page.SEOCanonical = BuildURL(r, r.URL.EscapedPath())
	canonical := settingString(settings, "seo.canonical")
	if parsed, err := url.Parse(canonical); err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && (parsed.Path == "" || parsed.Path == "/") && parsed.RawQuery == "" && parsed.Fragment == "" {
		page.SEOCanonical = strings.TrimSuffix(canonical, "/") + "/" + strings.TrimLeft(r.URL.EscapedPath(), "/")
		if r.URL.Path == "/" {
			page.SEOCanonical = strings.TrimSuffix(canonical, "/") + "/"
		}
	}
}

func localizedBrandingString(value any, language, defaultLanguage string) string {
	if text, ok := value.(string); ok {
		return text
	}
	values, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{language, defaultLanguage, "en"} {
		if text, ok := values[key].(string); ok && text != "" {
			return text
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if text, ok := values[key].(string); ok && text != "" {
			return text
		}
	}
	return ""
}

func brandingBoolSetting(settings map[string]any, key string, fallback bool) bool {
	value, exists := settings[key]
	if !exists || value == nil {
		return fallback
	}
	enabled, ok := value.(bool)
	return ok && enabled
}

func brandingMetaTags(value any) map[string]string {
	result := make(map[string]string)
	generated := map[string]bool{"description": true, "keywords": true, "author": true, "robots": true, "viewport": true}
	switch tags := value.(type) {
	case map[string]string:
		for key, content := range tags {
			if !generated[key] && regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`).MatchString(key) {
				result[key] = content
			}
		}
	case map[string]any:
		for key, raw := range tags {
			if content, ok := raw.(string); ok && !generated[key] && regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`).MatchString(key) {
				result[key] = content
			}
		}
	}
	return result
}

func (s *Server) brandingImageSource(value string) template.URL {
	if err := validateBrandingImageReference(value); err != nil || value == "" {
		return ""
	}
	if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "data:") {
		return template.URL(value)
	}
	if s.options.DataDir == "" {
		return ""
	}
	info, err := os.Lstat(filepath.Join(s.options.DataDir, "assets", value))
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBrandingImageSize {
		return ""
	}
	return template.URL("/assets/" + url.PathEscape(value))
}

func (s *Server) brandingOpenGraphImage(r *http.Request, value string) template.URL {
	source := s.brandingImageSource(value)
	if source == "" {
		return ""
	}
	if strings.HasPrefix(string(source), "/") {
		return template.URL(BuildURL(r, string(source)))
	}
	if strings.HasPrefix(string(source), "https://") {
		return source
	}
	return ""
}

func (s *Server) brandingAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if s.options.DataDir == "" || filepath.Base(name) != name || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).MatchString(name) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.options.DataDir, "assets", name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBrandingImageSize {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxBrandingImageSize {
		http.NotFound(w, r)
		return
	}
	contentType, _, err := brandingImageType(name, data)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Disposition", "inline; filename=\""+name+"\"")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

func (s *Server) seoNoIndexMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.settingsMu.RLock()
		noindex, _ := s.options.ServerSettings["seo.noindex"].(bool)
		s.settingsMu.RUnlock()
		if noindex {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) adminBrandingPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	settings := s.brandingSettings()
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Branding &amp; SEO</h1><p class="page-lead">Set the site's display identity, images, theme, and search and sharing metadata.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Branding settings were saved.</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" enctype="multipart/form-data" action="/server/%s/branding"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>Branding</h2>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	brandingTextField(&body, "title", "Display name", settingString(settings, "branding.title"), 120)
	brandingTextField(&body, "tagline", "Tagline", localizedSettingString(settings["branding.tagline"]), 240)
	brandingTextField(&body, "description", "Metadata description", localizedSettingString(settings["branding.description"]), 500)
	brandingImageField(&body, "logo", "Logo", settingString(settings, "branding.logo"))
	brandingImageField(&body, "favicon", "Favicon", settingString(settings, "branding.favicon"))
	body.WriteString(`<label for="branding-theme">Default theme</label><select class="input" id="branding-theme" name="theme">`)
	for _, value := range []string{"dark", "light", "auto"} {
		selected := ""
		if settingString(settings, "web.ui.theme") == value {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, value, selected, value)
	}
	body.WriteString(`</select>`)
	brandingTextField(&body, "accent", "Accent color (#RRGGBB; empty uses the built-in palette)", settingString(settings, "web.ui.accent"), 7)
	body.WriteString(`</section><section class="section-card"><h2>Search and social metadata</h2>`)
	brandingTextAreaField(&body, "keywords", "Keywords (one per line)", strings.Join(stringSliceSetting(settings["seo.keywords"]), "\n"), 2000)
	brandingTextField(&body, "author", "Author or organization", settingString(settings, "seo.author"), 160)
	brandingImageField(&body, "og_image", "OpenGraph image", settingString(settings, "seo.og_image"))
	brandingTextField(&body, "twitter_handle", "Twitter handle", settingString(settings, "seo.twitter_handle"), 64)
	brandingTextField(&body, "title_separator", "Title separator", settingString(settings, "seo.title_separator"), 8)
	brandingTextField(&body, "canonical", "Canonical HTTPS origin", settingString(settings, "seo.canonical"), 512)
	brandingTextAreaField(&body, "meta_tags", "Extra meta tags (name=value, one per line)", metaTagsText(settings["seo.meta_tags"]), 4000)
	body.WriteString(`<input type="hidden" name="noindex" value="false"><label class="checkbox-row"><input type="checkbox" name="noindex" value="true"` + brandingCheckedBool(settings["seo.noindex"]) + `> Hide the site from search engines</label><input type="hidden" name="opengraph.enabled" value="false"><label class="checkbox-row"><input type="checkbox" name="opengraph.enabled" value="true"` + brandingCheckedBool(settings["seo.opengraph.enabled"]) + `> Enable OpenGraph metadata</label>`)
	brandingTextField(&body, "opengraph.type", "OpenGraph type", settingString(settings, "seo.opengraph.type"), 64)
	brandingTextField(&body, "opengraph.site_name", "OpenGraph site name", settingString(settings, "seo.opengraph.site_name"), 160)
	body.WriteString(`<input type="hidden" name="twitter.enabled" value="false"><label class="checkbox-row"><input type="checkbox" name="twitter.enabled" value="true"` + brandingCheckedBool(settings["seo.twitter.enabled"]) + `> Enable Twitter card metadata</label><label for="seo-twitter-card">Twitter card</label><select class="input" id="seo-twitter-card" name="twitter.card">`)
	for _, value := range []string{"summary", "summary_large_image"} {
		selected := ""
		if settingString(settings, "seo.twitter.card") == value {
			selected = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, value, selected, value)
	}
	body.WriteString(`</select>`)
	brandingTextField(&body, "twitter.creator", "Twitter creator handle", settingString(settings, "seo.twitter.creator"), 64)
	body.WriteString(`<h3>Site verification</h3>`)
	for _, provider := range []string{"google", "bing", "yandex", "baidu", "pinterest", "facebook"} {
		brandingTextField(&body, "verification."+provider, strings.ToUpper(provider[:1])+provider[1:]+" verification code", settingString(settings, "seo.verification."+provider), 64)
	}
	brandingTextAreaField(&body, "verification.custom", "Custom verification tags (name=value or property:name=value, one per line)", verificationTagsText(settings["seo.verification.custom"]), 6000)
	body.WriteString(`<button class="btn btn-primary" type="submit">Save branding settings</button></section></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Branding & SEO", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "branding", Content: template.HTML(body.String())})
}

func (s *Server) adminSEOPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	settings := s.brandingSettings()
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">SEO Verification</h1><p class="page-lead">Manage search engine ownership verification codes and additional validated metadata tags.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Verification settings were saved.</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/seo"><input type="hidden" name="csrf_token" value="%s"><section class="section-card"><h2>Search engine verification</h2>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	for _, provider := range []string{"google", "bing", "yandex"} {
		brandingTextField(&body, "verification."+provider, strings.ToUpper(provider[:1])+provider[1:]+" verification code", settingString(settings, "seo.verification."+provider), 64)
	}
	brandingTextAreaField(&body, "verification.custom", "Custom tags (name=value or property:name=value, one per line)", verificationTagsText(settings["seo.verification.custom"]), 6000)
	body.WriteString(`<button class="btn btn-primary" type="submit">Save verification settings</button></section></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "SEO Verification", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "seo", Content: template.HTML(body.String())})
}

func brandingTextField(body *strings.Builder, name, label, value string, maxLength int) {
	id := strings.ReplaceAll(name, ".", "-")
	fmt.Fprintf(body, `<label for="%s">%s</label><input class="input" id="%s" name="%s" value="%s" maxlength="%d">`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), html.EscapeString(value), maxLength)
}

func brandingTextAreaField(body *strings.Builder, name, label, value string, maxLength int) {
	id := strings.ReplaceAll(name, ".", "-")
	fmt.Fprintf(body, `<label for="%s">%s</label><textarea class="input" id="%s" name="%s" rows="4" maxlength="%d">%s</textarea>`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), maxLength, html.EscapeString(value))
}

func brandingImageField(body *strings.Builder, name, label, current string) {
	id := "branding-" + name
	fmt.Fprintf(body, `<label for="%s">%s image file (maximum 256 KiB)</label><input class="input" id="%s" type="file" name="%s_file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"><label for="%s-url">Existing image URL, data URI, or asset name</label><input class="input" id="%s-url" name="%s" value="%s" maxlength="4096">`, html.EscapeString(id), html.EscapeString(label), html.EscapeString(id), html.EscapeString(name), html.EscapeString(id), html.EscapeString(id), html.EscapeString(name), html.EscapeString(current))
}

func brandingCheckedBool(value any) string {
	if enabled, ok := value.(bool); ok && enabled {
		return ` checked`
	}
	return ""
}

func localizedSettingString(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	values, _ := value.(map[string]any)
	if text, ok := values["default"].(string); ok {
		return text
	}
	return ""
}

func stringSliceSetting(value any) []string {
	switch values := value.(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, value := range values {
			if text, ok := value.(string); ok {
				result = append(result, text)
			}
		}
		return result
	default:
		return nil
	}
}

func metaTagsText(value any) string {
	tags, _ := value.(map[string]any)
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var lines []string
	for _, key := range keys {
		if text, ok := tags[key].(string); ok {
			lines = append(lines, key+"="+text)
		}
	}
	return strings.Join(lines, "\n")
}

func (s *Server) saveAdminBrandingPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var form *multipart.Form
	var parseErr error
	if strings.HasSuffix(r.URL.Path, "/seo") {
		parseErr = r.ParseForm()
	} else {
		parseErr = r.ParseMultipartForm(1 << 20)
		if parseErr == nil {
			form = r.MultipartForm
		}
	}
	if parseErr != nil {
		var sizeError *http.MaxBytesError
		if errors.As(parseErr, &sizeError) {
			http.Error(w, "Branding form is too large.", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Branding form is invalid.", http.StatusBadRequest)
		}
		return
	}
	values, err := parseBrandingForm(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	var created []string
	if form != nil {
		created, err = s.saveBrandingImages(values, form)
	}
	if err != nil {
		for _, path := range created {
			_ = os.Remove(path)
		}
		if errors.Is(err, errBrandingImageTooLarge) {
			http.Error(w, "Each branding image must be 256 KiB or smaller.", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Branding image could not be saved.", http.StatusUnprocessableEntity)
		return
	}
	if err := s.validateBrandingAssetReferences(values); err != nil {
		for _, path := range created {
			_ = os.Remove(path)
		}
		http.Error(w, "Branding image asset does not exist.", http.StatusUnprocessableEntity)
		return
	}
	if err := s.saveBrandingValues(r.Context(), admin, clientIP(r), values); err != nil {
		for _, path := range created {
			_ = os.Remove(path)
		}
		http.Error(w, "Branding settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	page := "branding"
	if strings.HasSuffix(r.URL.Path, "/seo") {
		page = "seo"
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+page+"?saved=1", http.StatusSeeOther)
}

var errBrandingImageTooLarge = errors.New("branding image exceeds size limit")

func parseBrandingForm(r *http.Request) (map[string]any, error) {
	values := make(map[string]any)
	for key, kind := range brandingSettingKinds {
		formName := brandingFormName(key)
		entries, exists := r.Form[formName]
		if !exists {
			continue
		}
		value := entries[len(entries)-1]
		var parsed any
		var err error
		if key == "seo.title_separator" {
			parsed = value
		} else {
			parsed, err = parseBrandingValue(kind, value)
		}
		if err != nil {
			return nil, fmt.Errorf("%s is invalid", formName)
		}
		if err := validateBrandingSetting(key, parsed); err != nil {
			return nil, fmt.Errorf("%s is invalid", formName)
		}
		values[key] = parsed
	}
	for key := range r.Form {
		if key == "csrf_token" || key == "logo" || key == "favicon" || key == "og_image" || key == "logo_file" || key == "favicon_file" || key == "og_image_file" {
			continue
		}
		if brandingSettingKey(key) == "" {
			return nil, errors.New("unknown branding setting")
		}
	}
	if keywords, ok := values["seo.keywords"].(string); ok {
		var items []string
		for _, line := range strings.Split(keywords, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				items = append(items, line)
			}
		}
		values["seo.keywords"] = items
	}
	if text, ok := values["seo.meta_tags"].(string); ok {
		tags := make(map[string]string)
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			name, content, found := strings.Cut(line, "=")
			name, content = strings.TrimSpace(name), strings.TrimSpace(content)
			if !found || !regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`).MatchString(name) || content == "" {
				return nil, errors.New("seo.meta_tags must use name=value lines")
			}
			if slices.Contains([]string{"description", "keywords", "author", "robots", "viewport"}, name) {
				continue
			}
			tags[name] = content
		}
		values["seo.meta_tags"] = tags
	}
	return values, nil
}

func validateBrandingSetting(key string, value any) error {
	if strings.HasPrefix(key, "seo.verification.") {
		provider := strings.TrimPrefix(key, "seo.verification.")
		if provider == "custom" {
			if !validateCustomVerificationTags(value) {
				return errors.New("invalid custom verification tags")
			}
		} else {
			text, ok := value.(string)
			if !ok || !validVerificationCode(provider, text) {
				return errors.New("invalid verification code")
			}
		}
	}
	if key == "seo.title_separator" {
		text, ok := value.(string)
		if !ok || utf8.RuneCountInString(text) > 8 {
			return errors.New("title separator exceeds 8 characters")
		}
	}
	if key == "seo.meta_tags" {
		tags, ok := value.(map[string]string)
		if !ok || len(tags) > 20 {
			return errors.New("invalid metadata tag map")
		}
	}
	return nil
}

func imageFieldName(key string) string {
	for name, field := range brandingImageKeys {
		if field == key {
			return name
		}
	}
	return ""
}

func brandingFormName(key string) string {
	if name := imageFieldName(key); name != "" {
		return name
	}
	if strings.HasPrefix(key, "branding.") {
		return strings.TrimPrefix(key, "branding.")
	}
	if key == "web.ui.theme" {
		return "theme"
	}
	if key == "web.ui.accent" {
		return "accent"
	}
	if strings.HasPrefix(key, "seo.") {
		return strings.TrimPrefix(key, "seo.")
	}
	return key
}

func brandingSettingKey(formName string) string {
	for key := range brandingSettingKinds {
		if brandingFormName(key) == formName {
			return key
		}
	}
	return ""
}

func parseBrandingValue(kind, value string) (any, error) {
	value = strings.TrimSpace(value)
	if kind != "image" && utf8.RuneCountInString(value) > 4096 || strings.ContainsAny(value, "\x00\r") {
		return nil, errors.New("invalid length or control character")
	}
	switch kind {
	case "bool":
		if value == "true" || value == "false" {
			return value == "true", nil
		}
		return nil, errors.New("must be true or false")
	case "theme":
		if value == "dark" || value == "light" || value == "auto" {
			return value, nil
		}
		return nil, errors.New("unsupported theme")
	case "color":
		if value == "" || regexp.MustCompile(`^#[[:xdigit:]]{6}$`).MatchString(value) {
			return value, nil
		}
		return nil, errors.New("invalid color")
	case "twitter_card":
		if value == "summary" || value == "summary_large_image" {
			return value, nil
		}
		return nil, errors.New("unsupported Twitter card")
	case "image":
		if err := validateBrandingImageReference(value); err != nil {
			return nil, err
		}
		return value, nil
	case "https_url":
		if value == "" {
			return value, nil
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" {
			return nil, errors.New("must be an HTTPS origin")
		}
		return value, nil
	case "handle":
		if value == "" || regexp.MustCompile(`^@[A-Za-z0-9_]{1,15}$`).MatchString(value) {
			return value, nil
		}
		return nil, errors.New("invalid social handle")
	case "strings":
		return value, nil
	case "meta_tags":
		return value, nil
	case "verification":
		return value, nil
	case "verification_custom":
		return parseVerificationTags(value)
	case "localized":
		return value, nil
	case "string":
		if strings.Contains(kind, "title_separator") && utf8.RuneCountInString(value) > 8 {
			return nil, errors.New("title separator is too long")
		}
		return value, nil
	default:
		return nil, errors.New("unsupported setting")
	}
}

func validateBrandingImageReference(value string) error {
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "data:") {
		data, contentType, err := decodeBrandingDataURI(value)
		if err != nil {
			return err
		}
		if !allowedBrandingContentType(contentType) || !validBrandingImagePayload(contentType, data) {
			return errors.New("invalid data image")
		}
		return nil
	}
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		if err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil {
			return nil
		}
		return errors.New("invalid HTTPS image URL")
	}
	if filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).MatchString(value) {
		return errors.New("asset must be a file name")
	}
	extension := strings.ToLower(filepath.Ext(value))
	if !map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".ico": true, ".svg": true}[extension] {
		return errors.New("unsupported image extension")
	}
	return nil
}

func validBrandingImagePayload(contentType string, data []byte) bool {
	switch contentType {
	case "image/svg+xml":
		return validBrandingSVG(data)
	case "image/x-icon":
		return len(data) >= 6 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	default:
		return http.DetectContentType(data) == contentType
	}
}

func decodeBrandingDataURI(value string) ([]byte, string, error) {
	metadata, data, ok := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
	if !ok {
		return nil, "", errors.New("malformed data URI")
	}
	parts := strings.Split(metadata, ";")
	contentType := strings.ToLower(parts[0])
	if len(parts) != 2 || parts[1] != "base64" {
		return nil, "", errors.New("branding data URI must be base64 encoded")
	}
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, contentType, errors.New("malformed base64 image data")
	}
	if len(decoded) > maxBrandingImageSize {
		return nil, contentType, errBrandingImageTooLarge
	}
	return decoded, contentType, nil
}

func allowedBrandingContentType(value string) bool {
	return value == "image/png" || value == "image/jpeg" || value == "image/webp" || value == "image/x-icon" || value == "image/svg+xml"
}

func (s *Server) saveBrandingImages(values map[string]any, form *multipart.Form) ([]string, error) {
	var created []string
	if form == nil {
		return created, nil
	}
	for name, key := range brandingImageKeys {
		files := form.File[name+"_file"]
		if len(files) == 0 {
			continue
		}
		if len(files) != 1 || s.options.DataDir == "" {
			return created, errors.New("branding image upload is invalid")
		}
		file, err := files[0].Open()
		if err != nil {
			return created, err
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxBrandingImageSize+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			return created, errors.Join(readErr, closeErr)
		}
		if len(data) > maxBrandingImageSize {
			return created, errBrandingImageTooLarge
		}
		contentType, extension, err := brandingImageType(files[0].Filename, data)
		if err != nil {
			return created, err
		}
		if !allowedBrandingContentType(contentType) {
			return created, errors.New("unsupported branding image")
		}
		digest := sha256.Sum256(data)
		filename := hex.EncodeToString(digest[:]) + extension
		directory := filepath.Join(s.options.DataDir, "assets")
		if err := os.MkdirAll(directory, 0700); err != nil {
			return created, err
		}
		if err := os.Chmod(directory, 0700); err != nil {
			return created, err
		}
		path := filepath.Join(directory, filename)
		createdFile, err := writeBrandingAsset(path, data)
		if err != nil {
			return created, err
		}
		if createdFile {
			created = append(created, path)
		}
		values[key] = filename
	}
	return created, nil
}

func brandingImageType(filename string, data []byte) (string, string, error) {
	extension := strings.ToLower(filepath.Ext(filename))
	switch extension {
	case ".svg":
		if !validBrandingSVG(data) {
			return "", "", errors.New("invalid SVG image")
		}
		return "image/svg+xml", ".svg", nil
	case ".ico":
		if len(data) < 6 || data[0] != 0 || data[1] != 0 || data[2] != 1 || data[3] != 0 {
			return "", "", errors.New("invalid ICO image")
		}
		return "image/x-icon", ".ico", nil
	}
	contentType, _, err := mime.ParseMediaType(http.DetectContentType(data))
	if err != nil {
		return "", "", err
	}
	switch contentType {
	case "image/png":
		return contentType, ".png", nil
	case "image/jpeg":
		return contentType, ".jpg", nil
	case "image/webp":
		return contentType, ".webp", nil
	default:
		return "", "", errors.New("unsupported image format")
	}
}

func validBrandingSVG(data []byte) bool {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return rootSeen
		}
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case xml.Directive:
			return false
		case xml.StartElement:
			name := strings.ToLower(value.Name.Local)
			if !rootSeen {
				if name != "svg" {
					return false
				}
				rootSeen = true
			}
			if name == "script" || name == "style" || name == "foreignobject" || name == "iframe" || name == "object" || name == "embed" || name == "image" {
				return false
			}
			for _, attr := range value.Attr {
				attrName := strings.ToLower(attr.Name.Local)
				attrValue := strings.TrimSpace(strings.ToLower(attr.Value))
				if strings.HasPrefix(attrName, "on") || (attrName == "href" || attrName == "src") && (strings.Contains(attrValue, ":") || strings.HasPrefix(attrValue, "//")) || strings.Contains(attrValue, "url(") {
					return false
				}
			}
		}
	}
}

func writeBrandingAsset(path string, data []byte) (bool, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		existing, readErr := os.ReadFile(path)
		if readErr == nil && bytes.Equal(existing, data) {
			return false, nil
		}
		return false, errors.New("branding asset name conflicts with different content")
	}
	if err != nil {
		return false, err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return false, err
	}
	return true, nil
}

func (s *Server) validateBrandingAssetReferences(values map[string]any) error {
	for _, key := range []string{"branding.logo", "branding.favicon", "seo.og_image"} {
		name, ok := values[key].(string)
		if !ok || name == "" || strings.HasPrefix(name, "https://") || strings.HasPrefix(name, "data:") {
			continue
		}
		if s.options.DataDir == "" {
			return errors.New("data directory is unavailable")
		}
		info, err := os.Lstat(filepath.Join(s.options.DataDir, "assets", name))
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("asset file does not exist")
		}
	}
	return nil
}

func (s *Server) saveBrandingValues(ctx context.Context, admin storage.Admin, ip string, values map[string]any) error {
	if len(values) == 0 {
		return errors.New("no branding settings were supplied")
	}
	if s.options.SaveServerSettings == nil {
		return errors.New("branding settings cannot be saved")
	}
	if err := s.options.SaveServerSettings(values); err != nil {
		return err
	}
	if err := s.applySavedSettings(values); err != nil {
		return err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if err := s.store.RecordAuditEvent(ctx, "config.updated", fmt.Sprint(admin.ID), ip, "branding", strings.Join(keys, ",")); err != nil {
		return err
	}
	return nil
}

func (s *Server) adminBrandingAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": nestedSettings(s.brandingSettings())})
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var input map[string]any
	if err := decoder.Decode(&input); err != nil || decodeExtraJSON(decoder) != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide one valid branding settings object."))
		return
	}
	values := flattenSettings(input)
	if len(values) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide at least one branding setting."))
		return
	}
	for key, value := range values {
		kind, known := brandingSettingKinds[key]
		if !known {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_SETTING", "Unknown branding setting: "+key))
			return
		}
		var parsed any
		var err error
		if key == "seo.title_separator" {
			text, ok := value.(string)
			if !ok {
				err = errors.New("string required")
			} else {
				parsed = text
			}
		} else {
			parsed, err = normalizeBrandingAPIValue(kind, value)
		}
		if errors.Is(err, errBrandingImageTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, apiError("IMAGE_TOO_LARGE", "Each branding image must be 256 KiB or smaller."))
			return
		}
		if err != nil || validateBrandingSetting(key, parsed) != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" is invalid."))
			return
		}
		values[key] = parsed
	}
	if err := s.validateBrandingAssetReferences(values); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Branding image asset does not exist."))
		return
	}
	for _, key := range []string{"branding.logo", "branding.favicon", "seo.og_image"} {
		value, changed := values[key].(string)
		if !changed {
			continue
		}
		if strings.HasPrefix(value, "data:") {
			data, contentType, err := decodeBrandingDataURI(value)
			if errors.Is(err, errBrandingImageTooLarge) {
				writeJSON(w, http.StatusRequestEntityTooLarge, apiError("IMAGE_TOO_LARGE", "Each branding image must be 256 KiB or smaller."))
				return
			}
			if err != nil || !allowedBrandingContentType(contentType) || len(data) > maxBrandingImageSize {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" is invalid."))
				return
			}
		}
		if err := validateBrandingImageReference(value); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", key+" is invalid."))
			return
		}
	}
	if err := s.saveBrandingValues(r.Context(), admin, clientIP(r), values); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_WRITE_FAILED", "Branding settings could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": nestedSettings(s.brandingSettings())})
}

func normalizeBrandingAPIValue(kind string, value any) (any, error) {
	switch kind {
	case "bool":
		if _, ok := value.(bool); !ok {
			return nil, errors.New("boolean required")
		}
		return value, nil
	case "strings":
		items, ok := value.([]any)
		if !ok || len(items) > 100 {
			return nil, errors.New("string list required")
		}
		result := make([]string, 0, len(items))
		for _, item := range items {
			text, ok := item.(string)
			if !ok || strings.ContainsAny(text, "\x00\r\n") || utf8.RuneCountInString(text) > 100 {
				return nil, errors.New("invalid string list item")
			}
			result = append(result, text)
		}
		return result, nil
	case "verification_custom":
		items, ok := value.([]any)
		if !ok || len(items) > 20 || !validateCustomVerificationTags(items) {
			return nil, errors.New("custom verification tag list required")
		}
		return items, nil
	case "meta_tags":
		tags, ok := value.(map[string]any)
		if !ok || len(tags) > 20 {
			return nil, errors.New("meta tag map required")
		}
		result := make(map[string]string, len(tags))
		for key, raw := range tags {
			text, ok := raw.(string)
			if !ok || !regexp.MustCompile(`^[a-z0-9:_.-]{1,64}$`).MatchString(key) || strings.ContainsAny(text, "\x00\r\n") || utf8.RuneCountInString(text) > 256 {
				return nil, errors.New("invalid metadata entry")
			}
			if slices.Contains([]string{"description", "keywords", "author", "robots", "viewport"}, key) {
				continue
			}
			result[key] = text
		}
		return result, nil
	case "localized":
		if text, ok := value.(string); ok {
			return parseBrandingValue(kind, text)
		}
		localized, ok := value.(map[string]any)
		if !ok || len(localized) > 50 {
			return nil, errors.New("localized string required")
		}
		for language, raw := range localized {
			text, ok := raw.(string)
			if !ok || language == "" || utf8.RuneCountInString(text) > 500 || strings.ContainsAny(text, "\x00\r") {
				return nil, errors.New("invalid localized value")
			}
		}
		return localized, nil
	default:
		text, ok := value.(string)
		if !ok {
			return nil, errors.New("string required")
		}
		return parseBrandingValue(kind, text)
	}
}
