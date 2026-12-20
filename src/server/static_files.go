package server

import (
	"embed"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

func assetURL(stamp, source string) string {
	parsed, err := url.Parse(source)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/static/") || strings.Contains(parsed.Path, "..") {
		return ""
	}
	if stamp != "" {
		query := parsed.Query()
		query.Set("v", stamp)
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func setBuildPurgeHeaders(w http.ResponseWriter, r *http.Request, stamp string, secure bool) {
	if stamp == "" || r.Method != http.MethodGet || !isTopLevelDocument(r) {
		return
	}
	if cookie, err := r.Cookie("casanon_build"); err == nil && cookie.Value != stamp {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	w.Header().Set("ETag", `"`+stamp+`"`)
	http.SetCookie(w, &http.Cookie{Name: "casanon_build", Value: stamp, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
}

//go:embed static/manifest.json static/icons/*.png static/icons/favicon.ico static/splash/*.png static/js/sw.js static/css/*.css
var staticAssets embed.FS

func buildAssetStamp(version, commit string) string {
	clean := func(value, fallback string) string {
		var output strings.Builder
		for _, character := range value {
			if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("._-", character) {
				output.WriteRune(character)
			} else {
				output.WriteByte('_')
			}
		}
		if output.Len() == 0 {
			return fallback
		}
		return output.String()
	}
	return clean(version, "devel") + "-" + clean(commit, "unknown")
}

func (s *Server) serviceWorker(w http.ResponseWriter, r *http.Request) {
	body, err := staticAssets.ReadFile("static/js/sw.js")
	if err != nil {
		http.Error(w, "Service worker is unavailable.", http.StatusInternalServerError)
		return
	}
	content := strings.ReplaceAll(string(body), "__ASSET_STAMP__", buildAssetStamp(s.options.Version, s.options.Commit))
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+buildAssetStamp(s.options.Version, s.options.Commit)+`"`)
	if r.Header.Get("If-None-Match") == w.Header().Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(content))
	}
}

func (s *Server) manifest(w http.ResponseWriter, r *http.Request) {
	assetStamp := buildAssetStamp(s.options.Version, s.options.Commit)
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+assetStamp+`"`)
	if r.Header.Get("If-None-Match") == w.Header().Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		return
	}
	if r.Header.Get("If-None-Match") == `"`+assetStamp+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body, err := staticAssets.ReadFile("static/manifest.json")
	if err != nil {
		http.Error(w, "Manifest is unavailable.", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(body)
}

func (s *Server) setAssetCacheHeaders(w http.ResponseWriter, r *http.Request) {
	stamp := buildAssetStamp(s.options.Version, s.options.Commit)
	if r.URL.Query().Get("v") == stamp {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+stamp+`"`)
}

func assetNotModified(w http.ResponseWriter, r *http.Request) bool {
	etag := w.Header().Get("ETag")
	if etag == "" || r.Header.Get("If-None-Match") != etag {
		return false
	}
	w.WriteHeader(http.StatusNotModified)
	return true
}

func (s *Server) embeddedAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := staticAssets.ReadFile("static/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		mediaType := contentType
		if mediaType == "" {
			mediaType = mime.TypeByExtension(path.Ext(name))
		}
		w.Header().Set("Content-Type", mediaType)
		s.setAssetCacheHeaders(w, r)
		if assetNotModified(w, r) {
			return
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	}
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	allow, deny := s.robotsRules()
	body := renderRobots(r, allow, deny)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body))
}

func renderRobots(r *http.Request, allow, deny []string) string {
	var body strings.Builder
	body.WriteString("User-agent: *\n")
	for _, rule := range allow {
		fmt.Fprintf(&body, "Allow: %s\n", rule)
	}
	for _, rule := range deny {
		fmt.Fprintf(&body, "Disallow: %s\n", rule)
	}
	body.WriteString("\n# AI crawlers follow the same rules as every other client.\n")
	if sitemapURL, ok := BuildAbsoluteURL(r, "/sitemap.xml"); ok {
		fmt.Fprintf(&body, "Sitemap: %s\n", sitemapURL)
	}
	return body.String()
}

func (s *Server) robotsRules() ([]string, []string) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return append([]string(nil), s.options.RobotsAllow...), append([]string(nil), s.options.RobotsDeny...)
}

func (s *Server) updateRobotsRules(allow, deny []string) {
	s.settingsMu.Lock()
	s.options.RobotsAllow = append([]string(nil), allow...)
	s.options.RobotsDeny = append([]string(nil), deny...)
	s.settingsMu.Unlock()
}

func (s *Server) sitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if _, ok := BuildAbsoluteURL(r, "/"); !ok {
		slog.Warn("sitemap unavailable because request origin is unresolved")
		http.Error(w, "Sitemap is unavailable until the request origin can be resolved.", http.StatusServiceUnavailable)
		return
	}
	lastModified := ""
	if parsed, err := time.Parse(time.RFC3339, s.options.BuildDate); err == nil {
		lastModified = parsed.UTC().Format("2006-01-02")
	}
	paths := []string{"/", "/server/about", "/server/privacy", "/server/terms", "/server/help", "/server/docs/swagger", "/server/docs/graphql"}
	s.settingsMu.RLock()
	includeImages, _ := s.options.ServerSettings["seo.sitemap.include_images"].(bool)
	openGraphEnabled := brandingBoolSetting(s.options.ServerSettings, "seo.opengraph.enabled", true)
	imageSetting := settingString(s.options.ServerSettings, "seo.og_image")
	maxURLSetting, _ := s.options.ServerSettings["seo.sitemap.max_urls"].(int)
	s.settingsMu.RUnlock()
	imageURL := ""
	if includeImages && openGraphEnabled {
		imageURL = string(s.brandingOpenGraphImage(r, imageSetting))
	}
	if maxURLSetting > 0 && maxURLSetting < len(paths) {
		paths = paths[:maxURLSetting]
	}
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	body.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	if imageURL != "" {
		body.Reset()
		body.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
		body.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">` + "\n")
	}
	for _, path := range paths {
		if !s.robotsAllows(path) {
			continue
		}
		location := BuildURL(r, path)
		priority, frequency := "0.8", "weekly"
		if path == "/" {
			priority, frequency = "1.0", "daily"
		} else if strings.HasPrefix(path, "/server/docs/") {
			priority = "0.7"
		}
		fmt.Fprintf(&body, "  <url><loc>%s</loc>", xmlText(location))
		if lastModified != "" {
			fmt.Fprintf(&body, "<lastmod>%s</lastmod>", lastModified)
		}
		fmt.Fprintf(&body, "<changefreq>%s</changefreq><priority>%s</priority>", frequency, priority)
		if imageURL != "" {
			fmt.Fprintf(&body, "<image:image><image:loc>%s</image:loc></image:image>", xmlText(imageURL))
		}
		body.WriteString("</url>\n")
	}
	body.WriteString("</urlset>\n")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body.String()))
}

func (s *Server) robotsAllows(path string) bool {
	allowed := false
	allow, deny := s.robotsRules()
	for _, rule := range allow {
		if strings.HasPrefix(path, strings.TrimSuffix(rule, "*")) {
			allowed = true
		}
	}
	if !allowed {
		return false
	}
	for _, rule := range deny {
		if strings.HasPrefix(path, strings.TrimSuffix(rule, "*")) {
			return false
		}
	}
	return true
}

func xmlText(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	value = strings.ReplaceAll(value, "\"", "&quot;")
	return strings.ReplaceAll(value, "'", "&apos;")
}
