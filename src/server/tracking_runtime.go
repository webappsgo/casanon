package server

import (
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

type trackingConfig struct {
	Type string
	ID   string
	URL  string
}

type trackingMarkup struct {
	tags string
	body string
}

func trackingConfigFromSettings(settings map[string]any) trackingConfig {
	return trackingConfig{Type: settingString(settings, "tracking.type"), ID: settingString(settings, "tracking.id"), URL: settingString(settings, "tracking.url")}
}

func trackerFor(cfg trackingConfig) (trackingMarkup, bool) {
	if err := validateTrackingSettings(trackingPageSettings(cfg)); err != nil {
		return trackingMarkup{}, false
	}
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	jsID, _ := json.Marshal(cfg.ID)
	jsBase, _ := json.Marshal(base)
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return trackingMarkup{tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`, body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config'," + string(jsID) + ");"}, true
		}
		return trackingMarkup{tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`, body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;ga('create'," + string(jsID) + ",'auto');ga('send','pageview');"}, true
	case "matomo", "piwik":
		return trackingMarkup{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + string(mustJSON(base+"/matomo.php")) + "]);_paq.push(['setSiteId'," + string(jsID) + "]);var g=document.createElement('script');g.async=true;g.src=" + string(mustJSON(base+"/matomo.js")) + ";document.head.appendChild(g);"}, true
	case "owa":
		return trackingMarkup{body: "var owa_baseUrl=" + string(jsBase) + "+'/';var owa_cmds=window.owa_cmds=window.owa_cmds||[];owa_cmds.push(['setSiteId'," + string(jsID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if cfg.URL != "" {
			src = base + "/tracker.js"
		}
		return trackingMarkup{tags: `<script src="` + html.EscapeString(src) + `" data-site="` + id + `" defer></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if cfg.URL != "" {
			src = base + "/js/script.js"
		}
		return trackingMarkup{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return trackingMarkup{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return trackingMarkup{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		return trackingMarkup{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + id + `"}'></script>`}, true
	case "", "none":
		return trackingMarkup{}, false
	default:
		return trackingMarkup{}, false
	}
}

func mustJSON(value string) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}

func trackingScriptBody(cfg trackingConfig) string {
	markup, ok := trackerFor(cfg)
	if !ok {
		return ""
	}
	return markup.body
}

func trackingCSPHosts(cfg trackingConfig) (script, connect, image string) {
	if err := validateTrackingSettings(trackingPageSettings(cfg)); err != nil {
		return "", "", ""
	}
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		if err == nil && parsed.Scheme != "" && parsed.Host != "" {
			host := parsed.Scheme + "://" + parsed.Host
			return host, host, ""
		}
	}
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return "https://www.googletagmanager.com", "https://www.google-analytics.com", ""
		}
		return "https://www.google-analytics.com", "https://www.google-analytics.com", ""
	case "fathom":
		return "https://cdn.usefathom.com", "https://usefathom.com", ""
	case "plausible":
		return "https://plausible.io", "https://plausible.io", ""
	case "simple":
		return "https://scripts.simpleanalyticscdn.com", "https://queue.simpleanalyticscdn.com", "https://queue.simpleanalyticscdn.com"
	case "cloudflare":
		return "https://static.cloudflareinsights.com", "https://cloudflareinsights.com", ""
	}
	return "", "", ""
}

func trackingTags(cfg trackingConfig) template.HTML {
	markup, ok := trackerFor(cfg)
	if !ok {
		return ""
	}
	if markup.body != "" {
		markup.tags += `<script async src="/server/tracking.js"></script>`
	}
	return template.HTML(markup.tags)
}

func trackingNoscript(cfg trackingConfig) template.HTML {
	if cfg.Type != "simple" {
		return ""
	}
	return template.HTML(`<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade" /></noscript>`)
}

func (s *Server) trackingScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	if isTorRequest(r) || isI2PRequest(s, r) || !s.analyticsConsentGranted(r) {
		http.NotFound(w, r)
		return
	}
	s.settingsMu.RLock()
	cfg := trackingConfigFromSettings(s.options.ServerSettings)
	s.settingsMu.RUnlock()
	body := trackingScriptBody(cfg)
	if body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

func (s *Server) analyticsConsentGranted(r *http.Request) bool {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil || !validConsentCookie(cookie.Value) {
		return false
	}
	state := decodeConsentCookie(cookie.Value)
	if policyVersion := s.consentPolicyVersion(); policyVersion != "" && state.PolicyVersion != policyVersion {
		return false
	}
	_, analytics := consentCategories(cookie.Value)
	return analytics
}

func isI2PRequest(s *Server, r *http.Request) bool {
	if isI2PHostRequest(r) {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	if strings.HasSuffix(host, ".i2p") {
		return true
	}
	if s == nil {
		return false
	}
	state := s.currentI2PFeature()
	return state.Hostname != "" && strings.EqualFold(host, state.Hostname)
}
