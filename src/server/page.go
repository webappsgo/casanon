package server

import (
	"bytes"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/common/i18n"
	sharedtheme "github.com/webappsgo/casanon/src/common/theme"
	xhtml "golang.org/x/net/html"
)

type PublicPage struct {
	Kind                      string
	TranslationID             string
	NoIndex                   bool
	Title                     string
	Description               string
	MetaDescription           string
	BrandName                 string
	BrandTagline              string
	BrandLogo                 template.URL
	BrandFavicon              template.URL
	OperatorHeader            template.HTML
	OperatorFooter            template.HTML
	OperatorAbout             template.HTML
	OperatorPrivacy           template.HTML
	OperatorTerms             template.HTML
	TitleSeparator            string
	SEOAuthor                 string
	SEOKeywords               []string
	SEOImage                  template.URL
	SEOTwitterHandle          string
	SEOCanonical              string
	SEOMetaTags               map[string]string
	SEOVerification           []SEOVerificationMeta
	DefaultTheme              string
	SEOOpenGraphEnabled       bool
	SEOOpenGraphType          string
	SEOOpenGraphSiteName      string
	SEOTwitterEnabled         bool
	SEOTwitterCard            string
	SEOTwitterCreator         string
	Lead                      string
	Sections                  []PublicSection
	Version                   string
	AssetStamp                string
	RuntimeAssetStamp         string
	ToastDuration             int
	ToastWarningDuration      int
	ToastPosition             string
	BuildDate                 string
	HealthAutoRefreshLabel    string
	HealthRefreshSeconds      int
	HealthDegradedReasons     string
	HealthTableCaption        string
	HealthTableComponent      string
	HealthTableStatus         string
	HealthNoChecks            string
	HealthStatusLabel         string
	HealthCheckStatusLabels   map[string]string
	HealthFeatureStatusLabels map[string]string
	HealthGeoIPActive         string
	HealthPageTitle           string
	HealthCopyLabel           string
	HealthCopyAddressLabel    string
	LastUpdated               string
	ShowCookiePreferences     bool
	PreferenceURL             string
	PreferenceCode            string
	LoginCSRF                 string
	ExternalLogins            []ExternalLoginOption
	ExternalAuthContinue      string
	MainHTML                  template.HTML
	MainHTMLHeading           string
	TorOnionAddress           string
	I2PAddress                string
	Overlay                   bool
	MCPURL                    string
	MCPAPIURL                 string
	MCPAliases                []string
	MCPTools                  []mcpHelpTool
	MCPProject                string
	MCPProjectHTML            template.HTML
	HelpHTML                  template.HTML
	ShowInstallHelp           bool
	ConsentBannerEnabled      bool
	ConsentDataSold           bool
	ConsentMessage            string
	ConsentMessageIfSold      string
	ConsentPolicyText         string
	ConsentPolicyURL          string
	ConsentPolicyVersion      string
	ConsentDeclineText        string
	ConsentAcceptText         string
	ConsentPreferencesEnabled bool
	ConsentPreferencesText    string
	CCPAControlVisible        bool
	CCPAOptedOut              bool
	Announcements             []announcement
	TrackingHTML              template.HTML
	TrackingNoscriptHTML      template.HTML
	TrackingType              string
	TrackingID                string
	TrackingURL               string
}

type ExternalLoginOption struct {
	URL   string
	Label string
}

type PublicSection struct {
	ID          string
	Title       string
	Description string
	Status      string
	Paragraphs  []string
	Items       []PublicItem
}

type PublicItem struct {
	ID          string
	Title       string
	Description string
	Href        string
	Status      string
	DateTime    string
	CopyText    string
}

func languageDisplayName(language string) string {
	tag := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(language), "_", "-"))
	if base, _, ok := strings.Cut(tag, "-"); ok {
		tag = base
	}
	switch tag {
	case "en":
		return "English"
	case "es":
		return "Español"
	case "fr":
		return "Français"
	case "de":
		return "Deutsch"
	case "it":
		return "Italiano"
	case "ar":
		return "العربية"
	default:
		return language
	}
}

func hasSectionCards(markup template.HTML) bool {
	tokenizer := xhtml.NewTokenizer(strings.NewReader(string(markup)))
	for {
		tokenType := tokenizer.Next()
		if tokenType == xhtml.ErrorToken {
			return tokenizer.Err() != io.EOF
		}
		if tokenType != xhtml.StartTagToken {
			continue
		}
		token := tokenizer.Token()
		if token.Data != "section" {
			continue
		}
		for _, attribute := range token.Attr {
			if attribute.Key != "class" {
				continue
			}
			for _, className := range strings.Fields(attribute.Val) {
				if className == "section-card" {
					return true
				}
			}
		}
	}
}

var publicPageTemplate = template.Must(template.New("public-page").Funcs(template.FuncMap{
	"asset":           assetURL,
	"replace":         strings.ReplaceAll,
	"hasSectionCards": hasSectionCards,
	"tr":              translateTemplate,
	"trValue":         translateTemplateValue,
	"announcementClass": func(kind string) string {
		switch kind {
		case "warning":
			return "warning"
		case "error":
			return "error"
		case "success":
			return "ok"
		default:
			return "info"
		}
	},
	"healthBannerIcon": func(status string) string {
		switch status {
		case "✅ Healthy":
			return "✅"
		case "⚠ Restart required":
			return "🔄"
		case "❌ Unhealthy":
			return "❌"
		case "⚠ Maintenance":
			return "🚧"
		case "⚠ Shutting down":
			return "🛑"
		default:
			return "⚠️"
		}
	},
	"healthCheckClass": func(status string) string {
		switch status {
		case "ok":
			return "status-ok"
		case "error":
			return "status-error"
		default:
			return "status-warning"
		}
	},
	"healthCheckLabel": func(labels map[string]string, status string) string {
		if label, ok := labels[status]; ok && label != "" {
			return label
		}
		switch status {
		case "ok":
			return "✅ OK"
		case "error":
			return "❌ Error"
		case "degraded":
			return "⚠️ Degraded"
		default:
			return "❔ Unknown"
		}
	},
	"healthFeatureClass": func(status string) string {
		switch status {
		case "healthy":
			return "status status-ok"
		case "disabled":
			return "badge badge-neutral"
		case "unavailable":
			return "status status-error"
		default:
			return "status status-warning"
		}
	},
	"healthFeatureLabel": func(labels map[string]string, status string) string {
		if label, ok := labels[status]; ok && label != "" {
			return label
		}
		return "❔ Unknown"
	},
	"healthFeatureItemClass": func(status string) string {
		if status == "disabled" {
			return "feature-disabled"
		}
		return "feature-enabled"
	},
	"healthFeatureIcon": func(feature string) string {
		switch feature {
		case "tor":
			return "🧅"
		case "i2p":
			return "🔗"
		default:
			return "🌍"
		}
	},
	"modeBadge": func(mode string) string { return "badge-" + strings.ToLower(mode) },
}).Parse(`<!doctype html>
<html lang="{{.Language}}" dir="{{.Direction}}" class="{{.Theme}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="{{.Page.MetaDescription}}">
  {{if .Page.SEOKeywords}}<meta name="keywords" content="{{range $index, $keyword := .Page.SEOKeywords}}{{if $index}}, {{end}}{{$keyword}}{{end}}">{{end}}
  {{if .Page.SEOAuthor}}<meta name="author" content="{{.Page.SEOAuthor}}">{{end}}
  {{range $name, $content := .Page.SEOMetaTags}}<meta name="{{$name}}" content="{{$content}}">{{end}}
  {{range .Page.SEOVerification}}<meta {{if .Property}}property="{{.Property}}"{{else}}name="{{.Name}}"{{end}} content="{{.Content}}">{{end}}
  <meta name="robots" content="{{if or .Page.NoIndex (eq .Page.Kind "admin-invite")}}noindex,nofollow{{else}}index,follow{{end}}">
  {{if .Page.SEOCanonical}}<link rel="canonical" href="{{.Page.SEOCanonical}}">{{end}}
  {{if .Page.SEOOpenGraphEnabled}}<meta property="og:type" content="{{.Page.SEOOpenGraphType}}"><meta property="og:title" content="{{.Page.Title}}"><meta property="og:description" content="{{.Page.MetaDescription}}">{{if .Page.SEOOpenGraphSiteName}}<meta property="og:site_name" content="{{.Page.SEOOpenGraphSiteName}}">{{end}}{{if .Page.SEOImage}}<meta property="og:image" content="{{.Page.SEOImage}}">{{end}}{{if .Page.SEOCanonical}}<meta property="og:url" content="{{.Page.SEOCanonical}}">{{end}}{{end}}
  {{if .Page.SEOTwitterEnabled}}<meta name="twitter:card" content="{{.Page.SEOTwitterCard}}"><meta name="twitter:title" content="{{.Page.Title}}"><meta name="twitter:description" content="{{.Page.MetaDescription}}">{{if .Page.SEOImage}}<meta name="twitter:image" content="{{.Page.SEOImage}}">{{end}}{{if .Page.SEOTwitterHandle}}<meta name="twitter:site" content="{{.Page.SEOTwitterHandle}}">{{end}}{{if .Page.SEOTwitterCreator}}<meta name="twitter:creator" content="{{.Page.SEOTwitterCreator}}">{{end}}{{end}}
  <meta name="color-scheme" content="dark light">
  {{if eq .Theme "theme-auto"}}<meta name="theme-color" content="{{.DarkThemeColor}}" media="(prefers-color-scheme: dark)">
  <meta name="theme-color" content="{{.LightThemeColor}}" media="(prefers-color-scheme: light)">{{else if eq .Theme "theme-light"}}<meta name="theme-color" content="{{.LightThemeColor}}">{{else}}<meta name="theme-color" content="{{.DarkThemeColor}}">{{end}}
  <meta name="build-stamp" content="{{.Page.AssetStamp}}">
  <link rel="manifest" href="/manifest.json">
  {{if .Page.BrandFavicon}}<link rel="icon" href="{{.Page.BrandFavicon}}">{{else}}<link rel="icon" type="image/png" sizes="32x32" href="{{asset .Page.AssetStamp "/static/icons/favicon-32.png"}}">
  <link rel="icon" type="image/png" sizes="48x48" href="{{asset .Page.AssetStamp "/static/icons/favicon-48.png"}}">
  <link rel="icon" type="image/png" sizes="16x16" href="{{asset .Page.AssetStamp "/static/icons/favicon-16.png"}}">{{end}}
  <link rel="apple-touch-icon" href="{{asset .Page.AssetStamp "/static/icons/icon-180.png"}}">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
  <meta name="apple-mobile-web-app-title" content="{{.Page.BrandName}}">
  <link rel="apple-touch-startup-image" href="{{asset .Page.AssetStamp "/static/splash/iphone-1179x2556.png"}}" media="(device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3)">
  <link rel="apple-touch-startup-image" href="{{asset .Page.AssetStamp "/static/splash/iphone-1284x2778.png"}}" media="(device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3)">
  <meta name="offline-title" content="Offline">
  <meta name="offline-heading" content="You are offline">
  <meta name="offline-message" content="This page could not be loaded and no cached copy is available. Check your connection and try again.">
  <meta name="offline-unavailable-title" content="Unavailable">
  <meta name="offline-unavailable-heading" content="This page could not be loaded">
  <meta name="offline-unavailable-message" content="The site did not respond. It may be restarting; this page tries again automatically.">
  <meta name="offline-reload" content="Reload">
  {{if .OfflineVariant}}<meta name="offline-variant" content="{{.OfflineVariant}}">{{end}}
  <title>{{if eq .Page.Kind "health"}}{{.Page.Title}} - {{.Page.HealthPageTitle}}{{else}}{{.Page.Title}}{{end}}{{.Page.TitleSeparator}}{{.Page.BrandName}}</title>
  <link rel="stylesheet" href="{{asset .Page.AssetStamp "/static/css/common.css"}}">
	<link rel="stylesheet" href="{{asset .Page.RuntimeAssetStamp "/static/css/runtime.css"}}">
  <link rel="stylesheet" href="{{asset .Page.AssetStamp "/static/css/components.css"}}">
  <link rel="stylesheet" href="{{asset .Page.AssetStamp "/static/css/public.css"}}">
  {{if .TrackingHTML}}{{.TrackingHTML}}{{end}}
</head>
<body class="{{if eq .Page.Kind "home"}}page-home{{else}}page-server{{end}}">
  <a class="skip-link" href="#main-content">{{tr .Language "public.shell.skip_main"}}</a>
  <a class="skip-link" href="#navigation">{{tr .Language "public.shell.skip_navigation"}}</a>
  <div class="banner-dock" id="banner-dock" aria-live="polite" data-update-available="{{tr .Language "public.shell.update_available"}}" data-update-now="{{tr .Language "public.shell.update_now"}}" data-update-later="{{tr .Language "public.shell.update_later"}}">
    {{range .Page.Announcements}}<section class="status-banner announcement-banner status-{{announcementClass .Type}}" aria-label="{{trValue $.Language "public.shell.announcement" "title" .Title}}" role="{{if or (eq .Type "warning") (eq .Type "error")}}alert{{else}}status{{end}}"><div><strong>{{.Title}}</strong><p>{{.Message}}</p></div>{{if .Dismissible}}<form method="post" action="/server/announcements/dismiss"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="return_to" value="{{$.Path}}"><button class="btn btn-secondary" type="submit">{{tr $.Language "public.shell.dismiss"}}</button></form>{{end}}</section>{{end}}
    {{if and .Page.ConsentBannerEnabled (not .HasConsent) (ne .Page.Kind "preferences")}}<section class="cookie-banner" aria-label="{{tr .Language "public.shell.cookie_preferences"}}">
      <p>{{if .Page.ConsentDataSold}}{{if .Page.ConsentMessageIfSold}}{{.Page.ConsentMessageIfSold}}{{else}}{{tr .Language "privacy.consent.message_if_sold"}}{{end}}{{else if .Page.ConsentMessage}}{{.Page.ConsentMessage}}{{else}}{{tr .Language "privacy.consent.message"}}{{end}} <a href="{{if .Page.ConsentPolicyURL}}{{.Page.ConsentPolicyURL}}{{else}}/server/privacy{{end}}">{{if .Page.ConsentPolicyText}}{{.Page.ConsentPolicyText}}{{else}}{{tr .Language "privacy.consent.policy_label"}}{{end}}</a>{{if .Page.ConsentPreferencesEnabled}} · <a href="/server/preferences#privacy">{{if .Page.ConsentPreferencesText}}{{.Page.ConsentPreferencesText}}{{else}}{{tr .Language "privacy.consent.preferences"}}{{end}}</a>{{end}}</p>
      <div class="cookie-buttons">
        <form method="post" action="/server/consent"><input type="hidden" name="csrf_token" value="{{.ConsentCSRF}}"><input type="hidden" name="choice" value="decline"><button class="btn btn-secondary" type="submit">{{if .Page.ConsentDeclineText}}{{.Page.ConsentDeclineText}}{{else}}{{tr .Language "privacy.consent.decline"}}{{end}}</button></form>
        <form method="post" action="/server/consent"><input type="hidden" name="csrf_token" value="{{.ConsentCSRF}}"><input type="hidden" name="choice" value="accept"><button class="btn btn-primary" type="submit">{{if .Page.ConsentAcceptText}}{{.Page.ConsentAcceptText}}{{else}}{{tr .Language "privacy.consent.accept"}}{{end}}</button></form>
      </div>
    </section>{{end}}
    <p class="offline-indicator" id="offline-indicator" role="status" aria-live="polite" hidden>{{tr .Language "public.shell.offline"}}</p>
  </div>
  <header class="site-header">
    <a class="site-brand" href="/" aria-label="{{trValue .Language "public.shell.brand_home" "brand" .Page.BrandName}}">{{if .Page.BrandLogo}}<img src="{{.Page.BrandLogo}}" alt="{{.Page.BrandName}}">{{else}}{{.Page.BrandName}}{{end}}</a>
    <nav class="nav-links" id="navigation" aria-label="{{tr .Language "public.shell.main_navigation"}}">
      {{if ne .Page.Kind "home"}}<a class="nav-link" href="/" aria-label="{{tr .Language "public.shell.home"}}">{{tr .Language "public.shell.home"}}</a>{{end}}
    </nav>
    <div class="site-header-actions">
      <a class="site-header-link" href="/server/preferences" aria-label="{{tr .Language "public.shell.preferences"}}" title="{{tr .Language "public.shell.preferences"}}">
        <svg aria-hidden="true" viewBox="0 0 24 24" focusable="false"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.7 1.7-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5v.2h-2.4v-.2a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1L8 17l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H6.7v-2.4h.2a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9L8 8.6l1.7-1.7.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5v-.2h2.4v.2a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1 1.7 1.7-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1h.2V14h-.2a1.7 1.7 0 0 0-1.5 1Z"></path></svg>
      </a>
      {{if ne .Page.Kind "preferences"}}<form class="theme-toggle-form" method="post" action="/server/preferences">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="theme" value="{{.NextTheme}}">
        <button class="theme-button" type="submit" aria-label="{{trValue .Language "public.shell.switch_theme" "theme" (tr .Language (printf "public.shell.theme_%s" .NextTheme))}}" title="{{trValue .Language "public.shell.switch_theme" "theme" (tr .Language (printf "public.shell.theme_%s" .NextTheme))}}">{{tr .Language (printf "public.shell.theme_%s" .NextTheme)}}</button>
      </form>{{end}}
    </div>
    {{if .Page.OperatorHeader}}<div class="branding-header-content">{{.Page.OperatorHeader}}</div>{{end}}
  </header>
  {{if eq .Page.Kind "home"}}
  <main id="main-content" class="site-main page-home" tabindex="-1">
    <div class="container stack">
      <header class="page-header page-header--hero text-center stack">
        <h1 class="page-title">{{.Page.Title}}</h1>
        <p class="page-lead">{{.Page.Lead}}</p>
      </header>
      {{range .Page.Sections}}
      {{$sectionID := .ID}}
      <section class="stack" id="homepage-section-{{.ID}}" aria-labelledby="homepage-section-title-{{.ID}}">
        <h2 class="text-center" id="homepage-section-title-{{.ID}}">{{.Title}}</h2>
        {{if .Description}}<p class="text-muted text-center">{{.Description}}</p>{{end}}
        {{range .Paragraphs}}<p>{{.}}</p>{{end}}
        {{if .Items}}<ul class="hub-list grid">
          {{range .Items}}<li class="hub-item">
            {{if .Href}}<a class="hub-link" id="homepage-item-{{$sectionID}}-{{.ID}}" href="{{.Href}}"><span class="hub-title">{{.Title}}</span><span class="hub-desc">{{.Description}}</span></a>
            {{else}}<div class="hub-link" id="homepage-item-{{$sectionID}}-{{.ID}}"><span class="hub-title">{{.Title}}</span><span class="hub-desc">{{.Description}}</span></div>{{end}}
          </li>{{end}}
        </ul>{{end}}
      </section>
      {{end}}
    </div>
  </main>
  {{else}}
  <main id="main-content" class="site-main" tabindex="-1">
    <div class="container container-md stack">
      {{if .ConsentRequired}}<p class="notice" role="status">{{tr .Language "public.preferences.consent_required"}} <a href="/server/preferences#privacy">{{tr .Language "public.preferences.review_cookies"}}</a>.</p>{{end}}
      {{if eq .Page.Kind "login"}}
      <header class="page-header"><h1 class="page-title">{{tr .Language "public.login.title"}}</h1><p class="page-lead">{{.Page.Title}}</p></header>
      <section class="section-card stack" aria-labelledby="login-credentials-title">
        <h2 id="login-credentials-title">{{tr .Language "public.login.credentials"}}</h2>
        {{if .Page.Lead}}<p class="notice" role="alert">{{.Page.Lead}}</p>{{end}}
        <form class="stack" method="post" action="/server/auth/login">
          <input type="hidden" name="csrf_token" value="{{.Page.LoginCSRF}}">
          <div class="form-group"><label for="login-username">{{tr .Language "public.login.username"}}</label><input class="input" id="login-username" name="username" autocomplete="username" required></div>
          <div class="form-group"><label for="login-password">{{tr .Language "public.login.password"}}</label><input class="input" id="login-password" type="password" name="password" autocomplete="current-password" required></div>
          <button class="btn btn-primary" type="submit">{{tr .Language "public.login.sign_in"}}</button>
        </form>
        <p class="text-muted">{{tr .Language "public.login.or"}}</p>
        <form class="stack" method="post" action="/server/auth/login">
          <input type="hidden" name="csrf_token" value="{{.Page.LoginCSRF}}">
          <div class="form-group"><label for="login-server-token">{{tr .Language "public.login.operator_token"}}</label><input class="input" id="login-server-token" type="password" name="server_token" autocomplete="off" required></div>
          <button class="btn btn-secondary" type="submit">{{tr .Language "public.login.sign_in_admin"}}</button>
        </form>
        {{if .Page.ExternalLogins}}
        <section class="stack" aria-label="{{tr .Language "public.login.external_sign_in"}}">
          {{range .Page.ExternalLogins}}<a class="btn btn-secondary" href="{{.URL}}">{{.Label}}</a>{{end}}
        </section>
        {{end}}
      </section>
      {{else}}
      <header class="page-header">
        {{if eq .Page.Kind "preference-sync"}}<nav class="breadcrumb" aria-label="{{tr .Language "public.shell.breadcrumb"}}"><a href="/server/preferences">{{tr .Language "public.shell.breadcrumb_preferences"}}</a></nav>{{else if eq .Page.Kind "mcp-help"}}<nav class="breadcrumb" aria-label="{{tr .Language "public.shell.breadcrumb"}}"><a href="/server/help">{{tr .Language "public.shell.breadcrumb_help"}}</a></nav>{{end}}
        <h1 class="page-title">{{.Page.Title}}</h1>
        {{if .Page.Lead}}<p class="page-lead">{{.Page.Lead}}</p>{{end}}
        {{if eq .Page.Kind "health"}}<p>{{.Page.Description}}</p>{{end}}
        {{if .Page.LastUpdated}}<p class="text-muted">Last updated: {{.Page.LastUpdated}}</p>{{end}}
      </header>
      {{if or (eq .Page.Kind "admin-invite") (eq .Page.Kind "external-auth")}}
      <section class="section-card stack">{{.Page.MainHTML}}</section>
      {{else if eq .Page.Kind "configured-help"}}
      <section class="section-card markdown-content" aria-labelledby="help-content-heading"><h2 id="help-content-heading">Help content</h2>{{.Page.HelpHTML}}</section>
      {{if .Page.ShowInstallHelp}}<section class="section-card install-card" id="install" aria-labelledby="install-heading"><h2 id="install-heading">{{tr .Language "public.install.title"}}</h2><p>{{tr .Language "public.install.description"}}</p><h3>{{tr .Language "public.install.how_to"}}</h3><ul class="install-steps"><li>{{tr .Language "public.install.chrome_edge"}}</li><li>{{tr .Language "public.install.safari_ios"}}</li><li>{{tr .Language "public.install.safari_macos"}}</li><li>{{tr .Language "public.install.firefox_android"}}</li><li>{{tr .Language "public.install.firefox_desktop"}}</li></ul><button type="button" class="btn btn-primary" data-install-action hidden>{{tr .Language "public.install.install"}}</button></section>{{end}}
      {{if .Page.TorOnionAddress}}<section class="section-card" id="tor-access"><h2>{{tr .Language "public.access.tor_title"}}</h2><p>{{tr .Language "public.access.tor_intro"}}</p><div class="copy-row"><output class="copy-value onion-address" id="tor-onion-address">{{.Page.TorOnionAddress}}</output><button class="btn btn-secondary copy-button" type="button" data-copy-target="tor-onion-address" aria-label="{{tr .Language "public.shell.copy_onion_address"}}">{{tr .Language "public.preferences.copy"}}</button></div><ol><li>{{if .TorRequest}}{{tr .Language "public.access.tor_download_tor"}}{{else}}{{tr .Language "public.access.tor_download"}} <a href="https://www.torproject.org/download/" target="_blank" rel="noopener">Tor Browser</a>.{{end}}</li><li>{{tr .Language "public.access.tor_connect"}}</li><li>{{tr .Language "public.access.tor_copy"}}</li></ol><p class="text-muted">{{tr .Language "public.access.tor_available"}}</p></section>{{end}}
      {{if .Page.I2PAddress}}<section class="section-card" id="i2p-access"><h2>{{tr .Language "public.access.i2p_title"}}</h2><p>{{tr .Language "public.access.i2p_intro"}}</p><h3>{{tr .Language "public.access.i2p_address"}}</h3><div class="copy-row"><code class="i2p-address" id="i2p-address">{{.Page.I2PAddress}}</code><button class="btn btn-secondary copy-button" type="button" data-copy-target="i2p-address" aria-label="{{tr .Language "public.shell.copy_i2p_address"}}">{{tr .Language "public.preferences.copy"}}</button></div><h3>{{tr .Language "public.access.how_to"}}</h3><ol><li>{{trValue .Language "public.access.i2p_install_option" "product" "I2P"}} <a href="https://geti2p.net/en/download" target="_blank" rel="noopener">I2P</a></li><li>{{trValue .Language "public.access.i2p_install_option" "product" "i2pd"}} <a href="https://i2pd.website/" target="_blank" rel="noopener">i2pd</a></li><li>{{tr .Language "public.access.i2p_proxy"}}</li><li>{{trValue .Language "public.access.i2p_copy" "address" ".b32.i2p"}}</li></ol><p class="text-muted">{{tr .Language "public.access.i2p_encryption"}}</p></section>{{end}}
      <section class="section-card" id="more-help"><h2>{{tr .Language "public.shell.help"}}</h2><ul><li><a href="/server/help/mcp">{{tr .Language "public.page.help.item.mcp.title"}}</a></li><li><a href="/server/privacy">{{tr .Language "public.shell.privacy"}}</a></li></ul></section>
      {{else if eq .Page.Kind "mcp-help"}}
      <section class="section-card stack" id="overview"><h2>{{tr .Language "public.mcp.overview"}}</h2><p>{{tr .Language "public.mcp.overview_text"}}</p></section>
      <section class="section-card stack" id="endpoint"><h2>{{tr .Language "public.mcp.endpoint"}}</h2><p>{{tr .Language "public.mcp.endpoint_text"}}</p><div class="code-block"><pre><code id="mcp-url">{{.Page.MCPURL}}</code></pre><button class="btn btn-secondary copy-button" type="button" data-copy-target="mcp-url" aria-label="{{tr .Language "public.mcp.copy_endpoint"}}">{{tr .Language "public.preferences.copy"}}</button></div><h3>{{tr .Language "public.mcp.aliases"}}</h3>{{range $index, $alias := .Page.MCPAliases}}<div class="code-block"><pre><code id="mcp-alias-{{$index}}">{{$alias}}</code></pre><button class="btn btn-secondary copy-button" type="button" data-copy-target="mcp-alias-{{$index}}" aria-label="{{tr $.Language "public.mcp.copy_alias"}}">{{tr $.Language "public.preferences.copy"}}</button></div>{{end}}</section>
      <section class="section-card stack" id="authentication"><h2>{{tr .Language "public.mcp.authentication"}}</h2><p>{{tr .Language "public.mcp.authentication_text"}}</p></section>
      <section class="section-card stack" id="connect"><h2>{{tr .Language "public.mcp.connect"}}</h2><h3>Claude Code</h3><div class="code-block"><pre><code id="mcp-claude">claude mcp add --transport http casanon {{.Page.MCPURL}} --header "Authorization: Bearer $MCP_TOKEN"</code></pre><button class="btn btn-secondary copy-button" type="button" data-copy-target="mcp-claude" aria-label="{{tr .Language "public.mcp.copy_claude_command"}}">{{tr .Language "public.preferences.copy"}}</button></div><h3>{{tr .Language "public.mcp.generic_json"}}</h3><div class="code-block"><pre><code id="mcp-json">{
  "mcpServers": {
    "casanon": {
      "type": "http",
      "url": "{{.Page.MCPURL}}",
      "headers": { "Authorization": "Bearer $MCP_TOKEN" }
    }
  }
}</code></pre><button class="btn btn-secondary copy-button" type="button" data-copy-target="mcp-json" aria-label="{{tr .Language "public.mcp.copy_json"}}">{{tr .Language "public.preferences.copy"}}</button></div><h3>{{tr .Language "public.mcp.verify_curl"}}</h3><div class="code-block"><pre><code id="mcp-curl">curl -sS {{.Page.MCPURL}} \\
  -H "Authorization: Bearer $MCP_TOKEN" \\
  -H "Content-Type: application/json" \\
  -H "Accept: application/json, text/event-stream" \\
  -H "MCP-Protocol-Version: 2026-07-28" \\
  -H "Mcp-Method: tools/list" \\
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}'</code></pre><button class="btn btn-secondary copy-button" type="button" data-copy-target="mcp-curl" aria-label="{{tr .Language "public.mcp.copy_curl"}}">{{tr .Language "public.preferences.copy"}}</button></div></section>
      <section class="section-card stack" id="tools"><h2>{{tr .Language "public.mcp.tools"}}</h2><p>{{tr .Language "public.mcp.tools_text"}}</p>{{if .Page.MCPTools}}<div class="table-wrapper"><table class="data-table"><caption>{{tr .Language "public.mcp.available_tools"}}</caption><thead><tr><th scope="col">{{tr .Language "public.mcp.tool"}}</th><th scope="col">{{tr .Language "public.mcp.description"}}</th></tr></thead><tbody>{{range .Page.MCPTools}}<tr><td><code>{{.Name}}</code></td><td>{{.DescriptionHTML}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{tr .Language "public.mcp.no_tools"}}</p>{{end}}</section>
      <section class="section-card stack" id="limits"><h2>{{tr .Language "public.mcp.limits"}}</h2><ul><li>{{tr .Language "public.mcp.post_only"}}</li><li>{{tr .Language "public.mcp.no_sessions"}}</li><li>{{tr .Language "public.mcp.rate_limits_audit"}}</li><li>{{tr .Language "public.mcp.origin_policy"}}</li><li>{{tr .Language "public.mcp.protocol_revision"}} <code>2026-07-28</code>.</li></ul></section>
      <section class="section-card stack" id="troubleshooting"><h2>{{tr .Language "public.mcp.troubleshooting"}}</h2><div class="table-wrapper"><table class="data-table"><caption>{{tr .Language "public.mcp.troubleshooting_caption"}}</caption><thead><tr><th scope="col">{{tr .Language "public.mcp.status"}}</th><th scope="col">{{tr .Language "public.mcp.cause_fix"}}</th></tr></thead><tbody><tr><th scope="row">400</th><td>{{tr .Language "public.mcp.error_400"}}</td></tr><tr><th scope="row">401</th><td>{{tr .Language "public.mcp.error_401"}}</td></tr><tr><th scope="row">403</th><td>{{tr .Language "public.mcp.error_403"}}</td></tr><tr><th scope="row">404</th><td>{{tr .Language "public.mcp.error_404"}}</td></tr><tr><th scope="row">405</th><td>{{tr .Language "public.mcp.error_405"}}</td></tr></tbody></table></div></section>
      <section class="section-card stack" id="project"><h2>{{tr .Language "public.mcp.project_examples"}}</h2><div class="markdown-content">{{.Page.MCPProjectHTML}}</div></section>
      {{else if eq .Page.Kind "preferences"}}
      <form class="stack" method="post" action="/server/preferences">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <input type="hidden" name="consent_form" value="1">
        <section class="section-card" aria-labelledby="preferences-theme-title">
          <h2 id="preferences-theme-title">{{tr .Language "public.preferences.appearance"}}</h2>
          <div class="form-group">
            <label for="theme">{{tr .Language "public.preferences.theme"}}</label>
            <select class="input" id="theme" name="theme">
            <option value="auto" {{if eq .SelectedTheme "auto"}}selected{{end}}>{{tr .Language "public.shell.theme_auto"}}</option>
            <option value="dark" {{if eq .SelectedTheme "dark"}}selected{{end}}>{{tr .Language "public.shell.theme_dark"}}</option>
            <option value="light" {{if eq .SelectedTheme "light"}}selected{{end}}>{{tr .Language "public.shell.theme_light"}}</option>
            </select>
          </div>
        </section>
        <section class="section-card" id="language" aria-labelledby="preferences-language-title">
          <h2 id="preferences-language-title">{{tr .Language "public.preferences.language"}}</h2>
          <label for="language">{{tr .Language "public.preferences.language"}}</label>
          <select class="input" id="language" name="lang">
            <option value="en" {{if eq .Language "en"}}selected{{end}}>English</option>
          </select>
        </section>
        <section class="section-card" id="privacy" aria-labelledby="preferences-privacy-title">
          <h2 id="preferences-privacy-title">{{tr .Language "public.preferences.privacy"}}</h2>
          <label class="consent-option"><input type="checkbox" checked disabled> {{tr .Language "public.preferences.essential_cookies"}}</label>
          <label class="consent-option"><input type="checkbox" name="consent_preferences" {{if .PreferenceConsent}}checked{{end}}> {{tr .Language "public.preferences.preference_cookies"}}</label>
          <label class="consent-option"><input type="checkbox" name="consent_analytics" {{if .AnalyticsConsent}}checked{{end}}> {{tr .Language "public.preferences.analytics_cookies"}}</label>
          {{if .Page.CCPAControlVisible}}<label class="consent-option"><input type="checkbox" name="ccpa_opt_out" value="on" {{if .Page.CCPAOptedOut}}checked{{end}}> {{tr .Language "public.preferences.ccpa_opt_out"}}</label>{{end}}
        </section>
          <div class="preference-actions">
          <button class="btn btn-primary" type="submit">{{tr .Language "public.preferences.save"}}</button>
            <a class="btn btn-secondary" href="{{.CancelPath}}">{{tr .Language "public.preferences.cancel"}}</a>
            <button class="btn btn-danger" type="button" popovertarget="reset-preferences">{{tr .Language "public.preferences.reset"}}</button>
          </div>
          <section class="reset-popover" id="reset-preferences" popover aria-labelledby="reset-title">
            <h2 id="reset-title">{{tr .Language "public.preferences.reset_title"}}</h2>
            <p>{{tr .Language "public.preferences.reset_description"}}</p>
            <div class="preference-actions">
              <button class="btn btn-danger" type="submit" name="action" value="reset">{{tr .Language "public.preferences.erase"}}</button>
              <button class="btn btn-secondary" type="button" popovertarget="reset-preferences" popovertargetaction="hide">{{tr .Language "public.preferences.cancel"}}</button>
            </div>
          </section>
      </form>
      <section class="section-card" aria-labelledby="more-preferences-title">
        <h2 id="more-preferences-title">{{tr .Language "public.preferences.more"}}</h2>
        <ul class="hub-list">
          <li class="hub-item"><a class="hub-link" href="/server/preferences/sync"><span class="hub-title">{{tr .Language "public.preferences.sync"}}</span><span class="hub-desc">{{tr .Language "public.page.preference_sync.description"}}</span></a></li>
        </ul>
      </section>
      {{else if eq .Page.Kind "preference-sync"}}
      <section class="section-card stack" aria-labelledby="sync-export-title">
        <h2 id="sync-export-title">{{tr .Language "public.preferences.export"}}</h2>
        <div class="form-group">
          <label for="sync-url">{{tr .Language "public.preferences.link"}}</label>
          <div class="copy-row"><output class="copy-value" id="sync-url">{{.Page.PreferenceURL}}</output><button class="btn btn-secondary copy-button" type="button" data-copy-target="sync-url" aria-label="{{tr .Language "public.preferences.copy_link"}}">{{tr .Language "public.preferences.copy"}}</button></div>
        </div>
        <div class="form-group">
          <label for="sync-code">{{tr .Language "public.preferences.code"}}</label>
          <div class="copy-row"><output class="copy-value" id="sync-code">{{.Page.PreferenceCode}}</output><button class="btn btn-secondary copy-button" type="button" data-copy-target="sync-code" aria-label="{{tr .Language "public.preferences.copy_code"}}">{{tr .Language "public.preferences.copy"}}</button></div>
        </div>
      </section>
      <form class="stack" method="post" action="/server/preferences/sync">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        <section class="section-card" aria-labelledby="sync-import-title">
          <h2 id="sync-import-title">{{tr .Language "public.preferences.import"}}</h2>
          <div class="form-group"><label for="sync-import-code">{{tr .Language "public.preferences.paste"}}</label>
            <textarea class="input" id="sync-import-code" name="code" rows="3" maxlength="2048"></textarea>
          </div>
          <div class="preference-actions"><button class="btn btn-primary" type="submit">{{tr .Language "public.preferences.import"}}</button></div>
        </section>
      </form>
      {{else if eq .Page.Kind "graphql-docs"}}
      <section class="section-card stack" aria-labelledby="graphql-query-title">
        <h2 id="graphql-query-title">{{tr .Language "public.graphql.run_title"}}</h2>
        <p>{{tr .Language "public.graphql.description"}}</p>
        <form class="stack" method="get" action="/api/v1/server/graphql">
          <div class="form-group">
            <label for="graphql-query">{{tr .Language "public.graphql.query"}}</label>
            <textarea class="input" id="graphql-query" name="query" rows="5" required>{health{status version}}</textarea>
          </div>
          <button class="btn btn-primary" type="submit">{{tr .Language "public.graphql.run"}}</button>
        </form>
        <p><a href="/api/v1/server/graphql?query=%7Bhealth%7Bstatus%20version%7D%7D">{{tr .Language "public.graphql.example_response"}}</a>.</p>
      </section>
      {{else if eq .Page.Kind "health"}}
      {{range .Page.Sections}}
      {{if eq .ID "health-status"}}
      <div class="status-banner status-{{.Status}}" role="status"><span class="status-icon" aria-hidden="true">{{healthBannerIcon .Description}}</span><span class="status-text">{{$.Page.HealthStatusLabel}}</span></div>
      {{if .Items}}<section class="health-degraded-reasons" aria-labelledby="health-degraded-reasons-title"><h2 id="health-degraded-reasons-title">{{$.Page.HealthDegradedReasons}}</h2><ul>{{range .Items}}<li><strong>{{.Title}}:</strong> {{.Description}}</li>{{end}}</ul></section>{{end}}
      {{else if eq .ID "version-and-build"}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        <dl class="info-list">
          {{range .Items}}<dt>{{.Title}}</dt><dd>{{if or (eq .ID "version") (eq .ID "go") (eq .ID "commit")}}<code>{{.Description}}</code>{{else if eq .ID "build_date"}}<time datetime="{{.DateTime}}">{{.Description}}</time>{{else}}{{.Description}}{{end}}</dd>{{end}}
        </dl>
      </section>
      {{else if eq .ID "runtime"}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        <dl class="info-list">
          {{range .Items}}{{if ne .ID "health-last-checked"}}<dt>{{.Title}}</dt><dd>{{if eq .ID "mode"}}<span class="badge {{modeBadge .Description}}">{{.Description}}</span>{{else}}{{.Description}}{{end}}</dd>{{end}}{{end}}
        </dl>
        {{range .Items}}{{if eq .ID "health-last-checked"}}<p class="text-muted">{{.Title}}: <time datetime="{{.DateTime}}">{{.Description}}</time></p>{{end}}{{end}}
      </section>
      {{else if and (eq .ID "maintenance-public") .Items}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        <dl class="info-list">
          {{range .Items}}<dt>{{.Title}}</dt><dd>{{if .DateTime}}<time datetime="{{.DateTime}}">{{.Description}}</time>{{else if eq .ID "reason"}}<code>{{.Description}}</code>{{else}}{{.Description}}{{end}}</dd>{{end}}
        </dl>
      </section>
      {{else if eq .ID "maintenance-public"}}
      {{else if eq .ID "project-details"}}
      {{else if eq .ID "features"}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        <ul class="feature-list">
          {{range .Items}}
          {{if or (ne .ID "i2p") (ne .Status "disabled")}}
          <li class="{{healthFeatureItemClass .Status}}"><span aria-hidden="true">{{healthFeatureIcon .ID}}</span> {{.Title}}: {{if eq .ID "geoip"}}<span class="status status-ok">{{$.Page.HealthGeoIPActive}}</span>{{else}}<span class="{{healthFeatureClass .Status}}">{{healthFeatureLabel $.Page.HealthFeatureStatusLabels .Status}}</span>{{end}}{{if .CopyText}}<div class="copy-row"><output class="copy-value" id="health-{{.ID}}-address">{{.CopyText}}</output><button class="btn btn-secondary copy-button" type="button" data-copy-target="health-{{.ID}}-address" aria-label="{{replace $.Page.HealthCopyAddressLabel "{feature}" .Title}}">{{$.Page.HealthCopyLabel}}</button></div>{{end}}</li>
          {{end}}
          {{end}}
        </ul>
      </section>
      {{else if eq .ID "component-status"}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        {{if .Items}}<div class="table-wrapper"><table class="data-table">
          <caption>{{$.Page.HealthTableCaption}}</caption>
          <thead><tr><th scope="col">{{$.Page.HealthTableComponent}}</th><th scope="col">{{$.Page.HealthTableStatus}}</th></tr></thead>
          <tbody>{{range .Items}}<tr><th scope="row">{{.Title}}</th><td><span class="status {{healthCheckClass .Description}}">{{healthCheckLabel $.Page.HealthCheckStatusLabels .Description}}</span></td></tr>{{end}}</tbody>
        </table></div>{{else}}<p>{{$.Page.HealthNoChecks}}</p>{{end}}
      </section>
      {{else if eq .ID "server-statistics"}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        <dl class="info-list stats-grid">
          {{range .Items}}<dt>{{.Title}}</dt><dd>{{.Description}}</dd>{{end}}
        </dl>
      </section>
      {{else}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{.Title}}</h2>
        {{if .Items}}<dl class="info-list">{{range .Items}}<dt>{{.Title}}</dt><dd>{{.Description}}</dd>{{end}}</dl>{{end}}
      </section>
      {{end}}
      {{end}}
      <p class="auto-refresh">{{.Page.HealthAutoRefreshLabel}} <span id="countdown">{{.Page.HealthRefreshSeconds}}</span>s</p>
      {{else}}
      {{if .Page.MainHTML}}{{if hasSectionCards .Page.MainHTML}}{{.Page.MainHTML}}{{else}}<section class="section-card stack" aria-labelledby="main-html-heading"><h2 id="main-html-heading">{{.Page.MainHTMLHeading}}</h2>{{.Page.MainHTML}}</section>{{end}}{{end}}
      {{range .Page.Sections}}
      {{if and (eq .ID "contact") $.Page.OperatorPrivacy}}<section class="section-card" id="operator-privacy" aria-labelledby="operator-privacy-title"><h2 id="operator-privacy-title">Additional privacy information</h2>{{$.Page.OperatorPrivacy}}</section>{{end}}
      <section class="section-card" id="{{.ID}}" aria-labelledby="section-title-{{.ID}}">
        <h2 id="section-title-{{.ID}}">{{if eq .ID "operator-terms"}}Terms of Service{{else}}{{.Title}}{{end}}</h2>
        {{if eq .ID "operator-terms"}}{{$.Page.OperatorTerms}}{{else}}
        {{if and (eq .ID "tor-access") $.Page.TorOnionAddress}}
        <p>This application is available as a Tor hidden service. Open Tor Browser and enter this address:</p>
        <div class="copy-row"><output class="copy-value onion-address" id="tor-onion-address">{{$.Page.TorOnionAddress}}</output><button class="btn btn-secondary copy-button" type="button" data-copy-target="tor-onion-address" aria-label="Copy onion address">Copy</button></div>
        <ol>
          <li>{{if $.TorRequest}}Download Tor Browser from the Tor Project.{{else}}Download <a href="https://www.torproject.org/download/" target="_blank" rel="noopener">Tor Browser</a>.{{end}}</li>
          <li>Open Tor Browser and wait for it to connect.</li>
          <li>Copy the onion address above into the browser address bar.</li>
        </ol>
        <p class="text-muted">The onion address is available over the Tor network.</p>
        {{end}}
        {{if and (eq .ID "i2p-access") $.Page.I2PAddress}}
        <p>This application is available as an I2P eepsite for enhanced privacy.</p>
        <h3>I2P address</h3>
        <div class="copy-row"><code class="i2p-address" id="i2p-address">{{$.Page.I2PAddress}}</code><button class="btn btn-secondary copy-button" type="button" data-copy-target="i2p-address" aria-label="Copy I2P address">Copy</button></div>
        <h3>How to connect</h3>
        <ol>
          <li>Install <a href="https://geti2p.net/en/download" target="_blank" rel="noopener">I2P</a> or <a href="https://i2pd.website/" target="_blank" rel="noopener">i2pd</a> and wait for it to integrate with the network.</li>
          <li>Configure your browser to use the I2P HTTP proxy, normally <code>127.0.0.1:4444</code>.</li>
          <li>Copy the <code>.b32.i2p</code> address above into your browser address bar.</li>
        </ol>
        <p class="text-muted">Eepsites use <code>http://</code>; the I2P tunnel provides transport encryption, so no TLS certificate is used.</p>
        {{end}}
        {{if .Status}}<p class="status-banner status-{{.Status}}">{{.Description}}</p>{{else if .Description}}<p>{{.Description}}</p>{{end}}
        {{range .Paragraphs}}<p>{{.}}</p>{{end}}
        {{if and (eq .ID "ccpa-opt-out") $.Page.CCPAControlVisible}}
        <form class="stack" method="post" action="/server/ccpa">
          <input type="hidden" name="csrf_token" value="{{$.ConsentCSRF}}">
          <label class="consent-option"><input type="checkbox" name="ccpa_opt_out" value="on" {{if $.Page.CCPAOptedOut}}checked{{end}}> {{tr $.Language "public.preferences.ccpa_opt_out"}}</label>
          <button class="btn btn-primary" type="submit">{{tr $.Language "public.preferences.save_privacy_choice"}}</button>
        </form>
        {{end}}
        {{if .Items}}<ul class="hub-list">
          {{range .Items}}<li class="hub-item">
            {{if .Href}}<a class="hub-link" href="{{.Href}}"><span class="hub-title">{{.Title}}</span><span class="hub-desc">{{.Description}}</span></a>
            {{else}}<div class="hub-link"><span class="hub-title">{{.Title}}</span><span class="hub-desc">{{.Description}}</span></div>{{end}}
          </li>{{end}}
        </ul>{{end}}
        {{if and (eq .ID "your-rights") $.Page.ShowCookiePreferences}}
        <div class="stack" id="cookie-preferences">
          <h3 id="cookie-preferences-title">{{tr $.Language "public.shell.cookie_preferences"}}</h3>
          <form class="stack" method="post" action="/server/consent">
            <input type="hidden" name="csrf_token" value="{{$.ConsentCSRF}}">
            <input type="hidden" name="choice" value="save">
            <label class="consent-option"><input type="checkbox" checked disabled> {{tr $.Language "public.preferences.essential_cookies"}}</label>
            <label class="consent-option"><input type="checkbox" name="consent_preferences" {{if $.PreferenceConsent}}checked{{end}}> {{tr $.Language "public.preferences.preference_cookies"}}</label>
            <label class="consent-option"><input type="checkbox" name="consent_analytics" {{if $.AnalyticsConsent}}checked{{end}}> {{tr $.Language "public.preferences.analytics_cookies"}}</label>
            <button class="btn btn-primary" type="submit">{{tr $.Language "public.preferences.save_cookie_preferences"}}</button>
          </form>
        </div>
        {{end}}
        {{end}}
      </section>
      {{end}}
      {{if .Page.OperatorAbout}}<section class="section-card" id="operator-about" aria-labelledby="operator-about-title"><h2 id="operator-about-title">Additional operator information</h2>{{.Page.OperatorAbout}}</section>{{end}}
      {{end}}
      {{end}}
    </div>
  </main>
  {{end}}
  <footer class="site-footer">
    {{if .Page.OperatorFooter}}{{.Page.OperatorFooter}}{{end}}
    {{if .Page.TorOnionAddress}}<p class="footer-onion"><a href="/server/help#tor-access" aria-label="{{tr .Language "public.shell.tor_support"}}" title="{{tr .Language "public.shell.tor_support"}}">🧅</a><code class="onion-address" id="footer-onion-address">{{.Page.TorOnionAddress}}</code><button type="button" class="btn btn-secondary btn-sm copy-btn" data-js-copy data-copy-target="footer-onion-address" data-copy="{{.Page.TorOnionAddress}}" aria-live="polite" aria-label="{{tr .Language "public.shell.copy_onion_address"}}" title="{{tr .Language "public.shell.copy_onion_address"}}">📋</button></p>{{end}}
    {{if .Page.I2PAddress}}<p class="footer-i2p"><a href="/server/help#i2p-access" aria-label="{{tr .Language "public.shell.i2p_support"}}" title="{{tr .Language "public.shell.i2p_support"}}">🔗</a><code class="i2p-address" id="footer-i2p-address">{{.Page.I2PAddress}}</code><button type="button" class="btn btn-secondary btn-sm copy-btn" data-js-copy data-copy-target="footer-i2p-address" data-copy="{{.Page.I2PAddress}}" aria-live="polite" aria-label="{{tr .Language "public.shell.copy_i2p_address"}}" title="{{tr .Language "public.shell.copy_i2p_address"}}">📋</button></p>{{end}}
    <p>
      <a href="/server/about">{{tr .Language "public.shell.about"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/privacy">{{tr .Language "public.shell.privacy"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/terms">{{tr .Language "public.shell.terms"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/help">{{tr .Language "public.shell.help"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/docs/swagger">{{tr .Language "public.shell.api"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/preferences">{{tr .Language "public.shell.preferences"}}</a><span aria-hidden="true"> • </span>
      <a href="/server/preferences#language" lang="{{.Language}}">{{.LanguageName}}</a>
    </p>
	<p>{{if .Page.Overlay}}{{tr .Language "public.shell.made_with"}}{{else}}<a href="https://github.com/webappsgo/casanon" target="_blank" rel="noopener">{{tr .Language "public.shell.made_with"}}</a>{{end}} ❤️ <span aria-hidden="true"> • </span> <span>{{.Page.Version}}</span></p>
    <p><a href="/server/healthz">{{trValue .Language "public.shell.last_update" "date" .Page.BuildDate}}</a></p>
  </footer>
  <div class="toast-container" id="toast-container" role="status" aria-label="{{tr .Language "public.shell.toast_notifications"}}" data-dismiss-label="{{tr .Language "public.shell.dismiss_notification"}}" data-position="{{.Page.ToastPosition}}" data-toast-duration="{{.Page.ToastDuration}}" data-toast-warning-duration="{{.Page.ToastWarningDuration}}"></div>
  {{if .TrackingNoscriptHTML}}{{.TrackingNoscriptHTML}}{{end}}
  <script src="{{asset .Page.AssetStamp "/static/js/app.js"}}" defer></script>
</body>
</html>`))

type publicPageView struct {
	Page                 PublicPage
	TrackingHTML         template.HTML
	TrackingNoscriptHTML template.HTML
	TorRequest           bool
	Theme                string
	DarkThemeColor       string
	LightThemeColor      string
	NextTheme            string
	CSRF                 string
	Path                 string
	SelectedTheme        string
	Language             string
	Direction            string
	LanguageName         string
	CancelPath           string
	HasConsent           bool
	ConsentCSRF          string
	PreferenceConsent    bool
	AnalyticsConsent     bool
	ConsentRequired      bool
	OfflineVariant       string
}

func RenderPublicPage(w http.ResponseWriter, r *http.Request, page PublicPage, csrfToken string) {
	RenderPublicPageStatus(w, r, page, csrfToken, http.StatusOK)
}

func RenderPublicPageStatus(w http.ResponseWriter, r *http.Request, page PublicPage, csrfToken string, status int) {
	if page.NoIndex {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	if page.RuntimeAssetStamp == "" {
		page.RuntimeAssetStamp = page.AssetStamp
	}
	if page.BrandName == "" {
		page.BrandName = "Casanon"
	}
	if page.TitleSeparator == "" {
		page.TitleSeparator = " · "
	}
	metaDescriptionConfigured := page.MetaDescription != ""
	if page.MetaDescription == "" {
		page.MetaDescription = page.Description
	}
	if page.ToastDuration < 0 {
		page.ToastDuration = 3
	}
	if page.ToastWarningDuration < 0 {
		page.ToastWarningDuration = 5
	}
	if !validToastPosition(page.ToastPosition) {
		page.ToastPosition = "top-right"
	}
	if page.Title == "" || page.Description == "" {
		http.Error(w, "Page unavailable", http.StatusInternalServerError)
		return
	}
	page.Kind = strings.ToLower(page.Kind)
	if page.Kind != "home" && page.Kind != "preferences" && page.Kind != "preference-sync" && page.Kind != "graphql-docs" && page.Kind != "mcp-help" && page.Kind != "configured-help" && page.Kind != "health" && page.Kind != "login" && page.Kind != "admin-invite" {
		page.Kind = "server"
	}
	torRequest := isTorRequest(r)
	overlayRequest := torRequest || isI2PRequest(nil, r)
	page.Overlay = overlayRequest
	if overlayRequest {
		for sectionIndex := range page.Sections {
			for itemIndex := range page.Sections[sectionIndex].Items {
				if isExternalPageLink(page.Sections[sectionIndex].Items[itemIndex].Href) {
					page.Sections[sectionIndex].Items[itemIndex].Href = ""
				}
			}
		}
	}
	theme := "theme-dark"
	nextTheme := "light"
	selectedTheme := "dark"
	switch page.DefaultTheme {
	case "light":
		theme, nextTheme, selectedTheme = "theme-light", "auto", "light"
	case "auto":
		theme, nextTheme, selectedTheme = "theme-auto", "dark", "auto"
	}
	language := preferredLanguage(r)
	page = localizePublicPage(page, language)
	if !metaDescriptionConfigured {
		page.MetaDescription = page.Description
	}
	consent, consentErr := r.Cookie("cookie_consent")
	consentValue := ""
	if consentErr == nil {
		consentValue = consent.Value
	}
	hasConsent := consentErr == nil && validConsentCookie(consentValue)
	preferenceConsent, analyticsConsent := consentCategories(consentValue)
	if hasConsent && page.ConsentPolicyVersion != "" && decodeConsentCookie(consentValue).PolicyVersion != page.ConsentPolicyVersion {
		hasConsent = false
	}
	if !hasConsent {
		preferenceConsent, analyticsConsent = false, false
	}
	if cookie, err := r.Cookie("theme"); hasConsent && preferencesConsentGranted(consent.Value) && err == nil {
		switch cookie.Value {
		case "dark":
			theme, nextTheme = "theme-dark", "light"
			selectedTheme = "dark"
		case "light":
			theme, nextTheme = "theme-light", "auto"
			selectedTheme = "light"
		case "auto":
			theme, nextTheme = "theme-auto", "dark"
			selectedTheme = "auto"
		}
	}
	offlineVariant := ""
	var trackingMarkupHTML, trackingNoscriptHTML template.HTML
	if analyticsConsent && !torRequest && !isI2PRequest(nil, r) {
		trackingCfg := trackingConfig{Type: page.TrackingType, ID: page.TrackingID, URL: page.TrackingURL}
		trackingMarkupHTML = trackingTags(trackingCfg)
		trackingNoscriptHTML = trackingNoscript(trackingCfg)
	}
	if status >= http.StatusOK && status < http.StatusMultipleChoices && r.Method == http.MethodGet && isTopLevelDocument(r) {
		setBuildPurgeHeaders(w, r, page.AssetStamp, !torRequest)
	}
	_, sessionCookieErr := r.Cookie("casanon_admin_session")
	hasAdminSession := sessionCookieErr == nil
	if status == http.StatusOK && r.Method == http.MethodGet && isTopLevelDocument(r) && !hasAdminSession && page.Kind != "login" && page.Kind != "admin-invite" && page.Kind != "preferences" && page.Kind != "preference-sync" && page.Kind != "privacy" {
		consentVariant := "e0p0a0"
		if hasConsent {
			consentVariant = "e1p" + boolDigit(preferenceConsent) + "a" + boolDigit(analyticsConsent)
		}
		offlineVariant = themeName(theme) + "." + language + "." + consentVariant
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", offlineVariant)
		w.Header().Set("Vary", "Cookie, Accept-Language")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if etag := w.Header().Get("ETag"); etag != "" && r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var rendered bytes.Buffer
	if err := publicPageTemplate.Execute(&rendered, publicPageView{Page: page, TrackingHTML: trackingMarkupHTML, TrackingNoscriptHTML: trackingNoscriptHTML, TorRequest: torRequest, Theme: theme, DarkThemeColor: sharedtheme.ThemePaletteDark.Background, LightThemeColor: sharedtheme.ThemePaletteLight.Background, NextTheme: nextTheme, CSRF: csrfToken, Path: r.URL.Path, CancelPath: safeConsentReturnPath(r), SelectedTheme: selectedTheme, Language: language, Direction: i18n.Direction(language), LanguageName: languageDisplayName(language), HasConsent: hasConsent, ConsentCSRF: csrfToken, PreferenceConsent: preferenceConsent, AnalyticsConsent: analyticsConsent, ConsentRequired: r.URL.Query().Get("consent_required") == "1", OfflineVariant: offlineVariant}); err != nil {
		slog.Error("render public page", "path", r.URL.Path, "error", err)
		http.Error(w, "Page could not be rendered.", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(normalizeRenderedPageMarkup(attachServerFlash(rendered.Bytes(), r)))
}

func isTopLevelDocument(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	destination, mode := r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Sec-Fetch-Mode")
	return (destination == "" && mode == "") || (destination == "document" && mode == "navigate")
}

func localizePublicPage(page PublicPage, language string) PublicPage {
	if page.Kind == "login" {
		page.Title = translatedPublicValue(language, "public.login.page_title", page.Title)
		page.Description = translatedPublicValue(language, "public.login.description", page.Description)
		if page.Lead == "Invalid credentials." {
			page.Lead = translateTemplate(language, "public.login.invalid_credentials")
		}
	}
	if page.TranslationID == "" {
		return page
	}
	translate := func(key, fallback string) string {
		key = "public.page." + page.TranslationID + "." + key
		message := i18n.T(language, key)
		if message == key {
			return fallback
		}
		return message
	}
	if page.Kind != "home" {
		page.Title = translate("title", page.Title)
	}
	page.Description = translate("description", page.Description)
	page.Lead = translate("lead", page.Lead)
	for sectionIndex := range page.Sections {
		section := &page.Sections[sectionIndex]
		if section.ID != "" {
			section.Title = translate("section."+section.ID, section.Title)
			for paragraphIndex, paragraph := range section.Paragraphs {
				if page.TranslationID == "privacy" && section.ID == "data-retention" {
					continue
				}
				section.Paragraphs[paragraphIndex] = translate("section."+section.ID+".paragraph."+strconv.Itoa(paragraphIndex+1), paragraph)
			}
			for itemIndex := range section.Items {
				item := &section.Items[itemIndex]
				if item.ID == "" {
					continue
				}
				item.Title = translate("item."+item.ID+".title", item.Title)
				item.Description = translate("item."+item.ID+".description", item.Description)
				if page.TranslationID == "about" && item.ID == "version" {
					item.Description = strings.ReplaceAll(item.Description, "{date}", page.BuildDate)
				}
			}
		}
	}
	return page
}

func translatedPublicValue(language, key, fallback string) string {
	message := translateTemplate(language, key)
	if message == key {
		return fallback
	}
	return message
}

func themeName(theme string) string {
	return strings.TrimPrefix(theme, "theme-")
}

func boolDigit(value bool) string {
	if value {
		return "1"
	}
	return "0"
}

func isExternalPageLink(href string) bool {
	value := strings.TrimSpace(href)
	parsed, err := url.Parse(value)
	return err != nil || parsed.IsAbs() || strings.HasPrefix(value, "//")
}

func PreferencesPage(version, buildDate string) PublicPage {
	return PublicPage{Kind: "preferences", TranslationID: "preferences", Title: "Preferences", Description: "Choose the display theme for this browser.", Version: version, BuildDate: buildDate}
}

func PreferenceSyncPage(version, buildDate string) PublicPage {
	return PublicPage{Kind: "preference-sync", TranslationID: "preference_sync", Title: "Sync preferences", Description: "Move your preferences to another device.", Version: version, BuildDate: buildDate}
}

func HomePage() PublicPage {
	return PublicPage{
		Kind:        "home",
		TranslationID: "home",
		Title:       "Gateway access",
		Description: "A public anonymity gateway for Tor, I2P, and clearnet access.",
		Lead:        "A public anonymity gateway for Tor, I2P, and clearnet access.",
		Sections: []PublicSection{
			{
				ID:    "gateway-services",
				Title: "Gateway services",
				Items: []PublicItem{
					{ID: "dns", Title: "DNS resolution", Description: "Available: clearnet DNS forwarding through the system resolver over UDP/TCP port 53 by default, DNS-over-TLS on port 853 when a valid server certificate is available, and the DoH endpoint at /dns-query. .onion lookups use the managed Tor DNSPort and .i2p lookups use the local I2P SAM address book. Unknown overlay names return NXDOMAIN; unavailable overlay resolvers return SERVFAIL."},
					{ID: "http-proxy", Title: "HTTP proxy", Description: "Available on port 3128. http_proxy.allowed_sources can restrict clients. Clearnet and onion destinations use managed Tor. Outbound I2P destinations are unsupported and fail closed."},
					{ID: "socks", Title: "SOCKS5", Description: "Available on port 9050. No-auth CONNECT is enabled; socks.allowed_sources can restrict clients. Clearnet and onion destinations use managed Tor. Outbound I2P destinations are unsupported and fail closed."},
				},
			},
			{
				ID:    "tor",
				Title: "Tor connectivity",
				Items: []PublicItem{
					{ID: "tor-connectivity", Title: "Tor connectivity", Description: "Provides the hidden service and Tor-routed outbound connections required by the gateway. Casanon does not operate as a Tor relay or exit node."},
				},
			},
			{
				ID:    "operator-controls",
				Title: "Operator controls",
				Items: []PublicItem{
					{ID: "bandwidth-budget", Title: "Shared bandwidth cap", Description: "Shared bandwidth accounting is unavailable in this build."},
					{ID: "source-ranges", Title: "Client access", Description: "DNS, HTTP proxy, and SOCKS clients can be restricted with dns.allowed_sources, http_proxy.allowed_sources, and socks.allowed_sources in server configuration."},
				},
			},
			{
				ID:    "learn-more",
				Title: "Learn about Casanon",
				Items: []PublicItem{
					{ID: "about", Title: "About the gateway", Description: "Read about the gateway and how to use it.", Href: "/server/about"},
				},
			},
		},
	}
}

func AboutPage(version, buildDate string) PublicPage {
	return PublicPage{
		Kind:        "server",
		TranslationID: "about",
		Title:       "About Casanon",
		Description: "Casanon is a self-hosted anonymity gateway designed for Tor, I2P, and clearnet access.",
		Lead:        "A public anonymity gateway for Tor, I2P, and clearnet access.",
		Version:     version,
		BuildDate:   buildDate,
		Sections: []PublicSection{
			{
				ID:    "gateway",
				Title: "About the gateway",
				Paragraphs: []string{
					"Casanon is a self-hosted anonymity gateway designed to provide DNS, HTTP proxy, and SOCKS access to Tor and clearnet destinations, with I2P eepsite hosting.",
					"Proxy traffic for clearnet destinations is routed through Tor. The gateway operator can see the network address of clients that connect directly to this service.",
					"Tor and I2P availability depends on their configured providers.",
				},
			},
			{
				ID:    "features",
				Title: "Gateway features",
				Items: []PublicItem{
					{ID: "dns", Title: "DNS resolution", Description: "Clearnet names use the system resolver. .onion names use the managed Tor DNSPort, and .i2p names use the local I2P SAM address book. Unknown overlay names return NXDOMAIN; unavailable overlay resolvers return SERVFAIL. A known I2P destination has no synthetic A or AAAA record."},
					{ID: "proxies", Title: "HTTP and SOCKS access", Description: "The proxies route .onion and clearnet destinations through Tor. Outbound .i2p destinations are unsupported and fail closed; I2P supports eepsite hosting and local address-book DNS lookups."},
					{ID: "tor", Title: "Tor connectivity", Description: "The managed Tor process provides the hidden service and Tor-routed outbound connections required by the gateway. Casanon does not operate as a Tor relay or exit node."},
					{ID: "bandwidth", Title: "Shared bandwidth cap", Description: "Aggregate bandwidth accounting across Tor, I2P, DNS, HTTP proxy, and SOCKS is unavailable in this build."},
				},
			},
			{
				ID:    "version",
				Title: "Version",
				Items: []PublicItem{{ID: "version", Title: version, Description: "Build date: " + buildDate}},
			},
			{
				ID:    "links",
				Title: "Project links",
				Items: []PublicItem{
					{ID: "source", Title: "Source code", Description: "View the Casanon project on GitHub.", Href: "https://github.com/webappsgo/casanon"},
				},
			},
			{
				ID:    "attribution",
				Title: "Third-party attribution",
				Items: []PublicItem{
					{ID: "dbip", Title: "IP Geolocation by DB-IP", Description: "City database attribution under CC BY 4.0.", Href: "https://db-ip.com/"},
					{ID: "ip_location", Title: "ip-location-db", Description: "ASN and Country data are PDDL; City data is provided by DB-IP under CC BY 4.0."},
				},
			},
		},
	}
}

func PrivacyPage(version, buildDate string) PublicPage {
	return PublicPage{
		Kind:        "server",
		TranslationID: "privacy",
		Title:       "Privacy Policy",
		Description: "Information about data handled by the Casanon gateway.",
		Lead:        "This notice describes the data a Casanon gateway may handle.",
		Version:     version,
		BuildDate:   buildDate,
		LastUpdated: buildDate,
		Sections: []PublicSection{
			{ID: "summary", Title: "Summary", Paragraphs: []string{
				"Casanon is operated by the organization that runs this gateway. That operator controls its configuration, infrastructure, and operational records.",
				"Gateway traffic can expose client network addresses, requested destinations, and transfer volume to the gateway operator and the network services needed to complete a request.",
			}},
			{ID: "data-collection", Title: "Data handled by the gateway", Paragraphs: []string{
				"Depending on enabled services, Casanon handles administrator account and setup data, application settings, audit events, DNS requests, proxy destinations, source addresses, bandwidth counters, and Tor or I2P identity material.",
				"The operator may also configure logs, backups, metrics, or external providers. Contact the gateway operator for the instance-specific configuration and retention practices.",
			}},
			{ID: "cookies", Title: "Cookies", Paragraphs: []string{
				"The web interface uses a signed CSRF cookie for protected forms. It can store theme, language, and consent preferences in this browser. Preference cookies are used only after consent; essential security cookies are required for protected forms.",
			}},
			{ID: "data-usage", Title: "How data is used", Paragraphs: []string{
				"The server uses account and setup data to protect administration, configuration to operate enabled services, and request data to resolve names and route traffic. Audit, health, and operational records support administration and troubleshooting.",
			}},
			{ID: "data-security", Title: "Data security", Paragraphs: []string{
				"Administrator credentials, setup credentials, client tokens, Tor and I2P identity material, and backups containing these values are sensitive. Operators should protect configuration and runtime storage and restrict access to them.",
			}},
			{ID: "data-storage", Title: "Data storage and sharing", Paragraphs: []string{
				"Casanon stores operational data on the server. When enabled services are used, relevant requests may be sent to Tor, DNS upstreams, or a configured reverse proxy. I2P supports eepsite hosting and local address-book lookups. The destination and data shared depend on the service and operator configuration.",
			}},
			{ID: "data-retention", Title: "Data retention", Paragraphs: []string{
				"Retention periods depend on the server configuration and the operator's practices. Ask the gateway operator about this instance's retention settings.",
			}},
			{ID: "your-rights", Title: "Your rights and choices", Paragraphs: []string{
				"You can manage optional browser cookies on the Preferences page. This gateway does not currently provide public account export or deletion controls.",
			}, Items: []PublicItem{{ID: "manage_preferences", Title: "Manage preferences", Description: "Review theme and cookie settings for this browser.", Href: "/server/preferences#privacy"}}},
			{ID: "routing", Title: "Network routing", Paragraphs: []string{
				"A client connecting directly to a public gateway is visible to its operator. Proxy traffic for clearnet and .onion destinations uses Tor. Outbound .i2p proxy destinations are unsupported. DNS resolution does not proxy later application traffic.",
			}},
			{ID: "third-parties", Title: "Third-party services", Paragraphs: []string{
				"When enabled, Tor, I2P, DNS upstreams, and configured reverse proxies are external services. The information they receive depends on the request and the operator's configuration.",
			}},
			{ID: "contact", Title: "Privacy requests", Paragraphs: []string{
				"For questions about this gateway's data handling, contact the operator that provided its address. The project does not publish a universal privacy contact for independently operated instances.",
			}},
		},
	}
}

func TermsPage(version, buildDate string) PublicPage {
	return PublicPage{
		Kind:        "server",
		TranslationID: "terms",
		Title:       "Terms of Service",
		Description: "Default terms for using this Casanon gateway.",
		Lead:        "These default terms apply unless the gateway operator has published custom terms.",
		Version:     version,
		BuildDate:   buildDate,
		Sections: []PublicSection{
			{ID: "acceptance", Title: "Acceptance", Paragraphs: []string{"Using Casanon means accepting these terms. Stop using the service if you do not agree."}},
			{ID: "acceptable-use", Title: "Acceptable use", Paragraphs: []string{"Do not use the service unlawfully, abuse other people, or bypass rate limits or access controls. Security testing must stay within applicable law and the operator's directions."}},
			{ID: "accounts", Title: "Account terms", Paragraphs: []string{"You are responsible for activity under your account and for keeping its credentials secret. Tell the operator about suspected misuse."}},
			{ID: "content", Title: "Content", Paragraphs: []string{"You retain rights to content you submit and grant the operator the permission needed to store and show it as the service works. Do not submit content you have no right to share."}},
			{ID: "termination", Title: "Termination", Paragraphs: []string{"The operator may suspend or end access that breaks these terms. You may stop using the service at any time."}},
			{ID: "liability", Title: "Liability", Paragraphs: []string{"The service is provided as is, without warranty of any kind. To the extent the law allows, the operator is not liable for loss arising from its use."}},
			{ID: "changes", Title: "Changes", Paragraphs: []string{"The terms may change. The current text on this page applies from the moment it is published."}},
			{ID: "governing-law", Title: "Governing law", Paragraphs: []string{"These default terms use the laws of the United States, without regard to conflict-of-law rules, unless the operator's own terms name another jurisdiction. The operator should customize this section for the instance."}},
		},
	}
}

func HelpPage(version, buildDate string) PublicPage {
	return PublicPage{
		Kind:        "server",
		TranslationID: "help",
		Title:       "Help",
		Description: "Casanon gateway usage and service information.",
		Lead:        "Use the information below to connect to the gateway's public services.",
		Version:     version,
		BuildDate:   buildDate,
		Sections: []PublicSection{
			{ID: "getting-started", Title: "Getting started", Paragraphs: []string{
				"Check whether this server is ready at /server/healthz or read its machine-readable status at /api/v1/server/healthz. The managed Tor hidden service runs when enabled and a Tor binary is available. Clearnet DNS-over-HTTPS queries at /dns-query use the host's system-configured DNS servers.",
			}},
			{ID: "features", Title: "Using gateway services", Paragraphs: []string{
				"Clearnet DNS queries sent to /dns-query are forwarded to the configured system DNS servers over UDP, with TCP retry when a UDP response is truncated. DNS-over-HTTPS describes the client transport to /dns-query; it does not change the upstream DNS transport. UDP and TCP listeners use port 53 on the configured DNS address. DNS-over-TLS uses port 853 when a valid certificate is available. DNS clients can be restricted by source IP or CIDR through dns.allowed_sources in server configuration; this policy applies to UDP, TCP, DNS-over-TLS, and DoH. .onion queries use the managed Tor DNSPort and .i2p queries use the local I2P SAM address book. Unknown overlay names return NXDOMAIN; unavailable overlay resolvers return SERVFAIL. Known I2P destinations do not produce synthetic A or AAAA records. The HTTP forward proxy listens on port 3128 and applies http_proxy.allowed_sources; the SOCKS5 listener uses port 9050, permits no-auth clients subject to socks.allowed_sources, and routes clearnet and onion destinations through managed Tor. Outbound I2P proxy destinations fail closed because I2P client proxying is unsupported. DNS resolution does not proxy later application traffic.",
			}},
			{ID: "api-documentation", Title: "API documentation", Items: []PublicItem{
				{ID: "swagger", Title: "Swagger UI", Description: "Explore the documented HTTP API.", Href: "/server/docs/swagger"},
				{ID: "graphql", Title: "GraphQL", Description: "Read the GraphQL endpoint documentation.", Href: "/server/docs/graphql"},
			}},
			{ID: "more-help", Title: "More help", Paragraphs: []string{
				"For instance-specific service availability, contact the gateway operator. Review the privacy policy before sending traffic through a gateway.",
			}, Items: []PublicItem{
				{ID: "privacy", Title: "Privacy policy", Description: "Learn what information the operator may handle.", Href: "/server/privacy"},
				{ID: "mcp", Title: "MCP connection help", Description: "Connect an AI client to the authenticated API tools.", Href: "/server/help/mcp"},
			}},
			{ID: "faq", Title: "Frequently asked questions", Paragraphs: []string{
				"Does DNS proxy my web traffic? No. DNS resolves names; use an HTTP or SOCKS proxy to route application traffic.",
				"Can the gateway operator see my connection? A client connecting directly to the gateway is visible to its operator.",
			}},
			{ID: "troubleshooting", Title: "Troubleshooting", Paragraphs: []string{
				"If the health endpoint returns an unavailable status, one or more required components are not ready. Contact the gateway operator and include the response status and timestamp.",
			}},
		},
	}
}
