//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

var (
	pageTitlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	linkPattern      = regexp.MustCompile(`(?is)<a\b[^>]*\bhref=["']([^"']+)["'][^>]*>`)
	metaPattern      = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	textTagPattern   = regexp.MustCompile(`(?s)<[^>]+>`)
)

// TestSiteSSRContract checks real application responses before any browser
// code runs, then crawls same-origin links and checks each destination status.
func TestSiteSSRContract(t *testing.T) {
	client := *e2eHTTPClient
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	root := e2eBaseURL + "/"
	response, err := client.Get(root)
	if err != nil {
		t.Fatalf("GET homepage: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Errorf("close homepage response: %v", closeErr)
	}
	if readErr != nil {
		t.Fatalf("read homepage: %v", readErr)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("homepage status = %d, want 200", response.StatusCode)
	}
	assertSSRDocument(t, response, string(body), "Gateway access", "Gateway services", "DNS resolution", "HTTP proxy", "SOCKS5")

	// Crawling is intentionally bounded and follows GET links only. The server
	// must make every public navigation target usable without external services.
	queue := []string{"/"}
	visited := make(map[string]bool)
	for len(queue) > 0 && len(visited) < 100 {
		path := queue[0]
		queue = queue[1:]
		parsed, parseErr := url.Parse(path)
		if parseErr != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || visited[parsed.Path] {
			continue
		}
		visited[parsed.Path] = true
		resp, getErr := client.Get(e2eBaseURL + parsed.RequestURI())
		if getErr != nil {
			t.Errorf("GET internal link %q: %v", parsed.RequestURI(), getErr)
			continue
		}
		page, bodyErr := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close internal link response %q: %v", parsed.RequestURI(), closeErr)
		}
		if bodyErr != nil {
			t.Errorf("read %q: %v", parsed.RequestURI(), bodyErr)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			t.Errorf("internal link %q returned %d", parsed.RequestURI(), resp.StatusCode)
			continue
		}
		if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			assertSSRDocument(t, resp, string(page), "", "")
			for _, match := range linkPattern.FindAllStringSubmatch(string(page), -1) {
				ref, linkErr := url.Parse(strings.TrimSpace(match[1]))
				if linkErr != nil || ref.IsAbs() || ref.Host != "" || ref.Path == "" || strings.HasPrefix(ref.Path, "#") {
					continue
				}
				if ref.Path == "/dns-query" || ref.Path == "/server/healthz" || strings.HasPrefix(ref.Path, "/api/") {
					continue
				}
				target := parsed.ResolveReference(ref)
				if target.Path == "" {
					target.Path = "/"
				}
				if target.Path[0] == '/' && !visited[target.Path] {
					queue = append(queue, target.RequestURI())
				}
			}
		}
	}
	if len(visited) == 100 {
		t.Errorf("internal-link crawl reached safety limit; likely unbounded route or query expansion")
	}
	for _, path := range []string{"/server/about", "/server/contact", "/server/security/policy", "/server/privacy", "/server/terms", "/server/help", "/server/auth/login"} {
		resp, getErr := client.Get(e2eBaseURL + path)
		if getErr != nil {
			t.Errorf("GET required page %q: %v", path, getErr)
			continue
		}
		page, _ := io.ReadAll(resp.Body)
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close required page response %q: %v", path, closeErr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("required page %q returned %d, want 200", path, resp.StatusCode)
			continue
		}
		assertSSRDocument(t, resp, string(page), "", "")
	}

	unknown, err := client.Get(e2eBaseURL + "/__e2e/site-contract-not-found")
	if err != nil {
		t.Fatalf("GET unknown route: %v", err)
	}
	errorBody, _ := io.ReadAll(unknown.Body)
	if closeErr := unknown.Body.Close(); closeErr != nil {
		t.Errorf("close unknown-route response: %v", closeErr)
	}
	if unknown.StatusCode != http.StatusNotFound || !strings.Contains(strings.ToLower(string(errorBody)), "not found") {
		t.Errorf("unknown route returned %d with body %q; want rendered 404", unknown.StatusCode, string(errorBody))
	}
}

func assertSSRDocument(t *testing.T, response *http.Response, body string, required ...string) {
	t.Helper()
	if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
		t.Errorf("%s content type = %q, want HTML", response.Request.URL.Path, response.Header.Get("Content-Type"))
	}
	if !regexp.MustCompile(`(?is)<html\b[^>]*\blang=["'][a-zA-Z-]+["']`).MatchString(body) {
		t.Errorf("%s has no valid html lang attribute", response.Request.URL.Path)
	}
	if !pageTitlePattern.MatchString(body) || strings.TrimSpace(pageTitlePattern.FindStringSubmatch(body)[1]) == "" {
		t.Errorf("%s has no non-empty title", response.Request.URL.Path)
	}
	if !regexp.MustCompile(`(?is)<meta\b[^>]*\bcharset=["']?utf-8`).MatchString(body) || !strings.Contains(strings.ToLower(body), "name=\"viewport\"") {
		t.Errorf("%s is missing UTF-8 charset or viewport metadata", response.Request.URL.Path)
	}
	if !strings.Contains(body, `<main`) || strings.Contains(strings.ToLower(body), `id="app"`) {
		t.Errorf("%s is not a complete server-rendered page", response.Request.URL.Path)
	}
	plain := strings.TrimSpace(textTagPattern.ReplaceAllString(body, " "))
	if len(plain) < 80 || strings.Contains(strings.ToLower(plain), "loading...") {
		t.Errorf("%s has insufficient initial page content", response.Request.URL.Path)
	}
	for _, content := range required {
		if content != "" && !strings.Contains(body, content) {
			plain := strings.TrimSpace(textTagPattern.ReplaceAllString(body, " "))
			if len(plain) > 400 {
				plain = plain[:400]
			}
			t.Errorf("%s SSR is missing expected content %q; rendered text begins %q", response.Request.URL.Path, content, plain)
		}
	}
}

// TestSiteNoJavaScriptProgressiveEnhancement verifies that the native login
// form and navigable server content remain present with script execution off.
func TestSiteNoJavaScriptProgressiveEnhancement(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	if err := chromedp.Run(ctx,
		network.SetExtraHTTPHeaders(network.Headers{"Origin": e2eBaseURL}),
		chromedp.ActionFunc(func(ctx context.Context) error { return emulation.SetScriptExecutionDisabled(true).Do(ctx) }),
		chromedp.Navigate(e2eBaseURL+"/server/auth/login"),
	); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Title  string `json:"title"`
		Lang   string `json:"lang"`
		Main   string `json:"main"`
		Form   bool   `json:"form"`
		Token  bool   `json:"token"`
		Method string `json:"method"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const form = document.querySelector('form[action="/server/auth/login"]');
		return {title: document.title, lang: document.documentElement.lang,
		  main: document.querySelector('main')?.innerText || '', form: !!form,
		  token: !!form?.querySelector('input[name="csrf_token"]'), method: form?.method || ''};
	})()`, &result)); err != nil {
		t.Fatal(err)
	}
	if result.Title == "" || result.Lang == "" || !strings.Contains(strings.ToLower(result.Main), "sign in") || !result.Form || !result.Token || strings.ToLower(result.Method) != "post" {
		t.Fatalf("login page is not usable without JavaScript: %+v", result)
	}
	loginCtx, cancelLogin := context.WithTimeout(ctx, 10*time.Second)
	defer cancelLogin()
	loginErr := chromedp.Run(loginCtx,
		chromedp.SendKeys(`#login-username`, "e2e-steward"),
		chromedp.SendKeys(`#login-password`, e2ePassword+"\n"),
		chromedp.WaitVisible(".admin-header"),
	)
	if loginErr != nil {
		var state struct {
			URL  string `json:"url"`
			Text string `json:"text"`
		}
		_ = chromedp.Run(ctx, chromedp.Evaluate(`({url: location.href, text: document.body.innerText})`, &state))
		t.Fatalf("valid administrator login without JavaScript: %v; browser remained at %q with page text %q", loginErr, state.URL, state.Text)
	}
	var adminName string
	if err := chromedp.Run(ctx, chromedp.TextContent(".admin-identity", &adminName)); err != nil {
		t.Fatalf("read signed-in administrator: %v", err)
	}
	if strings.TrimSpace(adminName) != "e2e-steward" {
		t.Fatalf("signed-in administrator = %q, want e2e-steward", adminName)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys(".admin-logout button[type=submit]", "\n"),
		chromedp.WaitVisible(`form[action="/server/auth/login"]`),
		chromedp.Navigate(e2eBaseURL+"/server/administration"),
	); err != nil {
		t.Fatalf("logout and protected-route redirect without JavaScript: %v", err)
	}
	var redirectedURL string
	if err := chromedp.Run(ctx, chromedp.Location(&redirectedURL)); err != nil {
		t.Fatalf("read post-logout URL: %v", err)
	}
	if !strings.HasSuffix(redirectedURL, "/server/auth/login") {
		t.Fatalf("protected route after logout landed at %q, want the login page", redirectedURL)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys(`#login-username`, "e2e-steward"),
		chromedp.SendKeys(`#login-password`, "invalid-e2e-password\n"),
		chromedp.WaitVisible(`[role="alert"]`),
	); err != nil {
		t.Fatalf("invalid administrator login without JavaScript: %v", err)
	}
	var loginError string
	if err := chromedp.Run(ctx, chromedp.TextContent(`[role="alert"]`, &loginError)); err != nil {
		t.Fatalf("read invalid-login response: %v", err)
	}
	if !strings.Contains(loginError, "Invalid credentials.") {
		t.Errorf("invalid-login response reveals unexpected information: %q", loginError)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/auth/login"),
		chromedp.SendKeys(`#login-username`, "e2e-missing-user"),
		chromedp.SendKeys(`#login-password`, "invalid-e2e-password\n"),
		chromedp.WaitVisible(`[role="alert"]`),
	); err != nil {
		t.Fatalf("unknown administrator login without JavaScript: %v", err)
	}
	var unknownUserError string
	if err := chromedp.Run(ctx, chromedp.TextContent(`[role="alert"]`, &unknownUserError)); err != nil {
		t.Fatalf("read unknown-user response: %v", err)
	}
	if unknownUserError != loginError {
		t.Errorf("unknown-user error differs from invalid-password error: %q versus %q", unknownUserError, loginError)
	}
}

// TestSiteFullBrowserContract covers mobile layout, theme rendering, and
// browser console/network failures on real application pages.
func TestSiteFullBrowserContract(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	var failures []string
	chromedp.ListenTarget(ctx, func(event any) {
		switch e := event.(type) {
		case *runtime.EventExceptionThrown:
			failures = append(failures, "javascript exception: "+e.ExceptionDetails.Text)
		case *runtime.EventConsoleAPICalled:
			if e.Type == runtime.APITypeError || e.Type == runtime.APITypeWarning {
				failures = append(failures, "console "+string(e.Type))
			}
		case *network.EventLoadingFailed:
			failures = append(failures, fmt.Sprintf("network request %q failed: %s", e.RequestID, e.ErrorText))
		case *network.EventResponseReceived:
			if e.Response.Status >= 400 {
				failures = append(failures, fmt.Sprintf("network response %q returned %d", e.Response.URL, e.Response.Status))
			}
		}
	})
	if err := chromedp.Run(ctx, network.Enable(), chromedp.EmulateViewport(375, 812), chromedp.Navigate(e2eBaseURL+"/")); err != nil {
		t.Fatal(err)
	}
	var layout struct {
		Width       int64  `json:"width"`
		Viewport    int64  `json:"viewport"`
		Theme       string `json:"theme"`
		NavVisible  bool   `json:"navVisible"`
		NavOverflow bool   `json:"navOverflow"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const nav = document.querySelector('nav');
		return {width: document.documentElement.scrollWidth, viewport: innerWidth,
		 theme: getComputedStyle(document.documentElement).getPropertyValue('--color-primary').trim(),
		 navVisible: !!nav && nav.getBoundingClientRect().width > 0,
		 navOverflow: !!nav && nav.scrollWidth > nav.clientWidth};
	})()`, &layout)); err != nil {
		t.Fatal(err)
	}
	if layout.Width > layout.Viewport || !layout.NavVisible || layout.NavOverflow {
		t.Errorf("mobile layout is not usable at 375x812: %+v", layout)
	}
	themes := make(map[string]struct {
		class      string
		background string
	})
	for _, theme := range []string{"dark", "light", "auto"} {
		var state struct {
			Class      string `json:"class"`
			Background string `json:"background"`
		}
		if err := chromedp.Run(ctx,
			network.SetCookie("cookie_consent", "%7B%22essential%22%3Atrue%2C%22preferences%22%3Atrue%2C%22policy_version%22%3A%221%22%7D").WithURL(e2eBaseURL),
			network.SetCookie("theme", theme).WithURL(e2eBaseURL),
			chromedp.Navigate(e2eBaseURL+"/"),
			chromedp.Evaluate(`({class: document.documentElement.className,
			 background: getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim()})`, &state),
		); err != nil {
			t.Fatalf("render %s theme: %v", theme, err)
		}
		themes[theme] = struct {
			class      string
			background string
		}{class: state.Class, background: state.Background}
	}
	if themes["dark"].class != "theme-dark" || themes["light"].class != "theme-light" || themes["auto"].class != "theme-auto" || themes["dark"].background == "" || themes["light"].background == "" || themes["auto"].background == "" || themes["dark"].background == themes["light"].background {
		t.Errorf("themes did not produce their required classes and distinct backgrounds: %v", themes)
	}
	if len(failures) > 0 {
		t.Errorf("browser reported console or network failures: %s", strings.Join(failures, "; "))
	}
}

func TestOrdinaryTabRemovesPreviousServiceWorkerAndCaches(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()

	var seeded struct {
		Scope      string   `json:"scope"`
		ScriptURL  string   `json:"scriptURL"`
		CacheNames []string `json:"cacheNames"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/"),
		chromedp.Evaluate(`(async () => {
			const registration = await navigator.serviceWorker.register("/__e2e/previous-sw.js", { scope: "/" });
			await navigator.serviceWorker.ready;
			return { scope: registration.scope, scriptURL: registration.active.scriptURL, cacheNames: await caches.keys() };
		})()`, &seeded, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("install previous service worker and cache: %v", err)
	}
	if seeded.Scope != e2eBaseURL+"/" || !strings.HasSuffix(seeded.ScriptURL, "/__e2e/previous-sw.js") || !containsString(seeded.CacheNames, "Casanon-previous-build") {
		t.Fatalf("previous worker state was not seeded: %+v", seeded)
	}

	var remaining struct {
		Registrations int      `json:"registrations"`
		CacheNames    []string `json:"cacheNames"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/"),
		chromedp.Evaluate(`(async () => {
			const deadline = Date.now() + 10000;
			let registrations = [];
			let cacheNames = [];
			do {
				registrations = (await navigator.serviceWorker.getRegistrations()).filter((registration) => registration.scope === location.origin + "/");
				cacheNames = (await caches.keys()).filter((name) => name.startsWith("Casanon-") || name.startsWith("casanon-"));
				if (registrations.length === 0 && cacheNames.length === 0) break;
				await new Promise((resolve) => window.setTimeout(resolve, 100));
			} while (Date.now() < deadline);
			return { registrations: registrations.length, cacheNames };
		})()`, &remaining, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("open ordinary tab and wait for stale-worker cleanup: %v", err)
	}
	if remaining.Registrations != 0 || len(remaining.CacheNames) != 0 {
		t.Fatalf("ordinary tab retained previous worker state: %+v", remaining)
	}
	if err := addPageStartScript(ctx, `Object.defineProperty(navigator, "standalone", { configurable: true, value: true });`); err != nil {
		t.Fatalf("prepare installed-app launch: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(e2eBaseURL+"/server/about")); err != nil {
		t.Fatalf("launch installed app after ordinary-tab cleanup: %v", err)
	}
	var reinstalled struct {
		Scope     string `json:"scope"`
		ScriptURL string `json:"scriptURL"`
	}
	if err := chromedp.Run(ctx, chromedp.Sleep(2*time.Second)); err != nil {
		t.Fatalf("wait for installed-app worker registration: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.serviceWorker.getRegistration("/").then((registration) => ({ scope: registration?.scope || "", scriptURL: registration?.active?.scriptURL || "", installed: navigator.standalone === true }))`, &reinstalled, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("check installed-app worker registration: %v", err)
	}
	if reinstalled.Scope != e2eBaseURL+"/" || !strings.HasSuffix(reinstalled.ScriptURL, "/sw.js") {
		t.Fatalf("installed app did not register the current worker after tab cleanup: %+v", reinstalled)
	}
}

func TestPreviousWorkerUpgradeUsesCurrentBuildAcrossTwoLoads(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/about"),
		chromedp.Evaluate(`(async () => {
			await navigator.serviceWorker.register("/__e2e/previous-sw.js", { scope: "/" });
			await navigator.serviceWorker.ready;
			const deadline = Date.now() + 10000;
			while (!navigator.serviceWorker.controller && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
		})()`, nil, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("install previous worker before upgrade: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`window.name = "0"`, nil)); err != nil {
		t.Fatalf("reset previous-worker load counter: %v", err)
	}
	if err := addPageStartScript(ctx, `window.name = String((Number(window.name) || 0) + 1);`); err != nil {
		t.Fatalf("prepare previous-worker upgrade fixture: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(e2eBaseURL+"/__e2e/pwa-form")); err != nil {
		t.Fatalf("load current build under previous worker: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Sleep(4*time.Second)); err != nil {
		t.Fatalf("wait for current worker takeover: %v", err)
	}
	var state struct {
		Loads       int      `json:"loads"`
		Build       string   `json:"build"`
		Script      string   `json:"script"`
		Active      string   `json:"active"`
		CacheNames  []string `json:"cacheNames"`
		PageHeading string   `json:"pageHeading"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.serviceWorker.getRegistration("/").then(async (registration) => ({
		loads: Number(window.name),
		build: document.querySelector('meta[name="build"]')?.content || "",
		script: document.querySelector('script[src*="/static/js/app.js"]')?.src || "",
		active: registration?.active?.scriptURL || "",
		cacheNames: await caches.keys(),
		pageHeading: document.querySelector("h1")?.textContent || "",
	}))`, &state, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("inspect current build after previous-worker upgrade: %v", err)
	}
	if state.Loads != 2 || state.Build != "e2e" || !strings.HasSuffix(state.Script, "/static/js/app.js?v=e2e") || !strings.HasSuffix(state.Active, "/sw.js") || state.PageHeading != "PWA form fixture" {
		t.Fatalf("previous worker did not upgrade to the current build across two loads: %+v", state)
	}
	currentCacheFound := false
	for _, cacheName := range state.CacheNames {
		if strings.HasPrefix(cacheName, "Casanon-cache-e2e-") {
			currentCacheFound = true
		}
	}
	if !currentCacheFound || containsString(state.CacheNames, "Casanon-previous-build") {
		t.Fatalf("previous-build caches remain after worker takeover: %v", state.CacheNames)
	}
}

func TestOrdinaryTabClearsCachesWithoutServiceWorkerSupport(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/about"),
		chromedp.Evaluate(`caches.open("Casanon-no-worker-cache").then((cache) => cache.put("/__e2e/cache", new Response("stale")))`, nil, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("seed cache without a worker: %v", err)
	}
	if err := addPageStartScript(ctx, `Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: undefined });`); err != nil {
		t.Fatalf("disable Service Worker API for page: %v", err)
	}
	var remaining []string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/about"),
		chromedp.Evaluate(`(async () => {
			const deadline = Date.now() + 10000;
			let names = await caches.keys();
			while (names.includes("Casanon-no-worker-cache") && Date.now() < deadline) {
				await new Promise((resolve) => window.setTimeout(resolve, 100));
				names = await caches.keys();
			}
			return names.filter((name) => name === "Casanon-no-worker-cache");
		})()`, &remaining, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("open ordinary tab without Service Worker API: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("ordinary tab retained caches without Service Worker API: %v", remaining)
	}
}

func TestOrdinaryRequiredTabDefersWorkerUpdateUntilNextLoad(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/about"),
		chromedp.Evaluate(`(async () => {
			const registration = await navigator.serviceWorker.register("/__e2e/previous-sw.js", { scope: "/" });
			await navigator.serviceWorker.ready;
			return registration.active.scriptURL;
		})()`, nil, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("install prior worker: %v", err)
	}
	if err := addPageStartScript(ctx, `
		const register = navigator.serviceWorker.register.bind(navigator.serviceWorker);
		navigator.serviceWorker.register = (_script, options) => register("/__e2e/next-sw.js", options);
		window.name = String((Number(window.name) || 0) + 1);
	`); err != nil {
		t.Fatalf("prepare required-worker fixture: %v", err)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/__e2e/pwa-form"),
		chromedp.Evaluate(`(() => {
			const input = document.querySelector("#pwa-edit");
			input.value = "unsaved";
			input.dispatchEvent(new Event("input", { bubbles: true }));
		})()`, nil),
	); err != nil {
		t.Fatalf("open required-worker form and make it dirty: %v", err)
	}
	var dirtyState struct {
		Waiting bool `json:"waiting"`
		Banner  bool `json:"banner"`
		Loads   int  `json:"loads"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`(async () => {
			const deadline = Date.now() + 15000;
			let registration = await navigator.serviceWorker.getRegistration("/");
			while (!registration?.waiting && Date.now() < deadline) {
				await new Promise((resolve) => window.setTimeout(resolve, 100));
				registration = await navigator.serviceWorker.getRegistration("/");
			}
			return { waiting: Boolean(registration?.waiting), banner: Boolean(document.querySelector("[data-update-banner]")), loads: Number(window.name) };
		})()`, &dirtyState, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("wait for updated worker while form is dirty: %v", err)
	}
	if !dirtyState.Waiting || dirtyState.Banner || dirtyState.Loads != 1 {
		t.Fatalf("dirty ordinary page did not defer its worker update: %+v", dirtyState)
	}
	var activeState struct {
		Waiting bool   `json:"waiting"`
		Active  string `json:"active"`
		Banner  bool   `json:"banner"`
		Loads   int    `json:"loads"`
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(e2eBaseURL+"/__e2e/pwa-form")); err != nil {
		t.Fatalf("navigate to clean page before worker activation: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Sleep(2*time.Second)); err != nil {
		t.Fatalf("wait for ordinary page reload after worker activation: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.serviceWorker.getRegistration("/").then((registration) => ({ waiting: Boolean(registration?.waiting), active: registration?.active?.scriptURL || "", banner: Boolean(document.querySelector("[data-update-banner]")), loads: Number(window.name) }))`, &activeState, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("load clean page and wait for worker activation: %v", err)
	}
	if activeState.Waiting || !strings.HasSuffix(activeState.Active, "/__e2e/next-sw.js") || activeState.Banner || activeState.Loads != 3 {
		t.Fatalf("waiting worker was not activated and reloaded once: %+v", activeState)
	}
}

func TestInstalledAppPromptsForWorkerThatFinishesInstalling(t *testing.T) {
	ctx, cancel := siteBrowser(t)
	defer cancel()
	if err := chromedp.Run(ctx,
		chromedp.Navigate(e2eBaseURL+"/server/about"),
		chromedp.Evaluate(`(async () => {
			await navigator.serviceWorker.register("/__e2e/previous-sw.js", { scope: "/" });
			await navigator.serviceWorker.ready;
		})()`, nil, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
			return params.WithAwaitPromise(true)
		}),
	); err != nil {
		t.Fatalf("install prior worker: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`window.name = "0"`, nil)); err != nil {
		t.Fatalf("reset installed-app load counter: %v", err)
	}
	if err := addPageStartScript(ctx, `
		Object.defineProperty(navigator, "standalone", { configurable: true, value: true });
		const firstInstalledLoad = Number(window.name) === 0;
		const register = navigator.serviceWorker.register.bind(navigator.serviceWorker);
		navigator.serviceWorker.register = (_script, options) => register(firstInstalledLoad ? "/__e2e/previous-sw.js" : "/__e2e/next-sw.js", options).then((registration) => {
			window.__e2eUpdateFound = 0;
			window.__e2eWorkerState = "";
			registration.addEventListener("updatefound", () => {
				window.__e2eUpdateFound += 1;
				registration.installing?.addEventListener("statechange", (event) => { window.__e2eWorkerState = event.target.state; });
			});
			if (firstInstalledLoad) window.setTimeout(() => register("/__e2e/next-sw.js", options), 500);
			return registration;
		});
		window.name = String((Number(window.name) || 0) + 1);
	`); err != nil {
		t.Fatalf("prepare installed-app worker update: %v", err)
	}
	var waitingState struct {
		Waiting     bool   `json:"waiting"`
		Installing  bool   `json:"installing"`
		Banner      bool   `json:"banner"`
		Installed   bool   `json:"installed"`
		Controlled  bool   `json:"controlled"`
		UpdateFound int    `json:"updateFound"`
		WorkerState string `json:"workerState"`
		Loads       int    `json:"loads"`
	}
	if err := chromedp.Run(ctx, chromedp.Navigate(e2eBaseURL+"/__e2e/pwa-form")); err != nil {
		t.Fatalf("open installed-app update fixture: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Sleep(5*time.Second)); err != nil {
		t.Fatalf("wait for installed-app update fixture: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.serviceWorker.getRegistration("/").then((registration) => ({ waiting: Boolean(registration?.waiting), installing: Boolean(registration?.installing), banner: Boolean(document.querySelector("[data-update-banner]")), installed: navigator.standalone === true, controlled: Boolean(navigator.serviceWorker.controller), updateFound: Number(window.__e2eUpdateFound), workerState: String(window.__e2eWorkerState), loads: Number(window.name) }))`, &waitingState, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("inspect installed-app update fixture: %v", err)
	}
	if !waitingState.Waiting || !waitingState.Banner || waitingState.Loads != 1 {
		t.Fatalf("installed app did not show a prompt for the new waiting worker: %+v", waitingState)
	}
	var activeState struct {
		Waiting bool   `json:"waiting"`
		Active  string `json:"active"`
		Banner  bool   `json:"banner"`
		Loads   int    `json:"loads"`
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector("[data-update-banner] button.btn-primary")?.click()`, nil)); err != nil {
		t.Fatalf("click installed-app update: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Sleep(2*time.Second)); err != nil {
		t.Fatalf("wait for installed-app page reload after accepting update: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate(`navigator.serviceWorker.getRegistration("/").then((registration) => ({ waiting: Boolean(registration?.waiting), active: registration?.active?.scriptURL || "", banner: Boolean(document.querySelector("[data-update-banner]")), loads: Number(window.name) }))`, &activeState, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("accept installed-app update: %v", err)
	}
	if activeState.Waiting || !strings.HasSuffix(activeState.Active, "/__e2e/next-sw.js") || activeState.Banner || activeState.Loads != 2 {
		t.Fatalf("installed app did not hand over to the accepted worker once: %+v", activeState)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func siteBrowser(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	parent, cancelParent := context.WithTimeout(context.Background(), 3*time.Minute)
	allocator, cancelAllocator := chromedp.NewRemoteAllocator(parent, e2eBrowser)
	browser, cancelBrowser := chromedp.NewContext(allocator, chromedp.WithNewBrowserContext())
	if err := chromedp.Run(browser); err != nil {
		cancelBrowser()
		cancelAllocator()
		cancelParent()
		t.Fatalf("connect to headless Chromium: %v", err)
	}
	return browser, func() { cancelBrowser(); cancelAllocator(); cancelParent() }
}

func addPageStartScript(ctx context.Context, source string) error {
	return chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(source).Do(ctx)
		return err
	}))
}
