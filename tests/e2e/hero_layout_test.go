//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/server"
	"github.com/webappsgo/casanon/src/storage"
)

var (
	e2eBaseURL    string
	e2eBrowser    string
	e2eArtifacts  string
	e2eServer     *http.Server
	e2eHTTPClient *http.Client
	e2ePassword   string
)

func TestMain(m *testing.M) {
	e2eBrowser = os.Getenv("E2E_BROWSER_ENDPOINT")
	if e2eBrowser == "" {
		fmt.Fprintln(os.Stderr, "E2E_BROWSER_ENDPOINT is required; run this suite with tests/e2e.sh")
		os.Exit(2)
	}
	port, err := strconv.Atoi(os.Getenv("E2E_PORT"))
	if err != nil || port < 64000 || port > 64999 {
		fmt.Fprintln(os.Stderr, "E2E_PORT must be between 64000 and 64999")
		os.Exit(2)
	}
	e2eBaseURL = os.Getenv("E2E_BASE_URL")
	if e2eBaseURL == "" {
		fmt.Fprintln(os.Stderr, "E2E_BASE_URL is required; run this suite with tests/e2e.sh")
		os.Exit(2)
	}
	e2eArtifacts = os.Getenv("E2E_ARTIFACT_DIR")
	if e2eArtifacts == "" {
		fmt.Fprintln(os.Stderr, "E2E_ARTIFACT_DIR is required; run this suite with tests/e2e.sh")
		os.Exit(2)
	}
	passwordBytes := make([]byte, 24)
	if _, err := rand.Read(passwordBytes); err != nil {
		fmt.Fprintf(os.Stderr, "generate E2E administrator password: %v\n", err)
		os.Exit(1)
	}
	e2ePassword = "E2E-" + hex.EncodeToString(passwordBytes)
	dataDir := filepath.Join(e2eArtifacts, "server-data")
	store, err := storage.Open(context.Background(), dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open E2E database: %v\n", err)
		os.Exit(1)
	}
	passwordHash, err := auth.HashPassword(e2ePassword)
	if err != nil {
		_ = store.Close()
		fmt.Fprintf(os.Stderr, "hash E2E administrator password: %v\n", err)
		os.Exit(1)
	}
	admin, err := store.CreateAdmin(context.Background(), "e2e-steward", "e2e@example.test", passwordHash)
	if err == nil {
		err = store.ActivateAdmin(context.Background(), admin.ID)
	}
	if err != nil {
		_ = store.Close()
		fmt.Fprintf(os.Stderr, "seed E2E administrator: %v\n", err)
		os.Exit(1)
	}
	tlsServer := httptest.NewUnstartedServer(nil)
	_ = tlsServer.Listener.Close()
	listener, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		_ = store.Close()
		fmt.Fprintf(os.Stderr, "listen for E2E server: %v\n", err)
		os.Exit(2)
	}
	app := server.New(server.Options{Version: "e2e", AdminPath: "administration", ConfigDir: filepath.Join(e2eArtifacts, "config"), Store: store})
	app.RefreshHealthSnapshot(context.Background())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__e2e/previous-sw.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Service-Worker-Allowed", "/")
		_, _ = w.Write([]byte(`const CACHE_NAME = "Casanon-previous-build";
self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put("/__e2e/previous-worker", new Response("previous build"))));
});
self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});`))
	})
	mux.HandleFunc("GET /__e2e/next-sw.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Service-Worker-Allowed", "/")
		_, _ = w.Write([]byte(`self.addEventListener("install", (event) => {
  event.waitUntil(new Promise((resolve) => setTimeout(resolve, 4000)));
});
self.addEventListener("message", (event) => {
  if (event.data?.type === "SKIP_WAITING") self.skipWaiting();
});`))
	})
	mux.HandleFunc("GET /__e2e/pwa-form", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="build" content="e2e">
  <meta name="service-worker" content="required">
  <title>PWA form fixture</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
</head>
<body>
  <main class="site-main">
    <div class="container">
      <header class="page-header page-header--hero stack">
        <h1 class="page-title">PWA form fixture</h1>
      </header>
      <form id="pwa-form" method="post" action="/__e2e/submit">
        <label for="pwa-edit">Unsaved value</label>
        <input id="pwa-edit" name="value">
        <button class="btn btn-primary" type="submit">Save</button>
      </form>
    </div>
  </main>
  <div id="banner-dock" data-update-available="Update available" data-update-now="Update now" data-update-later="Later"></div>
  <script src="/static/js/app.js?v=e2e" defer></script>
</body>
</html>`))
	})
	mux.HandleFunc("GET /__e2e/hero-actions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hero layout fixture</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
  <link rel="stylesheet" href="/static/css/public.css">
</head>
<body>
  <main class="site-main">
    <div class="container">
      <header class="page-header page-header--hero text-center stack">
        <h1 class="page-title">Hero fixture</h1>
        <p class="page-lead">A centered lead block verifies the flex-column hero layout at every supported viewport width.</p>
        <a class="btn btn-primary" href="/server/about">Learn more</a>
      </header>
    </div>
  </main>
</body>
</html>`))
	})
	mux.HandleFunc("GET /__e2e/form-actions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Form action fixture</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
</head>
<body>
  <main class="site-main">
    <div class="container">
      <header class="page-header page-header--hero stack">
        <h1 class="page-title">Form action fixture</h1>
        <p class="page-lead">Submitting actions show their progress state.</p>
      </header>
      <form id="submit-fixture" method="post" action="/__e2e/submit">
        <button class="btn btn-primary" type="submit">Save</button>
        <button class="btn btn-secondary" type="submit" name="action" value="delete">Delete</button>
      </form>
    </div>
  </main>
  <script src="/static/js/app.js" defer></script>
</body>
</html>`))
	})
	mux.Handle("/", app)
	tlsServer.Config.Handler = mux
	tlsServer.Config.ReadHeaderTimeout = 5 * time.Second
	tlsServer.Listener = listener
	tlsServer.StartTLS()
	e2eServer = tlsServer.Config
	// The suite creates a fresh self-signed certificate for this isolated server.
	e2eHTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	code := m.Run()
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e2eServer.Shutdown(shutdownContext); err != nil {
		fmt.Fprintf(os.Stderr, "shut down E2E server: %v\n", err)
		code = 1
	}
	cancel()
	if err := store.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "close E2E database: %v\n", err)
		code = 1
	}
	os.Exit(code)
}

func TestHomepageHeroAndActionFixtureStayHorizontallyCentered(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	var browser context.Context
	var cancelBrowser context.CancelFunc
	var cancelAllocator context.CancelFunc
	deadline := time.Now().Add(45 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		allocator, stopAllocator := chromedp.NewRemoteAllocator(ctx, e2eBrowser)
		browser, cancelBrowser = chromedp.NewContext(allocator)
		if err := chromedp.Run(browser); err == nil {
			cancelAllocator = stopAllocator
			break
		} else {
			lastErr = err
		}
		cancelBrowser()
		stopAllocator()
		browser = nil
		time.Sleep(time.Second)
	}
	if browser == nil {
		t.Fatalf("could not connect to headless Chromium at %s: %v", e2eBrowser, lastErr)
	}
	defer cancelBrowser()
	defer cancelAllocator()

	for _, page := range []struct {
		name       string
		path       string
		requireCTA bool
	}{
		{name: "homepage", path: "/"},
		{name: "hero action fixture", path: "/__e2e/hero-actions", requireCTA: true},
		{name: "form action fixture", path: "/__e2e/form-actions"},
	} {
		t.Run(page.name, func(t *testing.T) {
			t.Cleanup(func() {
				if t.Failed() {
					saveHeroFailureArtifacts(t, browser, page.name)
				}
			})
			if err := chromedp.Run(browser, chromedp.Navigate(e2eBaseURL+page.path)); err != nil {
				t.Fatalf("navigate to %s: %v", page.path, err)
			}
			for _, width := range []int64{320, 375, 414, 640, 767, 768, 1023, 1024, 1280, 1439, 1440, 1920} {
				var centers struct {
					Width  float64  `json:"width"`
					Title  float64  `json:"title"`
					Lead   float64  `json:"lead"`
					Action *float64 `json:"action"`
				}
				err := chromedp.Run(browser,
					chromedp.EmulateViewport(width, 900),
					chromedp.Evaluate(`(() => {
						const header = document.querySelector(".page-header--hero");
						const title = header?.querySelector(".page-title");
						const lead = header?.querySelector(".page-lead");
						const action = header?.querySelector(".btn-primary, .btn, a[role='button']");
						if (!title || !lead) throw new Error("hero title or lead is missing");
						const center = (element) => {
							const rect = element.getBoundingClientRect();
							return rect.left + rect.width / 2;
						};
						return {
							width: window.innerWidth,
							title: center(title),
							lead: center(lead),
							action: action ? center(action) : null
						};
					})()`, &centers),
				)
				if err != nil {
					t.Fatalf("measure hero at %d px: %v", width, err)
				}
				if int64(centers.Width) != width {
					t.Fatalf("viewport width = %.0f, want %d", centers.Width, width)
				}
				if delta := absFloat(centers.Title - centers.Lead); delta > 1 {
					t.Errorf("title and lead centers differ by %.2f px at width %d", delta, width)
					return
				}
				if page.requireCTA && centers.Action == nil {
					t.Fatalf("hero action is missing at width %d", width)
				}
				if centers.Action != nil {
					if delta := absFloat(centers.Title - *centers.Action); delta > 1 {
						t.Errorf("title and main action centers differ by %.2f px at width %d", delta, width)
						return
					}
				}
			}
			if page.name == "homepage" {
				var toastResult struct {
					Count    int    `json:"count"`
					First    string `json:"first"`
					ID       string `json:"id"`
					Progress bool   `json:"progress"`
				}
				if err := chromedp.Run(browser, chromedp.Evaluate(`(() => {
				const id = window.showToast("Toast integration", "success");
				for (let index = 0; index < 5; index += 1) window.showToast("Queued " + index, "info");
				const visible = document.querySelectorAll("#toast-container .toast");
				const result = { count: visible.length, first: visible[0]?.querySelector(".toast-message")?.textContent || "", id, progress: Boolean(document.querySelector("#toast-container .toast-success .toast-progress")) };
				window.dismissAllToasts();
				return result;
			})()`, &toastResult)); err != nil {
					t.Fatalf("exercise toast API: %v", err)
				}
				if toastResult.Count != 5 || toastResult.First != "Queued 3" || toastResult.ID == "" || !toastResult.Progress {
					t.Fatalf("toast API result = %#v", toastResult)
				}
				var manualToast struct {
					Count       int  `json:"count"`
					HasProgress bool `json:"has_progress"`
				}
				if err := chromedp.Run(browser,
					chromedp.WaitNotPresent(`#toast-container .toast`),
					chromedp.Evaluate(`(() => {
				window.showToast("Manual error", "error");
				const toast = document.querySelector("#toast-container .toast-error");
				const result = { count: document.querySelectorAll("#toast-container .toast").length, has_progress: Boolean(toast?.querySelector(".toast-progress")) };
				window.dismissAllToasts();
				return result;
			})()`, &manualToast),
				); err != nil {
					t.Fatalf("exercise manual toast dismissal: %v", err)
				}
				if manualToast.Count != 1 || manualToast.HasProgress {
					t.Fatalf("manual toast result = %#v", manualToast)
				}
			}
			if page.name == "form action fixture" {
				var result struct {
					Busy            bool   `json:"busy"`
					AriaDisabled    string `json:"aria_disabled"`
					LoadingLabel    string `json:"loading_label"`
					NamedValue      string `json:"named_value"`
					WidthHeld       bool   `json:"width_held"`
					SecondPrevented bool   `json:"second_prevented"`
					AllButtonsBusy  bool   `json:"all_buttons_busy"`
					Restored        bool   `json:"restored"`
				}
				if err := chromedp.Run(browser, chromedp.Evaluate(`(() => {
					const form = document.getElementById("submit-fixture");
					form.addEventListener("submit", (event) => event.preventDefault());
					form.requestSubmit();
					const buttons = Array.from(form.elements).filter((element) => element.type === "submit");
					const first = buttons[0];
					const duplicate = new Event("submit", { bubbles: true, cancelable: true });
					const secondAllowed = form.dispatchEvent(duplicate);
					const beforeRestore = {
					  busy: first.getAttribute("aria-busy") === "true",
					  aria_disabled: first.getAttribute("aria-disabled") || "",
					  loading_label: first.textContent.trim(),
					  named_value: new FormData(form, buttons[1]).get("action"),
					  width_held: Boolean(first.style.getPropertyValue("--btn-hold-width")),
					  second_prevented: !secondAllowed,
					  all_buttons_busy: buttons.every((button) => button.getAttribute("aria-busy") === "true")
					};
					window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
					beforeRestore.restored = first.getAttribute("aria-busy") === null && first.textContent.trim() === "Save";
					return beforeRestore;
				})()`, &result)); err != nil {
					t.Fatalf("exercise form busy state: %v", err)
				}
				if !result.Busy || result.AriaDisabled != "true" || result.LoadingLabel != "Saving..." || result.NamedValue != "delete" || !result.WidthHeld || !result.SecondPrevented || !result.AllButtonsBusy || !result.Restored {
					t.Fatalf("form action state = %#v", result)
				}
			}
		})
	}
}

func saveHeroFailureArtifacts(t *testing.T, browser context.Context, page string) {
	t.Helper()
	var screenshot []byte
	var markup string
	if err := chromedp.Run(browser, chromedp.CaptureScreenshot(&screenshot), chromedp.OuterHTML("html", &markup)); err != nil {
		t.Errorf("capture E2E failure artifacts: %v", err)
		return
	}
	base := "hero-" + strings.ReplaceAll(page, " ", "-")
	if err := os.WriteFile(filepath.Join(e2eArtifacts, base+".png"), screenshot, 0600); err != nil {
		t.Errorf("write E2E screenshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(e2eArtifacts, base+".html"), []byte(markup), 0600); err != nil {
		t.Errorf("write E2E page HTML: %v", err)
	}
}

func absFloat(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}
