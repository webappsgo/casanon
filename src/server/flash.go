package server

import (
	"bytes"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/casanon/src/common/i18n"
)

const serverFlashID = "server-flash"

func serverFlashMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Requested-With") == "XMLHttpRequest" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		recorder := newFlashResponseWriter(w)
		next.ServeHTTP(recorder, r)
		if recorder.status == http.StatusSeeOther || recorder.status == http.StatusFound {
			location := recorder.Header().Get("Location")
			parsed, err := url.Parse(location)
			if err == nil && location != "" && !parsed.IsAbs() && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/") && !strings.HasPrefix(parsed.Path, "//") {
				query := parsed.Query()
				if query.Get("flash") == "" {
					query.Set("flash", flashKind(recorder.status, parsed))
				}
				parsed.RawQuery = query.Encode()
				parsed.Fragment = serverFlashID
				recorder.Header().Set("Location", parsed.String())
			}
		}
		recorder.flush()
	})
}

type flashResponseWriter struct {
	target http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func newFlashResponseWriter(target http.ResponseWriter) *flashResponseWriter {
	return &flashResponseWriter{target: target, header: make(http.Header)}
}

func (w *flashResponseWriter) Header() http.Header { return w.header }

func (w *flashResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *flashResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *flashResponseWriter) flush() {
	for key, values := range w.header {
		for _, value := range values {
			w.target.Header().Add(key, value)
		}
	}
	if w.status != 0 {
		w.target.WriteHeader(w.status)
	}
	if w.body.Len() > 0 {
		_, _ = w.target.Write(w.body.Bytes())
	}
}

func flashKind(_ int, target *url.URL) string {
	status := strings.ToLower(target.Query().Get("status"))
	switch {
	case strings.Contains(status, "fail"), strings.Contains(status, "error"), target.Query().Get("error") != "":
		return "error"
	case target.Query().Get("restart_required") == "1":
		return "warning"
	case status == "restarting" || status == "regenerating":
		return "info"
	default:
		return "success"
	}
}

func serverFlashHTML(r *http.Request) string {
	kind := r.URL.Query().Get("flash")
	class, key, role := "status-ok", "flash.success", "status"
	switch kind {
	case "error":
		class, key, role = "status-error", "flash.error", "alert"
	case "warning":
		class, key = "status-warning", "flash.warning"
	case "info":
		class, key = "status-info", "flash.info"
	case "success":
	default:
		return ""
	}
	return fmt.Sprintf(`<p id="%s" class="status-banner %s server-flash" role="%s" tabindex="-1">%s</p>`, serverFlashID, class, role, html.EscapeString(i18n.T(preferredLanguage(r), key)))
}

func attachServerFlash(markup []byte, r *http.Request) []byte {
	message := serverFlashHTML(r)
	if message == "" {
		return markup
	}
	text := string(markup)
	if index := strings.Index(text, `class="status-banner`); index >= 0 {
		if strings.Contains(text[index:], `id="server-flash"`) {
			return markup
		}
		end := strings.Index(text[index:], ">")
		if end >= 0 {
			at := index + end
			return []byte(text[:at] + ` id="server-flash" tabindex="-1"` + text[at:])
		}
	}
	card := strings.Index(text, `class="section-card`)
	if card >= 0 {
		cardEnd := strings.Index(text[card:], "</section>")
		if cardEnd >= 0 {
			headEnd := strings.Index(text[card:card+cardEnd], "</h2>")
			if headEnd >= 0 {
				at := card + headEnd + len("</h2>")
				return []byte(text[:at] + message + text[at:])
			}
		}
	}
	mainEnd := strings.Index(text, "</main>")
	if mainEnd >= 0 {
		return []byte(text[:mainEnd] + message + text[mainEnd:])
	}
	return markup
}

