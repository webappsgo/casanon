package server

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type accessLog struct {
	mu     sync.Mutex
	writer io.Writer
	format string
	custom string
}

type accessResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *accessResponseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *accessResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(body)
	w.bytes += n
	return n, err
}

func (w *accessResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *accessResponseWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *accessResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *accessResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func accessLogMiddleware(writer io.Writer, format, custom string, next http.Handler) http.Handler {
	if writer == nil {
		return next
	}
	logger := &accessLog{writer: writer, format: strings.ToLower(format), custom: custom}
	if logger.format == "" {
		logger.format = "apache"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		response := &accessResponseWriter{ResponseWriter: w}
		defer func() {
			status := response.status
			if status == 0 {
				status = http.StatusOK
			}
			if isHealthCheckRequest(r) && (status < 200 || status >= 300) {
				slog.Error("health check request failed", "path", r.URL.Path, "status", status)
			}
			if successfulHealthRequest(r, status) {
				return
			}
			line := logger.formatRequest(r, status, response.bytes, time.Since(started), time.Now())
			logger.mu.Lock()
			_, _ = io.WriteString(logger.writer, line+"\n")
			logger.mu.Unlock()
		}()
		next.ServeHTTP(response, r)
	})
}

// AccessLogMiddleware applies the configured request logger to another HTTP listener.
func AccessLogMiddleware(writer io.Writer, format, custom string, next http.Handler) http.Handler {
	return accessLogMiddleware(writer, format, custom, next)
}

func successfulHealthRequest(r *http.Request, status int) bool {
	return isHealthCheckRequest(r) && r.Method == http.MethodGet && status >= 200 && status < 300
}

func isHealthCheckRequest(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	path := r.URL.Path
	switch path {
	case "/server/healthz", "/healthz", "/api/healthz":
		return true
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 4 && parts[0] == "api" && parts[1] != "" && parts[2] == "server" && (parts[3] == "healthz" || parts[3] == "healthz.txt") {
		return true
	}
	return false
}

func (l *accessLog) formatRequest(r *http.Request, status, size int, latency time.Duration, now time.Time) string {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	path = redactSensitiveTokenPath(path)
	ip := clientIP(r)
	switch l.format {
	case "nginx":
		return fmt.Sprintf(`%s - - [%s] "%s %s %s" %d %d`, escapeAccessField(ip), now.Format("02/Jan/2006:15:04:05 -0700"), escapeAccessField(r.Method), escapeAccessField(path), accessProtocol(r), status, size)
	case "json":
		entry := struct {
			IP     string `json:"ip"`
			Time   string `json:"time"`
			Method string `json:"method"`
			Path   string `json:"path"`
			Status int    `json:"status"`
			Size   int    `json:"size"`
			UA     string `json:"ua"`
		}{ip, now.UTC().Format(time.RFC3339Nano), r.Method, path, status, size, r.UserAgent()}
		encoded, err := json.Marshal(entry)
		if err != nil {
			return "{}"
		}
		return string(encoded)
	case "custom":
		return l.formatCustom(r, status, size, latency, now, ip, path)
	default:
		return fmt.Sprintf(`%s - - [%s] "%s %s %s" %d %d "%s" "%s"`, escapeAccessField(ip), now.Format("02/Jan/2006:15:04:05 -0700"), escapeAccessField(r.Method), escapeAccessField(path), accessProtocol(r), status, size, escapeAccessField(r.Referer()), escapeAccessField(r.UserAgent()))
	}
}

func redactOneShotTokenPath(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) == 6 && parts[1] == "server" && parts[2] == "auth" && parts[3] == "password" && parts[4] == "reset" && parts[5] != "" {
		parts[5] = "[redacted]"
	}
	if len(parts) == 6 && parts[1] == "server" && parts[2] == "auth" && parts[3] == "invite" && (parts[4] == "server" || parts[4] == "user") && parts[5] != "" {
		parts[5] = "[redacted]"
	}
	if len(parts) == 8 && parts[1] == "api" && parts[2] != "" && parts[3] == "server" && parts[4] == "auth" && parts[5] == "invite" && (parts[6] == "server" || parts[6] == "user") && parts[7] != "" {
		parts[7] = "[redacted]"
	}
	return strings.Join(parts, "/")
}

func redactSensitiveTokenPath(path string) string {
	return redactOneShotTokenPath(path)
}

func (l *accessLog) formatCustom(r *http.Request, status, size int, latency time.Duration, now time.Time, ip, path string) string {
	requestID, _ := r.Context().Value(requestIDContextKey).(string)
	tlsVersion := ""
	if r.TLS != nil {
		tlsVersion = tls.VersionName(r.TLS.Version)
	}
	query := r.URL.RawQuery
	if r.URL.Path == "/dns-query" {
		query = "[redacted]"
	}
	values := map[string]string{
		"{time}": now.Format("15:04:05"), "{date}": now.Format("2006-01-02"), "{datetime}": now.Format(time.RFC3339Nano),
		"{remote_ip}": ip, "{method}": r.Method, "{path}": path, "{query}": query,
		"{status}": strconv.Itoa(status), "{bytes}": strconv.Itoa(size), "{latency}": latency.String(),
		"{latency_ms}": strconv.FormatFloat(float64(latency)/float64(time.Millisecond), 'f', 3, 64),
		"{user_agent}": r.UserAgent(), "{referer}": r.Referer(), "{request_id}": requestID,
		"{fqdn}": resolvedRequestHost(r), "{protocol}": accessProtocol(r), "{tls_version}": tlsVersion,
		"{country}": "", "{asn}": "",
	}
	pairs := make([]string, 0, len(values)*2)
	for name, value := range values {
		pairs = append(pairs, name, escapeAccessField(value))
	}
	return strings.NewReplacer(pairs...).Replace(l.custom)
}

func accessProtocol(r *http.Request) string {
	if r.Proto != "" {
		return r.Proto
	}
	return "HTTP/1.1"
}

func escapeAccessField(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\r", `\r`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}
