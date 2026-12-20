package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const inFlightRetention = 5 * time.Second
const maxInFlightSubmissions = 64
const maxInFlightPOSTs = 8
const maxInFlightResponseSize = 1 << 20

var errInFlightResponseTooLarge = errors.New("response exceeds in-flight replay limit")

type inFlightResponse struct {
	header http.Header
	status int
	body   []byte
}

type inFlightSubmission struct {
	done     chan struct{}
	response inFlightResponse
	finished time.Time
}

type inFlightResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
	large  bool
}

func newInFlightResponseWriter() *inFlightResponseWriter {
	return &inFlightResponseWriter{header: make(http.Header)}
}

func (w *inFlightResponseWriter) Header() http.Header {
	return w.header
}

func (w *inFlightResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *inFlightResponseWriter) Write(body []byte) (int, error) {
	if w.large || w.body.Len()+len(body) > maxInFlightResponseSize {
		w.large = true
		return 0, errInFlightResponseTooLarge
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *inFlightResponseWriter) stored() inFlightResponse {
	if w.large {
		return inFlightResponse{header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, status: http.StatusInternalServerError, body: []byte("The response exceeded the in-flight replay limit.\n")}
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	return inFlightResponse{header: w.header.Clone(), status: status, body: append([]byte(nil), w.body.Bytes()...)}
}

func (s *Server) inFlightGuard(next http.Handler) http.Handler {
	var mu sync.Mutex
	submissions := make(map[string]*inFlightSubmission)
	requestSlots := make(chan struct{}, maxInFlightPOSTs)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !stateChangingPostPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if authenticationPostPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		select {
		case requestSlots <- struct{}{}:
			defer func() { <-requestSlots }()
		case <-r.Context().Done():
			return
		}

		maxBody := s.options.MaxBodySize
		if maxBody <= 0 {
			maxBody = 10 << 20
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "Request body is too large or could not be read.", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		key := inFlightKey(r, body)
		now := time.Now()
		mu.Lock()
		for existingKey, submission := range submissions {
			if !submission.finished.IsZero() && now.Sub(submission.finished) >= inFlightRetention {
				delete(submissions, existingKey)
			}
		}
		if existing, ok := submissions[key]; ok {
			mu.Unlock()
			select {
			case <-existing.done:
				replayInFlightResponse(w, existing.response)
			case <-r.Context().Done():
			}
			return
		}
		if len(submissions) >= maxInFlightSubmissions {
			mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many state-changing requests are in progress.", http.StatusServiceUnavailable)
			return
		}

		submission := &inFlightSubmission{done: make(chan struct{})}
		submissions[key] = submission
		mu.Unlock()

		recorder := newInFlightResponseWriter()
		finish := func(response inFlightResponse) {
			mu.Lock()
			submission.response = response
			submission.finished = time.Now()
			close(submission.done)
			mu.Unlock()
			time.AfterFunc(inFlightRetention, func() {
				mu.Lock()
				if submissions[key] == submission {
					delete(submissions, key)
				}
				mu.Unlock()
			})
		}
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					finish(inFlightResponse{header: make(http.Header), status: http.StatusInternalServerError})
					panic(recovered)
				}
			}()
			next.ServeHTTP(recorder, r)
		}()
		finish(recorder.stored())
		replayInFlightResponse(w, submission.response)
	})
}

func stateChangingPostPath(path string) bool {
	return path != "/dns-query" && path != "/api/v1/server/graphql" && path != "/api/graphql"
}

func authenticationPostPath(path string) bool {
	return path == "/server/auth/login" || path == "/api/v1/server/auth/login" ||
		path == "/server/auth/2fa" || path == "/api/v1/server/auth/2fa" ||
		path == "/server/auth/passkey/challenge" || path == "/server/auth/passkey/verify" ||
		path == "/api/v1/server/auth/passkey/challenge" || path == "/api/v1/server/auth/passkey/verify"
}

func inFlightKey(r *http.Request, body []byte) string {
	identity := requestInFlightIdentity(r)
	bodyHash := sha256.Sum256(body)
	requestHeaders := strings.Join([]string{
		r.Header.Get("Content-Type"), r.Header.Get("Origin"),
		r.Header.Get("Accept-Language"),
		r.Header.Get("MCP-Protocol-Version"), r.Header.Get("Mcp-Method"), r.Header.Get("Mcp-Name"),
	}, "\x00")
	return r.Method + "\x00" + r.URL.Path + "\x00" + r.URL.RawQuery + "\x00" + identity + "\x00" + requestHeaders + "\x00" + hex.EncodeToString(bodyHash[:])
}

func requestInFlightIdentity(r *http.Request) string {
	credentials := make([]string, 0, 2)
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "session") || strings.Contains(name, "owner") {
			credentials = append(credentials, cookie.Name+"="+cookie.Value)
		}
	}
	if authorization := r.Header.Get("Authorization"); strings.HasPrefix(authorization, "Bearer ") {
		credentials = append(credentials, authorization)
	}
	if len(credentials) == 0 {
		return "ip:" + clientIP(r)
	}
	sort.Strings(credentials)
	hash := sha256.Sum256([]byte(strings.Join(credentials, "\x00")))
	return "credential:" + hex.EncodeToString(hash[:])
}

func replayInFlightResponse(w http.ResponseWriter, response inFlightResponse) {
	for name, values := range response.header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
