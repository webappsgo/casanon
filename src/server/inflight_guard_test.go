package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInFlightGuardReplaysConcurrentPostResponse(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		close(entered)
		<-release
		w.Header().Set("Location", "/saved")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = io.WriteString(w, "saved")
	}))
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("value=1"))
		r.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same-session"})
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, request())
		close(firstDone)
	}()
	<-entered
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(second, request())
		close(secondDone)
	}()
	close(release)
	<-firstDone
	<-secondDone
	if calls.Load() != 1 {
		t.Fatalf("handler calls = %d, want 1", calls.Load())
	}
	for name, response := range map[string]*httptest.ResponseRecorder{"first": first, "duplicate": second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/saved" || response.Body.String() != "saved" {
			t.Errorf("%s response = %d, %q, %q", name, response.Code, response.Header().Get("Location"), response.Body.String())
		}
	}
	retained := httptest.NewRecorder()
	handler.ServeHTTP(retained, request())
	if calls.Load() != 1 || retained.Code != http.StatusSeeOther || retained.Body.String() != "saved" {
		t.Fatalf("retained response = %d, %q; handler calls = %d", retained.Code, retained.Body.String(), calls.Load())
	}
}

func TestInFlightGuardSeparatesSessionBodyAndQuery(t *testing.T) {
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, input := range []struct {
		session string
		body    string
	}{
		{session: "first", body: "value=1"},
		{session: "second", body: "value=1"},
		{session: "first", body: "value=2"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(input.body))
		r.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: input.session})
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if calls.Load() != 3 {
		t.Fatalf("handler calls = %d, want 3", calls.Load())
	}
	for _, query := range []string{"action=save", "action=delete"} {
		r := httptest.NewRequest(http.MethodPost, "/settings?"+query, strings.NewReader("value=3"))
		r.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if calls.Load() != 5 {
		t.Fatalf("handler calls after query variants = %d, want 5", calls.Load())
	}
}

func TestInFlightGuardDoesNotDeduplicateGet(t *testing.T) {
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	for range 2 {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/settings", nil))
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2", calls.Load())
	}
}

func TestInFlightGuardDoesNotCaptureReadOnlyPostEndpoints(t *testing.T) {
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/dns-query", "/api/v1/server/graphql", "/api/graphql"} {
		for range 2 {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, strings.NewReader("query={health}")))
		}
	}
	if calls.Load() != 6 {
		t.Fatalf("read-only POST handler calls = %d, want 6", calls.Load())
	}
}

func TestInFlightGuardBoundsReplayMemory(t *testing.T) {
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", maxInFlightResponseSize+1))
	}))
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("value=1"))
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "replay limit") {
		t.Fatalf("oversized replay response = %d, %q", response.Code, response.Body.String())
	}
}

func TestInFlightGuardBoundsRetainedSubmissions(t *testing.T) {
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for index := range maxInFlightSubmissions {
		request := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("value="+strconv.Itoa(index)))
		request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("value=overflow"))
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("submission beyond retained limit status = %d, want 503", response.Code)
	}
}

func TestInFlightGuardLimitsConcurrentBodyBuffers(t *testing.T) {
	entered := make(chan struct{}, maxInFlightPOSTs+1)
	release := make(chan struct{})
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	done := make(chan struct{}, maxInFlightPOSTs+1)
	for index := range maxInFlightPOSTs {
		go func(index int) {
			request := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("value="+strconv.Itoa(index)))
			request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
			handler.ServeHTTP(httptest.NewRecorder(), request)
			done <- struct{}{}
		}(index)
	}
	for range maxInFlightPOSTs {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("concurrent POST did not enter the handler")
		}
	}
	go func() {
		request := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("value=overflow"))
		request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: "same"})
		handler.ServeHTTP(httptest.NewRecorder(), request)
		done <- struct{}{}
	}()
	select {
	case <-entered:
		t.Fatal("POST exceeded the concurrent body-buffer limit")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	for range maxInFlightPOSTs + 1 {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("POST did not finish after the in-flight slots were released")
		}
	}
}

func TestInFlightGuardSeparatesAnonymousAddresses(t *testing.T) {
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, remote := range []string{"192.0.2.10:8000", "192.0.2.11:8000"} {
		r := httptest.NewRequest(http.MethodPost, "/action", strings.NewReader("action=save"))
		r.RemoteAddr = remote
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if calls.Load() != 2 {
		t.Fatalf("handler calls = %d, want 2", calls.Load())
	}
}

func TestInFlightGuardDoesNotReplayAuthenticationAndSeparatesMCPHeaders(t *testing.T) {
	var calls atomic.Int32
	handler := (&Server{}).inFlightGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		calls.Add(1)
	}))
	for range 2 {
		request := sameOriginTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader("username=user&password=bad"))
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	for _, method := range []string{"tools/list", "tools/call"} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		request.Header.Set("Mcp-Method", method)
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if calls.Load() != 4 {
		t.Fatalf("authentication and MCP handler calls = %d, want 4", calls.Load())
	}
}
