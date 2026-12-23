package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestLokiSinkBatchesWithLabelsTenantAndBearerAuth(t *testing.T) {
	var requestBody lokiPayload
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request metadata = %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		if r.Header.Get("X-Scope-OrgID") != "tenant-a" || r.Header.Get("Authorization") != "Bearer push-token" {
			t.Errorf("tenant/auth headers were not sent")
		}
		if err := json.NewDecoder(r.Body).Decode(&requestBody); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sink := newLokiSink(LokiConfig{Enabled: true, URL: server.URL + "/loki/api/v1/push", Tenant: "tenant-a", Token: "push-token", Service: "casanon", Environment: "prod"}, server.Client())
	sink.send([]lokiLine{{timestamp: "1798027200000000000", line: `{"msg":"ready"}`, level: "info"}})
	status := sink.Status()
	if status.State != "idle" || status.LastSuccessAt == nil || status.LastFailureCode != nil {
		t.Fatalf("status after successful push = %#v", status)
	}
	if len(requestBody.Streams) != 1 || requestBody.Streams[0].Stream["service"] != "casanon" || requestBody.Streams[0].Stream["environment"] != "prod" || requestBody.Streams[0].Stream["level"] != "info" {
		t.Fatalf("labels = %#v", requestBody.Streams)
	}
	if requestBody.Streams[0].Values[0][0] != "1798027200000000000" {
		t.Fatalf("timestamp = %q", requestBody.Streams[0].Values[0][0])
	}
	if err := sink.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestLokiSinkRejectsPublicHTTPAndCredentialURL(t *testing.T) {
	for _, target := range []string{"http://example.com/loki/api/v1/push", "https://user:pass@example.com/loki/api/v1/push", "https://logs.example.test/loki%2fapi/v1/push", "https://logs.example.test:99999/loki/api/v1/push"} {
		if _, err := NewLokiSink(LokiConfig{Enabled: true, URL: target}); err == nil {
			t.Errorf("accepted unsafe Loki URL %q", target)
		}
	}
}

func TestLokiSinkAllowsTrustedHTTPAndPinsItsDefaultPort(t *testing.T) {
	for _, target := range []string{"http://127.0.0.1/loki/api/v1/push", "http://10.0.0.8/loki/api/v1/push", "https://127.0.0.1/loki/api/v1/push"} {
		u, addresses, err := validateLokiURL(context.Background(), target, nil)
		if err != nil {
			t.Fatalf("validate trusted Loki target %q: %v", target, err)
		}
		if len(addresses) == 0 {
			t.Fatalf("trusted Loki target %q returned no pinned addresses", target)
		}
		port := "443"
		if u.Scheme == "http" {
			port = "80"
		}
		if gotPort := lokiPort(u); gotPort != port {
			t.Fatalf("default port for %q = %q; want %q", target, gotPort, port)
		}
	}
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	if _, _, err := validateLokiURL(context.Background(), "http://loki.example/loki/api/v1/push", lookup); err == nil {
		t.Fatal("accepted public HTTP Loki target")
	}
	lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	}
	if _, addresses, err := validateLokiURL(context.Background(), "http://loki.example/loki/api/v1/push", lookup); err != nil || len(addresses) != 1 {
		t.Fatalf("private HTTP Loki target = %v, %v", addresses, err)
	}
	lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("1.1.1.1")}, nil
	}
	if _, _, err := validateLokiURL(context.Background(), "http://loki.example/loki/api/v1/push", lookup); err == nil {
		t.Fatal("accepted mixed private and public HTTP Loki target")
	}
}

func TestLokiSinkRejectsHostnamesResolvingToProhibitedAddresses(t *testing.T) {
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, _, err := validateLokiURL(context.Background(), "https://loki.example/loki/api/v1/push", lookup); err == nil {
		t.Fatal("accepted a hostname with a metadata-service address")
	}
	lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	if _, addresses, err := validateLokiURL(context.Background(), "https://loki.example/loki/api/v1/push", lookup); err != nil || len(addresses) != 1 || addresses[0].String() != "1.1.1.1" {
		t.Fatalf("valid public Loki target = %v, %v", addresses, err)
	}
}

func TestPinnedLokiClientRefusesRedirectsAndBoundsLevelLabels(t *testing.T) {
	target, err := url.Parse("https://logs.example.test/loki/api/v1/push")
	if err != nil {
		t.Fatal(err)
	}
	client := newPinnedLokiClient(target, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err := client.CheckRedirect(&http.Request{URL: target}, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy error = %v, want ErrUseLastResponse", err)
	}
	for level, want := range map[slog.Level]string{
		slog.LevelDebug: "debug", slog.LevelInfo: "info", slog.LevelWarn: "warn", slog.LevelError: "error", slog.Level(1_000_000): "error",
	} {
		if got := lokiLevel(level); got != want {
			t.Errorf("lokiLevel(%d) = %q, want %q", level, got, want)
		}
	}
}

func TestLokiHandlerRedactsSecretsAndDoesNotForwardDebugByDefault(t *testing.T) {
	sink := &LokiSink{
		config: LokiConfig{Enabled: true, URL: "http://127.0.0.1:1/loki/api/v1/push", Secrets: []string{"private-value", "list-secret"}},
		queue:  make(chan lokiLine, lokiQueueSize),
	}
	logger := slog.New(sink.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Debug("hidden")
	logger = logger.WithGroup("scope").With("api_token", "bound-token")
	logger.Info(`payload "private-value"`, slog.Group("metadata", "api_token", "token-value"), slog.Any("values", map[string]string{"password": "map-secret", "note": "private-value"}), slog.Any("items", []string{"list-secret"}))
	if len(sink.queue) != 1 {
		t.Fatalf("queued %d records, want only info", len(sink.queue))
	}
	line := (<-sink.queue).line
	for _, secret := range []string{"private-value", "token-value", "bound-token", "map-secret", "list-secret"} {
		if strings.Contains(line, secret) {
			t.Fatalf("structured attribute leaked %q in %s", secret, line)
		}
	}
	if !strings.Contains(line, `"api_token":"[REDACTED]"`) {
		t.Fatalf("unredacted line %s", line)
	}
}

func TestLokiHandlerForwardsDebugOnlyToLokiWhenEnabled(t *testing.T) {
	sink := newLokiSink(LokiConfig{Enabled: true, ForwardDebug: true, DebugActive: true}, http.DefaultClient)
	var local bytes.Buffer
	logger := slog.New(sink.Handler(slog.NewTextHandler(&local, &slog.HandlerOptions{Level: slog.LevelInfo})))
	logger.Debug("remote-only debug")
	if len(sink.queue) != 1 || !strings.Contains((<-sink.queue).line, "remote-only debug") {
		t.Fatal("debug record was not forwarded to Loki")
	}
	if local.Len() != 0 {
		t.Fatalf("debug record leaked to the local info-level handler: %q", local.String())
	}
	_ = sink.Close(context.Background())
}

func TestLokiDebugSwitchDoesNotEnableDebugMode(t *testing.T) {
	sink := newLokiSink(LokiConfig{Enabled: true, ForwardDebug: true}, http.DefaultClient)
	logger := slog.New(sink.Handler(slog.NewTextHandler(io.Discard, nil)))
	logger.Debug("debug mode is off")
	if len(sink.queue) != 0 {
		t.Fatal("Loki forwarded debug without active debug mode")
	}
	_ = sink.Close(context.Background())
}

func TestLokiSinkDoesNotRetryPOSTAfterHTTPResponse(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	sink := newLokiSink(LokiConfig{Enabled: true, URL: server.URL + "/loki/api/v1/push"}, server.Client())
	sink.send([]lokiLine{{timestamp: "1798027200000000000", line: `{"msg":"ready"}`, level: "info"}})
	if requests != 1 {
		t.Fatalf("POST requests = %d, want 1 after an HTTP response", requests)
	}
	if got := sink.Status().LastFailureCode; got == nil || *got != "http_503" {
		t.Fatalf("failure code = %v, want http_503", got)
	}
	_ = sink.Close(context.Background())
}

func TestLokiStatusCountsTheBatchHeldForDelivery(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sink := newLokiSink(LokiConfig{Enabled: true, URL: server.URL + "/loki/api/v1/push"}, server.Client())
	sink.enqueue(slog.NewRecord(time.Now(), slog.LevelInfo, "held", 0))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Loki worker did not start delivery")
	}
	if status := sink.Status(); status.QueueDepth != 1 || status.State != "sending" {
		t.Fatalf("status during delivery = %+v", status)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for sink.Status().QueueDepth != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if status := sink.Status(); status.QueueDepth != 0 || status.State != "idle" {
		t.Fatalf("status after delivery = %+v", status)
	}
	_ = sink.Close(context.Background())
}
