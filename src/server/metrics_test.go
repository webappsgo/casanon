package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/storage"
)

type metricsTestScheduler struct{}

func (metricsTestScheduler) RunNow(context.Context, string) error { return nil }
func (metricsTestScheduler) CanDisable(string) bool               { return true }
func (metricsTestScheduler) UpdateSettings(context.Context, string, string, bool) error {
	return nil
}

func TestMetricsExposeBoundedDatabaseSchedulerAndRateLimitSeries(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	state := newMetricsState(Options{Store: store, Scheduler: metricsTestScheduler{}})
	state.ObserveDBQuery("select", "admins", 1500*time.Microsecond)
	state.ObserveDBError("insert", "duplicate")
	state.ObserveDBBusy()
	state.ObserveDBWriteWait(5 * time.Millisecond)
	state.SchedulerTaskStarted("geoip_update")
	state.SchedulerTaskFinished("geoip_update", "success", 250*time.Millisecond, time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC))
	state.ObserveRateLimit(ratelimit.BucketIP, "allowed")
	state.ObserveRateLimit(ratelimit.BucketGlobal, "limited")
	state.ObserveRateLimit(ratelimit.BucketType("per_ip:192.0.2.1"), "allowed")

	recorder := httptest.NewRecorder()
	promhttp.HandlerFor(state.registry, promhttp.HandlerOpts{}).ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	body := recorder.Body.String()
	for _, metric := range []string{
		`casanon_db_queries_total{operation="select",table="admins"} 1`,
		`casanon_db_errors_total{error_type="duplicate",operation="insert"} 1`,
		`casanon_db_busy_total 1`,
		`casanon_db_write_wait_seconds_count 1`,
		`casanon_scheduler_tasks_total{status="success",task="geoip_update"} 1`,
		`casanon_scheduler_task_duration_seconds_count{task="geoip_update"} 1`,
		`casanon_scheduler_tasks_running{task="geoip_update"} 0`,
		`casanon_scheduler_last_run_timestamp{task="geoip_update"}`,
		`casanon_ratelimit_requests_total{limit="per_ip",status="allowed"} 1`,
		`casanon_ratelimit_requests_total{limit="global",status="limited"} 1`,
		`casanon_ratelimit_blocked_total{limit="global"} 1`,
	} {
		if !strings.Contains(body, metric) {
			t.Errorf("Prometheus output missing %q", metric)
		}
	}
	if strings.Contains(body, "192.0.2.1") {
		t.Fatal("Prometheus output exposed a client address as a label")
	}
}

func TestMetricsExposeSyslogDroppedEvents(t *testing.T) {
	dropped := uint64(4)
	state := newMetricsState(Options{MetricsSyslogDropped: func() uint64 { return dropped }})
	recorder := httptest.NewRecorder()
	promhttp.HandlerFor(state.registry, promhttp.HandlerOpts{}).ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(recorder.Body.String(), "casanon_syslog_dropped_events_total 4") {
		t.Fatalf("Prometheus output omitted syslog drop count: %s", recorder.Body.String())
	}
}

func TestGrafanaDashboardIncludesEveryNewMetricCategory(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	state := &Server{options: Options{Store: store, Scheduler: metricsTestScheduler{}}, store: store}
	dashboard := state.grafanaDashboard()
	panels, ok := dashboard["panels"].([]map[string]any)
	if !ok {
		t.Fatalf("dashboard panels have type %T, want []map[string]any", dashboard["panels"])
	}
	joined := ""
	for _, panel := range panels {
		joined += panel["targets"].([]any)[0].(map[string]any)["expr"].(string) + "\n"
	}
	for _, name := range []string{
		"casanon_db_queries_total", "casanon_db_errors_total", "casanon_db_write_wait_seconds",
		"casanon_scheduler_tasks_total", "casanon_scheduler_task_duration_seconds",
		"casanon_scheduler_tasks_running", "casanon_scheduler_last_run_timestamp",
		"casanon_ratelimit_requests_total", "casanon_ratelimit_blocked_total",
	} {
		if !strings.Contains(joined, name) {
			t.Errorf("Grafana dashboard does not cover %s", name)
		}
	}
}

func TestLokiDeliveryStatusReturnsOnlyLocalContract(t *testing.T) {
	lastSuccess := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	lastFailure := "http_503"
	handler := New(Options{
		MetricsEnabled:   true,
		MetricsLokiToken: "mtr_12345678901234567890123456789012",
		MetricsLokiStatus: func() LokiDeliveryStatus {
			return LokiDeliveryStatus{Enabled: true, State: "error", QueueDepth: 3, LastSuccessAt: &lastSuccess, LastFailureCode: &lastFailure}
		},
	})
	request := httptest.NewRequest("GET", "/server/metrics/loki", nil)
	request.SetPathValue("service", "loki")
	request.Header.Set("Authorization", "Bearer mtr_12345678901234567890123456789012")
	response := httptest.NewRecorder()
	handler.metricsHandler(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("Loki status response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 5 || body["enabled"] != true || body["state"] != "error" || body["queue_depth"] != float64(3) || body["last_failure_code"] != lastFailure {
		t.Fatalf("Loki status contract = %#v", body)
	}
	if body["last_success_at"] != lastSuccess.Format(time.RFC3339Nano) {
		t.Fatalf("last_success_at = %#v", body["last_success_at"])
	}
}
