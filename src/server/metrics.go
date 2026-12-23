package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/webappsgo/casanon/src/ratelimit"
)

type metricsObservation struct {
	count                                                    uint64
	elapsed, requestBytes, responseBytes                     float64
	durationBuckets, requestSizeBuckets, responseSizeBuckets []uint64
}

type LokiDeliveryStatus struct {
	Enabled         bool       `json:"enabled"`
	State           string     `json:"state"`
	QueueDepth      int        `json:"queue_depth"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureCode *string    `json:"last_failure_code"`
}

type metricsState struct {
	mu                           sync.Mutex
	started                      time.Time
	requests                     map[string]*metricsObservation
	active                       int64
	durationBuckets, sizeBuckets []float64
	registry                     *prometheus.Registry
	requestsTotal                *prometheus.CounterVec
	requestDuration              *prometheus.HistogramVec
	requestSize                  *prometheus.HistogramVec
	responseSize                 *prometheus.HistogramVec
	activeRequests               prometheus.Gauge
	authAttempts                 *prometheus.CounterVec
	dbQueries                    *prometheus.CounterVec
	dbQueryDuration              *prometheus.HistogramVec
	dbErrors                     *prometheus.CounterVec
	dbBusy                       prometheus.Counter
	dbWriteWait                  prometheus.Observer
	schedulerTasks               *prometheus.CounterVec
	schedulerTaskDuration        *prometheus.HistogramVec
	schedulerTasksRunning        *prometheus.GaugeVec
	schedulerLastRun             *prometheus.GaugeVec
	rateLimitRequests            *prometheus.CounterVec
	rateLimitBlocked             *prometheus.CounterVec
}

func newMetricsState(options Options) *metricsState {
	durations := append([]float64(nil), options.MetricsDurationBuckets...)
	sizes := append([]float64(nil), options.MetricsSizeBuckets...)
	if len(durations) == 0 {
		durations = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	}
	if len(sizes) == 0 {
		sizes = []float64{100, 1000, 10000, 100000, 1000000, 10000000}
	}
	state := &metricsState{started: options.StartTime, requests: make(map[string]*metricsObservation), durationBuckets: durations, sizeBuckets: sizes, registry: prometheus.NewRegistry()}
	prefix := "casanon"
	state.requestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_http_requests_total", Help: "Total number of HTTP requests"}, []string{"method", "path", "status"})
	state.requestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_http_request_duration_seconds", Help: "HTTP request duration in seconds", Buckets: durations}, []string{"method", "path"})
	state.requestSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_http_request_size_bytes", Help: "HTTP request size in bytes", Buckets: sizes}, []string{"method", "path"})
	state.responseSize = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_http_response_size_bytes", Help: "HTTP response size in bytes", Buckets: sizes}, []string{"method", "path"})
	state.activeRequests = prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_http_active_requests", Help: "Number of active HTTP requests"})
	state.authAttempts = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_auth_attempts_total", Help: "Total authentication attempts"}, []string{"method", "status"})
	state.rateLimitRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_ratelimit_requests_total", Help: "Total rate-limited requests by bounded bucket and outcome"}, []string{"limit", "status"})
	state.rateLimitBlocked = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_ratelimit_blocked_total", Help: "Requests blocked by the rate limiter"}, []string{"limit"})
	state.registry.MustRegister(state.requestsTotal, state.requestDuration, state.requestSize, state.responseSize, state.activeRequests, state.authAttempts, state.rateLimitRequests, state.rateLimitBlocked)
	if options.MetricsLokiDropped != nil {
		state.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + "_loki_dropped_events_total", Help: "Log events dropped because the Loki delivery queue was full"}, func() float64 { return float64(options.MetricsLokiDropped()) }))
	}
	if options.MetricsSyslogDropped != nil {
		state.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + "_syslog_dropped_events_total", Help: "Log events dropped because the remote syslog delivery queue was full"}, func() float64 { return float64(options.MetricsSyslogDropped()) }))
	}
	appInfo := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: prefix + "_app_info", Help: "Application information"}, []string{"version", "commit", "build_date", "go_version"})
	appInfo.WithLabelValues(options.Version, options.Commit, options.BuildDate, runtime.Version()).Set(1)
	startTimestamp := prometheus.NewGauge(prometheus.GaugeOpts{Name: prefix + "_app_start_timestamp", Help: "Unix timestamp when the application started"})
	startTimestamp.Set(float64(state.started.Unix()))
	state.registry.MustRegister(appInfo,
		startTimestamp,
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_app_uptime_seconds", Help: "Seconds since application start"}, func() float64 { return time.Since(state.started).Seconds() }),
	)
	if options.Store != nil {
		state.dbQueries = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_db_queries_total", Help: "Total database queries by operation and table"}, []string{"operation", "table"})
		state.dbQueryDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_db_query_duration_seconds", Help: "Database query duration in seconds", Buckets: []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1}}, []string{"operation", "table"})
		state.dbErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_db_errors_total", Help: "Database errors by operation and error type"}, []string{"operation", "error_type"})
		state.dbBusy = prometheus.NewCounter(prometheus.CounterOpts{Name: prefix + "_db_busy_total", Help: "SQLite writes retried after busy or locked errors"})
		writeWait := prometheus.NewHistogram(prometheus.HistogramOpts{Name: prefix + "_db_write_wait_seconds", Help: "Time a SQLite write waited for the write handle and file lock", Buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}})
		state.dbWriteWait = writeWait
		state.registry.MustRegister(
			state.dbQueries,
			state.dbQueryDuration,
			state.dbErrors,
			state.dbBusy,
			writeWait,
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_db_connections_open", Help: "Number of open database connections"}, func() float64 { open, _ := options.Store.ConnectionStats(); return float64(open) }),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_db_connections_in_use", Help: "Number of database connections in use"}, func() float64 { _, inUse := options.Store.ConnectionStats(); return float64(inUse) }),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_auth_sessions_active", Help: "Number of active administrator sessions"}, func() float64 {
				ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				defer cancel()
				count, err := options.Store.ActiveAdminSessions(ctx)
				if err != nil {
					return 0
				}
				return float64(count)
			}),
		)
	}
	if options.Scheduler != nil {
		state.schedulerTasks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: prefix + "_scheduler_tasks_total", Help: "Total scheduled task executions by task and outcome"}, []string{"task", "status"})
		state.schedulerTaskDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: prefix + "_scheduler_task_duration_seconds", Help: "Scheduled task execution duration in seconds", Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 300, 600}}, []string{"task"})
		state.schedulerTasksRunning = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: prefix + "_scheduler_tasks_running", Help: "Currently running scheduled task instances"}, []string{"task"})
		state.schedulerLastRun = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: prefix + "_scheduler_last_run_timestamp", Help: "Unix timestamp of the last scheduled task execution"}, []string{"task"})
		state.registry.MustRegister(state.schedulerTasks, state.schedulerTaskDuration, state.schedulerTasksRunning, state.schedulerLastRun)
	}
	if options.MetricsIncludeSystem {
		state.registry.MustRegister(
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_cpu_usage_percent", Help: "Current CPU usage percentage"}, func() float64 {
				values, err := cpu.Percent(0, false)
				if err != nil || len(values) == 0 {
					return 0
				}
				return values[0]
			}),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_memory_usage_percent", Help: "Current memory usage percentage"}, func() float64 {
				value, err := mem.VirtualMemory()
				if err != nil {
					return 0
				}
				return value.UsedPercent
			}),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_memory_used_bytes", Help: "Memory currently in use"}, func() float64 {
				value, err := mem.VirtualMemory()
				if err != nil {
					return 0
				}
				return float64(value.Used)
			}),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_memory_total_bytes", Help: "Total system memory"}, func() float64 {
				value, err := mem.VirtualMemory()
				if err != nil {
					return 0
				}
				return float64(value.Total)
			}),
		)
		if options.MetricsDataDir != "" {
			dataPath := options.MetricsDataDir
			state.registry.MustRegister(
				prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_disk_usage_percent", Help: "Disk usage percentage for the data directory", ConstLabels: prometheus.Labels{"path": dataPath}}, func() float64 {
					value, err := disk.Usage(dataPath)
					if err != nil {
						return 0
					}
					return value.UsedPercent
				}),
				prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_disk_used_bytes", Help: "Disk space used for the data directory", ConstLabels: prometheus.Labels{"path": dataPath}}, func() float64 {
					value, err := disk.Usage(dataPath)
					if err != nil {
						return 0
					}
					return float64(value.Used)
				}),
				prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_system_disk_total_bytes", Help: "Total disk space for the data directory", ConstLabels: prometheus.Labels{"path": dataPath}}, func() float64 {
					value, err := disk.Usage(dataPath)
					if err != nil {
						return 0
					}
					return float64(value.Total)
				}),
			)
		}
	}
	if options.MetricsIncludeRuntime {
		state.registry.MustRegister(
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_go_goroutines", Help: "Current number of goroutines"}, func() float64 { return float64(runtime.NumGoroutine()) }),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_go_mem_alloc_bytes", Help: "Bytes allocated and in use"}, func() float64 { var mem runtime.MemStats; runtime.ReadMemStats(&mem); return float64(mem.Alloc) }),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: prefix + "_go_mem_sys_bytes", Help: "Total bytes obtained from the system"}, func() float64 { var mem runtime.MemStats; runtime.ReadMemStats(&mem); return float64(mem.Sys) }),
			prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + "_go_gc_runs_total", Help: "Total number of garbage collection runs"}, func() float64 { var mem runtime.MemStats; runtime.ReadMemStats(&mem); return float64(mem.NumGC) }),
			prometheus.NewCounterFunc(prometheus.CounterOpts{Name: prefix + "_go_gc_pause_total_seconds", Help: "Total garbage collection pause time in seconds"}, func() float64 {
				var mem runtime.MemStats
				runtime.ReadMemStats(&mem)
				return float64(mem.PauseTotalNs) / 1e9
			}),
		)
	}
	return state
}

// ObserveRateLimit records an outcome with bounded bucket and status labels.
func (state *metricsState) ObserveRateLimit(bucket ratelimit.BucketType, status string) {
	if state == nil || state.rateLimitRequests == nil {
		return
	}
	label := string(bucket)
	switch label {
	case "global", "per_ip", "per_user", "per_endpoint":
	default:
		return
	}
	switch status {
	case "allowed", "limited":
	default:
		return
	}
	state.rateLimitRequests.WithLabelValues(label, status).Inc()
	if status == "limited" {
		state.rateLimitBlocked.WithLabelValues(label).Inc()
	}
}

// ObserveDBQuery records one query with bounded operation and table labels.
func (state *metricsState) ObserveDBQuery(operation, table string, duration time.Duration) {
	if state == nil || state.dbQueries == nil {
		return
	}
	operation = boundedMetricLabel(operation, "select", "insert", "update", "delete")
	table = safeMetricLabel(table)
	state.dbQueries.WithLabelValues(operation, table).Inc()
	if duration < 0 {
		duration = 0
	}
	state.dbQueryDuration.WithLabelValues(operation, table).Observe(duration.Seconds())
}

// ObserveDBError records a database error without exposing raw error text.
func (state *metricsState) ObserveDBError(operation, errorType string) {
	if state == nil || state.dbErrors == nil {
		return
	}
	operation = boundedMetricLabel(operation, "select", "insert", "update", "delete")
	errorType = boundedMetricLabel(errorType, "connection", "timeout", "constraint", "duplicate", "other")
	state.dbErrors.WithLabelValues(operation, errorType).Inc()
}

// ObserveDBBusy records a SQLite busy or locked write retry.
func (state *metricsState) ObserveDBBusy() {
	if state != nil && state.dbBusy != nil {
		state.dbBusy.Inc()
	}
}

// ObserveDBWriteWait records time spent waiting for the SQLite write handle and file lock.
func (state *metricsState) ObserveDBWriteWait(duration time.Duration) {
	if state == nil || state.dbWriteWait == nil {
		return
	}
	if duration < 0 {
		duration = 0
	}
	state.dbWriteWait.Observe(duration.Seconds())
}

// SchedulerTaskStarted increments the in-flight count for a scheduled task.
func (state *metricsState) SchedulerTaskStarted(task string) {
	if state == nil || state.schedulerTasksRunning == nil {
		return
	}
	state.schedulerTasksRunning.WithLabelValues(safeMetricLabel(task)).Inc()
}

// SchedulerTaskFinished records an execution and decrements its in-flight count.
func (state *metricsState) SchedulerTaskFinished(task, status string, duration time.Duration, finishedAt time.Time) {
	if state == nil || state.schedulerTasks == nil {
		return
	}
	task = safeMetricLabel(task)
	if status != "success" {
		status = "error"
	}
	state.schedulerTasks.WithLabelValues(task, status).Inc()
	if duration < 0 {
		duration = 0
	}
	state.schedulerTaskDuration.WithLabelValues(task).Observe(duration.Seconds())
	state.schedulerTasksRunning.WithLabelValues(task).Dec()
	if !finishedAt.IsZero() {
		state.schedulerLastRun.WithLabelValues(task).Set(float64(finishedAt.UTC().Unix()))
	}
}

func boundedMetricLabel(value string, choices ...string) string {
	for _, choice := range choices {
		if value == choice {
			return value
		}
	}
	return "other"
}

func safeMetricLabel(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) == 0 || len(value) > 64 {
		return "other"
	}
	for _, char := range value {
		if char < 'a' || char > 'z' {
			if char < '0' || char > '9' {
				if char != '_' {
					return "other"
				}
			}
		}
	}
	return value
}

var metricsUUID = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
var metricsID = regexp.MustCompile(`/[0-9]+(?:/|$)`)
var metricsPathValue = regexp.MustCompile(`\{[^{}]+\}`)

func normalizeMetricsPath(value string) string {
	value = metricsUUID.ReplaceAllString(value, ":id")
	value = metricsID.ReplaceAllStringFunc(value, func(part string) string {
		if strings.HasSuffix(part, "/") {
			return "/:id/"
		}
		return "/:id"
	})
	if len(value) > 200 {
		return "/unmatched"
	}
	return value
}

type metricsWriter struct {
	http.ResponseWriter
	status, size int
}

func (w *metricsWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *metricsWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(data)
	w.size += n
	return n, err
}

func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	if !s.options.MetricsEnabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := strings.ToUpper(r.Method)
		switch method {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD":
		default:
			method = "OTHER"
		}
		_, route := s.mux.Handler(r)
		if separator := strings.IndexByte(route, ' '); separator >= 0 {
			route = route[separator+1:]
		}
		if route == "" || route == "/" && r.URL.Path != "/" {
			route = "/unmatched"
		}
		path := normalizeMetricsPath(metricsPathValue.ReplaceAllString(route, ":id"))
		s.metrics.mu.Lock()
		s.metrics.active++
		s.metrics.mu.Unlock()
		s.metrics.activeRequests.Inc()
		tracked := &metricsWriter{ResponseWriter: w, status: http.StatusOK}
		started := time.Now()
		next.ServeHTTP(tracked, r)
		bodySize := float64(0)
		if r.ContentLength > 0 {
			bodySize = float64(r.ContentLength)
		}
		key := method + "\x00" + path + "\x00" + strconv.Itoa(tracked.status)
		duration := time.Since(started).Seconds()
		responseSize := float64(tracked.size)
		status := strconv.Itoa(tracked.status)
		s.metrics.requestsTotal.WithLabelValues(method, path, status).Inc()
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/server/auth/login") {
			authMethod := "password"
			if r.Form != nil && r.Form.Has("server_token") {
				authMethod = "server_token"
			}
			result := "success"
			if tracked.status == http.StatusTooManyRequests {
				result = "blocked"
			} else if tracked.status >= 400 {
				result = "failed"
			}
			s.metrics.authAttempts.WithLabelValues(authMethod, result).Inc()
		}
		s.metrics.requestDuration.WithLabelValues(method, path).Observe(duration)
		s.metrics.requestSize.WithLabelValues(method, path).Observe(bodySize)
		s.metrics.responseSize.WithLabelValues(method, path).Observe(responseSize)
		s.metrics.activeRequests.Dec()
		s.metrics.mu.Lock()
		item := s.metrics.requests[key]
		if item == nil {
			item = &metricsObservation{durationBuckets: make([]uint64, len(s.metrics.durationBuckets)), requestSizeBuckets: make([]uint64, len(s.metrics.sizeBuckets)), responseSizeBuckets: make([]uint64, len(s.metrics.sizeBuckets))}
			s.metrics.requests[key] = item
		}
		item.count++
		item.elapsed += duration
		item.requestBytes += bodySize
		item.responseBytes += responseSize
		for index, bound := range s.metrics.durationBuckets {
			if duration <= bound {
				item.durationBuckets[index]++
			}
		}
		for index, bound := range s.metrics.sizeBuckets {
			if bodySize <= bound {
				item.requestSizeBuckets[index]++
			}
			if responseSize <= bound {
				item.responseSizeBuckets[index]++
			}
		}
		s.metrics.active--
		s.metrics.mu.Unlock()
	})
}

func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	s.settingsMu.RLock()
	enabled := s.options.MetricsEnabled
	rootEnabled := s.options.MetricsRootEnabled
	allowUnauthenticated := s.options.MetricsAllowUnauthenticated
	s.settingsMu.RUnlock()
	if !enabled || (strings.HasPrefix(r.URL.Path, "/metrics") && !rootEnabled) {
		http.NotFound(w, r)
		return
	}
	service := r.PathValue("service")
	if service == "" {
		service = "prometheus"
	}
	if service != "prometheus" && service != "grafana" && service != "loki" {
		http.NotFound(w, r)
		return
	}
	if !allowUnauthenticated && !s.metricsTokenMatches(service, r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	switch service {
	case "prometheus":
		promhttp.HandlerFor(s.metrics.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	case "grafana":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(s.grafanaDashboard())
	case "loki":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		status := LokiDeliveryStatus{State: "disabled"}
		if s.options.MetricsLokiStatus != nil {
			status = s.options.MetricsLokiStatus()
		}
		_ = json.NewEncoder(w).Encode(status)
	}
}

func (s *Server) metricsTokenMatches(service, authorization string) bool {
	if !strings.HasPrefix(authorization, "Bearer ") {
		return false
	}
	provided := strings.TrimPrefix(authorization, "Bearer ")
	expected := ""
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	switch service {
	case "prometheus":
		expected = s.options.MetricsPrometheusToken
	case "grafana":
		expected = s.options.MetricsGrafanaToken
	case "loki":
		expected = s.options.MetricsLokiToken
	}
	return expected != "" && len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *Server) recordAuthAttempt(method, result string) {
	if s.metrics != nil && s.metrics.authAttempts != nil {
		s.metrics.authAttempts.WithLabelValues(method, result).Inc()
	}
}

func (s *Server) grafanaDashboard() map[string]any {
	type panel struct{ title, kind, query string }
	panels := []panel{
		{"Request rate", "timeseries", `sum(rate(casanon_http_requests_total[5m]))`},
		{"HTTP request duration p95", "timeseries", `histogram_quantile(0.95, sum by (le) (rate(casanon_http_request_duration_seconds_bucket[5m])))`},
		{"HTTP request size", "timeseries", `sum by (le) (rate(casanon_http_request_size_bytes_bucket[5m]))`},
		{"HTTP response size", "timeseries", `sum by (le) (rate(casanon_http_response_size_bytes_bucket[5m]))`},
		{"Active HTTP requests", "gauge", `casanon_http_active_requests`},
		{"Authentication attempts", "timeseries", `sum by (method, status) (rate(casanon_auth_attempts_total[5m]))`},
		{"Application build", "stat", `casanon_app_info`},
		{"Application start time", "stat", `casanon_app_start_timestamp`},
		{"Application uptime", "timeseries", `casanon_app_uptime_seconds`},
	}
	if s.store != nil {
		panels = append(panels,
			panel{"Database queries", "timeseries", `sum by (operation, table) (rate(casanon_db_queries_total[5m]))`},
			panel{"Database query duration p95", "timeseries", `histogram_quantile(0.95, sum by (le) (rate(casanon_db_query_duration_seconds_bucket[5m])))`},
			panel{"Database errors", "timeseries", `sum by (operation, error_type) (rate(casanon_db_errors_total[5m]))`},
			panel{"SQLite busy retries", "timeseries", `rate(casanon_db_busy_total[5m])`},
			panel{"SQLite write wait p95", "timeseries", `histogram_quantile(0.95, rate(casanon_db_write_wait_seconds_bucket[5m]))`},
			panel{"Open database connections", "timeseries", `casanon_db_connections_open`},
			panel{"In-use database connections", "timeseries", `casanon_db_connections_in_use`},
			panel{"Active administrator sessions", "stat", `casanon_auth_sessions_active`},
		)
	}
	if s.options.Scheduler != nil {
		panels = append(panels,
			panel{"Scheduled task runs", "timeseries", `sum by (task, status) (rate(casanon_scheduler_tasks_total[5m]))`},
			panel{"Scheduled task duration p95", "timeseries", `histogram_quantile(0.95, sum by (task, le) (rate(casanon_scheduler_task_duration_seconds_bucket[5m])))`},
			panel{"Scheduled tasks running", "gauge", `sum by (task) (casanon_scheduler_tasks_running)`},
			panel{"Scheduled task last run", "stat", `casanon_scheduler_last_run_timestamp`},
		)
	}
	panels = append(panels,
		panel{"Rate limited requests", "timeseries", `sum by (limit, status) (rate(casanon_ratelimit_requests_total[5m]))`},
		panel{"Rate limit blocks", "timeseries", `sum by (limit) (rate(casanon_ratelimit_blocked_total[5m]))`},
	)
	if s.options.MetricsIncludeSystem {
		panels = append(panels,
			panel{"CPU usage", "timeseries", `casanon_system_cpu_usage_percent`},
			panel{"Memory usage", "timeseries", `casanon_system_memory_usage_percent`},
			panel{"Memory used", "timeseries", `casanon_system_memory_used_bytes`},
			panel{"Memory total", "stat", `casanon_system_memory_total_bytes`},
		)
		if s.options.MetricsDataDir != "" {
			panels = append(panels,
				panel{"Data disk usage", "timeseries", `casanon_system_disk_usage_percent`},
				panel{"Data disk used", "timeseries", `casanon_system_disk_used_bytes`},
				panel{"Data disk total", "stat", `casanon_system_disk_total_bytes`},
			)
		}
	}
	if s.options.MetricsIncludeRuntime {
		panels = append(panels,
			panel{"Go goroutines", "timeseries", `casanon_go_goroutines`},
			panel{"Go allocated memory", "timeseries", `casanon_go_mem_alloc_bytes`},
			panel{"Go system memory", "timeseries", `casanon_go_mem_sys_bytes`},
			panel{"Go garbage collections", "timeseries", `rate(casanon_go_gc_runs_total[5m])`},
			panel{"Go garbage collection pause", "timeseries", `rate(casanon_go_gc_pause_total_seconds[5m])`},
		)
	}
	result := make([]map[string]any, 0, len(panels))
	for index, item := range panels {
		result = append(result, map[string]any{"id": index + 1, "title": item.title, "type": item.kind, "datasource": map[string]any{"type": "prometheus", "uid": "${DS_PROMETHEUS}"}, "targets": []any{map[string]any{"expr": item.query, "refId": "A"}}, "gridPos": map[string]int{"h": 8, "w": 12, "x": (index % 2) * 12, "y": (index / 2) * 8}})
	}
	return map[string]any{"id": nil, "uid": "casanon-metrics", "title": "Casanon Metrics", "schemaVersion": 42, "version": 1, "refresh": "30s", "time": map[string]string{"from": "now-1h", "to": "now"}, "templating": map[string]any{"list": []any{map[string]any{"name": "DS_PROMETHEUS", "type": "datasource", "query": "prometheus", "current": map[string]string{"text": "Prometheus", "value": "prometheus"}}}}, "panels": result}
}
