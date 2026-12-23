package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/common/i18n"
	resolverdns "github.com/webappsgo/casanon/src/dns"
	"github.com/webappsgo/casanon/src/geoip"
	"github.com/webappsgo/casanon/src/i2p"
	"github.com/webappsgo/casanon/src/ratelimit"
	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/tor"
)

//go:embed static/js/app.js
var siteJS []byte

var slashRuns = regexp.MustCompile(`/{2,}`)

type requestContextKey string

const requestIDContextKey requestContextKey = "request_id"

type Options struct {
	Updates                        UpdateOperations
	BackupAdmin                    BackupAdminOperations
	BackupRestoreStatus            func(context.Context) (map[string]any, error)
	MetricsEnabled                 bool
	MetricsRootEnabled             bool
	MetricsAllowUnauthenticated    bool
	MetricsIncludeSystem           bool
	MetricsIncludeRuntime          bool
	MetricsPrometheusToken         string
	MetricsGrafanaToken            string
	MetricsLokiToken               string
	MetricsLokiStatus              func() LokiDeliveryStatus
	MetricsLokiDropped             func() uint64
	MetricsSyslogDropped           func() uint64
	MetricsDurationBuckets         []float64
	MetricsSizeBuckets             []float64
	MetricsDataDir                 string
	SecurityTxtFile                string
	Address                        string
	DNSListenerEnabled             bool
	DNSListenerAddress             string
	DNSListenerPort                string
	DNSOverTLSListenerEnabled      bool
	TLSListenerEnabled             bool
	CertificateSource              string
	CertificateExpiresAt           time.Time
	RenewCertificate               func(context.Context) (time.Time, error)
	SOCKSListenerAddress           string
	SOCKSListenerEnabled           bool
	SOCKSListenerPort              string
	HTTPProxyListenerAddress       string
	HTTPProxyListenerEnabled       bool
	HTTPProxyListenerPort          string
	TrustedProxies                 []string
	ProxyIPHeader                  string
	AccessLog                      io.Writer
	AccessLogType                  string
	AccessLogFormat                string
	Mode                           string
	StartTime                      time.Time
	ProjectName                    string
	ProjectOrg                     string
	Version                        string
	Commit                         string
	BuildDate                      string
	ConfigDir                      string
	DataDir                        string
	WebUIAccent                    string
	ToastDuration                  int
	ToastWarningDuration           int
	RuntimeStyleSettingsConfigured bool
	RuntimeCSSSettings             func() (string, int, int)
	LogDir                         string
	LogFiles                       map[string]string
	TorInstalled                   bool
	TorEnabled                     bool
	TorConfigured                  bool
	TorExpose                      bool
	TorContactEmail                string
	CLIMinVersion                  string
	TorStatus                      func() tor.State
	I2PEnabled                     bool
	I2PExpose                      bool
	I2PStatus                      func() i2p.State
	I2PRestart                     func(context.Context) error
	I2PRegenerate                  func(context.Context) error
	AdminPath                      string
	ServerSettings                 map[string]any
	PrivacySettings                map[string]any
	SettingsArgs                   []string
	SaveServerSettings             func(map[string]any) error
	DatabaseDriver                 string
	ReadDatabaseSettings           func() (map[string]any, error)
	SaveDatabaseSettings           func(map[string]any) error
	TestDatabaseConnection         func(context.Context, map[string]any) error
	DeleteServerSettings           func([]string) error
	EmailAvailable                 func() bool
	ContactSettings                map[string]any
	ContactEnabled                 bool
	ContactCaptcha                 string
	ContactCaptchaSiteKey          string
	ContactCaptchaSecretKey        string
	ContactSuccessMessage          string
	SecurityEncryptionKey          []byte
	SecurityEncryptionKeyVersion   uint64
	SendContactEmail               func(context.Context, string, string, string, string) error
	EmailPasswordConfigured        func() bool
	SaveSMTPPassword               func(*string) error
	SendTestEmail                  func(context.Context, string) error
	SendTemplateTestEmail          func(context.Context, string, string, string) error
	AdminEmailAddresses            func(context.Context, int64) (notificationEmail, primaryEmail string, err error)
	SaveMetricsToken               func(service, value string) (string, error)
	OperatorToken                  string
	RegenerateOperatorToken        func() (string, error)
	OperatorTokenInvalid           bool
	SecretsUnreadable              bool
	TokenDefaultExpiry             time.Duration
	TokenMaxExpiry                 time.Duration
	MaxActiveRequests              int
	MaxBodySize                    int64
	MaintenanceRetryInterval       time.Duration
	MaintenanceMaxAttempts         int
	MaintenanceNotifyOnEnter       bool
	MaintenanceNotifyOnExit        bool
	MaintenanceAppURL              string
	SchedulerRunning               bool
	Scheduler                      SchedulerControl
	DNSResolver                    *resolverdns.Resolver
	DNSAllowClient                 func(string) bool
	RobotsAllow                    []string
	RobotsDeny                     []string
	MCPProjectHelp                 string
	HelpContent                    string
	RootHealthzEnabled             bool
	CORSPolicy                     string
	CORSConfigured                 bool
	FQDN                           string
	CORSAllowedOrigins             []string
	Store                          *storage.Store
	ExternalAuth                   *auth.ProviderManager
	ExternalAuthBaseURL            string
	DatabaseHealthy                func() bool
	CacheHealthy                   func() bool
	DiskHealthy                    func() bool
	GeoIPManager                   *geoip.Manager
	GeoIPPolicy                    func() geoip.Policy
	SecurityAllowlist              []allowlist.Entry
	RateLimiter                    *ratelimit.Manager
	BlocklistCatalog               *BlocklistCatalog
	BlocklistsEnabled              bool
	BlocklistsAutoUpdate           bool
	BlocklistsAction               string
	BlocklistsRejectMessage        string
	BlocklistsLogBlocked           bool
	BlocklistSources               func() []blocklist.Source
	BlocklistFreshness             func() []blocklist.Freshness
	UpdateBlocklist                func(context.Context, string, bool) error
	SaveBlocklistSources           func([]blocklist.Source) error
}

type UpdateOperations interface {
	Snapshot(context.Context, int64) (map[string]any, error)
	Check(context.Context) (map[string]any, error)
	Apply(context.Context) (map[string]any, error)
	Dismiss(context.Context, int64, string) error
	Restart(context.Context) error
}

var ErrUpdateNotElevated = errors.New("update installation requires an elevated or eligible user install")

type SchedulerControl interface {
	RunNow(context.Context, string) error
	CanDisable(string) bool
	UpdateSettings(context.Context, string, string, bool) error
}

type schedulerHeartbeat interface {
	Heartbeat() time.Time
}

func externalAuthMountConditions(manager *auth.ProviderManager) map[string]bool {
	conditions := map[string]bool{
		"oidc_enabled": false, "ldap_enabled": false, "saml_enabled": false,
		"external_auth_enabled": false, "oidc_backchannel_enabled": false,
		"the auth routes are mounted (the project has accounts)": true,
	}
	if manager == nil {
		return conditions
	}
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if !manager.FamilyEnabled(family) {
			continue
		}
		for _, provider := range manager.Providers(family) {
			if !provider.Enabled {
				continue
			}
			conditions[family+"_enabled"] = true
			conditions["external_auth_enabled"] = true
			if family == "oidc" && provider.OIDC.BackchannelLogout {
				conditions["oidc_backchannel_enabled"] = true
			}
		}
	}
	return conditions
}

type Server struct {
	options                Options
	mux                    *http.ServeMux
	handler                http.Handler
	registry               *RouteRegistry
	requestsTotal          atomic.Int64
	active                 atomic.Int64
	loginLimiter           *loginLimiter
	csrfSecret             []byte
	csrfSecretMu           sync.RWMutex
	cookieSigningSecret    []byte
	csrfPreviousSecret     []byte
	csrfPreviousUntil      time.Time
	configDir              string
	adminPath              string
	store                  *storage.Store
	proxyTrust             *proxyTrust
	urlResolver            *urlResolverState
	operatorTokenMu        sync.RWMutex
	operatorTokenHash      [32]byte
	operatorTokenLast4     string
	operatorTokenInvalid   atomic.Bool
	settingsMu             sync.RWMutex
	operatorContentWarns   sync.Map
	allowlistRefreshMu     sync.Mutex
	allowlistRefreshAt     atomic.Int64
	geoipPolicyMu          sync.RWMutex
	geoipPolicy            geoip.Policy
	allowlistLookup        *allowlist.Lookup
	blocklistCatalog       *BlocklistCatalog
	ipBlockCache           *ipBlockCache
	rootHealthzEnabled     atomic.Bool
	metrics                *metricsState
	installationSecret     []byte
	pgpRecoveryErr         error
	contact                *contactState
	externalAuth           *auth.ProviderManager
	externalAuthBaseURL    string
	externalPendingMu      sync.Mutex
	externalPending        map[[32]byte]pendingExternalLogin
	healthSnapshotMu       sync.RWMutex
	healthSnapshot         healthResponse
	healthSnapshotAt       time.Time
	healthChecks           *healthCheckRegistry
	maintenanceMu          sync.Mutex
	maintenanceState       maintenanceState
	restoreMaintenance     atomic.Bool
	restoreGateMu          sync.Mutex
	restoreRequests        int
	restoreRequestsChanged chan struct{}
}

func (s *Server) csrfSecretSnapshot() []byte {
	s.csrfSecretMu.RLock()
	defer s.csrfSecretMu.RUnlock()
	return append([]byte(nil), s.csrfSecret...)
}

func (s *Server) csrfSecretReady() bool {
	s.csrfSecretMu.RLock()
	defer s.csrfSecretMu.RUnlock()
	return len(s.csrfSecret) == 32
}

type healthResponse struct {
	Project         projectInfo        `json:"project"`
	Status          string             `json:"status"`
	Maintenance     *maintenanceHealth `json:"maintenance,omitempty"`
	DegradedReasons []string           `json:"degraded_reasons,omitempty"`
	Version         string             `json:"version"`
	GoVersion       string             `json:"go_version"`
	Build           buildInfo          `json:"build"`
	Uptime          string             `json:"uptime"`
	Mode            string             `json:"mode"`
	Timestamp       time.Time          `json:"timestamp"`
	Cluster         clusterInfo        `json:"cluster"`
	Features        features           `json:"features"`
	Checks          checks             `json:"checks"`
	Stats           stats              `json:"stats"`
}

type projectInfo struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type buildInfo struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type clusterInfo struct {
	Enabled bool `json:"enabled"`
}

type features struct {
	Tor      torFeature      `json:"tor"`
	I2P      i2pFeature      `json:"i2p"`
	GeoIP    string          `json:"geoip"`
	Cache    cacheFeature    `json:"cache"`
	Database databaseFeature `json:"database"`
}

type torFeature struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

type i2pFeature struct {
	Enabled    bool      `json:"enabled"`
	Running    bool      `json:"running"`
	State      string    `json:"state"`
	Status     string    `json:"status"`
	Hostname   string    `json:"hostname"`
	Provider   string    `json:"provider"`
	BinaryPath string    `json:"-"`
	SAMAddress string    `json:"-"`
	StartedAt  time.Time `json:"-"`
}

type cacheFeature struct {
	Fallback bool `json:"fallback"`
}

type databaseFeature struct {
	Fallback bool `json:"fallback"`
}

type checks struct {
	Database      string              `json:"database"`
	Cache         string              `json:"cache"`
	Disk          string              `json:"disk"`
	Scheduler     string              `json:"scheduler"`
	Cluster       string              `json:"-"`
	Tor           string              `json:"tor,omitempty"`
	I2P           string              `json:"i2p,omitempty"`
	GeoIPASN      string              `json:"-"`
	GeoIPCountry  string              `json:"-"`
	GeoIPCityIPv4 string              `json:"-"`
	GeoIPCityIPv6 string              `json:"-"`
	Blocklists    map[string]string   `json:"-"`
	Additional    []healthCheckResult `json:"-"`
}

type stats struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}

func New(options Options) *Server {
	if options.MaintenanceRetryInterval <= 0 {
		options.MaintenanceRetryInterval = 30 * time.Second
	}
	if options.ServerSettings == nil {
		options.ServerSettings = make(map[string]any)
	}
	for key, value := range options.PrivacySettings {
		options.ServerSettings[key] = value
	}
	if !options.RuntimeStyleSettingsConfigured {
		if options.ToastDuration == 0 {
			options.ToastDuration = 3
		}
		if options.ToastWarningDuration == 0 {
			options.ToastWarningDuration = 5
		}
	}
	if !options.TorConfigured {
		options.TorEnabled = true
	}
	if options.StartTime.IsZero() {
		options.StartTime = time.Now().UTC()
	}
	if options.Mode == "" {
		options.Mode = "production"
	}
	if options.ContactSettings == nil {
		options.ContactEnabled = true
		options.ContactSettings = map[string]any{}
	}
	if options.ContactCaptcha == "" {
		options.ContactCaptcha = "simple"
	}
	if options.ContactSuccessMessage == "" {
		options.ContactSuccessMessage = "Thank you for your message. We'll respond soon."
	}
	if options.AdminPath == "" {
		options.AdminPath = "administration"
	}
	if !options.CORSConfigured && options.CORSPolicy == "" {
		options.CORSPolicy = "*"
	}
	if options.RobotsAllow == nil {
		options.RobotsAllow = []string{"/", "/api"}
	}
	if options.RobotsDeny == nil {
		options.RobotsDeny = []string{"/server/" + options.AdminPath}
	}
	for index, rule := range options.RobotsDeny {
		options.RobotsDeny[index] = strings.ReplaceAll(rule, "{admin_path}", options.AdminPath)
	}
	if options.MaxActiveRequests <= 0 {
		options.MaxActiveRequests = maxActiveRequests()
	}
	if options.MaxBodySize <= 0 {
		options.MaxBodySize = 10 << 20
	}
	if options.TokenMaxExpiry <= 0 {
		options.TokenMaxExpiry = 365 * 24 * time.Hour
	}
	proxyTrust := newProxyTrust(options.TrustedProxies, options.Address)
	proxyTrust.updateSettings(options.TrustedProxies, options.ProxyIPHeader)
	operatorToken := options.OperatorToken
	options.OperatorToken = ""
	mux := http.NewServeMux()
	s := &Server{options: options, mux: mux, registry: newRouteRegistry(mux, externalAuthMountConditions(options.ExternalAuth)), loginLimiter: newLoginLimiter(), configDir: options.ConfigDir, adminPath: options.AdminPath, store: options.Store, externalAuth: options.ExternalAuth, externalAuthBaseURL: options.ExternalAuthBaseURL, externalPending: make(map[[32]byte]pendingExternalLogin), proxyTrust: proxyTrust, metrics: newMetricsState(options), allowlistLookup: allowlist.NewLookup(options.SecurityAllowlist), blocklistCatalog: options.BlocklistCatalog, ipBlockCache: newIPBlockCache(options.Store), healthChecks: newHealthCheckRegistry()}
	s.urlResolver = newURLResolverState(options.ServerSettings, options.Store, options.Mode, options.ProjectName, options.Address, options.TLSListenerEnabled)
	if err := s.refreshSecurityAllowlist(context.Background()); err != nil {
		slog.Error("load administrator allowlist entries", "error", err)
	}
	s.registerGeoIPHealthChecks()
	if options.RateLimiter != nil {
		options.RateLimiter.SetMetricsObserver(s.metrics)
	}
	if metricScheduler, ok := options.Scheduler.(interface {
		SetMetricsObserver(scheduler.MetricObserver)
	}); ok {
		metricScheduler.SetMetricsObserver(s.metrics)
	}
	if s.blocklistCatalog == nil {
		s.blocklistCatalog = NewBlocklistCatalog()
	}
	s.geoipPolicy = geoip.DefaultPolicy()
	if options.GeoIPPolicy != nil {
		if policy, err := geoip.NormalizePolicy(options.GeoIPPolicy()); err == nil {
			s.geoipPolicy = policy
		}
	}
	s.setOperatorToken(operatorToken)
	s.rootHealthzEnabled.Store(options.RootHealthzEnabled)
	s.operatorTokenInvalid.Store(options.OperatorTokenInvalid)
	if s.store != nil {
		secrets, err := s.store.GetOrCreateSecrets(context.Background(), []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"})
		if err != nil {
			slog.Error("initialize application secrets", "error", err)
		} else {
			s.installationSecret = secrets["installation_secret"]
			s.cookieSigningSecret = secrets["cookie_signing_key"]
			s.csrfSecret = secrets["csrf_token_secret"]
		}
		previous, found, previousErr := s.store.ReadAppSecret(context.Background(), "csrf_token_secret_previous")
		until, hasUntil, untilErr := s.store.ReadAppSecret(context.Background(), "csrf_token_secret_previous_until")
		if previousErr != nil || untilErr != nil {
			slog.Error("load previous CSRF token secret", "error", errors.Join(previousErr, untilErr))
		} else if found && hasUntil {
			decoded, decodeErr := base64.StdEncoding.DecodeString(previous)
			expiresAt, timeErr := time.Parse(time.RFC3339, until)
			if decodeErr == nil && len(decoded) == 32 && timeErr == nil && time.Now().Before(expiresAt) {
				s.csrfPreviousSecret = decoded
				s.csrfPreviousUntil = expiresAt
			}
		}
	} else {
		s.csrfSecret = make([]byte, 32)
		if _, err := rand.Read(s.csrfSecret); err != nil {
			slog.Error("generate temporary CSRF token secret", "error", err)
			s.csrfSecret = nil
		}
		s.cookieSigningSecret = make([]byte, 32)
		if _, err := rand.Read(s.cookieSigningSecret); err != nil {
			slog.Error("generate temporary cookie-signing secret", "error", err)
			s.cookieSigningSecret = nil
		}
		s.installationSecret = append([]byte(nil), s.csrfSecret...)
	}
	s.initContactState()
	s.routes()
	s.registerAuthRoutes()
	s.registerContactAdminRoutes()
	mux.HandleFunc("/", s.unmatchedRoute)
	handler := URLNormalizeMiddleware(PathSecurityMiddleware(s.seoNoIndexMiddleware(s.securityHeaders(s.allowlistMiddleware(s.ipBlockMiddleware(s.requestLimit(s.inFlightGuard(serverFlashMiddleware(s.blocklistMiddleware(s.rateLimitMiddleware(mcpMethodMiddleware(s.geoIPMiddleware(s.maintenanceMiddleware(s.mux))))))))))))))
	handler = s.databaseSyncMiddleware(handler)
	handler = s.databaseMirrorProbeMiddleware(handler)
	handler = torRequestMiddleware(options.TorStatus, handler)
	handler = accessLogMiddleware(options.AccessLog, options.AccessLogType, options.AccessLogFormat, handler)
	handler = RequestIDMiddleware(handler)
	handler = buildStampMiddleware(options.Version, options.Commit, handler)
	handler = s.metricsMiddleware(handler)
	handler = s.corsMiddleware(handler)
	handler = s.gpcOptOutMiddleware(handler)
	s.handler = proxyPeerMiddleware(s.proxyTrust, "", handler)
	s.restoreMaintenanceState()
	s.RefreshHealthSnapshot(context.Background())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), urlResolverContextKey, s.urlResolver)
	ctx = context.WithValue(ctx, urlObservationContextKey, &sync.Once{})
	r = r.WithContext(ctx)
	if !isTorRequest(r) && strings.HasSuffix(strings.ToLower(requestHostName(r.Host)), ".i2p") {
		feature := s.currentI2PFeature()
		if feature.Running && feature.Hostname != "" {
			r = r.WithContext(context.WithValue(r.Context(), i2pHostContextKey, feature.Hostname))
		}
	}
	if s.handler != nil {
		s.handler.ServeHTTP(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func buildStampMiddleware(version, commit string, next http.Handler) http.Handler {
	stamp := buildAssetStamp(version, commit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", stamp)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) operatorTokenMatches(value string) bool {
	hash := sha256.Sum256([]byte(value))
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	return subtle.ConstantTimeCompare(hash[:], s.operatorTokenHash[:]) == 1 && s.operatorTokenLast4 != ""
}

func (s *Server) operatorTokenDisplay() string {
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	if s.operatorTokenLast4 == "" {
		return ""
	}
	return "adm_••••••••••••••••••••••••" + s.operatorTokenLast4
}

func (s *Server) setOperatorToken(value string) {
	s.operatorTokenMu.Lock()
	if len(value) == 36 {
		s.operatorTokenHash = sha256.Sum256([]byte(value))
		s.operatorTokenLast4 = value[len(value)-4:]
	} else {
		s.operatorTokenHash = [32]byte{}
		s.operatorTokenLast4 = ""
	}
	s.operatorTokenMu.Unlock()
}

func URLNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := slashRuns.ReplaceAllString(r.URL.Path, "/")
		r.URL.Path = path
		if strings.Contains(path, "..") || path == "/" || !strings.HasSuffix(path, "/") {
			next.ServeHTTP(w, r)
			return
		}
		lastSegment := path[strings.LastIndex(path, "/"):]
		if strings.Contains(lastSegment, ".") {
			next.ServeHTTP(w, r)
			return
		}
		canonical := strings.TrimSuffix(path, "/")
		if r.URL.RawQuery != "" {
			canonical += "?" + r.URL.RawQuery
		}
		status := http.StatusMovedPermanently
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			status = http.StatusPermanentRedirect
		}
		request, err := withRequestID(w, r)
		if err != nil {
			http.Error(w, "Request could not be processed", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, request, canonical, status)
	})
}

func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = original
		}
		if strings.Contains(original, "..") || strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		cleaned := path.Clean(original)
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		r.URL.Path = cleaned
		next.ServeHTTP(w, r)
	})
}

func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := withRequestID(w, r)
		if err != nil {
			http.Error(w, "Request could not be processed", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, request)
	})
}

func withRequestID(w http.ResponseWriter, r *http.Request) (*http.Request, error) {
	requestID := r.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = r.Header.Get("X-Correlation-ID")
	}
	if requestID == "" {
		requestID = r.Header.Get("X-Trace-ID")
	}
	if requestID == "" || !isValidUUID(requestID) {
		providedID := requestID != ""
		generated, err := newUUID()
		if err != nil {
			return nil, err
		}
		requestID = generated
		if providedID {
			slog.Warn("invalid request ID header; generated a new request ID", "request_id", requestID)
		}
	}
	w.Header().Set("X-Request-ID", requestID)
	ctx := context.WithValue(r.Context(), requestIDContextKey, requestID)
	return r.WithContext(ctx), nil
}

func isValidUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' || value[14] != '4' {
		return false
	}
	variant := value[19]
	if variant != '8' && variant != '9' && variant != 'a' && variant != 'A' && variant != 'b' && variant != 'B' {
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	_, err := hex.DecodeString(compact)
	return err == nil
}

func newUUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate request ID: %w", err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(id[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func (s *Server) routes() {
	s.register("GET /", s.home)
	s.register("POST /api/v1/server/mcp", s.mcp)
	s.register("POST /api/mcp", s.mcp)
	s.register("POST /mcp", s.mcp)
	s.register("GET /.well-known/llms.txt", s.llms)
	s.register("GET /.well-known/security.txt", s.securityTxt)
	s.register("GET /.well-known/change-password", s.wellKnownChangePassword)
	if _, _, err := s.projectPGPPublicKey(); err == nil {
		s.register("GET /.well-known/pgp-key.asc", s.projectPGPKey)
	}
	s.register("GET /llms.txt", s.llms)
	s.register("GET /manifest.json", s.manifest)
	s.register("GET /assets/{asset}", s.brandingAsset)
	s.register("GET /favicon.ico", s.embeddedAsset("icons/favicon.ico", "image/x-icon"))
	s.register("GET /sw.js", s.serviceWorker)
	s.register("GET /static/icons/{asset}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("asset")
		switch path.Ext(name) {
		case ".png":
			s.embeddedAsset("icons/"+name, "image/png")(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	s.register("GET /static/splash/{asset}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("asset")
		if path.Ext(name) != ".png" {
			http.NotFound(w, r)
			return
		}
		s.embeddedAsset("splash/"+name, "image/png")(w, r)
	})
	s.register("GET /robots.txt", s.robots)
	s.register("GET /sitemap.xml", s.sitemap)
	s.register("GET /feed.xml", s.atomFeed)
	s.register("GET /rss.xml", s.rssFeed)
	for _, name := range []string{"common.css", "components.css", "public.css"} {
		asset := name
		s.register("GET /static/css/"+asset, s.embeddedAsset("css/"+asset, "text/css; charset=utf-8"))
	}
	s.register("GET /static/css/runtime.css", s.runtimeCSSHandler)
	s.register("GET /static/css/admin.css", func(w http.ResponseWriter, r *http.Request) {
		s.setAssetCacheHeaders(w, r)
		if assetNotModified(w, r) {
			return
		}
		ServeAdminCSS(w, r)
	})
	s.register("GET /static/js/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		s.setAssetCacheHeaders(w, r)
		if assetNotModified(w, r) {
			return
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(siteJS)
	})
	s.register("GET /server/tracking.js", s.trackingScript)
	s.register("GET /server/about", s.about)
	s.register("GET /api/v1/server/about", s.operatorAboutAPI)
	s.register("GET /server/contact", s.contactGET)
	s.register("POST /server/contact", s.contactPOST)
	s.register("GET /api/v1/server/contact", s.contactAPIGet)
	s.register("POST /api/v1/server/contact", s.contactPOST)
	s.register("GET /server/security", s.securityOverview)
	s.register("GET /api/v1/server/security", s.securityOverviewAPI)
	s.register("GET /server/security/policy", s.securityPolicy)
	s.register("GET /api/v1/server/security/policy", s.securityPolicyAPI)
	s.register("GET /server/security/thanks", s.securityThanksPage)
	s.register("GET /api/v1/server/security/thanks", s.securityThanksAPI)
	s.register("GET /server/security/report/{tracking_id}", s.securityReportStatus)
	s.register("GET /server/privacy", s.privacy)
	s.register("GET /api/v1/server/privacy", s.operatorPrivacyAPI)
	s.register("POST /server/ccpa", s.saveCCPA)
	s.register("POST /server/announcements/dismiss", s.dismissAnnouncement)
	s.register("GET /server/terms", s.terms)
	s.register("GET /api/v1/server/terms", s.operatorTermsAPI)
	s.register("GET /server/help", s.help)
	s.register("GET /api/v1/server/help", s.helpContentAPI)
	s.register("GET /server/help/mcp", s.mcpHelpPage)
	s.register("GET /api/v1/server/help/mcp", s.mcpHelpAPI)
	s.register("GET /server/preferences", s.preferences)
	s.register("POST /server/preferences", s.savePreferences)
	s.register("GET /server/preferences/sync", s.preferenceSyncPage)
	s.register("POST /server/preferences/sync", s.preferenceSyncSubmit)
	s.register("GET /server/preferences/sync/import", s.preferenceSyncImport)
	s.register("GET /api/v1/server/preferences", s.preferenceAPI)
	s.register("POST /api/v1/server/preferences", s.preferenceAPI)
	s.register("GET /api/v1/server/preferences/sync", s.preferenceAPI)
	s.register("GET /api/v1/server/preferences/sync/import", s.preferenceImportAPI)
	s.register("POST /server/consent", s.saveConsent)
	s.register("GET /server/healthz", s.health)
	s.register("GET /healthz", s.healthRootAlias)
	s.register("GET /api/v1/server/healthz", s.health)
	s.register("GET /api/v1/server/healthz.txt", s.health)
	s.register("GET /server/metrics", s.metricsHandler)
	s.register("GET /server/metrics/{service}", s.metricsHandler)
	s.register("GET /api/v1/server/metrics", s.metricsHandler)
	s.register("GET /api/v1/server/metrics/{service}", s.metricsHandler)
	s.register("GET /api/metrics", s.metricsHandler)
	s.register("GET /api/metrics/{service}", s.metricsHandler)
	s.register("GET /metrics", s.metricsHandler)
	s.register("GET /metrics/{service}", s.metricsHandler)
	s.register("GET /api/healthz", s.health)
	s.register("GET /dns-query", s.dnsQuery)
	s.register("POST /dns-query", s.dnsQuery)
	s.register("GET /api/v1/server/swagger", s.swagger)
	s.register("GET /api/swagger", s.swagger)
	s.register("GET /server/docs/swagger", s.swaggerPage)
	s.register("GET /api/v1/server/graphql", s.graphql)
	s.register("GET /api/graphql", s.graphql)
	s.register("POST /api/v1/server/graphql", s.graphql)
	s.register("POST /api/graphql", s.graphql)
	s.register("GET /server/docs/graphql", s.graphqlPage)
	s.register("GET /api/autodiscover", s.autodiscover)
	s.register("GET /api/v1", s.apiRoot)
}

func (s *Server) healthRootAlias(w http.ResponseWriter, r *http.Request) {
	if !s.rootHealthzEnabled.Load() {
		http.NotFound(w, r)
		return
	}
	s.health(w, r)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	result := s.HealthSnapshot()
	if result.Maintenance != nil {
		localized := *result.Maintenance
		localized.Message = i18n.T(preferredLanguage(r), "maintenance.message."+localized.Reason)
		result.Maintenance = &localized
	}
	if !s.options.TorExpose {
		result.Features.Tor.Hostname = ""
	}
	if !s.options.I2PExpose {
		result.Features.I2P.Hostname = ""
	}
	responseStatus := http.StatusOK
	if result.Status == "unhealthy" || result.Status == "maintenance" || result.Status == "shutting_down" {
		responseStatus = http.StatusServiceUnavailable
	}
	apiRoute := strings.HasPrefix(r.URL.Path, "/api/")
	accept := strings.ToLower(r.Header.Get("Accept"))
	contentType := "application/json; charset=utf-8"
	if strings.HasSuffix(r.URL.Path, ".txt") || (apiRoute && strings.Contains(accept, "text/plain")) || (!apiRoute && strings.Contains(accept, "text/plain")) {
		contentType = "text/plain; charset=utf-8"
	} else if !apiRoute && !strings.Contains(accept, "application/json") {
		contentType = "text/html; charset=utf-8"
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Type", contentType)
	if !apiRoute && wantsText(r) {
		w.WriteHeader(responseStatus)
		_, _ = fmt.Fprintf(w, "%s - %s\n\nStatus:    %s\n%sVersion:   %s\nBuild:     %s (%s)\nGo:        %s\nUptime:    %s\nMode:      %s\nChecked:   %s\n%s\nCluster:   disabled\n\nFeatures\n  Tor:     %s\n  I2P:     %s\n  GeoIP:   active\n\nChecks\n  Database:           %s\n  Cache:              %s\n  Disk:               %s\n  Scheduler:          %s\n%s  I2P:                %s\n  GeoIP ASN:          %s\n  GeoIP country:      %s\n  GeoIP city IPv4:    %s\n  GeoIP city IPv6:    %s\n\nStatistics\n  Total requests:      %s\n  Requests (24 hours): %s\n  Active connections:  %d\n",
			result.Project.Name, result.Project.Tagline, result.Status, degradedReasonsLine(result.DegradedReasons), result.Version,
			result.Build.Commit, humanBuildDate(result.Build.Date), result.GoVersion,
			result.Uptime, result.Mode,
			result.Timestamp.Format("January 02, 2006 at 15:04:05 MST"), humanMaintenanceHealth(result.Maintenance), result.Features.Tor.Status, result.Features.I2P.Status,
			result.Checks.Database, result.Checks.Cache, result.Checks.Disk,
			result.Checks.Scheduler, humanTorCheckLine(result.Checks.Tor), result.Checks.I2P, result.Checks.GeoIPASN, result.Checks.GeoIPCountry, result.Checks.GeoIPCityIPv4, result.Checks.GeoIPCityIPv6, formatCount(result.Stats.RequestsTotal),
			formatCount(result.Stats.Requests24h), result.Stats.ActiveConns)
		return
	}
	if strings.HasSuffix(r.URL.Path, ".txt") || (apiRoute && wantsText(r)) {
		w.WriteHeader(responseStatus)
		_, _ = fmt.Fprintf(w, "project.name: %s\nproject.tagline: %s\nproject.description: %s\nstatus: %s\n%sversion: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ntimestamp: %s\n%scluster.enabled: %t\nfeatures.tor.enabled: %t\nfeatures.tor.running: %t\nfeatures.tor.state: %s\nfeatures.tor.status: %s\nfeatures.tor.hostname: %s\nfeatures.i2p.enabled: %t\nfeatures.i2p.running: %t\nfeatures.i2p.state: %s\nfeatures.i2p.status: %s\nfeatures.i2p.hostname: %s\nfeatures.i2p.provider: %s\nfeatures.geoip: %s\nfeatures.cache.fallback: %t\nfeatures.database.fallback: %t\nchecks.database: %s\nchecks.cache: %s\nchecks.disk: %s\nchecks.scheduler: %s\n%schecks.geoip_asn: %s\nchecks.geoip_country: %s\nchecks.geoip_city_ipv4: %s\nchecks.geoip_city_ipv6: %s\nstats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n",
			result.Project.Name, result.Project.Tagline, result.Project.Description, result.Status, degradedReasonsLine(result.DegradedReasons), result.Version,
			result.GoVersion, result.Build.Commit, result.Build.Date, result.Uptime, result.Mode,
			result.Timestamp.Format(time.RFC3339), flatMaintenanceHealth(result.Maintenance), result.Cluster.Enabled, result.Features.Tor.Enabled,
			result.Features.Tor.Running, result.Features.Tor.State, result.Features.Tor.Status,
			result.Features.Tor.Hostname, result.Features.I2P.Enabled, result.Features.I2P.Running,
			result.Features.I2P.State, result.Features.I2P.Status, result.Features.I2P.Hostname,
			result.Features.I2P.Provider, result.Features.GeoIP, result.Features.Cache.Fallback, result.Features.Database.Fallback,
			result.Checks.Database, result.Checks.Cache, result.Checks.Disk, result.Checks.Scheduler, machineTorCheckLine(result.Checks.Tor), result.Checks.GeoIPASN, result.Checks.GeoIPCountry, result.Checks.GeoIPCityIPv4, result.Checks.GeoIPCityIPv6,
			result.Stats.RequestsTotal, result.Stats.Requests24h, result.Stats.ActiveConns)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/server/") && !strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/plain") {
		s.renderPublicPageStatus(w, r, healthPublicPage(r, result), responseStatus)
		return
	}
	w.WriteHeader(responseStatus)
	_ = json.NewEncoder(w).Encode(result)
}

// RefreshHealthSnapshot refreshes the shared public health document from cached
// probe results. Probe work is owned by the application scheduler.
func (s *Server) RefreshHealthSnapshot(ctx context.Context) {
	s.refreshHealthSnapshot(ctx, false)
}

// RefreshHealthSnapshotAfterProbe records a scheduled self-healing probe.
func (s *Server) RefreshHealthSnapshotAfterProbe(ctx context.Context) {
	s.refreshHealthSnapshot(ctx, true)
}

func (s *Server) refreshHealthSnapshot(ctx context.Context, retryProbe bool) {
	result := s.currentHealth(ctx)
	event := s.updateMaintenanceHealth(&result, time.Now().UTC(), retryProbe)
	if event != nil {
		s.handleMaintenanceTransition(event)
	}
	s.healthSnapshotMu.Lock()
	s.healthSnapshot = result
	s.healthSnapshotAt = time.Now().UTC()
	s.healthSnapshotMu.Unlock()
}

// HealthSnapshot returns the last complete public health document.
func (s *Server) HealthSnapshot() healthResponse {
	s.healthSnapshotMu.RLock()
	defer s.healthSnapshotMu.RUnlock()
	return s.healthSnapshot
}

// HealthSnapshotAt returns when the shared health document was last refreshed.
func (s *Server) HealthSnapshotAt() time.Time {
	s.healthSnapshotMu.RLock()
	defer s.healthSnapshotMu.RUnlock()
	return s.healthSnapshotAt
}

func (s *Server) currentHealth(ctx context.Context) healthResponse {
	if ctx == nil {
		ctx = context.Background()
	}
	geoIPStatuses := make(map[string]string, len(geoIPHealthCheckKeys))
	for _, key := range geoIPHealthCheckKeys {
		geoIPStatuses[key] = "degraded"
	}
	if s.options.GeoIPManager != nil {
		for index, state := range s.options.GeoIPManager.CachedStates() {
			if index >= len(geoIPHealthCheckKeys) {
				break
			}
			status := "degraded"
			if state.Status == "ok" {
				status = "ok"
			}
			geoIPStatuses[geoIPHealthCheckKeys[index]] = status
		}
	}
	ctx = context.WithValue(ctx, geoIPHealthContextKey{}, geoIPStatuses)
	databaseCheck := "error"
	if s.options.DatabaseHealthy != nil && s.options.DatabaseHealthy() {
		databaseCheck = "ok"
	}
	databaseFallback := false
	if s.options.Store != nil && s.options.Store.LocalMirrorStatus(ctx).Degraded {
		databaseFallback = true
		databaseCheck = "degraded"
	}
	cacheCheck := "ok"
	if s.options.CacheHealthy != nil && !s.options.CacheHealthy() {
		cacheCheck = "error"
	}
	diskCheck := "ok"
	if s.options.DiskHealthy != nil && !s.options.DiskHealthy() {
		diskCheck = "error"
	}
	torFeature := s.currentTorFeature()
	i2pFeature := s.currentI2PFeature()
	torCheck := ""
	switch torFeature.Status {
	case "starting", "healthy":
		torCheck = "ok"
	case "unavailable":
		torCheck = "degraded"
	}
	i2pCheck := ""
	switch i2pFeature.Status {
	case "starting", "healthy":
		i2pCheck = "ok"
	case "unavailable":
		i2pCheck = "degraded"
	}
	result := healthResponse{
		Project: projectInfo{Name: "Casanon", Tagline: "A public anonymity gateway", Description: "A public gateway for Tor, I2P, and clearnet access."},
		Status:  "healthy", Version: s.options.Version, GoVersion: runtime.Version(),
		Build:  buildInfo{Commit: s.options.Commit, Date: s.options.BuildDate},
		Uptime: uptime(time.Since(s.options.StartTime)), Mode: s.serverMode(),
		Timestamp: time.Now().UTC(), Cluster: clusterInfo{Enabled: false},
		Features: features{
			Tor: torFeature, I2P: i2pFeature, GeoIP: "active",
			Cache: cacheFeature{Fallback: cacheCheck != "ok"}, Database: databaseFeature{Fallback: databaseFallback},
		}, Checks: checks{Database: databaseCheck, Cache: cacheCheck, Disk: diskCheck, Scheduler: "error", Tor: torCheck, I2P: i2pCheck, GeoIPASN: "degraded", GeoIPCountry: "degraded", GeoIPCityIPv4: "degraded", GeoIPCityIPv6: "degraded"},
		Stats: stats{
			RequestsTotal: s.requestsTotal.Load(),
			ActiveConns:   int(s.active.Load()),
		},
	}
	if s.options.SchedulerRunning {
		result.Checks.Scheduler = "ok"
		if heartbeat, ok := s.options.Scheduler.(schedulerHeartbeat); !ok || time.Since(heartbeat.Heartbeat()) > 2*time.Minute {
			result.Checks.Scheduler = "error"
		}
	}
	blocklistsDegraded := false
	var blocklistChecks []healthCheckResult
	if s.options.BlocklistsEnabled && s.options.BlocklistFreshness != nil {
		result.Checks.Blocklists = make(map[string]string)
		for _, state := range s.options.BlocklistFreshness() {
			checkKey := "blocklist_" + state.SourceID
			if _, exists := result.Checks.Blocklists[checkKey]; exists {
				continue
			}
			status := "ok"
			if state.Degraded {
				status = "degraded"
				blocklistsDegraded = true
			}
			result.Checks.Blocklists[checkKey] = status
			blocklistChecks = append(blocklistChecks, healthCheckResult{Key: checkKey, Status: status})
		}
	}
	registeredChecks := []healthCheckResult{}
	registeredDegraded, registeredCriticalError := false, false
	if s.healthChecks != nil {
		registeredChecks, registeredDegraded, registeredCriticalError = s.healthChecks.evaluate(ctx, blocklistChecks)
	} else {
		registeredChecks = append(registeredChecks, blocklistChecks...)
	}
	if len(registeredChecks) < len(geoIPHealthCheckKeys) {
		for _, key := range geoIPHealthCheckKeys[len(registeredChecks):] {
			registeredChecks = append(registeredChecks, healthCheckResult{Key: key, Status: geoIPStatuses[key]})
		}
	}
	result.Checks.Additional = uniqueHealthChecks(registeredChecks)
	for _, check := range result.Checks.Additional {
		switch check.Key {
		case "geoip_asn":
			result.Checks.GeoIPASN = check.Status
		case "geoip_country":
			result.Checks.GeoIPCountry = check.Status
		case "geoip_city_ipv4":
			result.Checks.GeoIPCityIPv4 = check.Status
		case "geoip_city_ipv6":
			result.Checks.GeoIPCityIPv6 = check.Status
		}
	}
	geoIPDegraded := result.Checks.GeoIPASN != "ok" || result.Checks.GeoIPCountry != "ok" || result.Checks.GeoIPCityIPv4 != "ok" || result.Checks.GeoIPCityIPv6 != "ok"
	if (s.options.DatabaseHealthy != nil && databaseCheck == "error") || (s.options.DiskHealthy != nil && diskCheck != "ok") {
		result.Status = "maintenance"
	} else if databaseCheck == "error" || diskCheck != "ok" {
		result.Status = "unhealthy"
	} else if databaseCheck == "degraded" || cacheCheck != "ok" || result.Checks.Scheduler == "error" || geoIPDegraded || blocklistsDegraded || result.Checks.Tor == "degraded" || result.Checks.I2P == "degraded" || registeredDegraded {
		result.Status = "degraded"
	}
	if registeredCriticalError {
		result.Status = "unhealthy"
	}
	if s.operatorTokenInvalid.Load() && result.Status != "unhealthy" {
		result.DegradedReasons = append(result.DegradedReasons, "server_token_invalid")
		if result.Status == "healthy" {
			result.Status = "degraded"
		}
	}
	if s.options.SecretsUnreadable && result.Status != "unhealthy" {
		result.DegradedReasons = append(result.DegradedReasons, "secrets_unreadable")
		if result.Status == "healthy" {
			result.Status = "degraded"
		}
	}
	result.Timestamp = result.Timestamp.Truncate(time.Second)
	return result
}

func (s *Server) currentTorFeature() torFeature {
	if !s.options.TorEnabled {
		return torFeature{State: "disabled", Status: "disabled"}
	}
	if !s.options.TorInstalled {
		return torFeature{State: "no_provider", Status: "disabled"}
	}
	if s.options.TorStatus == nil {
		return torFeature{Enabled: true, State: "unavailable", Status: "unavailable"}
	}
	state := s.options.TorStatus()
	if state.Bootstrapped && state.Running {
		return torFeature{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: state.OnionHostname}
	}
	if !state.Running {
		return torFeature{Enabled: true, State: "unavailable", Status: "unavailable"}
	}
	return torFeature{Enabled: true, Running: true, State: "starting", Status: "starting"}
}

func (s *Server) currentI2PFeature() i2pFeature {
	s.settingsMu.RLock()
	enabled := s.options.I2PEnabled
	statusCallback := s.options.I2PStatus
	s.settingsMu.RUnlock()
	if !enabled {
		return i2pFeature{State: "disabled", Status: "disabled", Provider: "none"}
	}
	if statusCallback == nil {
		return i2pFeature{Enabled: true, State: "unavailable", Status: "unavailable", Provider: "none"}
	}
	state := statusCallback()
	if state.State == "disabled" || state.State == "no_provider" {
		return i2pFeature{State: state.State, Status: "disabled", Provider: "none"}
	}
	status := state.State
	switch status {
	case "running":
		status = "healthy"
	case "starting", "building":
		status = "starting"
	case "error", "no_provider":
		status = "unavailable"
	}
	return i2pFeature{
		Enabled: true, Running: state.Running, State: state.State, Status: status,
		Hostname: state.Hostname, Provider: string(state.Provider), BinaryPath: state.BinaryPath,
		SAMAddress: state.SAMAddress, StartedAt: state.StartedAt,
	}
}

func degradedReasonsLine(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return "degraded_reasons: " + strings.Join(reasons, ", ") + "\n"
}

func humanTorCheckLine(status string) string {
	if status == "" {
		return ""
	}
	return "  Tor:                " + status + "\n"
}

func machineTorCheckLine(status string) string {
	if status == "" {
		return ""
	}
	return "checks.tor: " + status + "\n"
}

func healthDegradedReasonItems(reasons []string) []PublicItem {
	items := make([]PublicItem, 0, len(reasons))
	for _, reason := range reasons {
		label := reason
		description := "A server component is operating with reduced functionality."
		switch reason {
		case "server_token_invalid":
			label = "Operator token is invalid"
			description = "Operator-token authentication is unavailable until the configured secret is repaired."
		case "secrets_unreadable":
			label = "Secrets file is unreadable"
			description = "Secrets could not be loaded, so secret-backed authentication is unavailable."
		}
		items = append(items, PublicItem{Title: label, Description: description})
	}
	return items
}

func healthPublicPage(r *http.Request, result healthResponse) PublicPage {
	language := preferredLanguage(r)
	translate := func(key string) string { return i18n.T(language, key) }
	componentChecks := []PublicItem{
		{Title: localizedHealthCheckLabel(language, "database"), Description: result.Checks.Database},
		{Title: localizedHealthCheckLabel(language, "cache"), Description: result.Checks.Cache},
		{Title: localizedHealthCheckLabel(language, "disk"), Description: result.Checks.Disk},
		{Title: localizedHealthCheckLabel(language, "scheduler"), Description: result.Checks.Scheduler},
	}
	if result.Checks.Tor != "" {
		componentChecks = append(componentChecks, PublicItem{Title: localizedHealthCheckLabel(language, "tor"), Description: result.Checks.Tor})
	}
	if result.Checks.I2P != "" {
		componentChecks = append(componentChecks, PublicItem{Title: localizedHealthCheckLabel(language, "i2p"), Description: result.Checks.I2P})
	}
	componentChecks = appendRegisteredHealthChecks(componentChecks, result.Checks.Additional, language)
	torFeature := PublicItem{ID: "tor", Title: "Tor", Status: result.Features.Tor.Status, CopyText: result.Features.Tor.Hostname}
	i2pFeature := PublicItem{ID: "i2p", Title: "I2P", Status: result.Features.I2P.Status, CopyText: result.Features.I2P.Hostname}
	return PublicPage{
		Kind:                   "health",
		Title:                  result.Project.Name,
		Description:            result.Project.Description,
		Lead:                   result.Project.Tagline,
		Version:                result.Version,
		BuildDate:              humanBuildDate(result.Build.Date),
		HealthAutoRefreshLabel: translate("health.auto_refresh"),
		HealthPageTitle:        translate("health.page_title"),
		HealthRefreshSeconds:   30,
		HealthDegradedReasons:  translate("health.degraded_reasons"),
		HealthTableCaption:     translate("health.table.caption"),
		HealthTableComponent:   translate("health.table.component"),
		HealthTableStatus:      translate("health.table.status"),
		HealthNoChecks:         translate("health.no_checks"),
		HealthStatusLabel:      translate("health.status." + result.Status),
		HealthCheckStatusLabels: map[string]string{
			"ok":       translate("health.check_status.ok"),
			"degraded": translate("health.check_status.degraded"),
			"error":    translate("health.check_status.error"),
		},
		HealthFeatureStatusLabels: map[string]string{
			"active":      translate("health.feature_status.active"),
			"healthy":     translate("health.feature_status.healthy"),
			"starting":    translate("health.feature_status.starting"),
			"disabled":    translate("health.feature_status.disabled"),
			"unavailable": translate("health.feature_status.unavailable"),
		},
		HealthGeoIPActive:      translate("health.feature.geoip_active"),
		HealthCopyLabel:        translate("health.copy"),
		HealthCopyAddressLabel: translate("health.copy_address"),
		Sections: []PublicSection{
			{ID: "project-details", Title: translate("health.project_details"), Paragraphs: []string{result.Project.Description}},
			{ID: "health-status", Title: "Status", Status: healthStatusClass(result.Status), Description: healthStatusLabel(result.Status), Items: healthDegradedReasonItems(result.DegradedReasons)},
			maintenancePublicSection(translate, result.Maintenance),
			{ID: "version-and-build", Title: translate("health.section.version"), Items: []PublicItem{
				{ID: "version", Title: translate("health.field.version"), Description: result.Version},
				{ID: "go", Title: translate("health.field.go"), Description: result.GoVersion},
				{ID: "commit", Title: translate("health.field.commit"), Description: result.Build.Commit},
				{ID: "build_date", Title: translate("health.field.build_date"), Description: humanBuildDate(result.Build.Date), DateTime: result.Build.Date},
			}},
			{ID: "runtime", Title: translate("health.section.runtime"), Items: []PublicItem{
				{ID: "uptime", Title: translate("health.field.uptime"), Description: result.Uptime},
				{ID: "mode", Title: translate("health.field.mode"), Description: result.Mode},
				{ID: "health-last-checked", Title: translate("health.last_checked"), Description: humanBuildDate(result.Timestamp.Format(time.RFC3339)), DateTime: result.Timestamp.Format(time.RFC3339)},
			}},
			{ID: "cluster", Title: translate("health.section.cluster"), Items: []PublicItem{{Title: translate("health.cluster.status"), Description: translate("health.cluster.disabled")}}},
			{ID: "features", Title: translate("health.section.features"), Items: []PublicItem{
				torFeature,
				i2pFeature,
				{ID: "geoip", Title: translate("health.feature.geoip"), Description: translate("health.feature.geoip_active"), Status: "active"},
			}},
			{ID: "component-status", Title: translate("health.section.checks"), Items: componentChecks},
			{ID: "server-statistics", Title: translate("health.section.statistics"), Items: []PublicItem{
				{Title: translate("health.stat.requests_total"), Description: formatCount(result.Stats.RequestsTotal)},
				{Title: translate("health.stat.requests_24h"), Description: formatCount(result.Stats.Requests24h)},
				{Title: translate("health.stat.active_connections"), Description: formatCount(int64(result.Stats.ActiveConns))},
			}},
		},
	}
}

func healthStatusClass(status string) string {
	switch status {
	case "healthy", "restart_required":
		return "ok"
	case "unhealthy":
		return "error"
	default:
		return "warning"
	}
}

func healthStatusLabel(status string) string {
	switch status {
	case "healthy":
		return "✅ Healthy"
	case "unhealthy":
		return "❌ Unhealthy"
	case "restart_required":
		return "⚠ Restart required"
	case "maintenance":
		return "⚠ Maintenance"
	case "shutting_down":
		return "⚠ Shutting down"
	default:
		return "⚠ Degraded"
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.notFound(w, r)
		return
	}
	s.renderPublicPage(w, r, HomePage())
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		writePreferenceAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested endpoint was not found.")
		return
	}
	s.renderPublicPageStatus(w, r, PublicPage{
		Kind:        "server",
		Title:       "Page not found",
		Description: "The requested page could not be found.",
		Lead:        "Check the address or use the Help page to find the information you need.",
		Sections: []PublicSection{{
			ID:         "not-found",
			Title:      "Page not found",
			Paragraphs: []string{"The address may be incorrect, or the page may have moved."},
			Items:      []PublicItem{{Title: "Help", Description: "Find service and API information.", Href: "/server/help"}},
		}},
	}, http.StatusNotFound)
}

func (s *Server) unmatchedRoute(w http.ResponseWriter, r *http.Request) {
	methods := make([]string, 0, 2)
	for _, route := range s.registry.Routes() {
		if route.MountedWhen != "" && !s.registry.conditions[route.MountedWhen] {
			continue
		}
		pattern := route.MountPath
		if pattern == "/{$}" {
			pattern = "/"
		}
		if routePathMatches(pattern, r.URL.Path) && route.Method != r.Method {
			methods = append(methods, route.Method)
		}
	}
	if len(methods) > 0 {
		sort.Strings(methods)
		methods = slices.Compact(methods)
		w.Header().Set("Allow", strings.Join(methods, ", "))
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.notFound(w, r)
}

func routePathMatches(pattern, requestPath string) bool {
	if pattern == requestPath {
		return true
	}
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	requestParts := strings.Split(strings.Trim(requestPath, "/"), "/")
	if len(patternParts) != len(requestParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		if part != requestParts[index] {
			return false
		}
	}
	return true
}

func (s *Server) about(w http.ResponseWriter, r *http.Request) {
	s.renderPublicPage(w, r, AboutPage(s.options.Version, humanBuildDate(s.options.BuildDate)))
}

func (s *Server) privacy(w http.ResponseWriter, r *http.Request) {
	content := PrivacyPage(s.options.Version, humanBuildDate(s.options.BuildDate))
	content.ShowCookiePreferences = true
	settings := s.adminPrivacySettings()
	sold, _ := settings["privacy.data.sold"].(bool)
	content.CCPAControlVisible = sold
	content.CCPAOptedOut = ccpaOptOut(r)
	if sold {
		content.Sections[0].Paragraphs[0] = "Your data may be sold or shared for value as described in the configured sharing conditions."
		content.Sections[3].Paragraphs = []string{"Your data may be used to provide and improve this gateway, protect its security, communicate service information, and support the configured third-party sharing described below."}
	} else {
		content.Sections[0].Paragraphs[0] = "Your data is never sold or shared for value."
		content.Sections[3].Paragraphs = []string{"Your data is used to provide this gateway, improve its experience, protect security, and communicate service information. It is not sold or used for targeted advertising."}
	}
	if stored, _ := settings["privacy.data.stored_on_server"].(bool); stored {
		content.Sections[5].Paragraphs = []string{"Data handled by this gateway is stored on this server. Contact the gateway operator about its infrastructure and access controls."}
	} else {
		content.Sections[5].Paragraphs = []string{"The operator has not confirmed that data is stored on this server. Contact the gateway operator for details."}
	}
	if sharing, ok := settings["privacy.data.sharing"].([]any); ok {
		paragraphs := make([]string, 0, len(sharing))
		for _, raw := range sharing {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			condition, _ := entry["condition"].(string)
			when, _ := entry["when"].(string)
			data, _ := entry["data"].(string)
			paragraphs = append(paragraphs, strings.TrimSpace(strings.Join([]string{condition + ":", when, data}, " ")))
		}
		if len(paragraphs) > 0 {
			content.Sections[5].Paragraphs = append(content.Sections[5].Paragraphs, paragraphs...)
		}
	}
	if retention, ok := settings["privacy.retention.period"].(string); ok {
		for index := range content.Sections {
			if content.Sections[index].ID == "data-retention" {
				content.Sections[index].Paragraphs = []string{retention}
				break
			}
		}
	}
	content.Sections[6].Paragraphs = []string{"Retention: " + fmt.Sprint(settings["privacy.retention.period"])}
	if available, _ := settings["privacy.retention.export_available"].(bool); available {
		content.Sections[6].Paragraphs = append(content.Sections[6].Paragraphs, "Data export is available by contacting the gateway operator.")
	}
	if available, _ := settings["privacy.retention.deletion_available"].(bool); available {
		content.Sections[6].Paragraphs = append(content.Sections[6].Paragraphs, "Data deletion is available by contacting the gateway operator.")
	}
	if services, ok := settings["privacy.third_party.services"].([]any); ok {
		paragraphs := make([]string, 0, len(services))
		for _, raw := range services {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := entry["name"].(string)
			purpose, _ := entry["purpose"].(string)
			data, _ := entry["data_sent"].(string)
			policy, _ := entry["policy_url"].(string)
			paragraphs = append(paragraphs, strings.TrimSpace(fmt.Sprintf("%s: %s. Data sent: %s. Policy: %s", name, purpose, data, policy)))
		}
		if len(paragraphs) > 0 {
			content.Sections[9].Paragraphs = paragraphs
		} else {
			content.Sections[9].Paragraphs = []string{"No additional third-party services are configured here."}
		}
	}
	content.Sections = append(content.Sections, PublicSection{
		ID:    "browser-cookies",
		Title: "Browser cookies",
		Paragraphs: []string{
			"Essential browser state includes the consent choice. The theme cookie is written only when preference cookies are accepted; declining or withdrawing that category expires the theme cookie.",
			"Only English is currently available. Global Privacy Control signals are honored, and the CCPA opt-out control appears when the operator declares that data may be sold or shared. Retention and third-party service disclosures above reflect the policy configured by the operator.",
		},
	})
	if sold {
		content.Sections = append(content.Sections, PublicSection{ID: "ccpa-opt-out", Title: "Do Not Sell My Personal Information", Paragraphs: []string{"You can opt out of the sale or sharing of your personal information. Saving this choice also limits optional browser preferences and analytics cookies on this device."}})
	}
	s.renderPublicPage(w, r, content)
}

func (s *Server) terms(w http.ResponseWriter, r *http.Request) {
	s.renderPublicPage(w, r, TermsPage(s.options.Version, humanBuildDate(s.options.BuildDate)))
}

func (s *Server) help(w http.ResponseWriter, r *http.Request) {
	page := PublicPage{Kind: "configured-help", Title: "Help", Description: "Casanon gateway usage and service information.", Lead: "Use the information below to connect to the gateway's public services.", HelpHTML: renderMarkdown(s.helpContent()), ShowInstallHelp: true}
	s.renderPublicPage(w, r, page)
}

func (s *Server) helpContentAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	data := publicHelpData{Title: "Help", Content: s.helpContent(), Format: "markdown", Pages: []publicHelpRef{{Title: "MCP connection help", Path: "/server/help/mcp"}}}
	_ = json.NewEncoder(w).Encode(apiEnvelope[publicHelpData]{OK: true, Data: data})
}

func (s *Server) helpContent() string {
	s.settingsMu.RLock()
	configured := s.options.HelpContent
	s.settingsMu.RUnlock()
	if strings.TrimSpace(configured) != "" {
		return configured
	}
	page := HelpPage(s.options.Version, humanBuildDate(s.options.BuildDate))
	var content strings.Builder
	for _, section := range page.Sections {
		if section.ID == "more-help" {
			continue
		}
		fmt.Fprintf(&content, "## %s\n\n", section.Title)
		for _, paragraph := range section.Paragraphs {
			content.WriteString(paragraph + "\n\n")
		}
		for _, item := range section.Items {
			fmt.Fprintf(&content, "- [%s](%s): %s\n", item.Title, item.Href, item.Description)
		}
		if len(section.Items) != 0 {
			content.WriteByte('\n')
		}
	}
	return strings.TrimSpace(content.String())
}

func (s *Server) swagger(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(s.registry.OpenAPI())
}

func (s *Server) swaggerPage(w http.ResponseWriter, r *http.Request) {
	s.renderPublicPage(w, r, PublicPage{
		Kind:        "server",
		Title:       "API documentation",
		Description: "OpenAPI reference for the Casanon server endpoints.",
		Lead:        "Browse the available operations or open the OpenAPI document.",
		Sections: []PublicSection{
			{ID: "health-operation", Title: "Health status", Items: []PublicItem{{Title: "GET /api/v1/server/healthz", Description: "Return current server health and feature status.", Href: "/api/v1/server/healthz"}}},
			{ID: "dns-operations", Title: "DNS over HTTPS", Items: []PublicItem{
				{Title: "GET /dns-query", Description: "Resolve a DNS query using the HTTPS endpoint.", Href: "/dns-query"},
				{Title: "POST /dns-query", Description: "Submit a DNS message using the HTTPS endpoint."},
			}},
			{ID: "openapi-document", Title: "OpenAPI document", Items: []PublicItem{{Title: "OpenAPI 3.1 JSON", Description: "Download or inspect the machine-readable API document.", Href: "/api/v1/server/swagger"}}},
		},
	})
}

func (s *Server) graphql(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.Method == http.MethodGet && r.URL.Query().Get("query") == "" {
		_, _ = w.Write([]byte(`{"data":null,"errors":[{"message":"Provide a read-only GraphQL query."}]}` + "\n"))
		return
	}
	_, _ = w.Write([]byte(`{"data":{"health":{"status":"degraded","version":"` + jsonEscape(s.options.Version) + `"}}}` + "\n"))
}

func (s *Server) graphqlPage(w http.ResponseWriter, r *http.Request) {
	s.renderPublicPage(w, r, PublicPage{
		Kind:        "graphql-docs",
		Title:       "GraphQL documentation",
		Description: "Run read-only GraphQL queries against the Casanon API.",
		Lead:        "The query form works without JavaScript and returns a JSON response.",
		Sections: []PublicSection{
			{ID: "graphql-endpoint", Title: "GraphQL endpoint", Items: []PublicItem{{Title: "POST /api/v1/server/graphql", Description: "Send a read-only GraphQL query as JSON.", Href: "/api/v1/server/graphql"}}},
		},
	})
}

func (s *Server) autodiscover(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{
		"api":             map[string]string{"current_version": "v1"},
		"name":            "Casanon",
		"version":         s.options.Version,
		"urls":            []string{},
		"cli_versions":    map[string]any{},
		"cli_min_version": s.options.CLIMinVersion,
	}
	feature := s.currentTorFeature()
	if s.options.TorExpose && feature.Running && feature.Hostname != "" {
		data["onion"] = feature.Hostname
	}
	i2p := s.currentI2PFeature()
	if s.options.I2PExpose && i2p.Running && i2p.Hostname != "" {
		data["i2p"] = i2p.Hostname
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) apiRoot(w http.ResponseWriter, r *http.Request) {
	s.autodiscover(w, r)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		s.settingsMu.RLock()
		cspEnabled, exists := s.options.ServerSettings["web.csp.enabled"].(bool)
		if !exists {
			cspEnabled = true
		}
		hstsEnabled, exists := s.options.ServerSettings["web.hsts.enabled"].(bool)
		if !exists {
			hstsEnabled = true
		}
		maxAge := 63072000
		if configured, ok := s.options.ServerSettings["web.hsts.max_age_seconds"].(int); ok {
			maxAge = configured
		}
		s.settingsMu.RUnlock()
		if cspEnabled {
			policy := "default-src 'self'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
			if s.urlResolver != nil {
				if sources := s.urlResolver.connectSources(); len(sources) > 0 {
					policy = strings.Replace(policy, "connect-src 'self'", "connect-src 'self' "+strings.Join(sources, " "), 1)
				}
			}
			s.settingsMu.RLock()
			trackingCfg := trackingConfigFromSettings(s.options.ServerSettings)
			s.settingsMu.RUnlock()
			scriptHost, connectHost, imageHost := trackingCSPHosts(trackingCfg)
			if scriptHost != "" {
				policy = strings.Replace(policy, "script-src 'self'", "script-src 'self' "+scriptHost, 1)
			}
			if connectHost != "" {
				policy = strings.Replace(policy, "connect-src 'self'", "connect-src 'self' "+connectHost, 1)
			}
			if imageHost != "" {
				policy = strings.Replace(policy, "img-src 'self'", "img-src 'self' "+imageHost, 1)
			}
			w.Header().Set("Content-Security-Policy", policy)
		}
		if hstsEnabled && maxAge > 0 && requestScheme(r) == "https" {
			w.Header().Set("Strict-Transport-Security", "max-age="+strconv.Itoa(maxAge))
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestLimit(next http.Handler) http.Handler {
	semaphore := make(chan struct{}, s.options.MaxActiveRequests)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
			s.active.Add(1)
			defer s.active.Add(-1)
			if !isHealthRoute(r.URL.Path) {
				s.requestsTotal.Add(1)
			}
			r.Body = http.MaxBytesReader(w, r.Body, s.options.MaxBodySize)
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		}
	})
}

func isHealthRoute(path string) bool {
	return path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" ||
		path == "/api/v1/server/healthz" || path == "/api/v1/server/healthz.txt"
}

func maxActiveRequests() int {
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func wantsText(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/plain")
}

func uptime(duration time.Duration) string {
	seconds := int64(duration.Seconds())
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	days := seconds / 86400
	hours := seconds % 86400 / 3600
	minutes := seconds % 3600 / 60
	if days > 0 {
		if hours > 0 && minutes > 0 {
			return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
		}
		if hours > 0 {
			return fmt.Sprintf("%dd %dh", days, hours)
		}
		if minutes > 0 {
			return fmt.Sprintf("%dd %dm", days, minutes)
		}
		return fmt.Sprintf("%dd", days)
	}
	if hours > 0 && minutes > 0 {
		return fmt.Sprintf("%dh %dm", hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dm", minutes)
}

func humanDuration(duration time.Duration) string {
	seconds := int64(duration.Seconds())
	if seconds < 60 {
		return fmt.Sprintf("%d %s", seconds, pluralUnit(seconds, "second"))
	}
	days := seconds / 86400
	hours := seconds % 86400 / 3600
	minutes := seconds % 3600 / 60
	if days > 0 {
		dayLabel := pluralUnit(days, "day")
		if hours > 0 && minutes > 0 {
			return fmt.Sprintf("%d %s %d %s %d %s", days, dayLabel, hours, pluralUnit(hours, "hour"), minutes, pluralUnit(minutes, "minute"))
		}
		if hours > 0 {
			return fmt.Sprintf("%d %s %d %s", days, dayLabel, hours, pluralUnit(hours, "hour"))
		}
		if minutes > 0 {
			return fmt.Sprintf("%d %s %d %s", days, dayLabel, minutes, pluralUnit(minutes, "minute"))
		}
		return fmt.Sprintf("%d %s", days, dayLabel)
	}
	if hours > 0 && minutes > 0 {
		return fmt.Sprintf("%d %s %d %s", hours, pluralUnit(hours, "hour"), minutes, pluralUnit(minutes, "minute"))
	}
	if hours > 0 {
		return fmt.Sprintf("%d %s", hours, pluralUnit(hours, "hour"))
	}
	return fmt.Sprintf("%d %s", minutes, pluralUnit(minutes, "minute"))
}

func pluralUnit(value int64, singular string) string {
	if value == 1 {
		return singular
	}
	return singular + "s"
}

func humanBuildDate(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.UTC().Format("January 02, 2006 at 15:04:05 MST")
}

func formatCount(value int64) string {
	formatted := strconv.FormatInt(value, 10)
	for index := len(formatted) - 3; index > 0; index -= 3 {
		formatted = formatted[:index] + "," + formatted[index:]
	}
	return formatted
}

func jsonEscape(value string) string {
	encoded, _ := json.Marshal(value)
	return strings.Trim(string(encoded), `"`)
}
