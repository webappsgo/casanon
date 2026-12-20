package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Class string

const (
	Read          Class = "read"
	Write         Class = "write"
	Health        Class = "health"
	GlobalBurst   Class = "global"
	Strict        Class = "strict"
	AuthFailures  Class = "auth_failures"
	AuthPrefix    Class = "auth_prefix"
	AuthGlobal    Class = "auth_global"
	Login         Class = "login"
	PasswordReset Class = "password_reset"
	Registration  Class = "registration"
	FileUpload    Class = "file_upload"
)

var (
	ErrInvalidConfig   = errors.New("invalid rate limit configuration")
	ErrInvalidIdentity = errors.New("invalid rate limit identity")
)

const (
	MinRequests = 1
	MaxRequests = 1_000_000
	MinWindow   = time.Second
	MaxWindow   = 24 * time.Hour
)

// Limit is one fixed window's request budget.
type Limit struct {
	Requests int
	Window   time.Duration
}

func (limit Limit) Validate() error {
	if limit.Requests < MinRequests || limit.Requests > MaxRequests || limit.Window < MinWindow || limit.Window > MaxWindow {
		return ErrInvalidConfig
	}
	return nil
}

// DefaultLimits returns the required per-class defaults. The stricter login,
// password-reset and registration budgets also count alongside auth failures.
func DefaultLimits() map[Class]Limit {
	return map[Class]Limit{
		Read:          {Requests: 120, Window: time.Minute},
		Write:         {Requests: 10, Window: time.Minute},
		Health:        {Requests: 120, Window: time.Minute},
		GlobalBurst:   {Requests: 240, Window: time.Minute},
		Strict:        {Requests: 10, Window: 15 * time.Minute},
		AuthFailures:  {Requests: 5, Window: 15 * time.Minute},
		AuthPrefix:    {Requests: 20, Window: 15 * time.Minute},
		AuthGlobal:    {Requests: 1000, Window: 15 * time.Minute},
		Login:         {Requests: 5, Window: 15 * time.Minute},
		PasswordReset: {Requests: 3, Window: time.Hour},
		Registration:  {Requests: 5, Window: time.Hour},
		FileUpload:    {Requests: 10, Window: time.Hour},
	}
}

// IdentityKind identifies the stable principal used for one counter. IP
// values are normalized by IPIdentity; other values must be opaque IDs or
// non-secret stable identifiers, never presented credentials.
type IdentityKind string

const (
	IdentityIP      IdentityKind = "ip"
	IdentityToken   IdentityKind = "token"
	IdentityAccount IdentityKind = "account"
	IdentityOwner   IdentityKind = "owner"
	IdentityPrefix  IdentityKind = "prefix"
	IdentityGlobal  IdentityKind = "global"
)

type Identity struct {
	Kind  IdentityKind
	Value string
}

type BucketType string

const (
	BucketGlobal   BucketType = "global"
	BucketIP       BucketType = "per_ip"
	BucketUser     BucketType = "per_user"
	BucketEndpoint BucketType = "per_endpoint"
)

const DefaultMaxEntries = 65_536

func IPIdentity(value string) (Identity, error) {
	address, err := normalizeAddress(value)
	if err != nil {
		return Identity{}, ErrInvalidIdentity
	}
	return Identity{Kind: IdentityIP, Value: address}, nil
}

func TokenIdentity(id string) (Identity, error)   { return identity(IdentityToken, id) }
func AccountIdentity(id string) (Identity, error) { return identity(IdentityAccount, id) }
func OwnerIdentity(id string) (Identity, error)   { return identity(IdentityOwner, id) }
func PrefixIdentity(id string) (Identity, error)  { return identity(IdentityPrefix, id) }

func GlobalIdentity() Identity { return Identity{Kind: IdentityGlobal, Value: "all"} }

func identity(kind IdentityKind, value string) (Identity, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 256 || strings.ContainsAny(value, ":\r\n\x00") {
		return Identity{}, ErrInvalidIdentity
	}
	return Identity{Kind: kind, Value: value}, nil
}

func (identity Identity) Validate() error {
	switch identity.Kind {
	case IdentityIP:
		address, err := normalizeAddress(identity.Value)
		if err != nil || address != identity.Value {
			return ErrInvalidIdentity
		}
	case IdentityToken, IdentityAccount, IdentityOwner, IdentityPrefix:
		if strings.TrimSpace(identity.Value) != identity.Value || identity.Value == "" || len(identity.Value) > 256 || strings.ContainsAny(identity.Value, ":\r\n\x00") {
			return ErrInvalidIdentity
		}
	case IdentityGlobal:
		if identity.Value != "all" {
			return ErrInvalidIdentity
		}
	default:
		return ErrInvalidIdentity
	}
	return nil
}

// Decision reports whether the request was admitted and, if not, how long to
// wait before a retry could be admitted by this counter.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
	Class      Class
	Status     string
}

func (decision Decision) RetryAfterSeconds() int {
	if decision.Allowed || decision.RetryAfter <= 0 {
		return 0
	}
	seconds := int(decision.RetryAfter / time.Second)
	if decision.RetryAfter%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		return 1
	}
	return seconds
}

func (decision Decision) RetryAfterHeader() string {
	seconds := decision.RetryAfterSeconds()
	if seconds == 0 {
		return ""
	}
	return strconv.Itoa(seconds)
}

// Backend must atomically increment one bucket before checking its weighted
// sliding-window value. The key contains the normalized client IP for IP
// buckets; it must never be exposed as a metric label. Other identity values
// are stable IDs or token prefixes, never presented credentials.
type Backend interface {
	CheckAndIncrement(context.Context, string, time.Time, Limit, time.Duration) (Decision, error)
}

// MetricObserver receives only bounded labels. It must not attach a client IP,
// token, account ID, or other identity as a metric label.
type MetricObserver interface {
	ObserveRateLimit(bucket BucketType, status string)
}

type Manager struct {
	mu        sync.RWMutex
	backend   Backend
	limits    map[Class]Limit
	maxWindow time.Duration
	metrics   MetricObserver
}

func New(backend Backend, limits map[Class]Limit, metrics MetricObserver) (*Manager, error) {
	if backend == nil || len(limits) == 0 {
		return nil, ErrInvalidConfig
	}
	validated := make(map[Class]Limit, len(limits))
	var maxWindow time.Duration
	for class, limit := range limits {
		if !validClass(class) || limit.Validate() != nil {
			return nil, ErrInvalidConfig
		}
		validated[class] = limit
		if limit.Window > maxWindow {
			maxWindow = limit.Window
		}
	}
	return &Manager{backend: backend, limits: validated, maxWindow: 2 * maxWindow, metrics: metrics}, nil
}

func (manager *Manager) SetMetricsObserver(observer MetricObserver) {
	if manager != nil {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		manager.metrics = observer
	}
}

// SetLimits atomically replaces the rate-limit policy used by subsequent checks.
func (manager *Manager) SetLimits(limits map[Class]Limit) error {
	if manager == nil || len(limits) == 0 {
		return ErrInvalidConfig
	}
	validated := make(map[Class]Limit, len(limits))
	var maxWindow time.Duration
	for class, limit := range limits {
		if !validClass(class) || limit.Validate() != nil {
			return ErrInvalidConfig
		}
		validated[class] = limit
		if limit.Window > maxWindow {
			maxWindow = limit.Window
		}
	}
	manager.mu.Lock()
	manager.limits = validated
	manager.maxWindow = 2 * maxWindow
	manager.mu.Unlock()
	return nil
}

func (manager *Manager) Check(ctx context.Context, identity Identity, class Class, now time.Time) (Decision, error) {
	if manager == nil || ctx == nil || identity.Validate() != nil {
		return Decision{}, ErrInvalidIdentity
	}
	if !validClass(class) {
		return Decision{}, fmt.Errorf("%w: unknown class %q", ErrInvalidConfig, class)
	}
	manager.mu.RLock()
	backend := manager.backend
	limit, ok := manager.limits[class]
	maxWindow := manager.maxWindow
	metrics := manager.metrics
	manager.mu.RUnlock()
	if backend == nil {
		return Decision{}, ErrInvalidConfig
	}
	if !ok {
		return Decision{}, fmt.Errorf("%w: unknown class %q", ErrInvalidConfig, class)
	}
	key := bucketKey(identity, class)
	decision, err := backend.CheckAndIncrement(ctx, key, now.UTC(), limit, maxWindow)
	if err != nil {
		return Decision{}, err
	}
	decision.Class = class
	if decision.Allowed {
		decision.Status = "allowed"
	} else {
		decision.Status = "limited"
	}
	if metrics != nil {
		metrics.ObserveRateLimit(bucketType(identity, class), decision.Status)
	}
	return decision, nil
}

func bucketType(identity Identity, class Class) BucketType {
	if class == GlobalBurst || class == AuthGlobal {
		return BucketGlobal
	}
	switch identity.Kind {
	case IdentityIP:
		return BucketIP
	case IdentityToken, IdentityAccount, IdentityOwner, IdentityPrefix:
		return BucketUser
	default:
		return BucketEndpoint
	}
}

func validClass(class Class) bool {
	if len(class) == 0 || len(class) > 64 {
		return false
	}
	for _, char := range string(class) {
		if char < 'a' || char > 'z' {
			if char < '0' || char > '9' {
				if char != '_' {
					return false
				}
			}
		}
	}
	return true
}

func bucketKey(identity Identity, class Class) string {
	kind := string(identity.Kind)
	if identity.Kind == IdentityToken {
		kind = "key"
	}
	return kind + ":" + identity.Value + ":" + string(class)
}

func normalizeAddress(value string) (string, error) {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else {
		value = strings.Trim(value, "[]")
	}
	if host, _, ok := strings.Cut(value, "%"); ok {
		value = host
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", err
	}
	return address.Unmap().String(), nil
}

type record struct {
	current     int
	previous    int
	windowStart time.Time
	updatedAt   time.Time
}

// MemoryBackend is a bounded, process-local fallback backend. It uses a shared
// retention horizon and evicts the least recently updated bucket at capacity.
type MemoryBackend struct {
	mu         sync.Mutex
	entries    map[string]record
	maxEntries int
}

func NewMemoryBackend(maxEntries int) (*MemoryBackend, error) {
	if maxEntries < 1 {
		return nil, ErrInvalidConfig
	}
	return &MemoryBackend{entries: make(map[string]record), maxEntries: maxEntries}, nil
}

func (backend *MemoryBackend) CheckAndIncrement(ctx context.Context, key string, now time.Time, limit Limit, retention time.Duration) (Decision, error) {
	if ctx == nil {
		return Decision{}, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if key == "" || limit.Validate() != nil || retention < limit.Window*2 {
		return Decision{}, ErrInvalidConfig
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.expire(now, retention)
	entry, ok := backend.entries[key]
	if !ok {
		if len(backend.entries) >= backend.maxEntries {
			backend.evictOldest()
		}
		entry = record{windowStart: now}
	}
	entry = advance(entry, now, limit.Window)
	entry.current++
	entry.updatedAt = now
	backend.entries[key] = entry

	elapsed := now.Sub(entry.windowStart)
	if elapsed < 0 {
		elapsed = 0
	}
	weight := float64(entry.previous)*(1-float64(elapsed)/float64(limit.Window)) + float64(entry.current)
	decision := Decision{Allowed: weight <= float64(limit.Requests)}
	if !decision.Allowed {
		decision.RetryAfter = retryAfter(entry, now, limit)
	}
	return decision, nil
}

func advance(entry record, now time.Time, window time.Duration) record {
	if entry.windowStart.IsZero() {
		entry.windowStart = now
	}
	if now.Before(entry.windowStart) {
		return entry
	}
	elapsed := now.Sub(entry.windowStart)
	if elapsed < window {
		return entry
	}
	windows := int64(elapsed / window)
	if windows == 1 {
		entry.previous = entry.current
	} else {
		entry.previous = 0
	}
	entry.current = 0
	entry.windowStart = entry.windowStart.Add(time.Duration(windows) * window)
	return entry
}

func retryAfter(entry record, now time.Time, limit Limit) time.Duration {
	if now.Before(entry.windowStart) {
		return time.Second
	}
	elapsed := now.Sub(entry.windowStart)
	if elapsed >= limit.Window {
		return time.Second
	}
	remaining := limit.Window - elapsed
	if entry.current >= limit.Requests {
		return remaining + time.Duration(float64(limit.Window)*float64(entry.current+1-limit.Requests)/float64(entry.current))
	}
	if entry.previous > 0 {
		neededElapsed := time.Duration(float64(limit.Window) * float64(entry.current+1+entry.previous-limit.Requests) / float64(entry.previous))
		if wait := neededElapsed - elapsed; wait > 0 && wait < remaining {
			return wait
		}
	}
	return remaining
}

func (backend *MemoryBackend) expire(now time.Time, retention time.Duration) {
	for key, entry := range backend.entries {
		if !entry.windowStart.Add(retention).After(now) {
			delete(backend.entries, key)
		}
	}
}

func (backend *MemoryBackend) evictOldest() {
	var oldestKey string
	var oldest time.Time
	for key, entry := range backend.entries {
		if oldestKey == "" || entry.updatedAt.Before(oldest) {
			oldestKey = key
			oldest = entry.updatedAt
		}
	}
	delete(backend.entries, oldestKey)
}
