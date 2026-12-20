package ratelimit

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type metricCall struct {
	bucket BucketType
	status string
}

type metricRecorder struct {
	calls []metricCall
}

func (recorder *metricRecorder) ObserveRateLimit(bucket BucketType, status string) {
	recorder.calls = append(recorder.calls, metricCall{bucket: bucket, status: status})
}

func TestDefaultLimitsMatchRequiredBudgets(t *testing.T) {
	limits := DefaultLimits()
	want := map[Class]Limit{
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
	if len(limits) != len(want) {
		t.Fatalf("got %d default classes, want %d", len(limits), len(want))
	}
	for class, expected := range want {
		if limits[class] != expected {
			t.Errorf("default limit for %q = %+v, want %+v", class, limits[class], expected)
		}
	}
}

func TestManagerAllowsExactlyLimitRequests(t *testing.T) {
	manager, err := newTestManager(t, Limit{Requests: 120, Window: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := IPIdentity("192.0.2.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for request := 1; request <= 120; request++ {
		decision, err := manager.Check(context.Background(), identity, Read, now)
		if err != nil || !decision.Allowed {
			t.Fatalf("request %d decision = %+v, err = %v; want allowed", request, decision, err)
		}
	}
	decision, err := manager.Check(context.Background(), identity, Read, now)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed || decision.Status != "limited" || decision.RetryAfter <= time.Minute || decision.RetryAfter >= 2*time.Minute || decision.RetryAfterHeader() != "61" {
		t.Fatalf("request 121 decision = %+v, want limited for one minute", decision)
	}
}

func TestManagerSetLimitsAppliesValidatedReplacementAtomically(t *testing.T) {
	manager, err := newTestManager(t, Limit{Requests: 1, Window: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := IPIdentity("192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultLimits()
	limits[Read] = Limit{Requests: 2, Window: 30 * time.Second}
	if err := manager.SetLimits(limits); err != nil {
		t.Fatalf("SetLimits(): %v", err)
	}
	now := time.Now().UTC()
	for attempt := 0; attempt < 2; attempt++ {
		decision, err := manager.Check(context.Background(), identity, Read, now)
		if err != nil || !decision.Allowed {
			t.Fatalf("updated limit attempt %d = %#v, %v; want allowed", attempt+1, decision, err)
		}
	}
	decision, err := manager.Check(context.Background(), identity, Read, now)
	if err != nil || decision.Allowed {
		t.Fatalf("updated limit third attempt = %#v, %v; want limited", decision, err)
	}
	invalid := map[Class]Limit{Read: {Requests: 0, Window: time.Minute}}
	if err := manager.SetLimits(invalid); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("SetLimits(invalid) error = %v, want ErrInvalidConfig", err)
	}
	decision, err = manager.Check(context.Background(), identity, Read, now.Add(time.Minute))
	if err != nil || !decision.Allowed {
		t.Fatalf("limit after rejected replacement = %#v, %v; want the previous policy", decision, err)
	}
}

func TestSlidingWindowWeightsPreviousWindow(t *testing.T) {
	manager, err := newTestManager(t, Limit{Requests: 3, Window: 10 * time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, _ := IPIdentity("192.0.2.2")
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for range 3 {
		decision, err := manager.Check(context.Background(), identity, Read, now)
		if err != nil || !decision.Allowed {
			t.Fatalf("initial request decision = %+v, err = %v", decision, err)
		}
	}
	decision, err := manager.Check(context.Background(), identity, Read, now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("full previous window was not included at the rollover")
	}
	decision, err = manager.Check(context.Background(), identity, Read, now.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed {
		t.Fatalf("decision after previous-window decay = %+v, want allowed", decision)
	}
}

func TestConcurrentRequestsCannotExceedLimit(t *testing.T) {
	manager, err := newTestManager(t, Limit{Requests: 10, Window: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, _ := IPIdentity("192.0.2.20")
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	var allowed int
	var allowedMu sync.Mutex
	var wait sync.WaitGroup
	for range 40 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			decision, err := manager.Check(context.Background(), identity, Read, now)
			if err != nil {
				t.Errorf("concurrent check failed: %v", err)
				return
			}
			if decision.Allowed {
				allowedMu.Lock()
				allowed++
				allowedMu.Unlock()
			}
		}()
	}
	wait.Wait()
	if allowed != 10 {
		t.Fatalf("allowed concurrent requests = %d, want 10", allowed)
	}
}

func TestIPIdentityCanonicalizesAddresses(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:8080", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[2001:DB8::1]:443", "2001:db8::1"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"fe80::1%eth0", "fe80::1"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			identity, err := IPIdentity(test.input)
			if err != nil {
				t.Fatal(err)
			}
			if identity.Value != test.want {
				t.Fatalf("normalized identity = %q, want %q", identity.Value, test.want)
			}
		})
	}
	if _, err := IPIdentity("not-an-ip"); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("invalid address error = %v, want ErrInvalidIdentity", err)
	}
}

func TestIPAddressesHaveSeparateBucketsAndMetricsHaveNoIdentity(t *testing.T) {
	metrics := &metricRecorder{}
	manager, err := newTestManager(t, Limit{Requests: 1, Window: time.Minute}, metrics)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := IPIdentity("2001:db8::1")
	second, _ := IPIdentity("2001:db8::2")
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for _, identity := range []Identity{first, second} {
		decision, err := manager.Check(context.Background(), identity, Read, now)
		if err != nil || !decision.Allowed {
			t.Fatalf("first request for %s = %+v, err = %v", identity.Value, decision, err)
		}
	}
	decision, err := manager.Check(context.Background(), first, Read, now)
	if err != nil || decision.Allowed {
		t.Fatalf("second request for first address = %+v, err = %v", decision, err)
	}
	if len(metrics.calls) != 3 {
		t.Fatalf("metric observations = %d, want 3", len(metrics.calls))
	}
	for _, call := range metrics.calls {
		if call.bucket != BucketIP || call.status == "" {
			t.Errorf("metric labels = %+v, want bounded per_ip/status labels", call)
		}
	}
}

func TestBucketKeyUsesSpecifiedStablePrefixFormat(t *testing.T) {
	ip, err := IPIdentity("192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if got := bucketKey(ip, Login); got != "ip:192.0.2.1:login" {
		t.Fatalf("IP bucket key = %q, want %q", got, "ip:192.0.2.1:login")
	}
	token, err := TokenIdentity("abc12345")
	if err != nil {
		t.Fatal(err)
	}
	if got := bucketKey(token, GlobalBurst); got != "key:abc12345:global" {
		t.Fatalf("token bucket key = %q, want %q", got, "key:abc12345:global")
	}
}

func TestMemoryBackendIsBoundedAndExpiresBySharedHorizon(t *testing.T) {
	backend, err := NewMemoryBackend(2)
	if err != nil {
		t.Fatal(err)
	}
	limit := Limit{Requests: 10, Window: time.Hour}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	for index, key := range []string{"first", "second", "third"} {
		if _, err := backend.CheckAndIncrement(context.Background(), key, now.Add(time.Duration(index)*time.Second), limit, 48*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if len(backend.entries) != 2 {
		t.Fatalf("entry count = %d, want capacity 2", len(backend.entries))
	}
	if _, ok := backend.entries["first"]; ok {
		t.Fatal("least-recently-updated entry was not evicted")
	}
	backend.expire(now.Add(48*time.Hour+2*time.Second), 48*time.Hour)
	if len(backend.entries) != 0 {
		t.Fatalf("entry count after shared retention horizon = %d, want 0", len(backend.entries))
	}
}

func TestConfigurationValidationAndBackendErrors(t *testing.T) {
	if _, err := New(nil, DefaultLimits(), nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil backend error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewMemoryBackend(0); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero-capacity backend error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewMemoryBackend(4); err != nil {
		t.Fatal(err)
	}
	if err := (Limit{Requests: 0, Window: time.Minute}).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("zero-request limit error = %v, want ErrInvalidConfig", err)
	}
	if err := (Limit{Requests: 1, Window: 24*time.Hour + time.Second}).Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("overlong window error = %v, want ErrInvalidConfig", err)
	}
	custom, err := New(backendForTest(t), map[Class]Limit{"transfer": {Requests: 500, Window: time.Minute}}, nil)
	if err != nil {
		t.Fatalf("IDEA-declared custom class was rejected: %v", err)
	}
	identity, _ := IPIdentity("192.0.2.1")
	if _, err := custom.Check(context.Background(), identity, "transfer", time.Now()); err != nil {
		t.Fatalf("configured custom class check failed: %v", err)
	}
	manager, err := newTestManager(t, Limit{Requests: 1, Window: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, _ = IPIdentity("192.0.2.10")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := manager.Check(ctx, identity, Read, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}
}

func backendForTest(t *testing.T) *MemoryBackend {
	t.Helper()
	backend, err := NewMemoryBackend(128)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func newTestManager(t *testing.T, limit Limit, metrics MetricObserver) (*Manager, error) {
	t.Helper()
	backend, err := NewMemoryBackend(128)
	if err != nil {
		return nil, err
	}
	return New(backend, map[Class]Limit{Read: limit}, metrics)
}
