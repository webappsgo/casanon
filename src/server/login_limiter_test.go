package server

import (
	"strconv"
	"testing"
	"time"
)

func TestLoginLimiterEnforcesIPAndAccountWindows(t *testing.T) {
	limiter := newLoginLimiter()
	now := time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
	for attempt := 1; attempt <= loginLimit; attempt++ {
		allowed, wait := limiter.allow("192.0.2.10", "steward", now)
		if !allowed || wait != 0 {
			t.Fatalf("attempt %d was rejected with wait %s", attempt, wait)
		}
	}
	if allowed, wait := limiter.allow("192.0.2.10", "steward", now); allowed || wait <= 0 {
		t.Fatalf("over-limit attempt = allowed %t, wait %s", allowed, wait)
	}
	if allowed, wait := limiter.allow("192.0.2.10", "another-user", now); allowed || wait <= 0 {
		t.Fatalf("per-IP limit = allowed %t, wait %s", allowed, wait)
	}
	if allowed, wait := limiter.allow("192.0.2.11", "steward", now); allowed || wait <= 0 {
		t.Fatalf("per-account limit = allowed %t, wait %s", allowed, wait)
	}
	if allowed, wait := limiter.allow("192.0.2.10", "steward", now.Add(loginWindow)); !allowed || wait != 0 {
		t.Fatalf("expired window = allowed %t, wait %s", allowed, wait)
	}
}

func TestLoginFailureDetectorUsesBruteForceAndCredentialStuffingThresholds(t *testing.T) {
	limiter := newLoginLimiter()
	now := time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
	for attempt := 1; attempt <= 9; attempt++ {
		brute, stuffing := limiter.recordFailure("192.0.2.10", "account-a", now.Add(time.Duration(attempt)*time.Second))
		if brute || stuffing {
			t.Fatalf("attempt %d unexpectedly triggered brute=%t stuffing=%t", attempt, brute, stuffing)
		}
	}
	if brute, _ := limiter.recordFailure("192.0.2.10", "account-a", now.Add(10*time.Second)); !brute {
		t.Fatal("tenth failure from one IP did not trigger brute-force detection")
	}
	stuffingLimiter := newLoginLimiter()
	for attempt := 0; attempt < 49; attempt++ {
		account := "account-a"
		if attempt%2 == 1 {
			account = "account-b"
		}
		ip := "198.51." + strconv.Itoa(attempt/254+100) + "." + strconv.Itoa(attempt%254+1)
		brute, stuffing := stuffingLimiter.recordFailure(ip, account, now.Add(time.Minute+time.Duration(attempt)*time.Second))
		if brute || stuffing {
			t.Fatalf("global attempt %d unexpectedly triggered brute=%t stuffing=%t", attempt+1, brute, stuffing)
		}
	}
	if _, stuffing := stuffingLimiter.recordFailure("198.51.100.50", "account-b", now.Add(2*time.Minute)); !stuffing {
		t.Fatal("fiftieth cross-account failure did not trigger credential-stuffing detection")
	}
}
