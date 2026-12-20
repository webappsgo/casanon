package server

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	loginWindow      = 15 * time.Minute
	loginLimit       = 5
	loginBucketLimit = 10000
)

type loginBucket struct {
	started time.Time
	count   int
}

type loginLimiter struct {
	mu                       sync.Mutex
	buckets                  map[string]loginBucket
	failureEvents            map[string][]loginFailureEvent
	globalFailures           []loginFailureEvent
	credentialStuffingRaised bool
}

type loginFailureEvent struct {
	at      time.Time
	account string
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{buckets: make(map[string]loginBucket), failureEvents: make(map[string][]loginFailureEvent)}
}

func (limiter *loginLimiter) recordFailure(ipAddress, username string, now time.Time) (bruteForce, credentialStuffing bool) {
	if limiter == nil || strings.TrimSpace(ipAddress) == "" {
		return false, false
	}
	now = now.UTC()
	ipKey := loginBucketKey("failed-ip", ipAddress)
	account := ""
	if value := strings.ToLower(strings.TrimSpace(username)); value != "" {
		account = loginBucketKey("failed-account", value)
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	cutoff := now.Add(-10 * time.Minute)
	for key, events := range limiter.failureEvents {
		kept := events[:0]
		for _, event := range events {
			if event.at.After(now.Add(-5 * time.Minute)) {
				kept = append(kept, event)
			}
		}
		if len(kept) == 0 {
			delete(limiter.failureEvents, key)
		} else {
			limiter.failureEvents[key] = kept
		}
	}
	keptGlobal := limiter.globalFailures[:0]
	for _, event := range limiter.globalFailures {
		if event.at.After(cutoff) {
			keptGlobal = append(keptGlobal, event)
		}
	}
	limiter.globalFailures = keptGlobal
	if len(limiter.globalFailures) < 50 {
		limiter.credentialStuffingRaised = false
	}
	if _, exists := limiter.failureEvents[ipKey]; !exists && len(limiter.failureEvents) >= loginBucketLimit {
		oldest := ""
		var oldestAt time.Time
		for key, events := range limiter.failureEvents {
			if len(events) > 0 && (oldest == "" || events[0].at.Before(oldestAt)) {
				oldest, oldestAt = key, events[0].at
			}
		}
		delete(limiter.failureEvents, oldest)
	}
	event := loginFailureEvent{at: now, account: account}
	ipEvents := append(limiter.failureEvents[ipKey], event)
	limiter.failureEvents[ipKey] = ipEvents
	bruteForce = len(ipEvents) == 10
	limiter.globalFailures = append(limiter.globalFailures, event)
	if len(limiter.globalFailures) > loginBucketLimit {
		limiter.globalFailures = limiter.globalFailures[len(limiter.globalFailures)-loginBucketLimit:]
	}
	if len(limiter.globalFailures) >= 50 && !limiter.credentialStuffingRaised {
		accounts := make(map[string]struct{})
		for _, failed := range limiter.globalFailures {
			if failed.account != "" {
				accounts[failed.account] = struct{}{}
			}
		}
		credentialStuffing = len(accounts) > 1
		limiter.credentialStuffingRaised = credentialStuffing
	}
	return bruteForce, credentialStuffing
}

func (limiter *loginLimiter) allow(ipAddress, username string, now time.Time) (bool, time.Duration) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	for key, bucket := range limiter.buckets {
		if now.Sub(bucket.started) >= loginWindow {
			delete(limiter.buckets, key)
		}
	}
	keys := []string{loginBucketKey("ip", ipAddress), loginBucketKey("account", strings.ToLower(username))}
	var retry time.Duration
	for _, key := range keys {
		if bucket, ok := limiter.buckets[key]; ok && bucket.count >= loginLimit {
			remaining := loginWindow - now.Sub(bucket.started)
			if remaining > retry {
				retry = remaining
			}
		}
	}
	if retry > 0 {
		return false, retry
	}
	newKeys := 0
	for _, key := range keys {
		if _, ok := limiter.buckets[key]; !ok {
			newKeys++
		}
	}
	if len(limiter.buckets)+newKeys > loginBucketLimit {
		return false, time.Second
	}
	for _, key := range keys {
		bucket, ok := limiter.buckets[key]
		if !ok {
			bucket.started = now
		}
		bucket.count++
		limiter.buckets[key] = bucket
	}
	return true, 0
}

func loginBucketKey(kind, value string) string {
	hash := sha256.Sum256([]byte(kind + "\x00" + value))
	return kind + ":" + hex.EncodeToString(hash[:])
}

func retryAfterSeconds(duration time.Duration) int {
	seconds := int(math.Ceil(duration.Seconds()))
	if seconds < 1 {
		return 1
	}
	return seconds
}
