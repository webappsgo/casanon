package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/webappsgo/casanon/src/common/i18n"
)

var healthCheckKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)+$`)

var geoIPHealthCheckKeys = [...]string{"geoip_asn", "geoip_country", "geoip_city_ipv4", "geoip_city_ipv6"}

type HealthCheckFunc func(context.Context) string

type geoIPHealthContextKey struct{}

type healthCheckRegistration struct {
	key      string
	critical bool
	check    HealthCheckFunc
}

type healthCheckResult struct {
	Key      string
	Status   string
	Critical bool
}

type healthCheckRegistry struct {
	mu      sync.RWMutex
	checks  []healthCheckRegistration
	indexes map[string]int
}

func newHealthCheckRegistry() *healthCheckRegistry {
	return &healthCheckRegistry{indexes: make(map[string]int)}
}

func (s *Server) RegisterHealthCheck(key string, critical bool, check HealthCheckFunc) error {
	if !healthCheckKeyPattern.MatchString(key) || check == nil {
		return errors.New("health check requires a stable snake_case key and callback")
	}
	if isCoreHealthCheck(key) {
		return fmt.Errorf("health check key %q is reserved", key)
	}
	if strings.HasPrefix(key, "blocklist_") {
		return errors.New("blocklist health checks are registered from the active blocklist sources")
	}
	return s.healthChecks.register(key, critical, check)
}

func (r *healthCheckRegistry) register(key string, critical bool, check HealthCheckFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.indexes[key]; exists {
		return fmt.Errorf("health check key %q is already registered", key)
	}
	r.indexes[key] = len(r.checks)
	r.checks = append(r.checks, healthCheckRegistration{key: key, critical: critical, check: check})
	return nil
}

func (s *Server) registerGeoIPHealthChecks() {
	for _, key := range geoIPHealthCheckKeys {
		key := key
		_ = s.healthChecks.register(key, false, func(ctx context.Context) string {
			if statuses, ok := ctx.Value(geoIPHealthContextKey{}).(map[string]string); ok {
				if status, exists := statuses[key]; exists {
					return status
				}
			}
			return "degraded"
		})
	}
}

func isCoreHealthCheck(key string) bool {
	switch key {
	case "database", "cache", "disk", "scheduler", "cluster", "tor", "i2p", "geoip_asn", "geoip_country", "geoip_city_ipv4", "geoip_city_ipv6":
		return true
	default:
		return false
	}
}

func (r *healthCheckRegistry) evaluate(ctx context.Context, dynamic []healthCheckResult) ([]healthCheckResult, bool, bool) {
	r.mu.RLock()
	registered := append([]healthCheckRegistration(nil), r.checks...)
	r.mu.RUnlock()
	results := make([]healthCheckResult, 0, len(registered)+len(dynamic))
	degraded, criticalError := false, false
	dynamicAdded := false
	for index, registration := range registered {
		if index == len(geoIPHealthCheckKeys) {
			results = append(results, dynamic...)
			dynamicAdded = true
			for _, check := range dynamic {
				degraded = degraded || check.Status == "degraded" || check.Status == "error"
			}
		}
		status := registration.check(ctx)
		if status != "ok" && status != "degraded" && status != "error" {
			status = "error"
		}
		results = append(results, healthCheckResult{Key: registration.key, Status: status, Critical: registration.critical})
		degraded = degraded || status == "degraded" || status == "error"
		criticalError = criticalError || (status == "error" && registration.critical)
	}
	if !dynamicAdded {
		results = append(results, dynamic...)
		for _, check := range dynamic {
			degraded = degraded || check.Status == "degraded" || check.Status == "error"
		}
	}
	return results, degraded, criticalError
}

func (c checks) MarshalJSON() ([]byte, error) {
	type field struct {
		key   string
		value string
	}
	fields := []field{{"database", c.Database}, {"cache", c.Cache}, {"disk", c.Disk}, {"scheduler", c.Scheduler}}
	if c.Cluster != "" {
		fields = append(fields, field{"cluster", c.Cluster})
	}
	if c.Tor != "" {
		fields = append(fields, field{"tor", c.Tor})
	}
	if c.I2P != "" {
		fields = append(fields, field{"i2p", c.I2P})
	}
	seen := make(map[string]struct{}, len(c.Additional)+len(c.Blocklists))
	for _, check := range c.Additional {
		if _, exists := seen[check.Key]; exists {
			continue
		}
		fields = append(fields, field{check.Key, check.Status})
		seen[check.Key] = struct{}{}
	}
	blocklistKeys := make([]string, 0, len(c.Blocklists))
	for key := range c.Blocklists {
		blocklistKeys = append(blocklistKeys, key)
	}
	sort.Strings(blocklistKeys)
	for _, key := range blocklistKeys {
		if _, exists := seen[key]; exists {
			continue
		}
		fields = append(fields, field{key, c.Blocklists[key]})
	}
	var output bytes.Buffer
	output.WriteByte('{')
	for index, item := range fields {
		if index > 0 {
			output.WriteByte(',')
		}
		key, err := json.Marshal(item.key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(item.value)
		if err != nil {
			return nil, err
		}
		output.Write(key)
		output.WriteByte(':')
		output.Write(value)
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

func uniqueHealthChecks(checks []healthCheckResult) []healthCheckResult {
	seen := make(map[string]struct{}, len(checks))
	unique := make([]healthCheckResult, 0, len(checks))
	for _, check := range checks {
		if _, exists := seen[check.Key]; exists {
			continue
		}
		seen[check.Key] = struct{}{}
		unique = append(unique, check)
	}
	return unique
}

func localizedHealthCheckLabel(language, key string) string {
	if label := i18n.T(language, "health.check."+key); label != "health.check."+key {
		return label
	}
	kind, id, found := strings.Cut(key, "_")
	if found {
		template := i18n.T(language, "health.check_kind."+kind)
		if template != "health.check_kind."+kind {
			return strings.ReplaceAll(template, "{id}", id)
		}
	}
	return strings.ReplaceAll(i18n.T(language, "health.check.unknown"), "{key}", key)
}

func appendRegisteredHealthChecks(items []PublicItem, checks []healthCheckResult, language string) []PublicItem {
	for _, check := range checks {
		items = append(items, PublicItem{Title: localizedHealthCheckLabel(language, check.Key), Description: check.Status})
	}
	return items
}
