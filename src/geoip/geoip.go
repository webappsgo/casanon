package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	staleAfter      = 21 * 24 * time.Hour
	maxDatabaseSize = 256 << 20
)

var countryCodePattern = regexp.MustCompile(`^[A-Z]{2}$`)
var presetNamePattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

type Policy struct {
	DenyCountries       []string            `json:"deny_countries"`
	AllowCountries      []string            `json:"allow_countries"`
	UnknownBehavior     string              `json:"unknown_behavior"`
	TorBehavior         string              `json:"tor_behavior"`
	ContentRestrictions map[string][]string `json:"content_restrictions"`
	Presets             map[string][]string `json:"presets"`
}

type ManagerOptions struct {
	Directory string
	Client    *http.Client
}

type Manager struct {
	mu        sync.RWMutex
	directory string
	client    *http.Client
	dbs       map[string]*maxminddb.Reader
	states    []DatabaseState
	lastWarn  time.Time
}

type DatabaseState struct {
	File         string    `json:"file"`
	DatabaseType string    `json:"database_type"`
	BuildEpoch   uint64    `json:"build_epoch"`
	Size         int64     `json:"size"`
	Status       string    `json:"status"`
	LastUpdated  time.Time `json:"last_updated,omitempty"`
}

type ASNRecord struct {
	ASN uint32 `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

type CountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type CityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Postcode    string  `maxminddb:"postcode"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Timezone    string  `maxminddb:"timezone"`
}

type databaseSpec struct {
	id, file, databaseType string
	sample                 net.IP
}

var databaseSpecs = []databaseSpec{
	{id: "asn", file: "origin-asn.mmdb", databaseType: "ASN (compat=GeoLite2-ASN)", sample: net.ParseIP("8.8.8.8")},
	{id: "country", file: "user-country.mmdb", databaseType: "Country (compat=GeoLite2-Country)", sample: net.ParseIP("8.8.8.8")},
	{id: "city_ipv4", file: "dbip-city-ipv4.mmdb", databaseType: "city ipv4", sample: net.ParseIP("8.8.8.8")},
	{id: "city_ipv6", file: "dbip-city-ipv6.mmdb", databaseType: "city ipv6", sample: net.ParseIP("2001:4860:4860::8888")},
}

func NewManager(options ManagerOptions) *Manager {
	client := options.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	manager := &Manager{directory: options.Directory, client: client, dbs: make(map[string]*maxminddb.Reader)}
	manager.refreshStates(time.Now())
	return manager
}

func DefaultPolicy() Policy {
	return Policy{DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow", ContentRestrictions: map[string][]string{}, Presets: map[string][]string{}}
}

func NormalizePolicy(policy Policy) (Policy, error) {
	if policy.UnknownBehavior == "" {
		policy.UnknownBehavior = "allow"
	}
	if policy.TorBehavior == "" {
		policy.TorBehavior = "allow"
	}
	if policy.UnknownBehavior != "allow" && policy.UnknownBehavior != "block" {
		return Policy{}, errors.New("unknown_behavior must be allow or block")
	}
	if policy.TorBehavior != "allow" && policy.TorBehavior != "block" {
		return Policy{}, errors.New("tor_behavior must be allow or block")
	}
	var err error
	if policy.DenyCountries, err = normalizeCountries(policy.DenyCountries); err != nil {
		return Policy{}, fmt.Errorf("deny_countries: %w", err)
	}
	if policy.AllowCountries, err = normalizeCountries(policy.AllowCountries); err != nil {
		return Policy{}, fmt.Errorf("allow_countries: %w", err)
	}
	if policy.ContentRestrictions == nil {
		policy.ContentRestrictions = map[string][]string{}
	}
	if policy.Presets == nil {
		policy.Presets = map[string][]string{}
	}
	for key, values := range policy.ContentRestrictions {
		if key != "UNKNOWN" && key != "TOR" && !countryCodePattern.MatchString(key) {
			return Policy{}, fmt.Errorf("invalid content restriction key %q", key)
		}
		for _, value := range values {
			if strings.TrimSpace(value) == "" {
				return Policy{}, fmt.Errorf("invalid content ID in %q", key)
			}
		}
	}
	for name, codes := range policy.Presets {
		if !presetNamePattern.MatchString(name) {
			return Policy{}, fmt.Errorf("invalid preset name %q", name)
		}
		if len(codes) > 250 {
			return Policy{}, fmt.Errorf("preset %q exceeds 250 countries", name)
		}
		if policy.Presets[name], err = normalizeCountries(codes); err != nil {
			return Policy{}, fmt.Errorf("preset %q: %w", name, err)
		}
	}
	return policy, nil
}

func normalizeCountries(codes []string) ([]string, error) {
	seen := make(map[string]bool, len(codes))
	result := make([]string, 0, len(codes))
	for _, code := range codes {
		code = strings.ToUpper(strings.TrimSpace(code))
		if !countryCodePattern.MatchString(code) {
			return nil, fmt.Errorf("invalid country code %q", code)
		}
		if !seen[code] {
			seen[code] = true
			result = append(result, code)
		}
	}
	sort.Strings(result)
	return result, nil
}

func (p Policy) Denies(country string, tor bool) bool {
	if tor {
		return p.TorBehavior == "block"
	}
	country = strings.ToUpper(country)
	if country == "UNKNOWN" || country == "" {
		return p.UnknownBehavior == "block"
	}
	if len(p.AllowCountries) > 0 {
		for _, allowed := range p.AllowCountries {
			if country == allowed {
				return false
			}
		}
		return true
	}
	for _, denied := range p.DenyCountries {
		if country == denied {
			return true
		}
	}
	return false
}

func (m *Manager) Country(ctx context.Context, ip net.IP) (string, error) {
	if ip == nil || isPrivate(ip) {
		return "", errors.New("GeoIP lookup unavailable for this address")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	reader := m.dbs["country"]
	if reader == nil {
		return "", errors.New("GeoIP country database unavailable")
	}
	var record CountryRecord
	if err := reader.Lookup(ip, &record); err != nil {
		return "", fmt.Errorf("GeoIP country lookup: %w", err)
	}
	return strings.ToUpper(record.Country.ISOCode), nil
}

func (m *Manager) WarnUnavailable(err error) {
	m.mu.Lock()
	if time.Since(m.lastWarn) < time.Minute {
		m.mu.Unlock()
		return
	}
	m.lastWarn = time.Now()
	m.mu.Unlock()
	slog.Warn("GeoIP lookup unavailable", "event", "geoip_unavailable", "error", err)
}

func isPrivate(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func (m *Manager) Update(ctx context.Context) error {
	if err := os.MkdirAll(m.directory, 0o700); err != nil {
		return fmt.Errorf("create GeoIP directory: %w", err)
	}
	if err := os.Chmod(m.directory, 0o700); err != nil {
		return fmt.Errorf("secure GeoIP directory: %w", err)
	}
	var failures []error
	for _, spec := range databaseSpecs {
		if err := m.updateOne(ctx, spec); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", spec.id, err))
		}
	}
	m.refreshStates(time.Now())
	return errors.Join(failures...)
}

func (m *Manager) updateOne(ctx context.Context, spec databaseSpec) error {
	tmp, err := os.CreateTemp(m.directory, ".geoip-*.mmdb")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/sapics/ip-location-db/releases/download/latest/"+spec.file, nil)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	response, err := m.client.Do(request)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = tmp.Close()
		return fmt.Errorf("download returned HTTP %d", response.StatusCode)
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(response.Body, maxDatabaseSize+1))
	closeBodyErr := response.Body.Close()
	if copyErr == nil {
		copyErr = closeBodyErr
	}
	if copyErr == nil && written > maxDatabaseSize {
		copyErr = errors.New("database exceeds size limit")
	}
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	closeFileErr := tmp.Close()
	if copyErr == nil {
		copyErr = closeFileErr
	}
	if copyErr != nil {
		return copyErr
	}
	if err := validateDatabase(tmpName, spec); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(m.directory, spec.file)); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.directory, spec.id+".last_updated"), []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}

func validateDatabase(path string, spec databaseSpec) error {
	db, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("open downloaded MMDB: %w", err)
	}
	defer func() { _ = db.Close() }()
	metadata := db.Metadata
	if metadata.DatabaseType != spec.databaseType {
		return fmt.Errorf("unexpected database_type %q", metadata.DatabaseType)
	}
	if metadata.BuildEpoch == 0 || metadata.NodeCount == 0 || metadata.RecordSize == 0 || metadata.RecordSize > 64 {
		return errors.New("invalid MMDB metadata")
	}
	var record map[string]any
	if err := db.Lookup(spec.sample, &record); err != nil {
		return fmt.Errorf("known-address lookup failed: %w", err)
	}
	return nil
}

func (m *Manager) Load() error {
	var failures []error
	for _, spec := range databaseSpecs {
		path := filepath.Join(m.directory, spec.file)
		if err := validateDatabase(path, spec); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", spec.id, err))
			continue
		}
		db, err := maxminddb.Open(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", spec.id, err))
			continue
		}
		if db.Metadata.DatabaseType != spec.databaseType || db.Metadata.BuildEpoch == 0 || db.Metadata.NodeCount == 0 || db.Metadata.RecordSize == 0 {
			_ = db.Close()
			failures = append(failures, fmt.Errorf("%s: invalid metadata", spec.id))
			continue
		}
		m.mu.Lock()
		previous := m.dbs[spec.id]
		m.dbs[spec.id] = db
		m.mu.Unlock()
		if previous != nil {
			_ = previous.Close()
		}
	}
	m.refreshStates(time.Now())
	return errors.Join(failures...)
}

// CachedStates returns the last GeoIP status snapshot without filesystem I/O.
func (m *Manager) CachedStates() []DatabaseState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]DatabaseState(nil), m.states...)
}

func (m *Manager) refreshStates(now time.Time) {
	states := m.States(now)
	m.mu.Lock()
	m.states = states
	m.mu.Unlock()
}

func (m *Manager) States(now time.Time) []DatabaseState {
	states := make([]DatabaseState, 0, len(databaseSpecs))
	for _, spec := range databaseSpecs {
		state := DatabaseState{File: spec.file, Status: "degraded"}
		path := filepath.Join(m.directory, spec.file)
		metadataValid := false
		if info, err := os.Stat(path); err == nil {
			state.Size = info.Size()
			if db, openErr := maxminddb.Open(path); openErr == nil {
				state.DatabaseType = db.Metadata.DatabaseType
				state.BuildEpoch = uint64(db.Metadata.BuildEpoch)
				metadataValid = db.Metadata.NodeCount > 0 && db.Metadata.RecordSize > 0 && db.Metadata.RecordSize <= 64
				_ = db.Close()
			}
		}
		marker, err := os.ReadFile(filepath.Join(m.directory, spec.id+".last_updated"))
		if err == nil {
			if updated, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(marker))); parseErr == nil {
				state.LastUpdated = updated
				age := now.Sub(updated)
				if age >= 0 && age <= staleAfter && state.DatabaseType == spec.databaseType && metadataValid && state.Size > 0 {
					state.Status = "ok"
				}
			}
		}
		states = append(states, state)
	}
	return states
}
