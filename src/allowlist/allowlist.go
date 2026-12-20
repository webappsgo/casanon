package allowlist

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const NoDescription = "(no description)"

var ErrInvalidIP = errors.New("allowlist entry must be an IP address or CIDR")
var ErrBroadRange = errors.New("allowlist range is too broad")
var ErrDuplicate = errors.New("duplicate normalized allowlist CIDR")

type Entry struct {
	CIDR        string    `yaml:"cidr" json:"cidr"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

type Normalization struct {
	Entries    []Entry
	Skipped    int
	Duplicates int
}

type Lookup struct {
	mu       sync.RWMutex
	entries  []Entry
	prefixes []netip.Prefix
}

func NormalizeCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if addr, err := netip.ParseAddr(value); err == nil {
		addr = addr.Unmap().WithZone("")
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.IsValid() {
		return "", ErrInvalidIP
	}
	addr := prefix.Addr().WithZone("")
	bits := prefix.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return "", ErrInvalidIP
		}
		addr = addr.Unmap()
		bits -= 96
	}
	return netip.PrefixFrom(addr, bits).Masked().String(), nil
}

func IsBroadRange(cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() < 8
	}
	return prefix.Bits() < 16
}

func ID(cidr string) (string, error) {
	normalized, err := NormalizeCIDR(cidr)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString([]byte(normalized)), nil
}

func CIDRFromID(id string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return "", ErrInvalidIP
	}
	normalized, err := NormalizeCIDR(string(decoded))
	if err != nil || normalized != string(decoded) {
		return "", ErrInvalidIP
	}
	return normalized, nil
}

func NormalizeConfig(entries []Entry) Normalization {
	return normalize(entries, true, "config")
}

func NormalizeSubmitted(entries []Entry, addedBy string, now time.Time) (Normalization, error) {
	result := Normalization{Entries: make([]Entry, 0, len(entries))}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		cidr, err := NormalizeCIDR(entry.CIDR)
		if err != nil {
			return Normalization{}, ErrInvalidIP
		}
		if IsBroadRange(cidr) {
			return Normalization{}, ErrBroadRange
		}
		if _, exists := seen[cidr]; exists {
			return Normalization{}, ErrDuplicate
		}
		seen[cidr] = struct{}{}
		entry.CIDR = cidr
		entry.Description = strings.TrimSpace(entry.Description)
		if entry.Description == "" {
			entry.Description = NoDescription
		}
		entry.AddedAt = now.UTC()
		entry.AddedBy = addedBy
		result.Entries = append(result.Entries, entry)
	}
	return result, nil
}

func normalize(entries []Entry, skipBroad bool, defaultAddedBy string) Normalization {
	result := Normalization{Entries: make([]Entry, 0, len(entries))}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		cidr, err := NormalizeCIDR(entry.CIDR)
		if err != nil || IsBroadRange(cidr) {
			result.Skipped++
			continue
		}
		if _, exists := seen[cidr]; exists {
			result.Duplicates++
			continue
		}
		seen[cidr] = struct{}{}
		entry.CIDR = cidr
		entry.Description = strings.TrimSpace(entry.Description)
		if entry.Description == "" {
			entry.Description = NoDescription
		}
		if strings.TrimSpace(entry.AddedBy) == "" {
			entry.AddedBy = defaultAddedBy
		}
		if skipBroad {
			entry.AddedBy = "config"
		}
		result.Entries = append(result.Entries, entry)
	}
	return result
}

func NewLookup(entries []Entry) *Lookup {
	normalized := NormalizeConfig(entries)
	lookup := &Lookup{entries: normalized.Entries, prefixes: make([]netip.Prefix, 0, len(normalized.Entries))}
	for _, entry := range lookup.entries {
		prefix, _ := netip.ParsePrefix(entry.CIDR)
		lookup.prefixes = append(lookup.prefixes, prefix)
	}
	return lookup
}

func (l *Lookup) Replace(entries []Entry) Normalization {
	normalized := NormalizeConfig(entries)
	prefixes := make([]netip.Prefix, 0, len(normalized.Entries))
	for _, entry := range normalized.Entries {
		prefix, _ := netip.ParsePrefix(entry.CIDR)
		prefixes = append(prefixes, prefix)
	}
	l.mu.Lock()
	l.entries = normalized.Entries
	l.prefixes = prefixes
	l.mu.Unlock()
	return normalized
}

func (l *Lookup) List() []Entry {
	if l == nil {
		return []Entry{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	entries := make([]Entry, len(l.entries))
	copy(entries, l.entries)
	return entries
}

func (l *Lookup) Contains(address string) (Entry, bool) {
	if l == nil {
		return Entry{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil {
		return Entry{}, false
	}
	addr = addr.Unmap().WithZone("")
	l.mu.RLock()
	defer l.mu.RUnlock()
	for i, prefix := range l.prefixes {
		if prefix.Contains(addr) {
			return l.entries[i], true
		}
	}
	return Entry{}, false
}
