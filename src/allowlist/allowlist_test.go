package allowlist

import (
	"errors"
	"testing"
	"time"
)

func TestNormalizeCIDR(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"ipv4 host", "192.0.2.9", "192.0.2.9/32"},
		{"ipv4 network", "192.0.2.9/24", "192.0.2.0/24"},
		{"ipv6 host", "2001:0DB8::1", "2001:db8::1/128"},
		{"ipv6 network", "2001:db8::1/64", "2001:db8::/64"},
		{"mapped ipv4 host", "::ffff:192.0.2.9", "192.0.2.9/32"},
		{"mapped ipv4 network", "::ffff:192.0.2.9/120", "192.0.2.0/24"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := NormalizeCIDR(test.input)
			if err != nil || got != test.want {
				t.Fatalf("NormalizeCIDR(%q) = %q, %v; want %q", test.input, got, err, test.want)
			}
		})
	}
	for _, input := range []string{"", "example.com", "::ffff:192.0.2.0/95"} {
		if _, err := NormalizeCIDR(input); !errors.Is(err, ErrInvalidIP) {
			t.Errorf("NormalizeCIDR(%q) error = %v, want ErrInvalidIP", input, err)
		}
	}
}

func TestConfigNormalizationSkipsBroadInvalidAndDuplicates(t *testing.T) {
	result := NormalizeConfig([]Entry{
		{CIDR: "10.0.0.1/8", Description: "first"},
		{CIDR: "10.0.0.0/8", Description: "duplicate"},
		{CIDR: "0.0.0.0/7"},
		{CIDR: "2001:db8::/15"},
		{CIDR: "not-an-address"},
		{CIDR: "192.0.2.4"},
	})
	if len(result.Entries) != 2 || result.Skipped != 3 || result.Duplicates != 1 {
		t.Fatalf("NormalizeConfig() = %+v; want 2 entries, 3 skipped, 1 duplicate", result)
	}
	if result.Entries[0].CIDR != "10.0.0.0/8" || result.Entries[0].Description != "first" || result.Entries[0].AddedBy != "config" {
		t.Fatalf("first normalized entry = %+v", result.Entries[0])
	}
	if result.Entries[1].Description != NoDescription || result.Entries[1].AddedBy != "config" {
		t.Fatalf("entry defaults = %+v", result.Entries[1])
	}
}

func TestSubmittedEntriesRejectBroadAndDuplicateRanges(t *testing.T) {
	if _, err := NormalizeSubmitted([]Entry{{CIDR: "10.0.0.0/7"}}, "admin", time.Now()); !errors.Is(err, ErrBroadRange) {
		t.Fatalf("broad range error = %v, want ErrBroadRange", err)
	}
	if _, err := NormalizeSubmitted([]Entry{{CIDR: "192.0.2.1"}, {CIDR: "192.0.2.1/32"}}, "admin", time.Now()); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate normalized CIDR error = %v, want ErrDuplicate", err)
	}
	if _, err := NormalizeSubmitted([]Entry{{CIDR: "bad"}}, "admin", time.Now()); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("invalid CIDR error = %v, want ErrInvalidIP", err)
	}
}

func TestIDRoundTrip(t *testing.T) {
	id, err := ID("2001:0db8::1")
	if err != nil {
		t.Fatal(err)
	}
	wantID := "MjAwMTpkYjg6OjEvMTI4"
	if id != wantID {
		t.Fatalf("ID() = %q, want %q", id, wantID)
	}
	got, err := CIDRFromID(id)
	if err != nil || got != "2001:db8::1/128" {
		t.Fatalf("CIDRFromID() = %q, %v", got, err)
	}
	if _, err := CIDRFromID("MTkyLjAuMi4x"); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("non-normalized ID error = %v, want ErrInvalidIP", err)
	}
}

func TestLookupCanonicalizesMappedAddressesAndReturnsFirstMatch(t *testing.T) {
	lookup := NewLookup([]Entry{
		{CIDR: "192.0.2.0/24", Description: "network"},
		{CIDR: "192.0.2.9/32", Description: "host"},
		{CIDR: "2001:db8::/32", Description: "v6"},
	})
	entry, ok := lookup.Contains("::ffff:192.0.2.9")
	if !ok || entry.Description != "network" {
		t.Fatalf("Contains(mapped address) = %+v, %v; want first matching network", entry, ok)
	}
	entry, ok = lookup.Contains("2001:0db8::42")
	if !ok || entry.CIDR != "2001:db8::/32" {
		t.Fatalf("Contains(ipv6) = %+v, %v", entry, ok)
	}
	if _, ok := lookup.Contains("192.0.3.1"); ok {
		t.Fatal("Contains() matched an address outside configured ranges")
	}
	if _, ok := lookup.Contains("invalid"); ok {
		t.Fatal("Contains() matched an invalid address")
	}
}

func TestLookupReplaceAndListAreIsolated(t *testing.T) {
	lookup := NewLookup([]Entry{{CIDR: "192.0.2.1"}})
	listed := lookup.List()
	listed[0].CIDR = "198.51.100.1/32"
	if _, ok := lookup.Contains("192.0.2.1"); !ok {
		t.Fatal("List() exposed internal state")
	}
	result := lookup.Replace([]Entry{{CIDR: "198.51.100.0/24"}})
	_, oldMatch := lookup.Contains("192.0.2.1")
	_, newMatch := lookup.Contains("198.51.100.1")
	if len(result.Entries) != 1 || oldMatch || !newMatch {
		t.Fatalf("Replace() did not atomically replace lookup: result=%+v", result)
	}
}

func TestSubmittedEntryMetadata(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.FixedZone("local", -5*60*60))
	result, err := NormalizeSubmitted([]Entry{{CIDR: "192.0.2.5", Description: "  "}}, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	entry := result.Entries[0]
	if entry.CIDR != "192.0.2.5/32" || entry.Description != NoDescription || entry.AddedBy != "operator" || !entry.AddedAt.Equal(now.UTC()) {
		t.Fatalf("normalized metadata = %+v", entry)
	}
}
