package storage

import (
	"context"
	"testing"
)

func TestRecordAdminLoginFingerprintDetectsNewIPOrDevice(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for _, test := range []struct {
		ip, userAgent string
		want          bool
	}{
		{ip: "192.0.2.10", userAgent: "Browser A", want: true},
		{ip: "192.0.2.10", userAgent: "Browser A", want: false},
		{ip: "192.0.2.11", userAgent: "Browser A", want: true},
		{ip: "192.0.2.11", userAgent: "Browser B", want: true},
		{userAgent: "Browser B", want: false},
	} {
		got, err := store.RecordAdminLoginFingerprint(ctx, 7, test.ip, test.userAgent)
		if err != nil || got != test.want {
			t.Errorf("RecordAdminLoginFingerprint(%q, %q) = %t, %v; want %t", test.ip, test.userAgent, got, err, test.want)
		}
	}
}
