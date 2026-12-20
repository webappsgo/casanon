package storage

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestNormalizeIPBlockCanonicalizesAddressesAndNetworks(t *testing.T) {
	tests := []struct {
		input string
		key   string
		ip    string
		cidr  string
	}{
		{input: "192.0.2.4", key: "192.0.2.4/32", ip: "192.0.2.4"},
		{input: "192.0.2.4/24", key: "192.0.2.0/24", ip: "192.0.2.0", cidr: "192.0.2.0/24"},
		{input: "2001:db8::4/64", key: "2001:db8::/64", ip: "2001:db8::", cidr: "2001:db8::/64"},
		{input: "::1", key: "::1/128", ip: "::1"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			key, ip, cidr, err := NormalizeIPBlock(test.input)
			if err != nil {
				t.Fatalf("NormalizeIPBlock() error = %v", err)
			}
			if key != test.key || ip != test.ip || cidr != test.cidr {
				t.Fatalf("NormalizeIPBlock() = (%q, %q, %q), want (%q, %q, %q)", key, ip, cidr, test.key, test.ip, test.cidr)
			}
		})
	}
	for _, value := range []string{"", "example.com", "192.0.2.1/33", "fe80::1%eth0"} {
		if _, _, _, err := NormalizeIPBlock(value); !errors.Is(err, ErrInvalidIPBlock) {
			t.Errorf("NormalizeIPBlock(%q) error = %v, want ErrInvalidIPBlock", value, err)
		}
	}
	if prefix, err := netip.ParsePrefix("192.0.2.0/24"); err != nil || prefix.String() == "" {
		t.Fatalf("test prefix parse = %v, %v", prefix, err)
	}
}

func TestIPBlockLifecycleAndExpiredTemporaryRemoval(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	key, ip, cidr, err := NormalizeIPBlock("192.0.2.7/24")
	if err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Hour)
	block := IPBlock{IP: ip, CIDR: cidr, Type: "temporary", Reason: "manual", BlockedAt: now, ExpiresAt: &expires, OffenseCount: 1, BlockedBy: "4"}
	if err := store.CreateIPBlock(ctx, block, key); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIPBlock(ctx, block, key); !errors.Is(err, ErrIPBlockExists) {
		t.Fatalf("duplicate CreateIPBlock() error = %v, want ErrIPBlockExists", err)
	}
	got, found, err := store.IPBlock(ctx, "192.0.2.0/24", now)
	if err != nil || !found || got.CIDR != "192.0.2.0/24" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("IPBlock() = %+v, found=%t, err=%v", got, found, err)
	}
	extended, err := store.ExtendIPBlock(ctx, key, 24*time.Hour, false, now)
	if err != nil || extended.Type != "extended" || extended.ExpiresAt == nil || !extended.ExpiresAt.Equal(expires.Add(24*time.Hour)) {
		t.Fatalf("ExtendIPBlock() = %+v, err=%v", extended, err)
	}
	permanent, err := store.ExtendIPBlock(ctx, key, 0, true, now)
	if err != nil || permanent.Type != "permanent" || permanent.ExpiresAt != nil {
		t.Fatalf("permanent ExtendIPBlock() = %+v, err=%v", permanent, err)
	}
	removed, err := store.UnblockIP(ctx, key, now)
	if err != nil || !removed {
		t.Fatalf("UnblockIP() = %t, err=%v", removed, err)
	}
	removed, err = store.UnblockIP(ctx, key, now)
	if err != nil || removed {
		t.Fatalf("repeated UnblockIP() = %t, err=%v", removed, err)
	}

	expiredKey, expiredIP, expiredCIDR, err := NormalizeIPBlock("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	expired := now.Add(-time.Minute)
	if err := store.CreateIPBlock(ctx, IPBlock{IP: expiredIP, CIDR: expiredCIDR, Type: "temporary", Reason: "expired", BlockedAt: now.Add(-time.Hour), ExpiresAt: &expired, OffenseCount: 1}, expiredKey); err != nil {
		t.Fatal(err)
	}
	permanentKey, permanentIP, _, err := NormalizeIPBlock("203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIPBlock(ctx, IPBlock{IP: permanentIP, Type: "permanent", Reason: "permanent", BlockedAt: now, OffenseCount: 1}, permanentKey); err != nil {
		t.Fatal(err)
	}
	expiredExtendedKey, expiredExtendedIP, expiredExtendedCIDR, err := NormalizeIPBlock("198.51.101.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIPBlock(ctx, IPBlock{IP: expiredExtendedIP, CIDR: expiredExtendedCIDR, Type: "extended", Reason: "repeat offense", BlockedAt: now.Add(-time.Hour), ExpiresAt: &expired, OffenseCount: 3}, expiredExtendedKey); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordIPBlockAuditEvent(ctx, "security.ip_blocked", "4", "127.0.0.1", expiredExtendedKey, `{"ip":"198.51.101.0","cidr":"198.51.101.0/24"}`); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordIPBlockAuditEvent(ctx, "security.ip_unblocked", "4", "127.0.0.1", expiredExtendedKey, `{"ip":"198.51.101.0","cidr":"198.51.101.0/24"}`); err != nil {
		t.Fatal(err)
	}
	events, err := store.IPBlockAuditEvents(ctx, expiredExtendedKey, 100)
	if err != nil || len(events) != 2 || events[0].Action != "security.ip_unblocked" {
		t.Fatalf("IPBlockAuditEvents() = %+v, err=%v", events, err)
	}
	count, err := store.DeleteExpiredTemporaryIPBlocks(ctx, now)
	if err != nil || count != 1 {
		t.Fatalf("DeleteExpiredTemporaryIPBlocks() = %d, err=%v; want one", count, err)
	}
	released, err := store.ReleaseExpiredIPBlocks(ctx, now)
	if err != nil || released != 1 {
		t.Fatalf("ReleaseExpiredIPBlocks() = %d, err=%v; want one", released, err)
	}
	history, err := store.IPBlockHistory(ctx, expiredExtendedKey, now)
	if err != nil || len(history) != 1 || history[0].Active || history[0].ReleasedAt == nil || !history[0].ReleasedAt.Equal(expired) {
		t.Fatalf("IPBlockHistory() = %+v, err=%v", history, err)
	}
	recent, err := store.RecentIPBlockHistory(ctx, now.Add(-24*time.Hour), now, 100)
	if err != nil || len(recent) != 2 || recent[0].CIDR != "192.0.2.0/24" || recent[1].CIDR != expiredExtendedCIDR {
		t.Fatalf("RecentIPBlockHistory() = %+v, err=%v", recent, err)
	}
	blocks, err := store.ListIPBlocks(ctx, now)
	if err != nil || len(blocks) != 1 || blocks[0].IP != permanentIP {
		t.Fatalf("ListIPBlocks() = %+v, err=%v", blocks, err)
	}
}

func TestAutomaticIPBlockEscalatesRepeatOffenses(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Date(2026, time.December, 14, 12, 0, 0, 0, time.UTC)
	for index, want := range []struct {
		typeName string
		duration time.Duration
	}{{"temporary", time.Hour}, {"extended", 4 * time.Hour}, {"extended", 24 * time.Hour}, {"extended", 7 * 24 * time.Hour}} {
		block, err := store.RecordAutomaticIPBlock(ctx, "198.51.100.30", "brute_force", now.Add(time.Duration(index)*time.Minute), time.Hour, 7*24*time.Hour, true)
		if err != nil {
			t.Fatalf("record automatic block %d: %v", index+1, err)
		}
		if block.Type != want.typeName || block.OffenseCount != index+1 || block.ExpiresAt == nil || !block.ExpiresAt.Equal(now.Add(time.Duration(index)*time.Minute).Add(want.duration)) {
			t.Fatalf("automatic block %d = %+v, expected type=%s offense=%d duration=%s", index+1, block, want.typeName, index+1, want.duration)
		}
	}
}

func TestLockedAdminListAndUnlock(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "locked-admin", "locked@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	lockedUntil := time.Now().UTC().Add(time.Hour).Unix()
	if _, err := store.usersWrite.ExecContext(ctx, `UPDATE admins SET locked_until = ? WHERE id = ?`, lockedUntil, admin.ID); err != nil {
		t.Fatal(err)
	}
	accounts, err := store.LockedAdmins(ctx, time.Now())
	if err != nil || len(accounts) != 1 || accounts[0].Kind != "admin" || accounts[0].ID != admin.ID {
		t.Fatalf("LockedAdmins() = %+v, err=%v", accounts, err)
	}
	unlocked, err := store.UnlockAdmin(ctx, admin.ID)
	if err != nil || !unlocked {
		t.Fatalf("UnlockAdmin() = %t, err=%v", unlocked, err)
	}
	accounts, err = store.LockedAdmins(ctx, time.Now())
	if err != nil || len(accounts) != 0 {
		t.Fatalf("LockedAdmins() after unlock = %+v, err=%v", accounts, err)
	}
}
