package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

const ipBlockCacheTTL = time.Second

type ipBlockCacheEntry struct {
	block  storage.IPBlock
	prefix netip.Prefix
}

type ipBlockCache struct {
	store     *storage.Store
	refreshMu sync.Mutex
	mu        sync.RWMutex
	entries   []ipBlockCacheEntry
	refreshed time.Time
}

func newIPBlockCache(store *storage.Store) *ipBlockCache {
	return &ipBlockCache{store: store}
}

func (cache *ipBlockCache) invalidate() {
	if cache == nil {
		return
	}
	cache.mu.Lock()
	cache.refreshed = time.Time{}
	cache.mu.Unlock()
}

func (cache *ipBlockCache) matching(ctx context.Context, address netip.Addr, now time.Time) (storage.IPBlock, bool, error) {
	if cache == nil || cache.store == nil {
		return storage.IPBlock{}, false, errors.New("IP block store is unavailable")
	}
	cache.mu.RLock()
	fresh := !cache.refreshed.IsZero() && now.Sub(cache.refreshed) < ipBlockCacheTTL
	cache.mu.RUnlock()
	if !fresh {
		if err := cache.refresh(ctx, now); err != nil {
			return storage.IPBlock{}, false, err
		}
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	for _, entry := range cache.entries {
		if entry.prefix.Contains(address) && (entry.block.ExpiresAt == nil || entry.block.ExpiresAt.After(now)) {
			return entry.block, true, nil
		}
	}
	return storage.IPBlock{}, false, nil
}

func (cache *ipBlockCache) refresh(ctx context.Context, now time.Time) error {
	cache.refreshMu.Lock()
	defer cache.refreshMu.Unlock()
	cache.mu.RLock()
	fresh := !cache.refreshed.IsZero() && now.Sub(cache.refreshed) < ipBlockCacheTTL
	cache.mu.RUnlock()
	if fresh {
		return nil
	}
	blocks, err := cache.store.ListIPBlocks(ctx, now)
	if err != nil {
		return err
	}
	entries := make([]ipBlockCacheEntry, 0, len(blocks))
	for _, block := range blocks {
		prefix, parseErr := ipBlockPrefix(block)
		if parseErr != nil {
			slog.Error("stored IP block has invalid network", "error", parseErr)
			continue
		}
		entries = append(entries, ipBlockCacheEntry{block: block, prefix: prefix})
	}
	cache.mu.Lock()
	cache.entries = entries
	cache.refreshed = now
	cache.mu.Unlock()
	return nil
}

func ipBlockPrefix(block storage.IPBlock) (netip.Prefix, error) {
	if block.CIDR != "" {
		prefix, err := netip.ParsePrefix(block.CIDR)
		if err != nil {
			return netip.Prefix{}, err
		}
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(block.IP)
	if err != nil {
		return netip.Prefix{}, err
	}
	address = address.WithZone("").Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func (s *Server) invalidateIPBlockCache() {
	if s.ipBlockCache != nil {
		s.ipBlockCache.invalidate()
	}
}

func (s *Server) ipBlocksEnabled() bool {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	enabled, exists := s.options.ServerSettings["security.ip_block.enabled"].(bool)
	if !exists {
		return true
	}
	return enabled
}

func (s *Server) ipBlockMiddleware(next http.Handler) http.Handler {
	if s.store == nil || s.ipBlockCache == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) || !s.ipBlocksEnabled() {
			next.ServeHTTP(w, r)
			return
		}
		address := clientAddress(r)
		if !address.IsValid() {
			next.ServeHTTP(w, r)
			return
		}
		block, found, err := s.ipBlockCache.matching(r.Context(), address, time.Now().UTC())
		if err != nil {
			slog.Error("IP block lookup failed", "ip", address.String(), "error", err)
			http.Error(w, "Request protection is temporarily unavailable.", http.StatusServiceUnavailable)
			return
		}
		if !found {
			next.ServeHTTP(w, r)
			return
		}
		if s.options.BlocklistsLogBlocked {
			slog.Warn("request denied by IP block", "ip", address.String(), "blocked_network", block.CIDR, "path", redactSensitiveTokenPath(r.URL.Path))
		}
		if s.options.BlocklistsAction == "drop" {
			dropBlockedRequest(w)
			return
		}
		message := s.options.BlocklistsRejectMessage
		if message == "" {
			message = "Forbidden"
		}
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", message))
			return
		}
		http.Error(w, message, http.StatusForbidden)
	})
}
