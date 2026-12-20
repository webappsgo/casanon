package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/blocklist"
)

type BlocklistCatalog struct {
	mu                 sync.RWMutex
	lists              map[string]*blocklist.List
	blockedMinute      [1440]int64
	blockedMinuteCount [1440]int
}

func NewBlocklistCatalog() *BlocklistCatalog {
	return &BlocklistCatalog{lists: make(map[string]*blocklist.List)}
}

func (catalog *BlocklistCatalog) RecordBlocked(now time.Time) {
	if catalog == nil {
		return
	}
	minute := now.UTC().Unix() / 60
	index := minute % int64(len(catalog.blockedMinute))
	catalog.mu.Lock()
	if catalog.blockedMinute[index] != minute {
		catalog.blockedMinute[index] = minute
		catalog.blockedMinuteCount[index] = 0
	}
	catalog.blockedMinuteCount[index]++
	catalog.mu.Unlock()
}

func (catalog *BlocklistCatalog) BlockedToday(now time.Time) int {
	if catalog == nil {
		return 0
	}
	currentMinute := now.UTC().Unix() / 60
	startMinute := currentMinute - int64(len(catalog.blockedMinute)) + 1
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	total := 0
	for index, minute := range catalog.blockedMinute {
		if minute >= startMinute && minute <= currentMinute {
			total += catalog.blockedMinuteCount[index]
		}
	}
	return total
}

func (catalog *BlocklistCatalog) Replace(list *blocklist.List) {
	if catalog == nil || list == nil {
		return
	}
	catalog.mu.Lock()
	if catalog.lists == nil {
		catalog.lists = make(map[string]*blocklist.List)
	}
	catalog.lists[list.Source.ID] = list
	catalog.mu.Unlock()
}

func (catalog *BlocklistCatalog) Remove(id string) {
	if catalog == nil {
		return
	}
	catalog.mu.Lock()
	delete(catalog.lists, id)
	catalog.mu.Unlock()
}

func (catalog *BlocklistCatalog) Snapshot() []*blocklist.List {
	if catalog == nil {
		return nil
	}
	catalog.mu.RLock()
	defer catalog.mu.RUnlock()
	lists := make([]*blocklist.List, 0, len(catalog.lists))
	for _, list := range catalog.lists {
		lists = append(lists, list)
	}
	return lists
}

func (s *Server) blocklistMiddleware(next http.Handler) http.Handler {
	if !s.blocklistSettings().Enabled || s.blocklistCatalog == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		address := clientAddress(r)
		if !address.IsValid() {
			next.ServeHTTP(w, r)
			return
		}
		targets, err := blocklistRequestTargets(w, r, s.options.MaxBodySize)
		if err != nil {
			http.Error(w, "Request body is too large or invalid.", http.StatusRequestEntityTooLarge)
			return
		}
		for _, list := range s.blocklistCatalog.Snapshot() {
			if !list.Source.Enabled || !list.MatchRequest(address, targets) {
				continue
			}
			s.blocklistCatalog.RecordBlocked(time.Now())
			settings := s.blocklistSettings()
			if settings.LogBlocked {
			slog.Warn("request denied by blocklist", "event", "blocklist_block", "ip", address.String(), "path", redactSensitiveTokenPath(r.URL.Path), "list", list.Source.ID)
			}
			if settings.Action == "drop" {
				dropBlockedRequest(w)
				return
			}
			message := settings.RejectMessage
			if message == "" {
				message = "Forbidden"
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FORBIDDEN", "message": message})
			} else {
				http.Error(w, message, http.StatusForbidden)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func blocklistRequestTargets(w http.ResponseWriter, r *http.Request, maxBody int64) (blocklist.Targets, error) {
	targets := blocklist.Targets{Origin: r.Header.Get("Origin"), Referer: r.Header.Get("Referer")}
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodDelete {
		return targets, nil
	}
	if maxBody <= 0 {
		maxBody = 10 << 20
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return blocklist.Targets{}, err
	}
	contentType, parameters, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	contentType = strings.ToLower(contentType)
	switch contentType {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return blocklist.Targets{}, err
		}
		for key, items := range values {
			switch strings.ToLower(key) {
			case "email", "from", "contact_email", "reply_to":
				targets.Emails = append(targets.Emails, items...)
			case "url", "target_url", "webhook_url", "destination_url":
				targets.URLs = append(targets.URLs, items...)
			}
		}
	case "multipart/form-data":
		boundary := parameters["boundary"]
		if boundary == "" {
			return blocklist.Targets{}, errors.New("multipart boundary is missing")
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return blocklist.Targets{}, err
			}
			value, err := io.ReadAll(part)
			_ = part.Close()
			if err != nil {
				return blocklist.Targets{}, err
			}
			switch strings.ToLower(part.FormName()) {
			case "email", "from", "contact_email", "reply_to":
				targets.Emails = append(targets.Emails, string(value))
			case "url", "target_url", "webhook_url", "destination_url":
				targets.URLs = append(targets.URLs, string(value))
			}
		}
	case "application/json":
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			return blocklist.Targets{}, err
		}
		collectBlocklistTargets(value, &targets)
	}
	return targets, nil
}

func collectBlocklistTargets(value any, targets *blocklist.Targets) {
	switch item := value.(type) {
	case map[string]any:
		for key, raw := range item {
			text, isText := raw.(string)
			switch strings.ToLower(key) {
			case "email", "from", "contact_email", "reply_to":
				if isText {
					targets.Emails = append(targets.Emails, text)
				}
			case "url", "target_url", "webhook_url", "destination_url":
				if isText {
					targets.URLs = append(targets.URLs, text)
				}
			default:
				collectBlocklistTargets(raw, targets)
			}
		}
	case []any:
		for _, child := range item {
			collectBlocklistTargets(child, targets)
		}
	}
}

func dropBlockedRequest(w http.ResponseWriter) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		panic(http.ErrAbortHandler)
	}
	connection, _, err := hijacker.Hijack()
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	_ = connection.Close()
}
