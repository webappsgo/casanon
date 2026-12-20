package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/allowlist"
	"github.com/webappsgo/casanon/src/storage"
)

const maxAllowlistRequestBody = 16 << 10

type allowlistPageEntry struct {
	storage.SecurityAllowlistEntry
	ID     string
	Config bool
}

type allowlistCheckResult struct {
	IP      string
	Entry   *allowlistPageEntry
	Checked bool
}

func (s *Server) securityAllowlistEntries(ctx context.Context) ([]allowlistPageEntry, error) {
	merged := make(map[string]allowlistPageEntry)
	for _, entry := range allowlist.NormalizeConfig(s.options.SecurityAllowlist).Entries {
		merged[entry.CIDR] = allowlistPageEntry{
			SecurityAllowlistEntry: storage.SecurityAllowlistEntry{
				CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: "config",
			},
			Config: true,
		}
	}
	if s.store != nil {
		stored, err := s.store.ListSecurityAllowlist(ctx)
		if err != nil {
			return nil, err
		}
		for _, entry := range stored {
			if _, configured := merged[entry.CIDR]; configured {
				continue
			}
			merged[entry.CIDR] = allowlistPageEntry{SecurityAllowlistEntry: entry}
		}
	}
	entries := make([]allowlistPageEntry, 0, len(merged))
	for cidr, entry := range merged {
		id, err := allowlist.ID(cidr)
		if err != nil {
			return nil, fmt.Errorf("encode allowlist identifier: %w", err)
		}
		entry.ID = id
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CIDR < entries[j].CIDR })
	return entries, nil
}

func (s *Server) refreshSecurityAllowlist(ctx context.Context) error {
	s.allowlistRefreshMu.Lock()
	defer s.allowlistRefreshMu.Unlock()
	err := s.loadSecurityAllowlist(ctx)
	s.allowlistRefreshAt.Store(time.Now().UnixNano())
	return err
}

func (s *Server) refreshSecurityAllowlistIfStale(ctx context.Context) error {
	const refreshInterval = time.Second
	if last := s.allowlistRefreshAt.Load(); last != 0 && time.Since(time.Unix(0, last)) < refreshInterval {
		return nil
	}
	s.allowlistRefreshMu.Lock()
	defer s.allowlistRefreshMu.Unlock()
	if last := s.allowlistRefreshAt.Load(); last != 0 && time.Since(time.Unix(0, last)) < refreshInterval {
		return nil
	}
	err := s.loadSecurityAllowlist(ctx)
	s.allowlistRefreshAt.Store(time.Now().UnixNano())
	return err
}

func (s *Server) loadSecurityAllowlist(ctx context.Context) error {
	entries, err := s.securityAllowlistEntries(ctx)
	if err != nil {
		return err
	}
	lookup := make([]allowlist.Entry, 0, len(entries))
	for _, entry := range entries {
		lookup = append(lookup, allowlist.Entry{CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: entry.AddedBy})
	}
	s.allowlistLookup.Replace(lookup)
	return nil
}

func (s *Server) adminSecurityAllowlistPageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderSecurityAllowlistPage(w, r, admin, nil, "", http.StatusOK)
}

func (s *Server) adminSecurityAllowlistActionPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAllowlistRequestBody)
	if err := r.ParseForm(); err != nil {
		s.renderSecurityAllowlistPage(w, r, admin, nil, "invalid", http.StatusBadRequest)
		return
	}
	if !s.validAdminCSRF(r) {
		s.renderSecurityAllowlistPage(w, r, admin, nil, "csrf_token", http.StatusForbidden)
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/security/allowlist/check"):
		check, status := s.checkAllowlistIP(r.Context(), r.FormValue("ip"))
		problem := ""
		switch status {
		case http.StatusUnprocessableEntity:
			problem = "invalid_ip"
		case http.StatusServiceUnavailable:
			problem = "unavailable"
		}
		s.renderSecurityAllowlistPage(w, r, admin, check, problem, status)
	case strings.HasSuffix(r.URL.Path, "/security/allowlist"):
		if s.store == nil {
			s.renderSecurityAllowlistPage(w, r, admin, nil, "unavailable", http.StatusServiceUnavailable)
			return
		}
		entries, err := s.securityAllowlistEntries(r.Context())
		if err != nil {
			s.renderSecurityAllowlistPage(w, r, admin, nil, "unavailable", http.StatusServiceUnavailable)
			return
		}
		normalized, err := allowlist.NormalizeCIDR(r.FormValue("cidr"))
		if err != nil || allowlist.IsBroadRange(normalized) {
			code := allowlistErrorCode(err)
			if err == nil {
				code = "broad_range"
			}
			s.renderSecurityAllowlistPage(w, r, admin, nil, code, http.StatusUnprocessableEntity)
			return
		}
		for _, existing := range entries {
			if existing.CIDR == normalized {
				s.renderSecurityAllowlistPage(w, r, admin, nil, "duplicate", http.StatusConflict)
				return
			}
		}
		entry, err := s.store.AddSecurityAllowlist(r.Context(), r.FormValue("cidr"), r.FormValue("description"), admin.Username, strconv.FormatInt(admin.ID, 10), clientIP(r), time.Now().UTC())
		if err != nil {
			code := allowlistErrorCode(err)
			status := http.StatusUnprocessableEntity
			if errors.Is(err, storage.ErrSecurityAllowlistDuplicate) {
				status = http.StatusConflict
			} else if code == "unavailable" {
				status = http.StatusServiceUnavailable
			}
			s.renderSecurityAllowlistPage(w, r, admin, nil, code, status)
			return
		}
		if err := s.refreshSecurityAllowlist(r.Context()); err != nil {
			slog.Error("refresh security allowlist after addition", "error", err)
		}
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/allowlist?saved=added&cidr="+url.QueryEscape(entry.CIDR), http.StatusSeeOther)
	default:
		id := r.PathValue("id")
		cidr, err := allowlist.CIDRFromID(id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		entries, err := s.securityAllowlistEntries(r.Context())
		if err != nil {
			s.renderSecurityAllowlistPage(w, r, admin, nil, "unavailable", http.StatusServiceUnavailable)
			return
		}
		for _, entry := range entries {
			if entry.CIDR == cidr && entry.Config {
				s.renderSecurityAllowlistPage(w, r, admin, nil, "config_readonly", http.StatusConflict)
				return
			}
		}
		deleted, err := s.store.DeleteSecurityAllowlist(r.Context(), cidr, admin.Username, strconv.FormatInt(admin.ID, 10), clientIP(r))
		if err != nil {
			s.renderSecurityAllowlistPage(w, r, admin, nil, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if !deleted {
			http.NotFound(w, r)
			return
		}
		if err := s.refreshSecurityAllowlist(r.Context()); err != nil {
			slog.Error("refresh security allowlist after removal", "error", err)
		}
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/allowlist?saved=removed&cidr="+url.QueryEscape(cidr), http.StatusSeeOther)
	}
}

func (s *Server) checkAllowlistIP(ctx context.Context, value string) (*allowlistCheckResult, int) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return nil, http.StatusUnprocessableEntity
	}
	address = address.Unmap().WithZone("")
	result := &allowlistCheckResult{IP: address.String(), Checked: true}
	entries, err := s.securityAllowlistEntries(ctx)
	if err != nil {
		return result, http.StatusServiceUnavailable
	}
	for i := range entries {
		prefix, parseErr := netip.ParsePrefix(entries[i].CIDR)
		if parseErr == nil && prefix.Contains(address) {
			result.Entry = &entries[i]
			break
		}
	}
	return result, http.StatusOK
}

func (s *Server) renderSecurityAllowlistPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, check *allowlistCheckResult, problem string, status int) {
	entries, listErr := s.securityAllowlistEntries(r.Context())
	if listErr != nil && problem == "" {
		problem = "unavailable"
		status = http.StatusServiceUnavailable
	}
	text := func(key, fallback string) string { return translateAdminFallback(r, "admin.allowlist."+key, fallback) }
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(text("title", "Allowlist (Trusted IPs)")) + `</h1><p class="page-lead">` + html.EscapeString(text("lead", "Allowlisted IPs bypass blocklists, rate limits, and country blocking.")) + `</p></header>`)
	body.WriteString(`<p class="status-banner status-info" role="note">` + html.EscapeString(text("authentication", "Administrator authentication is always required, regardless of allowlist status.")) + `</p>`)
	if problem != "" {
		body.WriteString(`<p class="status-banner status-warning" role="alert">` + html.EscapeString(text("error_"+problem, "The allowlist request could not be completed.")) + `</p>`)
	}
	if saved := r.URL.Query().Get("saved"); saved != "" {
		message := "saved_" + saved
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(text(message, "The allowlist was updated.")) + ` ` + html.EscapeString(r.URL.Query().Get("cidr")) + `</p>`)
	}
	body.WriteString(`<section class="section-card" aria-labelledby="allowlist-current"><h2 id="allowlist-current">` + html.EscapeString(text("current", "Current entries")) + `</h2>`)
	if len(entries) == 0 {
		body.WriteString(`<p>` + html.EscapeString(text("empty", "No trusted IP addresses are configured.")) + `</p>`)
	} else {
		body.WriteString(`<div class="table-wrap"><table><thead><tr><th scope="col">` + html.EscapeString(text("cidr", "IP address or CIDR")) + `</th><th scope="col">` + html.EscapeString(text("description", "Description")) + `</th><th scope="col">` + html.EscapeString(text("source", "Source")) + `</th><th scope="col">` + html.EscapeString(text("actions", "Actions")) + `</th></tr></thead><tbody>`)
		for _, entry := range entries {
			fmt.Fprintf(&body, `<tr><th scope="row"><code class="ip-address long-string">%s</code></th><td>%s</td><td>%s</td><td>`, html.EscapeString(entry.CIDR), html.EscapeString(entry.Description), html.EscapeString(entry.AddedBy))
			if !entry.Config {
				fmt.Fprintf(&body, `<form method="post" action="/server/%s/security/allowlist/%s/delete"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(entry.ID), html.EscapeString(adminCSRFValue(r)), html.EscapeString(text("remove", "Remove")))
			} else {
				body.WriteString(html.EscapeString(text("config_readonly_short", "From configuration")))
			}
			body.WriteString(`</td></tr>`)
		}
		body.WriteString(`</tbody></table></div>`)
	}
	body.WriteString(`</section><section class="section-card" aria-labelledby="allowlist-add"><h2 id="allowlist-add">` + html.EscapeString(text("add_heading", "Add an entry")) + `</h2><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/allowlist"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><label for="allowlist-cidr">` + html.EscapeString(text("cidr", "IP address or CIDR")) + `</label><input class="input ip-address" id="allowlist-cidr" name="cidr" autocomplete="off" required><label for="allowlist-description">` + html.EscapeString(text("description", "Description")) + `</label><input class="input" id="allowlist-description" name="description" maxlength="512"><button class="btn btn-primary" type="submit">` + html.EscapeString(text("add", "Add trusted address")) + `</button></form></section>`)
	body.WriteString(`<section class="section-card" aria-labelledby="allowlist-check"><h2 id="allowlist-check">` + html.EscapeString(text("check_heading", "Check an IP address")) + `</h2><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/allowlist/check"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><label for="allowlist-check-ip">` + html.EscapeString(text("ip", "IP address")) + `</label><input class="input ip-address" id="allowlist-check-ip" name="ip" autocomplete="off" required><button class="btn btn-secondary" type="submit">` + html.EscapeString(text("check", "Check address")) + `</button></form>`)
	if check != nil && check.Checked {
		if check.Entry == nil {
			body.WriteString(`<p class="status-banner status-info" role="status">` + html.EscapeString(check.IP) + ` — ` + html.EscapeString(text("not_allowlisted", "This address is not allowlisted.")) + `</p>`)
		} else {
			fmt.Fprintf(&body, `<p class="status-banner status-success" role="status">%s — %s <code class="ip-address long-string">%s</code> &quot;%s&quot;</p>`, html.EscapeString(check.IP), html.EscapeString(text("is_allowlisted", "Allowlisted by")), html.EscapeString(check.Entry.CIDR), html.EscapeString(check.Entry.Description))
		}
	}
	body.WriteString(`</section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{StatusCode: status, Title: text("title", "Allowlist (Trusted IPs)"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-allowlist", Status: text("status", "Allowlist loaded"), Content: template.HTML(body.String())})
}

func allowlistErrorCode(err error) string {
	switch {
	case errors.Is(err, allowlist.ErrInvalidIP):
		return "invalid_cidr"
	case errors.Is(err, allowlist.ErrBroadRange):
		return "broad_range"
	case errors.Is(err, storage.ErrSecurityAllowlistDuplicate):
		return "duplicate"
	default:
		return "unavailable"
	}
}

func (s *Server) adminSecurityAllowlistAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/server/"+s.adminPath+"/security/allowlist")
	if path == "" && r.Method == http.MethodGet {
		entries, err := s.securityAllowlistEntries(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be loaded."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": allowlistAPIEntries(entries)}})
		return
	}
	if path == "" && r.Method == http.MethodPost {
		var input struct {
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		}
		if err := decodeAllowlistJSON(w, r, &input); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide a valid IP address or CIDR and optional description."))
			return
		}
		entries, err := s.securityAllowlistEntries(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be loaded."))
			return
		}
		normalized, err := allowlist.NormalizeCIDR(input.CIDR)
		if err != nil || allowlist.IsBroadRange(normalized) {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("INVALID_CIDR", "Provide a valid IP address or CIDR range."))
			return
		}
		for _, entry := range entries {
			if entry.CIDR == normalized {
				writeJSON(w, http.StatusConflict, apiError("ALLOWLIST_DUPLICATE", "This normalized address or range is already allowlisted."))
				return
			}
		}
		if s.store == nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be saved."))
			return
		}
		created, err := s.store.AddSecurityAllowlist(r.Context(), normalized, input.Description, admin.Username, strconv.FormatInt(admin.ID, 10), clientIP(r), time.Now().UTC())
		if errors.Is(err, storage.ErrSecurityAllowlistDuplicate) {
			writeJSON(w, http.StatusConflict, apiError("ALLOWLIST_DUPLICATE", "This normalized address or range is already allowlisted."))
			return
		}
		if err != nil {
			if allowlistErrorCode(err) == "unavailable" {
				writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be saved."))
			} else {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("INVALID_CIDR", "The address or range could not be added."))
			}
			return
		}
		if err := s.refreshSecurityAllowlist(r.Context()); err != nil {
			slog.Error("refresh security allowlist after addition", "error", err)
		}
		id, _ := allowlist.ID(created.CIDR)
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"entry": map[string]any{"id": id, "cidr": created.CIDR, "description": created.Description, "added_at": created.AddedAt, "added_by": created.AddedBy}}})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(path, "/check/") {
		value := strings.TrimPrefix(path, "/check/")
		check, status := s.checkAllowlistIP(r.Context(), value)
		if status == http.StatusServiceUnavailable {
			writeJSON(w, status, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be loaded."))
			return
		}
		if status != http.StatusOK {
			writeJSON(w, status, apiError("INVALID_IP", "Provide a valid IP address."))
			return
		}
		if check.Entry == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"allowlisted": false}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"allowlisted": true, "cidr": check.Entry.CIDR, "description": check.Entry.Description}})
		return
	}
	if strings.HasPrefix(path, "/") && !strings.Contains(strings.TrimPrefix(path, "/"), "/") && r.Method == http.MethodDelete {
		id := strings.TrimPrefix(path, "/")
		cidr, err := allowlist.CIDRFromID(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The allowlist entry was not found."))
			return
		}
		entries, err := s.securityAllowlistEntries(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist could not be loaded."))
			return
		}
		found := false
		for _, entry := range entries {
			if entry.CIDR == cidr {
				found = true
				if entry.Config {
					writeJSON(w, http.StatusConflict, apiError("CONFIG_ENTRY_READ_ONLY", "Configuration allowlist entries are read-only."))
					return
				}
				break
			}
		}
		if !found || s.store == nil {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The allowlist entry was not found."))
			return
		}
		deleted, err := s.store.DeleteSecurityAllowlist(r.Context(), cidr, admin.Username, strconv.FormatInt(admin.ID, 10), clientIP(r))
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("ALLOWLIST_UNAVAILABLE", "The allowlist entry could not be removed."))
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The allowlist entry was not found."))
			return
		}
		if err := s.refreshSecurityAllowlist(r.Context()); err != nil {
			slog.Error("refresh security allowlist after removal", "error", err)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Allow", "GET, POST, DELETE")
	writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "This allowlist method is not available."))
}

func decodeAllowlistJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAllowlistRequestBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func allowlistAPIEntries(entries []allowlistPageEntry) []map[string]any {
	result := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		result = append(result, map[string]any{
			"id": entry.ID, "cidr": entry.CIDR, "description": entry.Description,
			"added_at": entry.AddedAt, "added_by": entry.AddedBy,
		})
	}
	return result
}
