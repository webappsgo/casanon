package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

const maxIPBlockBody = 1 << 20

type ipBlockInput struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"`
}

func (s *Server) adminBlockedIPsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	now := time.Now().UTC()
	blocks, err := s.store.ListIPBlocks(r.Context(), now)
	if err != nil {
		http.Error(w, "Blocked IP data is unavailable.", http.StatusServiceUnavailable)
		return
	}
	history, err := s.store.RecentIPBlockHistory(r.Context(), now.Add(-90*24*time.Hour), now, 100)
	if err != nil {
		http.Error(w, "Blocked IP history is unavailable.", http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Blocked IP addresses</h1><p class="page-lead">Review and manage active address and network blocks.</p></header>`)
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner" role="status">The block was updated.</p>`)
	}
	body.WriteString(`<section class="section-card"><h2>Active blocks</h2>`)
	if len(blocks) == 0 {
		body.WriteString(`<p>No active IP blocks.</p>`)
	} else {
		body.WriteString(`<div class="table-wrap"><table><thead><tr><th scope="col">Address</th><th scope="col">Type</th><th scope="col">Reason</th><th scope="col">Blocked</th><th scope="col">Expires</th><th scope="col">Source</th><th scope="col">Actions</th></tr></thead><tbody>`)
		for index, block := range blocks {
			address := block.IP
			if block.CIDR != "" {
				address = block.CIDR
			}
			expires := "Never"
			if block.ExpiresAt != nil {
				expires = block.ExpiresAt.Format(time.RFC3339)
			}
			identity := url.PathEscape(strings.ReplaceAll(address, "/", "_"))
			fmt.Fprintf(&body, `<tr><th scope="row"><a href="/server/%s/security/blocked-ips/%s">%s</a></th><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><form method="post" action="/server/%s/security/blocked-ips/%s/delete"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">Unblock</button></form><form method="post" action="/server/%s/security/blocked-ips/%s/extend"><input type="hidden" name="csrf_token" value="%s"><label for="block-duration-%d">Extend by</label><input class="input" id="block-duration-%d" name="duration" value="24h" required pattern="[0-9]+[mhd]"><button class="btn btn-secondary" type="submit">Extend</button></form><form method="post" action="/server/%s/security/blocked-ips/%s/permanent"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Make permanent</button></form></td></tr>`, html.EscapeString(s.adminPath), identity, html.EscapeString(address), html.EscapeString(block.Type), html.EscapeString(block.Reason), html.EscapeString(block.BlockedAt.Format(time.RFC3339)), html.EscapeString(expires), ipBlockSource(block), html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)), html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)), index, index, html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)))
		}
		body.WriteString(`</tbody></table></div>`)
	}
	body.WriteString(`</section><section class="section-card"><h2>Block history (last 90 days)</h2>`)
	if len(history) == 0 {
		body.WriteString(`<p>No released or expired blocks in the last 90 days.</p>`)
	} else {
		body.WriteString(`<div class="table-wrap"><table><thead><tr><th scope="col">Address</th><th scope="col">Type</th><th scope="col">Reason</th><th scope="col">Blocked</th><th scope="col">Released or expired</th><th scope="col">Offenses</th></tr></thead><tbody>`)
		for _, entry := range history {
			address := entry.IP
			if entry.CIDR != "" {
				address = entry.CIDR
			}
			identity := url.PathEscape(strings.ReplaceAll(address, "/", "_"))
			released := "Expired"
			if entry.ReleasedAt != nil {
				released = entry.ReleasedAt.Format(time.RFC3339)
			} else if entry.ExpiresAt != nil {
				released = entry.ExpiresAt.Format(time.RFC3339)
			}
			fmt.Fprintf(&body, `<tr><th scope="row"><a href="/server/%s/security/blocked-ips/%s">%s</a></th><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>`, html.EscapeString(s.adminPath), identity, html.EscapeString(address), html.EscapeString(entry.Type), html.EscapeString(entry.Reason), html.EscapeString(entry.BlockedAt.Format(time.RFC3339)), html.EscapeString(released), entry.OffenseCount)
		}
		body.WriteString(`</tbody></table></div>`)
	}
	body.WriteString(`<p><a href="/server/` + html.EscapeString(s.adminPath) + `/security/allowlist">Manage allowlisted addresses</a></p></section><section class="section-card"><h2>Add a block</h2><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><label for="blocked-ip">IP address or CIDR</label><input class="input" id="blocked-ip" name="ip" required><label for="blocked-reason">Reason</label><input class="input" id="blocked-reason" name="reason" maxlength="500" value="manual"><label for="blocked-duration">Duration</label><input class="input" id="blocked-duration" name="duration" pattern="[0-9]+[mhd]" aria-describedby="blocked-duration-help"><p id="blocked-duration-help" class="field-help">Leave empty for a permanent block. Temporary durations range from 1m to 365d.</p><button class="btn btn-primary" type="submit">Add block</button></form></section><section class="section-card"><h2>Bulk unblock</h2><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips/bulk"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><input type="hidden" name="action" value="unblock">`)
	for _, block := range blocks {
		address := block.IP
		if block.CIDR != "" {
			address = block.CIDR
		}
		fmt.Fprintf(&body, `<label class="consent-option"><input type="checkbox" name="ip" value="%s"> %s</label>`, html.EscapeString(address), html.EscapeString(address))
	}
	body.WriteString(`<button class="btn btn-secondary" type="submit">Unblock selected</button></form><form method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips/expired/delete"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><button class="btn btn-secondary" type="submit">Purge expired temporary blocks</button></form><p><a href="/api/v1/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips/export?format=csv">Download CSV</a> · <a href="/api/v1/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips/export?format=json">Download JSON</a></p></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Blocked IP addresses", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-blocked-ips", Status: "Block list loaded", Content: template.HTML(body.String())})
}

func (s *Server) adminBlockedIPsPageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.adminBlockedIPsPage(w, r, admin)
}

func ipBlockSource(block storage.IPBlock) string {
	if block.AutoBlocked {
		return "system"
	}
	if block.BlockedBy != "" {
		return block.BlockedBy
	}
	return "admin"
}

func (s *Server) adminBlockedIPActionPage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxIPBlockBody)
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/server/"+s.adminPath+"/security/blocked-ips")
	switch {
	case path == "" || path == "/":
		input := ipBlockInput{IP: r.FormValue("ip"), Reason: r.FormValue("reason"), Duration: r.FormValue("duration")}
		_, status, err := s.createAdminIPBlock(r, admin, input)
		if err != nil {
			http.Error(w, err.Error(), status)
			return
		}
	case path == "/expired/delete":
		if _, err := s.store.DeleteExpiredTemporaryIPBlocks(r.Context(), time.Now().UTC()); err != nil {
			http.Error(w, "Expired temporary blocks could not be removed.", http.StatusServiceUnavailable)
			return
		}
		s.invalidateIPBlockCache()
	case path == "/bulk":
		if r.FormValue("action") != "unblock" {
			http.Error(w, "Invalid bulk action.", http.StatusUnprocessableEntity)
			return
		}
		if _, _, err := s.unblockAdminIPBatch(r, admin, r.Form["ip"]); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	case strings.HasSuffix(path, "/delete"):
		value := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/delete")
		if _, err := s.unblockAdminIP(r, admin, value); err != nil {
			http.Error(w, "The IP block could not be removed.", http.StatusServiceUnavailable)
			return
		}
	case strings.HasSuffix(path, "/extend"):
		value := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/extend")
		if _, _, err := s.changeAdminIPBlock(r, admin, value, r.FormValue("duration"), false); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	case strings.HasSuffix(path, "/permanent"):
		value := strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/permanent")
		if _, _, err := s.changeAdminIPBlock(r, admin, value, "", true); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/blocked-ips?saved=1", http.StatusSeeOther)
}

func (s *Server) adminBlockedIPsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/server/"+s.adminPath+"/security/blocked-ips")
	switch {
	case path == "" && r.Method == http.MethodGet:
		blocks, err := s.store.ListIPBlocks(r.Context(), now)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("BLOCK_STORE_UNAVAILABLE", "Blocked IP data is unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"blocks": blocks}})
	case path == "" && r.Method == http.MethodPost:
		var input ipBlockInput
		if err := decodeIPBlockJSON(w, r, &input); err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide a valid IP block object."))
			return
		}
		block, status, err := s.createAdminIPBlock(r, admin, input)
		if err != nil {
			writeJSON(w, status, apiError(ipBlockErrorCode(status), err.Error()))
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"block": block}})
	case path == "/bulk" && r.Method == http.MethodPost:
		var input struct {
			Action string   `json:"action"`
			IPs    []string `json:"ips"`
		}
		if err := decodeIPBlockJSON(w, r, &input); err != nil || input.Action != "unblock" || len(input.IPs) < 1 || len(input.IPs) > 500 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide an unblock action and 1 to 500 IPs or CIDRs."))
			return
		}
		count, missing, err := s.unblockAdminIPBatch(r, admin, input.IPs)
		if err != nil {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"unblocked": count, "not_found": missing}})
	case path == "/expired" && r.Method == http.MethodDelete:
		count, err := s.store.DeleteExpiredTemporaryIPBlocks(r.Context(), now)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("BLOCK_STORE_UNAVAILABLE", "Expired blocks could not be removed."))
			return
		}
		if count > 0 {
			s.invalidateIPBlockCache()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"deleted": count}})
	case path == "/export" && r.Method == http.MethodGet:
		s.exportAdminIPBlocks(w, r, now)
	case path != "" && r.Method == http.MethodGet:
		value := decodeIPBlockPath(strings.TrimPrefix(path, "/"))
		block, found, err := s.store.IPBlock(r.Context(), value, now)
		if errors.Is(err, storage.ErrInvalidIPBlock) {
			writeJSON(w, http.StatusNotFound, apiError("BLOCK_NOT_FOUND", "The IP block does not exist."))
			return
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("BLOCK_STORE_UNAVAILABLE", "Blocked IP data is unavailable."))
			return
		}
		if !found {
			writeJSON(w, http.StatusNotFound, apiError("BLOCK_NOT_FOUND", "The IP block does not exist."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"block": block}})
	case path != "" && r.Method == http.MethodDelete:
		value := decodeIPBlockPath(strings.TrimPrefix(path, "/"))
		removed, err := s.unblockAdminIP(r, admin, value)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("BLOCK_STORE_UNAVAILABLE", "The IP block could not be removed."))
			return
		}
		if !removed {
			writeJSON(w, http.StatusNotFound, apiError("BLOCK_NOT_FOUND", "The IP block does not exist."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"unblocked": true}})
	case path != "" && r.Method == http.MethodPatch:
		var fields map[string]json.RawMessage
		if err := decodeIPBlockJSON(w, r, &fields); err != nil || len(fields) != 1 {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide exactly one extend or permanent action."))
			return
		}
		var duration string
		permanent := false
		if raw, exists := fields["extend"]; exists {
			if err := json.Unmarshal(raw, &duration); err != nil {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The extension duration is invalid."))
				return
			}
		} else if raw, exists := fields["permanent"]; exists {
			if err := json.Unmarshal(raw, &permanent); err != nil || !permanent {
				writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "The permanent action must be true."))
				return
			}
			permanent = true
		} else {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide exactly one extend or permanent action."))
			return
		}
		block, status, err := s.changeAdminIPBlock(r, admin, decodeIPBlockPath(strings.TrimPrefix(path, "/")), duration, permanent)
		if err != nil {
			writeJSON(w, status, apiError(ipBlockErrorCode(status), err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"block": block}})
	default:
		w.Header().Set("Allow", "GET, POST, PATCH, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "The method is not allowed for this blocked IP route."))
	}
}

func (s *Server) createAdminIPBlock(r *http.Request, admin storage.Admin, input ipBlockInput) (storage.IPBlock, int, error) {
	key, ip, cidr, err := storage.NormalizeIPBlock(input.IP)
	if err != nil {
		return storage.IPBlock{}, http.StatusUnprocessableEntity, errors.New("IP must be a valid address or CIDR")
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		reason = "manual"
	}
	if len(reason) > 500 {
		return storage.IPBlock{}, http.StatusUnprocessableEntity, errors.New("reason must be at most 500 characters")
	}
	now := time.Now().UTC()
	block := storage.IPBlock{IP: ip, CIDR: cidr, Reason: reason, BlockedAt: now, OffenseCount: 1, BlockedBy: strconv.FormatInt(admin.ID, 10)}
	if input.Duration == "" {
		block.Type = "permanent"
	} else {
		duration, parseErr := parseIPBlockDuration(input.Duration)
		if parseErr != nil {
			return storage.IPBlock{}, http.StatusUnprocessableEntity, parseErr
		}
		block.Type = "temporary"
		expires := now.Add(duration)
		block.ExpiresAt = &expires
	}
	if err := s.store.CreateIPBlock(r.Context(), block, key); err != nil {
		if errors.Is(err, storage.ErrIPBlockExists) {
			return storage.IPBlock{}, http.StatusConflict, errors.New("an active block already exists")
		}
		if errors.Is(err, storage.ErrInvalidIPBlock) {
			return storage.IPBlock{}, http.StatusUnprocessableEntity, errors.New("the IP block is invalid")
		}
		return storage.IPBlock{}, http.StatusServiceUnavailable, errors.New("the IP block could not be saved")
	}
	s.invalidateIPBlockCache()
	s.recordIPBlockAudit(r, admin, "security.ip_blocked", block, "")
	return block, http.StatusCreated, nil
}

func (s *Server) changeAdminIPBlock(r *http.Request, admin storage.Admin, value, rawDuration string, permanent bool) (storage.IPBlock, int, error) {
	duration := time.Duration(0)
	if !permanent {
		var err error
		duration, err = parseIPBlockDuration(rawDuration)
		if err != nil {
			return storage.IPBlock{}, http.StatusUnprocessableEntity, err
		}
	}
	block, err := s.store.ExtendIPBlock(r.Context(), decodeIPBlockPath(value), duration, permanent, time.Now().UTC())
	if errors.Is(err, storage.ErrInvalidIPBlock) {
		return storage.IPBlock{}, http.StatusUnprocessableEntity, errors.New("IP must be a valid address or CIDR")
	}
	if errors.Is(err, storage.ErrIPBlockNotFound) {
		return storage.IPBlock{}, http.StatusNotFound, errors.New("the active IP block does not exist")
	}
	if err != nil {
		return storage.IPBlock{}, http.StatusServiceUnavailable, errors.New("the IP block could not be updated")
	}
	s.invalidateIPBlockCache()
	expiry := "never"
	if block.ExpiresAt != nil {
		expiry = block.ExpiresAt.UTC().Format(time.RFC3339)
	}
	s.recordIPBlockAudit(r, admin, "security.ip_block_extended", block, expiry)
	return block, http.StatusOK, nil
}

func (s *Server) unblockAdminIP(r *http.Request, admin storage.Admin, value string) (bool, error) {
	_, ip, cidr, err := storage.NormalizeIPBlock(decodeIPBlockPath(value))
	if err != nil {
		return false, err
	}
	block, found, lookupErr := s.store.IPBlock(r.Context(), decodeIPBlockPath(value), time.Now().UTC())
	if lookupErr != nil {
		return false, lookupErr
	}
	removed, err := s.store.UnblockIP(r.Context(), decodeIPBlockPath(value), time.Now().UTC())
	if err != nil {
		return false, err
	}
	if removed {
		s.invalidateIPBlockCache()
		if !found {
			block = storage.IPBlock{IP: ip, CIDR: cidr}
		}
		s.recordIPBlockAudit(r, admin, "security.ip_unblocked", block, "")
	}
	return removed, nil
}

func (s *Server) unblockAdminIPBatch(r *http.Request, admin storage.Admin, values []string) (int, []string, error) {
	if len(values) < 1 || len(values) > 500 {
		return 0, nil, errors.New("provide between 1 and 500 addresses or CIDRs")
	}
	for _, value := range values {
		if _, _, _, err := storage.NormalizeIPBlock(value); err != nil {
			return 0, nil, errors.New("every entry must be a valid address or CIDR")
		}
	}
	count := 0
	missing := make([]string, 0)
	for _, value := range values {
		removed, err := s.unblockAdminIP(r, admin, value)
		if err != nil {
			return 0, nil, err
		}
		if removed {
			count++
		} else {
			key, _, _, _ := storage.NormalizeIPBlock(value)
			missing = append(missing, key)
		}
	}
	return count, missing, nil
}

func parseIPBlockDuration(value string) (time.Duration, error) {
	if len(value) < 2 {
		return 0, errors.New("duration must be from 1m through 365d")
	}
	unit := value[len(value)-1]
	if unit != 'm' && unit != 'h' && unit != 'd' {
		return 0, errors.New("duration must use m, h, or d")
	}
	count, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
	if err != nil || count < 1 {
		return 0, errors.New("duration must be a positive integer")
	}
	multiplier := int64(time.Minute)
	switch unit {
	case 'h':
		multiplier = int64(time.Hour)
	case 'd':
		multiplier = int64(24 * time.Hour)
	}
	maximum := int64(365 * 24 * time.Hour)
	if count > maximum/multiplier {
		return 0, errors.New("duration must be from 1m through 365d")
	}
	duration := time.Duration(count * multiplier)
	return duration, nil
}

func decodeIPBlockPath(value string) string {
	return strings.ReplaceAll(value, "_", "/")
}

func decodeIPBlockJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxIPBlockBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func ipBlockErrorCode(status int) string {
	if status == http.StatusConflict {
		return "BLOCK_EXISTS"
	}
	if status == http.StatusNotFound {
		return "BLOCK_NOT_FOUND"
	}
	if status == http.StatusServiceUnavailable {
		return "BLOCK_STORE_UNAVAILABLE"
	}
	return "VALIDATION_FAILED"
}

func (s *Server) recordIPBlockAudit(r *http.Request, admin storage.Admin, action string, block storage.IPBlock, expiry string) {
	address := block.IP
	if block.CIDR != "" {
		address = block.CIDR
	}
	network, _, _, normalizeErr := storage.NormalizeIPBlock(address)
	if normalizeErr != nil {
		slog.Error("normalize IP block audit target", "target", address, "error", normalizeErr)
		return
	}
	details := map[string]string{"ip": block.IP, "type": block.Type, "reason": block.Reason}
	if block.CIDR != "" {
		details["cidr"] = block.CIDR
	}
	switch action {
	case "security.ip_blocked":
		duration := "permanent"
		if block.ExpiresAt != nil {
			duration = block.ExpiresAt.Sub(block.BlockedAt).String()
		}
		details["duration"] = duration
		if block.AutoBlocked {
			details["source"] = "auto"
		} else {
			details["source"] = "manual"
		}
	case "security.ip_unblocked":
		details["unblocked_by"] = "admin"
	case "security.ip_block_extended":
		details["new_expiry"] = expiry
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return
	}
	if err := s.store.RecordIPBlockAuditEvent(r.Context(), action, strconv.FormatInt(admin.ID, 10), clientIP(r), network, string(encoded)); err != nil {
		slog.Error("record IP block audit event", "target", address, "error", err)
	}
}

func (s *Server) adminBlockedIPDetailsPageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	value := decodeIPBlockPath(r.PathValue("ip"))
	history, err := s.store.IPBlockHistory(r.Context(), value, time.Now().UTC())
	if errors.Is(err, storage.ErrInvalidIPBlock) || err == nil && len(history) == 0 {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Blocked IP details are unavailable.", http.StatusServiceUnavailable)
		return
	}
	address := history[0].IP
	if history[0].CIDR != "" {
		address = history[0].CIDR
	}
	network, _, _, err := storage.NormalizeIPBlock(address)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	events, err := s.store.IPBlockAuditEvents(r.Context(), network, 100)
	if err != nil {
		http.Error(w, "IP block audit events are unavailable.", http.StatusServiceUnavailable)
		return
	}
	entry := history[0]
	expires := "Never"
	if entry.ExpiresAt != nil {
		expires = entry.ExpiresAt.Format(time.RFC3339)
	}
	released := "Active"
	if entry.ReleasedAt != nil {
		released = entry.ReleasedAt.Format(time.RFC3339)
	} else if entry.ExpiresAt != nil && !entry.ExpiresAt.After(time.Now()) {
		released = "Expired"
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Block details</h1><p class="page-lead">%s</p></header><section class="section-card"><h2>Address block</h2><dl><dt>IP/CIDR</dt><dd>%s</dd><dt>Type</dt><dd>%s</dd><dt>Reason</dt><dd>%s</dd><dt>Blocked at</dt><dd>%s</dd><dt>Expires at</dt><dd>%s</dd><dt>Offense count</dt><dd>%d</dd><dt>Source</dt><dd>%s</dd><dt>Status</dt><dd>%s</dd></dl>`, html.EscapeString(address), html.EscapeString(address), html.EscapeString(entry.Type), html.EscapeString(entry.Reason), html.EscapeString(entry.BlockedAt.Format(time.RFC3339)), html.EscapeString(expires), entry.OffenseCount, html.EscapeString(ipBlockSource(entry.IPBlock)), html.EscapeString(released))
	if entry.Active {
		identity := url.PathEscape(strings.ReplaceAll(address, "/", "_"))
		fmt.Fprintf(&body, `<form method="post" action="/server/%s/security/blocked-ips/%s/delete"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">Unblock</button></form><form method="post" action="/server/%s/security/blocked-ips/%s/extend"><input type="hidden" name="csrf_token" value="%s"><label for="detail-block-duration">Extend by</label><input class="input" id="detail-block-duration" name="duration" value="24h" required pattern="[0-9]+[mhd]"><button class="btn btn-secondary" type="submit">Extend</button></form><form method="post" action="/server/%s/security/blocked-ips/%s/permanent"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Make permanent</button></form>`, html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)), html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)), html.EscapeString(s.adminPath), identity, html.EscapeString(adminCSRFValue(r)))
	}
	body.WriteString(`</section><section class="section-card"><h2>Block history</h2><div class="table-wrap"><table><thead><tr><th scope="col">Blocked</th><th scope="col">Type</th><th scope="col">Reason</th><th scope="col">Expiry</th><th scope="col">Released</th><th scope="col">Offenses</th></tr></thead><tbody>`)
	for _, item := range history {
		expiry, release := "Never", "Active"
		if item.ExpiresAt != nil {
			expiry = item.ExpiresAt.Format(time.RFC3339)
		}
		if item.ReleasedAt != nil {
			release = item.ReleasedAt.Format(time.RFC3339)
		} else if item.ExpiresAt != nil && !item.ExpiresAt.After(time.Now()) {
			release = "Expired"
		}
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>`, html.EscapeString(item.BlockedAt.Format(time.RFC3339)), html.EscapeString(item.Type), html.EscapeString(item.Reason), html.EscapeString(expiry), html.EscapeString(release), item.OffenseCount)
	}
	body.WriteString(`</tbody></table></div></section><section class="section-card"><h2>Related events</h2><ul>`)
	for _, event := range events {
		fmt.Fprintf(&body, `<li><time datetime="%s">%s</time> — %s by admin %s: %s</li>`, html.EscapeString(event.Timestamp.Format(time.RFC3339)), html.EscapeString(event.Timestamp.Format(time.RFC3339)), html.EscapeString(event.Action), html.EscapeString(event.ActorID), html.EscapeString(event.Details))
	}
	if len(events) == 0 {
		body.WriteString(`<li>No related audit events.</li>`)
	}
	query := url.QueryEscape(address)
	fmt.Fprintf(&body, `</ul><p><a href="/server/%s/logs/audit?q=%s">Search the audit log for this address</a></p><p><a href="/server/%s/security/blocked-ips">Back to blocked IPs</a></p></section>`, html.EscapeString(s.adminPath), query, html.EscapeString(s.adminPath))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Block details", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-blocked-ips", Status: "Block details loaded", Content: template.HTML(body.String())})
}

func (s *Server) adminLockedAccountsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	accounts, err := s.store.LockedAdmins(r.Context(), time.Now())
	if err != nil {
		http.Error(w, "Locked account data is unavailable.", http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Locked accounts</h1><p class="page-lead">Review administrator accounts temporarily locked after failed sign-ins.</p></header><section class="section-card"><h2>Active locks</h2>`)
	if len(accounts) == 0 {
		body.WriteString(`<p>No accounts are currently locked.</p>`)
	} else {
		body.WriteString(`<div class="table-wrap"><table><thead><tr><th scope="col">Kind</th><th scope="col">ID</th><th scope="col">Locked until</th><th scope="col">Action</th></tr></thead><tbody>`)
		for _, account := range accounts {
			id := strconv.FormatInt(account.ID, 10)
			fmt.Fprintf(&body, `<tr><th scope="row">%s</th><td>%s</td><td>%s</td><td><form method="post" action="/server/%s/security/locked-accounts/%s/%s/unlock"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Unlock</button></form></td></tr>`, html.EscapeString(account.Kind), id, html.EscapeString(account.LockedUntil.Format(time.RFC3339)), html.EscapeString(s.adminPath), account.Kind, id, html.EscapeString(adminCSRFValue(r)))
		}
		body.WriteString(`</tbody></table></div>`)
	}
	body.WriteString(`</section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Locked accounts", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-locked-accounts", Status: "Account lock state loaded", Content: template.HTML(body.String())})
}

func (s *Server) adminLockedAccountsPageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.adminLockedAccountsPage(w, r, admin)
}

func (s *Server) adminLockedAccountsPageAction(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	kind := r.PathValue("kind")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if kind != "admin" || err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	unlocked, err := s.store.UnlockAdmin(r.Context(), id)
	if err != nil {
		http.Error(w, "The account could not be unlocked.", http.StatusServiceUnavailable)
		return
	}
	if unlocked {
		details, _ := json.Marshal(map[string]string{"kind": kind, "id": strconv.FormatInt(id, 10), "unlocked_by": "admin"})
		if err := s.store.RecordSecurityEvent(r.Context(), "security.account_unlocked", strconv.FormatInt(admin.ID, 10), clientIP(r), string(details)); err != nil {
			slog.Error("record account unlock audit event", "account_id", id, "error", err)
		}
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/locked-accounts", http.StatusSeeOther)
}

func (s *Server) adminLockedAccountsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet && r.PathValue("kind") == "" {
		accounts, err := s.store.LockedAdmins(r.Context(), time.Now())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("LOCK_STORE_UNAVAILABLE", "Locked account data is unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"accounts": accounts}})
		return
	}
	if r.Method != http.MethodDelete || r.PathValue("kind") != "admin" {
		w.Header().Set("Allow", "GET, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "The method is not allowed for this locked account route."))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusNotFound, apiError("ACCOUNT_NOT_FOUND", "The locked account does not exist."))
		return
	}
	unlocked, err := s.store.UnlockAdmin(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("LOCK_STORE_UNAVAILABLE", "The account could not be unlocked."))
		return
	}
	if !unlocked {
		writeJSON(w, http.StatusNotFound, apiError("ACCOUNT_NOT_FOUND", "The locked account does not exist."))
		return
	}
	details, _ := json.Marshal(map[string]string{"kind": "admin", "id": strconv.FormatInt(id, 10), "unlocked_by": "admin"})
	if err := s.store.RecordSecurityEvent(r.Context(), "security.account_unlocked", strconv.FormatInt(admin.ID, 10), clientIP(r), string(details)); err != nil {
		slog.Error("record account unlock audit event", "account_id", id, "error", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) exportAdminIPBlocks(w http.ResponseWriter, r *http.Request, now time.Time) {
	blocks, err := s.store.ListIPBlocks(r.Context(), now)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("BLOCK_STORE_UNAVAILABLE", "Blocked IP data is unavailable."))
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.json"`)
		_ = json.NewEncoder(w).Encode(blocks)
		return
	}
	if format != "csv" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "format must be csv or json"))
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.csv"`)
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
	for _, block := range blocks {
		expires := ""
		if block.ExpiresAt != nil {
			expires = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		_ = writer.Write([]string{block.IP, block.CIDR, block.Type, block.Reason, block.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(block.OffenseCount), strconv.FormatBool(block.AutoBlocked), block.BlockedBy})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		http.Error(w, "The export could not be generated.", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(buffer.Bytes())
}
