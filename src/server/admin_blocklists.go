package server

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/blocklist"
	"github.com/webappsgo/casanon/src/storage"
)

type blocklistSettingsView struct {
	Enabled       bool   `json:"enabled"`
	AutoUpdate    bool   `json:"auto_update"`
	Action        string `json:"action"`
	RejectMessage string `json:"reject_message,omitempty"`
	LogBlocked    bool   `json:"log_blocked"`
}

type blocklistSourceView struct {
	blocklist.Source
	RuleCount   int        `json:"rule_count"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	FileSize    int64      `json:"file_size"`
}

func (s *Server) blocklistSources() []blocklist.Source {
	if s.options.BlocklistSources == nil {
		return []blocklist.Source{blocklist.BuiltinSource()}
	}
	return append([]blocklist.Source(nil), s.options.BlocklistSources()...)
}

func (s *Server) blocklistSettings() blocklistSettingsView {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return blocklistSettingsView{Enabled: s.options.BlocklistsEnabled, AutoUpdate: s.options.BlocklistsAutoUpdate, Action: s.options.BlocklistsAction, RejectMessage: s.options.BlocklistsRejectMessage, LogBlocked: s.options.BlocklistsLogBlocked}
}

func (s *Server) blocklistViews() ([]blocklistSourceView, int, *time.Time) {
	sources := s.blocklistSources()
	views := make([]blocklistSourceView, 0, len(sources))
	total := 0
	var latest *time.Time
	freshness := map[string]blocklist.Freshness{}
	if s.options.BlocklistFreshness != nil {
		for _, item := range s.options.BlocklistFreshness() {
			freshness[item.SourceID] = item
		}
	}
	for _, source := range sources {
		view := blocklistSourceView{Source: source}
		if item, ok := freshness[source.ID]; ok {
			if !item.UpdatedAt.IsZero() {
				updated := item.UpdatedAt.UTC()
				view.LastUpdated = &updated
				if latest == nil || updated.After(*latest) {
					latest = &updated
				}
			}
			view.LastError = string(item.LastError)
			view.FileSize = item.FileSize
		}
		if s.blocklistCatalog != nil {
			for _, list := range s.blocklistCatalog.Snapshot() {
				if list.Source.ID == source.ID {
					view.RuleCount = list.Stats.Loaded
					total += view.RuleCount
					break
				}
			}
		}
		views = append(views, view)
	}
	return views, total, latest
}

func (s *Server) blocklistData() map[string]any {
	settings := s.blocklistSettings()
	sources, total, latest := s.blocklistViews()
	active := 0
	for _, source := range sources {
		if source.Enabled && settings.Enabled {
			active++
		}
	}
	blockedToday := 0
	if s.blocklistCatalog != nil {
		blockedToday = s.blocklistCatalog.BlockedToday(time.Now())
	}
	return map[string]any{"enabled": settings.Enabled, "auto_update": settings.AutoUpdate, "action": settings.Action, "reject_message": settings.RejectMessage, "log_blocked": settings.LogBlocked, "total_sources": len(sources), "active_sources": active, "total_rules": total, "blocked_today": blockedToday, "last_updated": latest, "sources": sources}
}

func (s *Server) adminBlocklistsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := s.blocklistData()
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Blocklists</h1><p class="page-lead">Manage IP and domain sources used to reject requests.</p></header>`)
	fmt.Fprintf(&body, `<section class="section-card"><h2>Settings</h2><form class="stack" method="post" action="/server/%s/network/blocklists"><input type="hidden" name="csrf_token" value="%s"><label class="consent-option"><input type="checkbox" name="enabled" value="true" %s> Enable blocklists</label><label class="consent-option"><input type="checkbox" name="auto_update" value="true" %s> Update sources daily</label><label for="blocklist-action">Blocked request action</label><select class="input" id="blocklist-action" name="action"><option value="reject" %s>Reject with 403</option><option value="drop" %s>Close connection</option></select><label for="blocklist-message">Custom rejection message</label><input class="input" id="blocklist-message" name="reject_message" maxlength="512" value="%s"><label class="consent-option"><input type="checkbox" name="log_blocked" value="true" %s> Log blocked requests</label><button class="btn btn-primary" type="submit">Save settings</button></form><p>%d total rules; %d active sources; %d requests blocked today.</p><form method="post" action="/server/%s/network/blocklists/update"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Update all now</button></form></section>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), blocklistChecked(data["enabled"]), blocklistChecked(data["auto_update"]), selected(data["action"] == "reject"), selected(data["action"] == "drop"), html.EscapeString(fmt.Sprint(data["reject_message"])), blocklistChecked(data["log_blocked"]), data["total_rules"], data["active_sources"], data["blocked_today"], html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	body.WriteString(`<section class="section-card"><h2>Sources</h2><ul>`)
	for _, source := range data["sources"].([]blocklistSourceView) {
		updated := "Never updated"
		if source.LastUpdated != nil {
			updated = source.LastUpdated.Format(time.RFC3339)
		}
		fmt.Fprintf(&body, `<li><strong>%s</strong> — %s; %d rules; %s; %d bytes <form method="post" action="/server/%s/network/blocklists/update/%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Update</button></form>%s%s</li>`, html.EscapeString(source.ID), html.EscapeString(source.URL), source.RuleCount, html.EscapeString(updated), source.FileSize, html.EscapeString(s.adminPath), html.EscapeString(source.ID), html.EscapeString(adminCSRFValue(r)), blocklistSourceEditForm(s.adminPath, adminCSRFValue(r), source), blocklistSourceRemoveForm(s.adminPath, adminCSRFValue(r), source.ID))
	}
	body.WriteString(`</ul><h3>Add a source</h3><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/network/blocklists/sources"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><label for="blocklist-source-id">ID</label><input class="input" id="blocklist-source-id" name="id" required maxlength="64"><label for="blocklist-source-type">Type</label><select class="input" id="blocklist-source-type" name="type"><option value="ip">IP</option><option value="domain">Domain</option></select><label for="blocklist-source-url">HTTPS URL</label><input class="input" id="blocklist-source-url" name="url" type="url" required><label for="blocklist-source-format">Format</label><select class="input" id="blocklist-source-format" name="format"><option value="auto">Auto</option><option value="plain">Plain</option><option value="cidr">CIDR</option><option value="hosts">Hosts</option></select><button class="btn btn-primary" type="submit">Add source</button></form><h3>Check an IP</h3><form method="get" action="/server/` + html.EscapeString(s.adminPath) + `/network/blocklists"><label for="blocklist-check-ip">IP address</label><input class="input" id="blocklist-check-ip" name="check_ip" required><button class="btn btn-secondary" type="submit">Check</button></form>`)
	if raw := r.URL.Query().Get("check_ip"); raw != "" {
		address, err := netip.ParseAddr(raw)
		if err != nil {
			body.WriteString(`<p>Enter a valid IP address.</p>`)
		} else {
			matched := "Not blocked"
			if s.blocklistCatalog != nil {
				for _, list := range s.blocklistCatalog.Snapshot() {
					if list.MatchIP(address) {
						matched = "Blocked by " + list.Source.ID
						break
					}
				}
			}
			fmt.Fprintf(&body, `<p>%s: %s</p>`, html.EscapeString(address.String()), html.EscapeString(matched))
		}
	}
	body.WriteString(`</section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Blocklists", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "network-blocklists", Status: "Blocklist status loaded", Content: template.HTML(body.String())})
}

func blocklistChecked(value any) string {
	if enabled, ok := value.(bool); ok && enabled {
		return "checked"
	}
	return ""
}

func blocklistSourceRemoveForm(adminPath, csrf, id string) string {
	if id == blocklist.BuiltinID {
		return ""
	}
	return `<form class="stack" method="post" action="/server/` + html.EscapeString(adminPath) + `/network/blocklists/sources/` + html.EscapeString(id) + `/remove"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="remove-` + html.EscapeString(id) + `">Type ` + html.EscapeString(id) + ` to remove</label><input class="input" id="remove-` + html.EscapeString(id) + `" name="confirm" required><button class="btn btn-danger" type="submit">Remove</button></form>`
}

func blocklistSourceEditForm(adminPath, csrf string, source blocklistSourceView) string {
	if source.ID == blocklist.BuiltinID {
		return ""
	}
	return `<details><summary>Edit source</summary><form class="stack" method="post" action="/server/` + html.EscapeString(adminPath) + `/network/blocklists/sources/` + html.EscapeString(source.ID) + `"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="source-url-` + html.EscapeString(source.ID) + `">HTTPS URL</label><input class="input" id="source-url-` + html.EscapeString(source.ID) + `" name="url" type="url" value="` + html.EscapeString(source.URL) + `" required><label for="source-type-` + html.EscapeString(source.ID) + `">Type</label><select class="input" id="source-type-` + html.EscapeString(source.ID) + `" name="type"><option value="ip" ` + selected(source.Type == blocklist.IPSource) + `>IP</option><option value="domain" ` + selected(source.Type == blocklist.DomainSource) + `>Domain</option></select><label for="source-format-` + html.EscapeString(source.ID) + `">Format</label><select class="input" id="source-format-` + html.EscapeString(source.ID) + `" name="format"><option value="auto" ` + selected(source.Format == blocklist.AutoFormat) + `>Auto</option><option value="plain" ` + selected(source.Format == blocklist.PlainFormat) + `>Plain</option><option value="cidr" ` + selected(source.Format == blocklist.CIDRFormat) + `>CIDR</option><option value="hosts" ` + selected(source.Format == blocklist.HostsFormat) + `>Hosts</option></select><input type="hidden" name="enabled" value="0"><label class="consent-option"><input type="checkbox" name="enabled" value="1" ` + blocklistChecked(source.Enabled) + `> Enabled</label><button class="btn btn-secondary" type="submit">Save source</button></form></details>`
}

func selected(value bool) string {
	if value {
		return "selected"
	}
	return ""
}

func (s *Server) adminBlocklistsSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("csrf_token") == "" || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	settings := s.blocklistSettings()
	settings.Enabled = r.FormValue("enabled") == "true"
	settings.AutoUpdate = r.FormValue("auto_update") == "true"
	settings.LogBlocked = r.FormValue("log_blocked") == "true"
	if action := r.FormValue("action"); action == "reject" || action == "drop" {
		settings.Action = action
	} else {
		http.Error(w, "Invalid action", http.StatusBadRequest)
		return
	}
	settings.RejectMessage = r.FormValue("reject_message")
	if len(settings.RejectMessage) > 512 {
		http.Error(w, "Reject message is too long", http.StatusBadRequest)
		return
	}
	values := map[string]any{"security.blocklists.enabled": settings.Enabled, "security.blocklists.auto_update": settings.AutoUpdate, "security.blocklists.action": settings.Action, "security.blocklists.log_blocked": settings.LogBlocked, "security.blocklists.reject_message": settings.RejectMessage}
	if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
		http.Error(w, "Blocklist settings could not be saved", http.StatusServiceUnavailable)
		return
	}
	s.applyBlocklistSettings(settings)
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?saved=1", http.StatusSeeOther)
}

func (s *Server) applyBlocklistSettings(settings blocklistSettingsView) {
	s.settingsMu.Lock()
	s.options.BlocklistsEnabled = settings.Enabled
	s.options.BlocklistsAutoUpdate = settings.AutoUpdate
	s.options.BlocklistsAction = settings.Action
	s.options.BlocklistsRejectMessage = settings.RejectMessage
	s.options.BlocklistsLogBlocked = settings.LogBlocked
	s.settingsMu.Unlock()
}

func (s *Server) adminBlocklistsUpdatePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	id := r.PathValue("id")
	if s.options.UpdateBlocklist == nil {
		http.Error(w, "Blocklist updater is unavailable", http.StatusServiceUnavailable)
		return
	}
	if id == "" {
		if s.options.Scheduler == nil {
			http.Error(w, "Scheduler is unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := s.options.Scheduler.RunNow(r.Context(), "blocklist_update"); err != nil {
			http.Error(w, "Blocklist update failed", http.StatusServiceUnavailable)
			return
		}
	} else if err := s.options.UpdateBlocklist(r.Context(), id, true); err != nil {
		http.Error(w, "Blocklist update failed", http.StatusBadGateway)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?updated=1", http.StatusSeeOther)
}

func (s *Server) validAdminBlocklistCSRF(r *http.Request) bool {
	return s.validAdminCSRF(r)
}

func (s *Server) adminBlocklistsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/server/"+s.adminPath+"/network/blocklists")
	if r.Method == http.MethodGet && (path == "" || path == "/stats") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.blocklistData()})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(path, "/check/") {
		raw := strings.TrimPrefix(path, "/check/")
		address, err := netip.ParseAddr(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_IP", "Provide a valid IP address."))
			return
		}
		matched := ""
		if s.blocklistCatalog != nil {
			for _, list := range s.blocklistCatalog.Snapshot() {
				if list.MatchIP(address) {
					matched = list.Source.ID
					break
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"ip": address.String(), "blocked": matched != "", "source": matched}})
		return
	}
	if r.Method == http.MethodGet && path == "" {
		return
	}
	if r.Method == http.MethodPatch && path == "" {
		s.patchBlocklistSettings(w, r)
		return
	}
	if r.Method == http.MethodPost && path == "/sources" {
		s.addBlocklistSourceAPI(w, r)
		return
	}
	if path == "/sources" && r.Method == http.MethodPost {
		s.addBlocklistSourceForm(w, r)
		return
	}
	if strings.HasPrefix(path, "/sources/") && strings.HasSuffix(path, "/remove") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/sources/"), "/remove")
		s.removeBlocklistSourcePage(w, r, id)
		return
	}
	if path == "/update" && r.Method == http.MethodPost {
		s.updateBlocklistsAPI(w, r, "")
		return
	}
	if strings.HasPrefix(path, "/update/") && r.Method == http.MethodPost {
		s.updateBlocklistsAPI(w, r, strings.TrimPrefix(path, "/update/"))
		return
	}
	if strings.HasPrefix(path, "/sources/") {
		id := strings.TrimPrefix(path, "/sources/")
		if strings.Contains(id, "/") || id == "" {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Blocklist source was not found."))
			return
		}
		s.mutateBlocklistSourceAPI(w, r, id)
		return
	}
	w.Header().Set("Allow", "GET, PATCH, POST, DELETE")
	writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "The blocklist route does not support this method."))
}

func (s *Server) patchBlocklistSettings(w http.ResponseWriter, r *http.Request) {
	var input map[string]json.RawMessage
	if err := decodeBlocklistJSON(w, r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid blocklist settings object."))
		return
	}
	settings := s.blocklistSettings()
	values := map[string]any{}
	for key, raw := range input {
		switch key {
		case "enabled":
			if json.Unmarshal(raw, &settings.Enabled) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "enabled must be a boolean."))
				return
			}
			values["security.blocklists.enabled"] = settings.Enabled
		case "auto_update":
			if json.Unmarshal(raw, &settings.AutoUpdate) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "auto_update must be a boolean."))
				return
			}
			values["security.blocklists.auto_update"] = settings.AutoUpdate
		case "log_blocked":
			if json.Unmarshal(raw, &settings.LogBlocked) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "log_blocked must be a boolean."))
				return
			}
			values["security.blocklists.log_blocked"] = settings.LogBlocked
		case "action":
			if json.Unmarshal(raw, &settings.Action) != nil || (settings.Action != "reject" && settings.Action != "drop") {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "action must be reject or drop."))
				return
			}
			values["security.blocklists.action"] = settings.Action
		case "reject_message":
			if json.Unmarshal(raw, &settings.RejectMessage) != nil || len(settings.RejectMessage) > 512 {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "reject_message must be at most 512 bytes."))
				return
			}
			values["security.blocklists.reject_message"] = settings.RejectMessage
		default:
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_FIELD", "Unknown blocklist setting: "+key))
			return
		}
	}
	if len(values) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "Provide at least one setting."))
		return
	}
	if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(values) != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Blocklist settings could not be saved."))
		return
	}
	s.applyBlocklistSettings(settings)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.blocklistData()})
}

func decodeBlocklistJSON(w http.ResponseWriter, r *http.Request, target any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}

func (s *Server) addBlocklistSourceAPI(w http.ResponseWriter, r *http.Request) {
	var raw map[string]json.RawMessage
	if err := decodeBlocklistJSON(w, r, &raw); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_SOURCE", "Provide id, type, and HTTPS url."))
		return
	}
	var source blocklist.Source
	encoded, _ := json.Marshal(raw)
	if err := json.Unmarshal(encoded, &source); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_SOURCE", "Provide id, type, and HTTPS url."))
		return
	}
	for key := range raw {
		if key != "id" && key != "type" && key != "url" && key != "format" && key != "enabled" {
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_FIELD", "Unknown source field: "+key))
			return
		}
	}
	if source.Format == "" {
		source.Format = blocklist.AutoFormat
	}
	if source.ID == "" || source.Type == "" || source.URL == "" {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_SOURCE", "id, type, and url are required."))
		return
	}
	if _, exists := raw["enabled"]; !exists {
		source.Enabled = true
	}
	validated, err := blocklist.ValidateSource(source)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_SOURCE", err.Error()))
		return
	}
	sources := s.blocklistSources()
	for _, existing := range sources {
		if existing.ID == validated.ID {
			writeJSON(w, http.StatusConflict, apiError("DUPLICATE_SOURCE", "A source with that id already exists."))
			return
		}
	}
	sources = append(sources, validated)
	if s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(sources) != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Blocklist source could not be saved."))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": validated})
}

func (s *Server) addBlocklistSourceForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	input := map[string]any{"id": r.FormValue("id"), "type": r.FormValue("type"), "url": r.FormValue("url"), "format": r.FormValue("format"), "enabled": true}
	data, _ := json.Marshal(input)
	copy := r.Clone(r.Context())
	copy.Body = io.NopCloser(strings.NewReader(string(data)))
	s.addBlocklistSourceAPIForPage(w, copy)
}

func (s *Server) updateBlocklistSourceForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	id := r.PathValue("id")
	sources := s.blocklistSources()
	index := -1
	for i, source := range sources {
		if source.ID == id {
			index = i
			break
		}
	}
	if id == blocklist.BuiltinID || index < 0 {
		http.NotFound(w, r)
		return
	}
	updated := sources[index]
	updated.URL = r.FormValue("url")
	updated.Type = blocklist.SourceType(r.FormValue("type"))
	updated.Format = blocklist.Format(r.FormValue("format"))
	updated.Enabled = r.FormValue("enabled") == "1"
	validated, err := blocklist.ValidateSource(updated)
	if err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	sources[index] = validated
	if s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(sources) != nil {
		http.Error(w, "Blocklist source could not be saved", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?saved=1", http.StatusSeeOther)
}

func (s *Server) removeBlocklistSourceForm(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	id := r.PathValue("id")
	if r.FormValue("confirm") != id {
		http.Error(w, "Source id confirmation does not match", http.StatusBadRequest)
		return
	}
	if !s.removeBlocklistSource(w, id) {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?removed=1", http.StatusSeeOther)
}

func (s *Server) removeBlocklistSourcePage(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if err := r.ParseForm(); err != nil || !s.validAdminBlocklistCSRF(r) {
		http.Error(w, "Invalid CSRF token", http.StatusForbidden)
		return
	}
	s.removeBlocklistSource(w, id)
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?removed=1", http.StatusSeeOther)
}

func (s *Server) removeBlocklistSource(w http.ResponseWriter, id string) bool {
	sources := s.blocklistSources()
	index := -1
	for i, source := range sources {
		if source.ID == id {
			index = i
			break
		}
	}
	if id == blocklist.BuiltinID || index < 0 || s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(append(sources[:index], sources[index+1:]...)) != nil {
		return false
	}
	return true
}

func (s *Server) addBlocklistSourceAPIForPage(w http.ResponseWriter, r *http.Request) {
	var source blocklist.Source
	if json.NewDecoder(r.Body).Decode(&source) != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	if source.Format == "" {
		source.Format = blocklist.AutoFormat
	}
	validated, err := blocklist.ValidateSource(source)
	if err != nil {
		http.Error(w, "Invalid blocklist source", http.StatusBadRequest)
		return
	}
	sources := s.blocklistSources()
	for _, item := range sources {
		if item.ID == validated.ID {
			http.Error(w, "Duplicate source", http.StatusConflict)
			return
		}
	}
	sources = append(sources, validated)
	if s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(sources) != nil {
		http.Error(w, "Blocklist source could not be saved", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/network/blocklists?added=1", http.StatusSeeOther)
}

func (s *Server) mutateBlocklistSourceAPI(w http.ResponseWriter, r *http.Request, id string) {
	sources := s.blocklistSources()
	index := -1
	for i, source := range sources {
		if source.ID == id {
			index = i
			break
		}
	}
	if id == blocklist.BuiltinID {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "The built-in source cannot be changed."))
		return
	}
	if index < 0 {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Blocklist source was not found."))
		return
	}
	if r.Method == http.MethodDelete {
		if s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(append(sources[:index], sources[index+1:]...)) != nil {
			writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Blocklist source could not be removed."))
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "PATCH, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use PATCH or DELETE."))
		return
	}
	var input map[string]json.RawMessage
	if err := decodeBlocklistJSON(w, r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide a valid source object."))
		return
	}
	updated := sources[index]
	for key, raw := range input {
		switch key {
		case "id":
			writeJSON(w, http.StatusUnprocessableEntity, apiError("IMMUTABLE_ID", "Source id cannot be changed."))
			return
		case "url":
			if json.Unmarshal(raw, &updated.URL) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "url must be a string."))
				return
			}
		case "type":
			if json.Unmarshal(raw, &updated.Type) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "type must be a string."))
				return
			}
		case "format":
			if json.Unmarshal(raw, &updated.Format) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "format must be a string."))
				return
			}
		case "enabled":
			if json.Unmarshal(raw, &updated.Enabled) != nil {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_FIELD", "enabled must be a boolean."))
				return
			}
		default:
			writeJSON(w, http.StatusBadRequest, apiError("UNKNOWN_FIELD", "Unknown source field: "+key))
			return
		}
	}
	validated, err := blocklist.ValidateSource(updated)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_SOURCE", err.Error()))
		return
	}
	sources[index] = validated
	if s.options.SaveBlocklistSources == nil || s.options.SaveBlocklistSources(sources) != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("SETTINGS_WRITE_FAILED", "Blocklist source could not be saved."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": validated})
}

func (s *Server) updateBlocklistsAPI(w http.ResponseWriter, r *http.Request, id string) {
	var input struct {
		Force bool `json:"force"`
	}
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if readErr != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, apiError("BODY_TOO_LARGE", "The update request is too large."))
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_JSON", "Provide an optional force boolean."))
			return
		}
	}
	if s.options.UpdateBlocklist == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("UPDATER_UNAVAILABLE", "Blocklist updater is unavailable."))
		return
	}
	type result struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Error  string `json:"error,omitempty"`
	}
	if id != "" {
		found := false
		for _, source := range s.blocklistSources() {
			if source.ID == id && source.Enabled {
				found = true
			}
		}
		if !found {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "Enabled blocklist source was not found."))
			return
		}
		err := s.options.UpdateBlocklist(r.Context(), id, input.Force)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result{ID: id, Status: "error", Error: "Source update failed."}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result{ID: id, Status: "updated"}})
		return
	}
	results := make([]result, 0)
	for _, source := range s.blocklistSources() {
		if !source.Enabled {
			continue
		}
		item := result{ID: source.ID, Status: "updated"}
		if err := s.options.UpdateBlocklist(r.Context(), source.ID, input.Force); err != nil {
			item.Status = "error"
			item.Error = "Source update failed."
		}
		results = append(results, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"started": true, "results": results}})
}
