package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

type maintenanceState struct {
	reason        string
	since         time.Time
	attempts      int
	lastAttempt   time.Time
	nextAttempt   time.Time
	exhausted     bool
	recoveryCause string
}

type maintenanceHealth struct {
	Reason      string                 `json:"reason"`
	Message     string                 `json:"message"`
	Since       time.Time              `json:"since"`
	SelfHealing maintenanceSelfHealing `json:"self_healing"`
}

type maintenanceSelfHealing struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    int        `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

type maintenanceTransition struct {
	action   string
	reason   string
	since    time.Time
	at       time.Time
	attempts int
	cause    string
	status   string
}

func (s *Server) updateMaintenanceHealth(result *healthResponse, now time.Time, retryProbe bool) *maintenanceTransition {
	if s.restoreMaintenance.Load() {
		state := maintenanceState{reason: "backup_restore", since: time.Now().UTC()}
		s.maintenanceMu.Lock()
		if s.maintenanceState.reason == "backup_restore" {
			state = s.maintenanceState
		} else {
			s.maintenanceState = state
			s.persistMaintenanceState(state)
		}
		s.maintenanceMu.Unlock()
		result.Status = "maintenance"
		result.Maintenance = maintenanceHealthFromState(state, "A backup restore is in progress")
		return nil
	}
	reason := ""
	message := ""
	switch {
	case s.options.DatabaseHealthy != nil && result.Checks.Database == "error":
		reason = "database_connection"
		message = "Database connection failed"
	case s.options.DiskHealthy != nil && result.Checks.Disk != "ok":
		reason = "filesystem_write"
		message = "Required files cannot be written"
	}

	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()
	if reason == "" {
		var event *maintenanceTransition
		wasInMaintenance := s.maintenanceState.reason != ""
		if wasInMaintenance {
			cause := s.maintenanceState.recoveryCause
			if retryProbe {
				cause = "self_healing"
			}
			if cause == "" {
				cause = "self_healing"
			}
			event = &maintenanceTransition{action: "exited", reason: s.maintenanceState.reason, since: s.maintenanceState.since, at: now, attempts: s.maintenanceState.attempts, cause: cause, status: result.Status}
		}
		s.maintenanceState = maintenanceState{}
		if wasInMaintenance {
			s.clearPersistedMaintenanceState()
		}
		result.Maintenance = nil
		return event
	}

	state := &s.maintenanceState
	var event *maintenanceTransition
	if state.reason != reason {
		entered := state.reason == ""
		if entered {
			*state = maintenanceState{reason: reason, since: now, nextAttempt: now.Add(s.options.MaintenanceRetryInterval)}
		} else {
			state.reason = reason
			state.attempts = 0
			state.lastAttempt = time.Time{}
			state.nextAttempt = now.Add(s.options.MaintenanceRetryInterval)
			state.exhausted = false
			state.recoveryCause = ""
		}
		s.persistMaintenanceState(*state)
		if entered {
			event = &maintenanceTransition{action: "entered", reason: reason, since: now, at: now}
		}
		result.Status = "maintenance"
		result.Maintenance = maintenanceHealthFromState(*state, message)
		return event
	} else if retryProbe && !state.exhausted && !state.nextAttempt.IsZero() && !now.Before(state.nextAttempt) {
		state.recoveryCause = "self_healing"
		state.attempts++
		state.lastAttempt = now
		if s.options.MaintenanceMaxAttempts > 0 && state.attempts >= s.options.MaintenanceMaxAttempts {
			state.exhausted = true
			state.nextAttempt = time.Time{}
			event = &maintenanceTransition{action: "exhausted", reason: reason, since: state.since, at: now, attempts: state.attempts}
		} else {
			state.nextAttempt = now.Add(s.options.MaintenanceRetryInterval)
		}
	}

	result.Status = "maintenance"
	result.Maintenance = maintenanceHealthFromState(*state, message)
	return event
}

// SetBackupRestoreMaintenance blocks state-changing requests and publishes
// restore maintenance in the shared health document.
func (s *Server) SetBackupRestoreMaintenance(enabled bool) {
	s.restoreGateMu.Lock()
	s.restoreMaintenance.Store(enabled)
	s.restoreGateMu.Unlock()
	s.maintenanceMu.Lock()
	if enabled {
		s.maintenanceState = maintenanceState{reason: "backup_restore", since: time.Now().UTC()}
		s.persistMaintenanceState(s.maintenanceState)
	} else if s.maintenanceState.reason == "backup_restore" {
		s.maintenanceState = maintenanceState{}
		s.clearPersistedMaintenanceState()
	}
	state := s.maintenanceState
	s.maintenanceMu.Unlock()
	s.healthSnapshotMu.Lock()
	if enabled {
		s.healthSnapshot.Status = "maintenance"
		s.healthSnapshot.Maintenance = maintenanceHealthFromState(state, "A backup restore is in progress")
	} else if s.healthSnapshot.Maintenance != nil && s.healthSnapshot.Maintenance.Reason == "backup_restore" {
		s.healthSnapshot.Status = "ok"
		s.healthSnapshot.Maintenance = nil
	}
	s.healthSnapshotAt = time.Now().UTC()
	s.healthSnapshotMu.Unlock()
}

func (s *Server) WaitForRestoreWriters(ctx context.Context, initiatingWriters int) error {
	for {
		s.restoreGateMu.Lock()
		if s.restoreRequests <= initiatingWriters {
			s.restoreGateMu.Unlock()
			return nil
		}
		changed := s.restoreRequestsChanged
		if changed == nil {
			changed = make(chan struct{})
			s.restoreRequestsChanged = changed
		}
		s.restoreGateMu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

type persistedMaintenanceState struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

func (s *Server) maintenanceStatePath() string {
	if s.options.DataDir == "" {
		return ""
	}
	return filepath.Join(s.options.DataDir, "maintenance.state")
}

func (s *Server) restoreMaintenanceState() {
	path := s.maintenanceStatePath()
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Error("read persisted maintenance state", "error", err)
		}
		return
	}
	var persisted persistedMaintenanceState
	if err := json.Unmarshal(data, &persisted); err != nil || (persisted.Reason != "database_connection" && persisted.Reason != "filesystem_write") || persisted.Since.IsZero() {
		slog.Error("persisted maintenance state is invalid")
		return
	}
	s.maintenanceState = maintenanceState{
		reason: persisted.Reason, since: persisted.Since.UTC(),
		nextAttempt: time.Now().UTC().Add(s.options.MaintenanceRetryInterval), recoveryCause: "operator_restart",
	}
}

func (s *Server) persistMaintenanceState(state maintenanceState) {
	path := s.maintenanceStatePath()
	if path == "" {
		return
	}
	data, err := json.Marshal(persistedMaintenanceState{Reason: state.reason, Since: state.since.UTC()})
	if err != nil {
		slog.Error("encode persisted maintenance state", "error", err)
		return
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".maintenance-state-*")
	if err != nil {
		slog.Error("create persisted maintenance state", "error", err)
		return
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0o600); err != nil {
		slog.Error("set persisted maintenance state permissions", "error", err)
		return
	}
	if _, err := temporary.Write(data); err != nil {
		slog.Error("write persisted maintenance state", "error", err)
		return
	}
	if err := temporary.Sync(); err != nil {
		slog.Error("sync persisted maintenance state", "error", err)
		return
	}
	if err := temporary.Close(); err != nil {
		slog.Error("close persisted maintenance state", "error", err)
		return
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		slog.Error("replace persisted maintenance state", "error", err)
	}
}

func (s *Server) clearPersistedMaintenanceState() {
	path := s.maintenanceStatePath()
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Error("remove persisted maintenance state", "error", err)
	}
}

func maintenanceHealthFromState(state maintenanceState, message string) *maintenanceHealth {
	return &maintenanceHealth{
		Reason: state.reason, Message: message, Since: state.since,
		SelfHealing: maintenanceSelfHealing{
			Enabled: !state.exhausted, Exhausted: state.exhausted, Attempts: state.attempts,
			LastAttempt: timePointer(state.lastAttempt), NextAttempt: timePointer(state.nextAttempt),
		},
	}
}

func (s *Server) handleMaintenanceTransition(event *maintenanceTransition) {
	if event == nil {
		return
	}
	details := map[string]any{"reason": event.reason, "since": event.since.Format(time.RFC3339), "enabled_by": "system"}
	action := "server.maintenance_entered"
	templateName := "maintenance_entered"
	sendEmail := s.options.MaintenanceNotifyOnEnter
	switch event.action {
	case "exhausted":
		action = "server.self_healing_exhausted"
		templateName = "self_healing_exhausted"
		details["attempts"] = event.attempts
		sendEmail = true
	case "exited":
		action = "server.maintenance_exited"
		templateName = "maintenance_recovered"
		details["duration_seconds"] = int64(event.at.Sub(event.since).Seconds())
		details["disabled_by"] = event.cause
		details["cause"] = event.cause
		details["status"] = event.status
		sendEmail = s.options.MaintenanceNotifyOnExit
	}
	encoded, _ := json.Marshal(details)
	slog.Info(action, "reason", event.reason, "details", string(encoded))
	if s.store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := s.store.RecordSystemEvent(ctx, action, string(encoded))
		cancel()
		if err != nil {
			slog.Warn("maintenance audit event could not be persisted", "action", action, "error", err)
		}
	}
	if sendEmail {
		s.sendMaintenanceEmail(event, templateName)
	}
}

func (s *Server) sendMaintenanceEmail(event *maintenanceTransition, templateName string) {
	if !s.emailAvailable() || s.options.SendContactEmail == nil {
		return
	}
	adminEmail := strings.TrimSpace(settingString(s.options.ContactSettings, "contact.admin.email"))
	if adminEmail == "" {
		if event.action == "exhausted" {
			slog.Error("self-healing exhausted but no administrator contact address is configured", "reason", event.reason, "attempts", event.attempts)
		}
		return
	}
	projectName := settingString(s.options.ServerSettings, "branding.title")
	if projectName == "" {
		projectName = s.options.ProjectName
	}
	if projectName == "" {
		projectName = "Casanon"
	}
	now := event.at
	variables := map[string]string{
		"app_name": projectName, "app_url": s.options.MaintenanceAppURL, "fqdn": s.options.FQDN,
		"onion_url": "", "onion_address": "", "i2p_url": "", "i2p_address": "",
		"admin_email": adminEmail, "recipient_email": adminEmail, "recipient_username": "",
		"timestamp": now.Format(time.RFC3339), "year": strconv.Itoa(now.Year()),
		"reason": event.reason, "since": event.since.Format(time.RFC3339),
		"attempts": strconv.Itoa(event.attempts), "cause": event.cause,
		"recovered_at": now.Format(time.RFC3339), "status": event.status,
	}
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, templateName, variables)
	if err != nil {
		slog.Error("render maintenance email template", "template", templateName, "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.options.SendContactEmail(ctx, adminEmail, "", subject, body); err != nil {
		slog.Error("send maintenance email", "template", templateName, "error", err)
	}
}

func timePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

func maintenancePublicSection(translate func(string) string, maintenance *maintenanceHealth) PublicSection {
	section := PublicSection{ID: "maintenance-public", Title: translate("maintenance.title")}
	if maintenance == nil {
		return section
	}
	section.Items = []PublicItem{
		{ID: "reason", Title: translate("maintenance.reason_label"), Description: maintenance.Reason},
		{ID: "message", Title: translate("maintenance.message_label"), Description: maintenance.Message},
		{ID: "since", Title: translate("maintenance.since_label"), Description: maintenance.Since.Format(time.RFC3339), DateTime: maintenance.Since.Format(time.RFC3339)},
		{ID: "self-healing-enabled", Title: translate("maintenance.self_healing.enabled_label"), Description: translate(boolTranslationKey("maintenance.self_healing.enabled", maintenance.SelfHealing.Enabled))},
		{ID: "self-healing-exhausted", Title: translate("maintenance.self_healing.exhausted_label"), Description: translate(boolTranslationKey("maintenance.self_healing.exhausted", maintenance.SelfHealing.Exhausted))},
		{ID: "attempts", Title: translate("maintenance.attempts"), Description: strconv.Itoa(maintenance.SelfHealing.Attempts)},
		{ID: "last-attempt", Title: translate("maintenance.self_healing.last_attempt"), Description: optionalHealthTime(maintenance.SelfHealing.LastAttempt), DateTime: optionalHealthTime(maintenance.SelfHealing.LastAttempt)},
		{ID: "next-attempt", Title: translate("maintenance.self_healing.next_attempt"), Description: optionalHealthTime(maintenance.SelfHealing.NextAttempt), DateTime: optionalHealthTime(maintenance.SelfHealing.NextAttempt)},
	}
	return section
}

func boolTranslationKey(prefix string, value bool) string {
	if value {
		return prefix + ".yes"
	}
	return prefix + ".no"
}

func optionalHealthTime(value *time.Time) string {
	if value == nil {
		return "—"
	}
	return value.Format(time.RFC3339)
}

func humanMaintenanceHealth(maintenance *maintenanceHealth) string {
	if maintenance == nil {
		return ""
	}
	return fmt.Sprintf("Maintenance\n  Reason: %s\n  Message: %s\n  Since: %s\n  Self-healing enabled: %t\n  Self-healing exhausted: %t\n  Self-healing attempts: %d\n  Self-healing last attempt: %s\n  Self-healing next attempt: %s\n",
		maintenance.Reason, maintenance.Message, maintenance.Since.Format(time.RFC3339), maintenance.SelfHealing.Enabled,
		maintenance.SelfHealing.Exhausted, maintenance.SelfHealing.Attempts, optionalHealthTime(maintenance.SelfHealing.LastAttempt), optionalHealthTime(maintenance.SelfHealing.NextAttempt))
}

func flatMaintenanceHealth(maintenance *maintenanceHealth) string {
	if maintenance == nil {
		return ""
	}
	return fmt.Sprintf("maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\nmaintenance.self_healing.last_attempt: %s\nmaintenance.self_healing.next_attempt: %s\n",
		maintenance.Reason, maintenance.Message, maintenance.Since.Format(time.RFC3339), maintenance.SelfHealing.Enabled,
		maintenance.SelfHealing.Exhausted, maintenance.SelfHealing.Attempts, optionalHealthTime(maintenance.SelfHealing.LastAttempt), optionalHealthTime(maintenance.SelfHealing.NextAttempt))
}

func (s *Server) maintenanceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		diagnostic := isRestoreDiagnosticRoute(r)
		operationStatus := (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/backup/restore/status")
		s.restoreGateMu.Lock()
		if s.restoreMaintenance.Load() && !diagnostic && !operationStatus {
			s.restoreGateMu.Unlock()
			maintenance := s.HealthSnapshot().Maintenance
			if maintenance == nil {
				maintenance = &maintenanceHealth{Reason: "backup_restore", Message: "A backup restore is in progress", Since: time.Now().UTC()}
			}
			writeMaintenanceUnavailable(w, r, maintenance, s.options.MaintenanceRetryInterval)
			return
		}
		tracked := !s.restoreMaintenance.Load()
		if tracked {
			s.restoreRequests++
		}
		s.restoreGateMu.Unlock()
		if tracked {
			defer func() {
				s.restoreGateMu.Lock()
				s.restoreRequests--
				if s.restoreRequests == 0 && s.restoreRequestsChanged != nil {
					close(s.restoreRequestsChanged)
					s.restoreRequestsChanged = nil
				}
				s.restoreGateMu.Unlock()
			}()
		}
		result := s.HealthSnapshot()
		if result.Status != "maintenance" || result.Maintenance == nil {
			next.ServeHTTP(w, r)
			return
		}

		maintenance := result.Maintenance
		if maintenanceDatabaseUnavailable(r.Context(), maintenance, s.store) {
			if isMaintenanceDiagnosticRoute(r, s.adminPath) {
				next.ServeHTTP(w, r)
				return
			}
			writeMaintenanceUnavailable(w, r, maintenance, s.options.MaintenanceRetryInterval)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || (r.Method == http.MethodPost && r.URL.Path == "/dns-query") {
			next.ServeHTTP(w, r)
			return
		}
		writeMaintenanceUnavailable(w, r, maintenance, s.options.MaintenanceRetryInterval)
	})
}

func isRestoreDiagnosticRoute(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	return path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" || path == "/api/v1/server/healthz" || path == "/api/v1/server/healthz.txt" || path == "/favicon.ico" || path == "/manifest.json" || path == "/sw.js" || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/assets/")
}

func (s *Server) databaseSyncMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || s.store == nil {
			next.ServeHTTP(w, r)
			return
		}
		status := s.store.LocalMirrorStatus(r.Context())
		if !status.Recovering {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "5")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false, "error": "MAINTENANCE", "message": translateAdmin(r, "error.maintenance"),
				"details": map[string]any{"reason": "database_sync"},
			})
			return
		}
		http.Error(w, translateAdmin(r, "error.maintenance"), http.StatusServiceUnavailable)
	})
}

func maintenanceDatabaseUnavailable(ctx context.Context, maintenance *maintenanceHealth, store *storage.Store) bool {
	if maintenance == nil || maintenance.Reason != "database_connection" {
		return false
	}
	if store == nil {
		return true
	}
	probeContext, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	return store.Ping(probeContext) != nil
}

func isMaintenanceDiagnosticRoute(r *http.Request, adminPath string) bool {
	if r.Method == http.MethodGet && r.URL.Path == "/server/"+adminPath {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	path := r.URL.Path
	return path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" || path == "/api/v1/server/healthz" || path == "/api/v1/server/healthz.txt" || path == "/favicon.ico" || path == "/manifest.json" || path == "/sw.js" || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/assets/")
}

func writeMaintenanceUnavailable(w http.ResponseWriter, r *http.Request, maintenance *maintenanceHealth, retryInterval time.Duration) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", maintenance.Reason)
	if maintenance.SelfHealing.Enabled {
		retry := int(retryInterval.Seconds())
		if retry < 1 {
			retry = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "error": "MAINTENANCE", "message": translateAdmin(r, "error.maintenance"),
			"details": map[string]any{"reason": maintenance.Reason, "self_healing": maintenance.SelfHealing.Enabled},
		})
		return
	}
	http.Error(w, translateAdmin(r, "error.maintenance"), http.StatusServiceUnavailable)
}

func (s *Server) maintenanceDashboard(w http.ResponseWriter, r *http.Request) {
	result := s.HealthSnapshot()
	if result.Maintenance == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	language := preferredLanguage(r)
	maintenance := *result.Maintenance
	maintenance.Message = i18n.T(language, "maintenance.message."+maintenance.Reason)
	s.settingsMu.RLock()
	contactEmail := settingString(s.options.ServerSettings, "contact.admin.email")
	projectName := settingString(s.options.ServerSettings, "branding.title")
	s.settingsMu.RUnlock()
	if contactEmail == "" {
		contactEmail = settingString(s.options.ContactSettings, "contact.admin.email")
	}
	var content strings.Builder
	content.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(i18n.T(language, "maintenance.title")) + `</h1><p class="page-lead">` + html.EscapeString(i18n.T(language, "maintenance.lead")) + `</p></header>`)
	content.WriteString(`<section class="section-card" aria-labelledby="maintenance-diagnostics"><h2 id="maintenance-diagnostics">` + html.EscapeString(i18n.T(language, "maintenance.status.title")) + `</h2><dl>`)
	fmt.Fprintf(&content, `<dt>%s</dt><dd><code>%s</code></dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd><time datetime="%s">%s</time></dd>`, html.EscapeString(i18n.T(language, "maintenance.reason_label")), html.EscapeString(maintenance.Reason), html.EscapeString(i18n.T(language, "maintenance.message_label")), html.EscapeString(maintenance.Message), html.EscapeString(i18n.T(language, "maintenance.since_label")), maintenance.Since.Format(time.RFC3339), maintenance.Since.Format(time.RFC3339))
	if maintenance.SelfHealing.Exhausted {
		fmt.Fprintf(&content, `<dt>%s</dt><dd>%s</dd>`, html.EscapeString(i18n.T(language, "maintenance.recovery_label")), html.EscapeString(i18n.T(language, "maintenance.recovery.exhausted")))
	} else {
		fmt.Fprintf(&content, `<dt>%s</dt><dd>%s</dd>`, html.EscapeString(i18n.T(language, "maintenance.recovery_label")), html.EscapeString(i18n.T(language, "maintenance.recovery.retrying")))
	}
	fmt.Fprintf(&content, `<dt>%s</dt><dd>%d</dd>`, html.EscapeString(i18n.T(language, "maintenance.attempts")), maintenance.SelfHealing.Attempts)
	content.WriteString(`</dl></section><section class="section-card" aria-labelledby="maintenance-guidance"><h2 id="maintenance-guidance">` + html.EscapeString(i18n.T(language, "maintenance.guidance.title")) + `</h2>`)
	if maintenance.Reason == "database_connection" {
		content.WriteString(`<p>` + html.EscapeString(i18n.T(language, "maintenance.guidance.database")) + `</p>`)
	} else {
		content.WriteString(`<p>` + html.EscapeString(i18n.T(language, "maintenance.guidance.filesystem")) + `</p>`)
	}
	if contactEmail == "" {
		content.WriteString(`<p class="status-banner status-warning" role="status">` + html.EscapeString(i18n.T(language, "maintenance.contact_missing")) + `</p>`)
	}
	content.WriteString(`</section>`)
	if projectName == "" {
		projectName = "Casanon"
	}
	assetStamp := buildAssetStamp(s.options.Version, s.options.Commit)
	RenderAdminPage(w, r, AdminPageData{
		StatusCode: http.StatusServiceUnavailable, Title: i18n.T(language, "maintenance.title"), ProjectName: projectName,
		AdminPath: s.adminPath, Status: i18n.T(language, "health.status.maintenance"), Lang: language, Dir: i18n.Direction(language),
		FontSize: "medium", MaintenanceShell: true, AssetStamp: assetStamp,
		RuntimeAssetStamp: s.runtimeCSSAssetStamp(), Content: template.HTML(content.String()),
	})
}
