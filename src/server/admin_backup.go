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
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

var ErrBackupRestoreBusy = errors.New("backup restore could not stop writer before the shutdown timeout")

type BackupVersionAcknowledgementError struct {
	Warnings       []string
	ArchiveVersion string
}

func (e *BackupVersionAcknowledgementError) Error() string {
	return "acknowledge_version must exactly match the archive version"
}

// BackupAdminOperations is supplied by the application runtime. The server
// owns HTTP authentication, validation, and response behavior; the runtime
// owns backup storage, cryptography, configuration persistence, and restore.
type BackupAdminOperations interface {
	List(context.Context) ([]BackupAdminRecord, error)
	Detail(context.Context, string) (BackupAdminRecord, error)
	Create(context.Context, string) (BackupAdminRecord, error)
	Delete(context.Context, string) ([]string, error)
	Download(context.Context, string) (io.ReadCloser, string, int64, error)
	Test(context.Context, BackupAdminTestRequest) (BackupAdminTestResult, error)
	Restore(context.Context, BackupAdminRestoreRequest) (BackupAdminRestoreResult, error)
	Settings(context.Context) (map[string]any, error)
	SaveSettings(context.Context, map[string]any) (map[string]any, error)
	SetPassword(context.Context, int64, string, string) error
	RemovePassword(context.Context, int64, string) error
	ApplyRetention(context.Context) error
}

type BackupAdminRecord struct {
	ID        string `json:"id"`
	Filename  string `json:"filename"`
	Type      string `json:"type"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
	Encrypted bool   `json:"encrypted"`
	Status    string `json:"status"`
}

type BackupAdminTestRequest struct {
	BackupFile string `json:"backup_file,omitempty"`
	Password   string `json:"password,omitempty"`
}

type BackupAdminTestResult struct {
	Passed   bool             `json:"passed"`
	Results  []map[string]any `json:"results"`
	Warnings []string         `json:"warnings,omitempty"`
}

type BackupAdminRestoreRequest struct {
	BackupFile              string `json:"backup_file"`
	Password                string `json:"password,omitempty"`
	ScheduledBackupPassword string `json:"scheduled_backup_password,omitempty"`
	Confirm                 string `json:"confirm"`
	AcknowledgeVersion      string `json:"acknowledge_version,omitempty"`
}

type BackupAdminRestoreResult struct {
	Warnings []string `json:"warnings,omitempty"`
}

var backupCronPattern = regexp.MustCompile(`^\S+\s+\S+\s+\S+\s+\S+\s+\S+$`)
var backupSizePattern = regexp.MustCompile(`(?i)^[0-9]+(%|b|kb|mb|gb|tb|k|m|g|t)?$`)
var ErrBackupUnknownSetting = errors.New("unknown backup setting")

func (s *Server) adminBackupPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	ops := s.options.BackupAdmin
	if ops == nil {
		http.Error(w, translateAdmin(r, "admin.backup.error.operations_unavailable"), http.StatusServiceUnavailable)
		return
	}
	records, err := ops.List(r.Context())
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.backup.error.status_unavailable"), http.StatusServiceUnavailable)
		return
	}
	settings, settingsErr := ops.Settings(r.Context())
	if settingsErr != nil {
		http.Error(w, translateAdmin(r, "admin.backup.error.settings_unavailable"), http.StatusServiceUnavailable)
		return
	}
	settings = safeBackupSettings(settings)
	csrf := adminCSRFValue(r)
	var b strings.Builder
	t := func(key string) string { return html.EscapeString(translateAdmin(r, key)) }
	b.WriteString(`<header class="page-header"><h1 class="page-title">` + t("admin.backup.title") + `</h1><p class="page-lead">` + t("admin.backup.lead") + `</p></header>`)
	if message := backupPageMessageKey(r.URL.Query().Get("status")); message != "" {
		fmt.Fprintf(&b, `<p class="status-banner" role="status">%s</p>`, t(message))
	}
	b.WriteString(`<section class="section-card" aria-labelledby="backup-list-title"><h2 id="backup-list-title">` + t("admin.backup.available") + `</h2><div class="table-wrapper"><table class="data-table"><caption>` + t("admin.backup.caption") + `</caption><thead><tr><th scope="col">` + t("admin.backup.file") + `</th><th scope="col">` + t("admin.backup.type") + `</th><th scope="col">` + t("admin.backup.created") + `</th><th scope="col">` + t("admin.backup.size") + `</th><th scope="col">` + t("admin.backup.encryption") + `</th><th scope="col">` + t("admin.backup.actions") + `</th></tr></thead><tbody>`)
	if len(records) == 0 {
		b.WriteString(`<tr><td colspan="6">` + t("admin.backup.empty") + `</td></tr>`)
	}
	for _, record := range records {
		id := url.PathEscape(record.ID)
		cipherState := t("admin.backup.unencrypted")
		if record.Encrypted {
			cipherState = t("admin.backup.encrypted")
		}
		fmt.Fprintf(&b, `<tr><th scope="row">%s</th><td>%s</td><td>%s</td><td>%d %s</td><td>%s</td><td><form method="post" action="/server/%s/backup/test"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="backup_file" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form><form method="post" action="/server/%s/backup/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="delete-confirm-%s">%s</label><input id="delete-confirm-%s" name="confirm" required><button class="btn btn-secondary" type="submit">%s</button></form></td></tr>`, html.EscapeString(record.Filename), html.EscapeString(record.Type), html.EscapeString(record.CreatedAt), record.Size, t("admin.backup.bytes"), cipherState, html.EscapeString(s.adminPath), html.EscapeString(csrf), html.EscapeString(record.Filename), t("admin.backup.verify"), html.EscapeString(s.adminPath), id, html.EscapeString(csrf), html.EscapeString(record.ID), t("admin.backup.confirm_delete"), html.EscapeString(record.ID), t("admin.backup.delete"))
	}
	b.WriteString(`</tbody></table></div></section><section class="section-card" aria-labelledby="backup-actions-title"><h2 id="backup-actions-title">` + t("admin.backup.create_verify") + `</h2><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/backup"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="create-password">` + t("admin.backup.password_optional") + `</label><input id="create-password" type="password" name="password" autocomplete="new-password"><button class="btn btn-primary" type="submit">` + t("admin.backup.create") + `</button></form><form class="stack" method="post" action="/server/` + html.EscapeString(s.adminPath) + `/backup/test"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="backup-test-password">` + t("admin.backup.password_encrypted") + `</label><input id="backup-test-password" type="password" name="password" autocomplete="current-password"><button class="btn btn-secondary" type="submit">` + t("admin.backup.verify_restore_set") + `</button></form></section>`)
	fmt.Fprintf(&b, `<section class="section-card" aria-labelledby="backup-settings-title"><h2 id="backup-settings-title">%s</h2><form method="post" action="/server/%s/backup/settings"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="backup.enabled" value="0"><label><input type="checkbox" name="backup.enabled" value="true" %s> %s</label><input type="hidden" name="backup.hourly_enabled" value="0"><label><input type="checkbox" name="backup.hourly_enabled" value="true" %s> %s</label><label for="backup-schedule">%s</label><input id="backup-schedule" name="backup.schedule" value="%s"><label for="backup-max">%s</label><input id="backup-max" type="number" min="1" max="365" name="backup.retention.max_backups" value="%s"><label for="backup-weekly">%s</label><input id="backup-weekly" type="number" min="0" max="52" name="backup.retention.keep_weekly" value="%s"><label for="backup-monthly">%s</label><input id="backup-monthly" type="number" min="0" max="12" name="backup.retention.keep_monthly" value="%s"><label for="backup-yearly">%s</label><input id="backup-yearly" type="number" min="0" max="10" name="backup.retention.keep_yearly" value="%s"><label for="backup-size">%s</label><input id="backup-size" name="backup.retention.max_total_size" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form><p>%s: %s</p><form method="post" action="/server/%s/backup/password"><input type="hidden" name="csrf_token" value="%s"><label for="backup-current-password">%s</label><input id="backup-current-password" type="password" name="current_password" autocomplete="current-password" required><label for="backup-password">%s</label><input id="backup-password" type="password" name="password" autocomplete="new-password" required><label for="backup-confirm-password">%s</label><input id="backup-confirm-password" type="password" name="confirm_password" autocomplete="new-password" required><button class="btn btn-secondary" type="submit">%s</button></form><form method="post" action="/server/%s/backup/password/remove"><input type="hidden" name="csrf_token" value="%s"><label for="backup-remove-password">%s</label><input id="backup-remove-password" type="password" name="current_password" autocomplete="current-password" required><button class="btn btn-secondary" type="submit">%s</button></form></section>`, t("admin.backup.settings"), html.EscapeString(s.adminPath), html.EscapeString(csrf), checkedBackup(settings, "backup", "enabled"), t("admin.backup.enable_daily"), checkedBackup(settings, "backup", "hourly_enabled"), t("admin.backup.enable_hourly"), t("admin.backup.schedule"), value(settings, "backup", "schedule"), t("admin.backup.daily_keep"), value(settings, "backup", "retention", "max_backups"), t("admin.backup.weekly_keep"), value(settings, "backup", "retention", "keep_weekly"), t("admin.backup.monthly_keep"), value(settings, "backup", "retention", "keep_monthly"), t("admin.backup.yearly_keep"), value(settings, "backup", "retention", "keep_yearly"), t("admin.backup.max_size"), value(settings, "backup", "retention", "max_total_size"), t("admin.backup.save_settings"), t("admin.backup.encryption"), t("admin.backup.enabled_state"), html.EscapeString(s.adminPath), html.EscapeString(csrf), t("admin.backup.current_admin_password"), t("admin.backup.set_encryption_password"), t("admin.backup.confirm_encryption_password"), t("admin.backup.set_password"), html.EscapeString(s.adminPath), html.EscapeString(csrf), t("admin.backup.current_admin_password"), t("admin.backup.remove_password"))
	b.WriteString(`<section class="section-card" aria-labelledby="backup-restore-title"><h2 id="backup-restore-title">` + t("admin.backup.restore") + `</h2><p>` + t("admin.backup.restore_warning") + `</p><form method="post" action="/server/` + html.EscapeString(s.adminPath) + `/backup/restore"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="restore-file">` + t("admin.backup.filename") + `</label><input id="restore-file" name="backup_file" required><label for="restore-password">` + t("admin.backup.archive_password") + `</label><input id="restore-password" type="password" name="password" autocomplete="current-password"><label for="restore-new-password">` + t("admin.backup.new_scheduled_password") + `</label><input id="restore-new-password" type="password" name="scheduled_backup_password" autocomplete="new-password"><label for="restore-confirm">` + t("admin.backup.type_restore") + `</label><input id="restore-confirm" name="confirm" required><button class="btn btn-secondary" type="submit">` + t("admin.backup.restore") + `</button></form></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.backup.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "backup", Content: template.HTML(b.String())})
}

func (s *Server) adminBackupListAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	records, err := ops.List(r.Context())
	if err != nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"backups": records}})
}

func (s *Server) adminBackupDetailAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	record, err := ops.Detail(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrBackupNotFound) {
		backupFailure(w, "NOT_FOUND", http.StatusNotFound)
		return
	}
	if err != nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": record})
}

func (s *Server) adminBackupCreateAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	if r.Body != nil && r.ContentLength != 0 && !decodeBackupJSON(w, r, &input) {
		return
	}
	record, err := ops.Create(r.Context(), input.Password)
	if err != nil {
		backupFailure(w, "BACKUP_CREATE_FAILED", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": record})
}

func (s *Server) adminBackupDeleteAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	dependents, err := ops.Delete(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrBackupBaseInUse) {
		writeJSON(w, http.StatusConflict, apiError("BACKUP_BASE_IN_USE", strings.Join(dependents, ", ")))
		return
	}
	if errors.Is(err, ErrBackupNotFound) {
		backupFailure(w, "NOT_FOUND", http.StatusNotFound)
		return
	}
	if err != nil {
		backupFailure(w, "BACKUP_DELETE_FAILED", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"deleted": true}})
}

func (s *Server) adminBackupDownloadAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	file, name, size, err := ops.Download(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrBackupNotFound) {
		backupFailure(w, "NOT_FOUND", http.StatusNotFound)
		return
	}
	if err != nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			slog.Warn("close backup download", "name", name, "error", err)
		}
	}()
	contentType := "application/gzip"
	if strings.HasSuffix(name, ".enc") {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, file)
}

func (s *Server) adminBackupTestAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	var request BackupAdminTestRequest
	if !decodeBackupJSON(w, r, &request) {
		return
	}
	if err := validateBackupFile(request.BackupFile, true); err != nil {
		backupFailure(w, "VALIDATION_FAILED", http.StatusUnprocessableEntity)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	result, err := ops.Test(r.Context(), request)
	if err != nil {
		backupFailure(w, "BACKUP_TEST_FAILED", http.StatusUnprocessableEntity)
		return
	}
	status := http.StatusOK
	if !result.Passed {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, map[string]any{"ok": result.Passed, "data": result})
}

func (s *Server) adminBackupRestoreAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	var request BackupAdminRestoreRequest
	if !decodeBackupJSON(w, r, &request) {
		return
	}
	if strings.HasSuffix(request.BackupFile, ".enc") && request.ScheduledBackupPassword == "" {
		backupFailure(w, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", http.StatusBadRequest)
		return
	}
	if err := validateRestoreRequest(request); err != nil {
		backupFailure(w, "VALIDATION_FAILED", http.StatusBadRequest)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	result, err := ops.Restore(r.Context(), request)
	if err != nil {
		var acknowledgementErr *BackupVersionAcknowledgementError
		if errors.As(err, &acknowledgementErr) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": acknowledgementErr.Error(), "field": "acknowledge_version", "warnings": acknowledgementErr.Warnings})
			return
		}
		if errors.Is(err, ErrBackupRestoreBusy) {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "RESTORE_BUSY", "message": err.Error()})
			return
		}
		backupFailure(w, "RESTORE_FAILED", http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": result})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (s *Server) adminBackupRestoreStatusAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	if s.options.BackupRestoreStatus == nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	status, err := s.options.BackupRestoreStatus(r.Context())
	if err != nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": status})
}

func (s *Server) adminBackupSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		settings, err := ops.Settings(r.Context())
		if err != nil {
			backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": safeBackupSettings(settings)}})
		return
	}
	var settings map[string]any
	if !decodeBackupJSON(w, r, &settings) {
		return
	}
	if containsBackupDerivedSetting(settings) {
		backupFailure(w, "VALIDATION_FAILED", http.StatusBadRequest)
		return
	}
	if err := validateBackupSettings(settings); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, ErrBackupUnknownSetting) {
			status = http.StatusBadRequest
		}
		backupFailure(w, "VALIDATION_FAILED", status)
		return
	}
	updated, err := ops.SaveSettings(r.Context(), settings)
	if err != nil {
		backupFailure(w, "SETTINGS_WRITE_FAILED", http.StatusServiceUnavailable)
		return
	}
	if err := ops.ApplyRetention(r.Context()); err != nil {
		backupFailure(w, "RETENTION_FAILED", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": safeBackupSettings(updated)}})
}

func (s *Server) adminBackupCreatePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	_, err := ops.Create(r.Context(), r.FormValue("password"))
	if err != nil {
		http.Error(w, "Backup could not be created.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup", http.StatusSeeOther)
}
func (s *Server) adminBackupTestPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	request := BackupAdminTestRequest{BackupFile: r.FormValue("backup_file"), Password: r.FormValue("password")}
	if validateBackupFile(request.BackupFile, true) != nil {
		http.Error(w, "A valid backup filename is required.", http.StatusBadRequest)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	result, err := ops.Test(r.Context(), request)
	if err != nil || !result.Passed {
		http.Redirect(w, r, "/server/"+s.adminPath+"/backup?status=test-failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup?status=test-passed", http.StatusSeeOther)
}
func (s *Server) adminBackupRestorePage(w http.ResponseWriter, r *http.Request) {
	language := preferredLanguage(r)
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	request := BackupAdminRestoreRequest{BackupFile: r.FormValue("backup_file"), Password: r.FormValue("password"), ScheduledBackupPassword: r.FormValue("scheduled_backup_password"), Confirm: r.FormValue("confirm"), AcknowledgeVersion: r.FormValue("acknowledge_version")}
	if err := validateRestoreRequest(request); err != nil {
		http.Error(w, "Provide the backup filename, required passwords, and type RESTORE.", http.StatusBadRequest)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if _, err := ops.Restore(r.Context(), request); err != nil {
		var acknowledgementErr *BackupVersionAcknowledgementError
		if errors.As(err, &acknowledgementErr) {
			var body strings.Builder
			body.WriteString(`<header class="page-header"><h1 class="page-title">Confirm backup version</h1></header><section class="section-card" aria-labelledby="backup-version-warning"><h2 id="backup-version-warning">Backup version warning</h2><ul>`)
			for _, warning := range acknowledgementErr.Warnings {
				fmt.Fprintf(&body, `<li>%s</li>`, html.EscapeString(warning))
			}
			fmt.Fprintf(&body, `</ul><p>Enter the archive version shown below to acknowledge the warning. Re-enter archive and scheduled backup passwords if required.</p><form class="stack" method="post" action="/server/%s/backup/restore"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="backup_file" value="%s"><input type="hidden" name="confirm" value="RESTORE"><label for="acknowledge-version">Archive version</label><input id="acknowledge-version" name="acknowledge_version" value="%s" required><label for="restore-password">Archive password</label><input id="restore-password" type="password" name="password" autocomplete="current-password"><label for="restore-scheduled-password">New scheduled backup password</label><input id="restore-scheduled-password" type="password" name="scheduled_backup_password" autocomplete="new-password"><button class="btn btn-primary" type="submit">Restore</button></form></section>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(request.BackupFile), html.EscapeString(acknowledgementErr.ArchiveVersion))
			s.renderAdminPage(w, r, admin, AdminPageData{Title: "Confirm backup version", Content: template.HTML(body.String())})
			return
		}
		if errors.Is(err, ErrBackupRestoreBusy) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, "Restore could not be started.", http.StatusServiceUnavailable)
		return
	}
	title := i18n.T(language, "backup.restore.accepted.title")
	message := i18n.T(language, "backup.restore.accepted.message")
	content := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">%s</h1></header><section class="section-card" aria-labelledby="backup-restore-accepted-title"><h2 id="backup-restore-accepted-title">%s</h2><p>%s</p></section>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(message))
	refreshURL := "/server/" + adminPathSegment(s.adminPath) + "/backup"
	if _, ok := validatePreference("lang", r.URL.Query().Get("lang")); ok {
		query := url.Values{"lang": {language}}
		refreshURL += "?" + query.Encode()
	}
	s.renderAdminPage(w, r, admin, AdminPageData{
		StatusCode: http.StatusAccepted, Title: title, Username: admin.Username, Version: s.options.Version,
		Lang: language, Dir: i18n.Direction(language), AdminPath: s.adminPath, ActiveNav: "backup", Status: "maintenance", MetaRefreshAfter: 5,
		MetaRefreshURL: refreshURL, Content: template.HTML(content),
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}
func (s *Server) adminBackupSettingsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	values := map[string]any{"backup": map[string]any{"enabled": formBool(r, "backup.enabled"), "hourly_enabled": formBool(r, "backup.hourly_enabled"), "schedule": r.FormValue("backup.schedule"), "retention": map[string]any{"max_backups": r.FormValue("backup.retention.max_backups"), "keep_weekly": r.FormValue("backup.retention.keep_weekly"), "keep_monthly": r.FormValue("backup.retention.keep_monthly"), "keep_yearly": r.FormValue("backup.retention.keep_yearly"), "max_total_size": r.FormValue("backup.retention.max_total_size")}}}
	if validateBackupSettings(values) != nil {
		http.Error(w, "Backup settings are invalid.", http.StatusUnprocessableEntity)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if _, err := ops.SaveSettings(r.Context(), values); err != nil {
		http.Error(w, "Backup settings could not be saved.", http.StatusServiceUnavailable)
		return
	}
	if err := ops.ApplyRetention(r.Context()); err != nil {
		http.Error(w, "Backup retention could not be applied.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup", http.StatusSeeOther)
}
func (s *Server) adminBackupPasswordPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	password, confirm := r.FormValue("password"), r.FormValue("confirm_password")
	if password == "" || password != confirm {
		http.Error(w, "The password and confirmation must match.", http.StatusUnprocessableEntity)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := ops.SetPassword(r.Context(), admin.ID, password, r.FormValue("current_password")); err != nil {
		http.Error(w, "The backup password could not be saved.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup", http.StatusSeeOther)
}
func (s *Server) adminBackupPasswordRemovePage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	if err := ops.RemovePassword(r.Context(), admin.ID, r.FormValue("current_password")); err != nil {
		backupFailure(w, "COMPLIANCE_REQUIRES_ENCRYPTION", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup", http.StatusSeeOther)
}

func (s *Server) adminBackupDeletePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if r.FormValue("confirm") != id {
		http.Error(w, "Type the backup ID to confirm deletion.", http.StatusBadRequest)
		return
	}
	ops, ok := s.backupOps(w)
	if !ok {
		http.Error(w, "Backup operations are unavailable.", http.StatusServiceUnavailable)
		return
	}
	dependents, err := ops.Delete(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrBackupBaseInUse) {
			backupFailure(w, "BACKUP_BASE_IN_USE", http.StatusConflict)
			return
		}
		if errors.Is(err, ErrBackupNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "Backup could not be deleted.", http.StatusServiceUnavailable)
		return
	}
	_ = dependents
	http.Redirect(w, r, "/server/"+s.adminPath+"/backup", http.StatusSeeOther)
}

var ErrBackupNotFound = errors.New("backup not found")
var ErrBackupBaseInUse = errors.New("backup is a base for a retained incremental")

func (s *Server) backupOps(w http.ResponseWriter) (BackupAdminOperations, bool) {
	if s.options.BackupAdmin == nil {
		backupFailure(w, "BACKUP_UNAVAILABLE", http.StatusServiceUnavailable)
		return nil, false
	}
	return s.options.BackupAdmin, true
}
func backupFailure(w http.ResponseWriter, code string, status int) {
	writeJSON(w, status, apiError(code, "The backup operation could not be completed."))
}
func backupPageMessageKey(status string) string {
	switch status {
	case "created":
		return "admin.backup.message.created"
	case "failed":
		return "admin.backup.message.failed"
	case "test-passed":
		return "admin.backup.message.test_passed"
	case "test-failed":
		return "admin.backup.message.test_failed"
	default:
		return ""
	}
}
func decodeBackupJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(value) != nil || dec.Decode(new(any)) != io.EOF {
		backupFailure(w, "INVALID_JSON", http.StatusBadRequest)
		return false
	}
	return true
}
func validateBackupFile(file string, allowEmpty bool) error {
	if file == "" && allowEmpty {
		return nil
	}
	if file == "" || len(file) > 255 || strings.ContainsAny(file, `/\\`) || strings.ContainsRune(file, 0) || file == "." || file == ".." {
		return errors.New("invalid backup filename")
	}
	return nil
}
func validateRestoreRequest(r BackupAdminRestoreRequest) error {
	if validateBackupFile(r.BackupFile, false) != nil || r.Confirm != "RESTORE" {
		return errors.New("invalid restore confirmation")
	}
	if strings.HasSuffix(r.BackupFile, ".enc") && (r.Password == "" || r.ScheduledBackupPassword == "") {
		return errors.New("encrypted restore requires both passwords")
	}
	return nil
}
func validateBackupSettings(input map[string]any) error {
	if len(input) == 0 {
		return errors.New("empty settings")
	}
	for section, raw := range input {
		if section != "backup" {
			return ErrBackupUnknownSetting
		}
		fields, ok := raw.(map[string]any)
		if !ok {
			return errors.New("invalid settings")
		}
		for key, value := range fields {
			switch key {
			case "enabled", "hourly_enabled":
				if _, ok := value.(bool); !ok {
					return errors.New("invalid setting")
				}
			case "schedule":
				v, ok := value.(string)
				if !ok || !backupCronPattern.MatchString(v) {
					return errors.New("invalid schedule")
				}
			case "retention":
				values, ok := value.(map[string]any)
				if !ok {
					return errors.New("invalid retention")
				}
				for k, v := range values {
					limits := map[string]int{"max_backups": 365, "keep_weekly": 52, "keep_monthly": 12, "keep_yearly": 10}
					max, exists := limits[k]
					if !exists {
						if k != "max_total_size" {
							return ErrBackupUnknownSetting
						}
						size, ok := v.(string)
						if !ok || !validBackupSize(size) {
							return errors.New("invalid size")
						}
						continue
					}
					n, err := numericSetting(v)
					min := 0
					if k == "max_backups" {
						min = 1
					}
					if err != nil || n < min || n > max {
						return errors.New("invalid retention count")
					}
				}
			default:
				return ErrBackupUnknownSetting
			}
		}
	}
	return nil
}
func numericSetting(v any) (int, error) {
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, errors.New("not integer")
		}
		return int(n), nil
	case string:
		return strconv.Atoi(n)
	default:
		return 0, errors.New("not numeric")
	}
}
func checkedBackup(settings map[string]any, keys ...string) string {
	if nestedBool(settings, keys...) {
		return "checked"
	}
	return ""
}
func nestedBool(m map[string]any, keys ...string) bool {
	value := nestedValue(m, keys...)
	b, _ := value.(bool)
	return b
}
func value(m map[string]any, keys ...string) string {
	v := nestedValue(m, keys...)
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
func nestedValue(m map[string]any, keys ...string) any {
	var current any = m
	for _, key := range keys {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[key]
	}
	return current
}
func safeBackupSettings(settings map[string]any) map[string]any {
	result := make(map[string]any, len(settings))
	for key, value := range settings {
		if strings.EqualFold(key, "password") {
			continue
		}
		if nested, ok := value.(map[string]any); ok {
			result[key] = safeBackupSettings(nested)
			continue
		}
		result[key] = value
	}
	return result
}
func formBool(r *http.Request, name string) bool {
	for _, value := range r.Form[name] {
		if value == "true" {
			return true
		}
	}
	return false
}
func validBackupSize(value string) bool {
	value = strings.TrimSpace(value)
	switch strings.ToLower(value) {
	case "0", "false", "no", "disable", "disabled", "off", "none":
		return true
	}
	return backupSizePattern.MatchString(value)
}
func containsBackupDerivedSetting(input map[string]any) bool {
	for section, value := range input {
		if section != "backup" {
			continue
		}
		fields, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if _, exists := fields["encryption"]; exists {
			return true
		}
	}
	return false
}
