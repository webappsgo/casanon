package server

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

const maxLogReadBytes = 8 << 20

var logSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)("(?:authorization|cookie|password|secret|token)"\s*:\s*")[^"]*(")`),
	regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,"]+`),
	regexp.MustCompile(`(?i)((?:authorization|cookie|password|secret|token)\s*[:=]\s*)[^\s,&"]+`),
}

var logTimestampPattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})`)

type adminLogEntry struct {
	Time    string `json:"time"`
	Message string `json:"message"`
}

type adminLogFile struct {
	Type    string    `json:"type"`
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Updated time.Time `json:"updated"`
}

var adminLogNames = map[string]string{
	"access": "access.log", "error": "error.log", "audit": "audit.log", "security": "security.log", "debug": "debug.log",
}

func (s *Server) adminLogPath(kind string) (string, error) {
	name, ok := s.adminLogFileName(kind)
	if !ok {
		return "", os.ErrNotExist
	}
	if s.options.LogDir == "" {
		return "", os.ErrNotExist
	}
	path := filepath.Join(s.options.LogDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("log file is not a regular file")
	}
	return path, nil
}

func (s *Server) adminLogFileName(kind string) (string, bool) {
	name, ok := adminLogNames[kind]
	if !ok {
		return "", false
	}
	if configured, exists := s.options.LogFiles[kind]; exists {
		name = configured
	}
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00\r\n") {
		return "", false
	}
	return name, true
}

func (s *Server) listAdminLogs() []adminLogFile {
	files := make([]adminLogFile, 0, len(adminLogNames))
	for kind := range adminLogNames {
		name, ok := s.adminLogFileName(kind)
		if !ok {
			continue
		}
		path, err := s.adminLogPath(kind)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		files = append(files, adminLogFile{Type: kind, Name: name, Size: info.Size(), Updated: info.ModTime().UTC()})
	}
	slices.SortFunc(files, func(left, right adminLogFile) int { return strings.Compare(left.Type, right.Type) })
	return files
}

func (s *Server) readAdminLog(kind string) ([]adminLogEntry, error) {
	path, err := s.adminLogPath(kind)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	start := int64(0)
	if info.Size() > maxLogReadBytes {
		start = info.Size() - maxLogReadBytes
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(io.LimitReader(file, maxLogReadBytes))
	if start > 0 {
		if _, err := reader.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	}
	entries := make([]adminLogEntry, 0)
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" {
			line = redactLogMessage(line)
			entries = append(entries, adminLogEntry{Time: logEntryTime(line), Message: line})
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	for left, right := 0, len(entries)-1; left < right; left, right = left+1, right-1 {
		entries[left], entries[right] = entries[right], entries[left]
	}
	return entries, nil
}

func logEntryTime(line string) string {
	var value struct {
		Time string `json:"time"`
	}
	if json.Unmarshal([]byte(line), &value) == nil {
		if parsed, err := time.Parse(time.RFC3339Nano, value.Time); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	if timestamp := logTimestampPattern.FindString(line); timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, timestamp); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	if start := strings.IndexByte(line, '['); start >= 0 {
		if end := strings.IndexByte(line[start+1:], ']'); end >= 0 {
			if parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", line[start+1:start+1+end]); err == nil {
				return parsed.UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return ""
}

func redactLogMessage(message string) string {
	for _, pattern := range logSecretPatterns {
		message = pattern.ReplaceAllString(message, `${1}[REDACTED]${2}`)
	}
	return message
}

func parseLogQuery(r *http.Request) (int, int, string, time.Time, time.Time, error) {
	query := r.URL.Query()
	limit := 100
	if raw := query.Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			return 0, 0, "", time.Time{}, time.Time{}, errors.New("limit must be from 1 to 500")
		}
		limit = value
	}
	offset := 0
	if cursor := query.Get("cursor"); cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		value, parseErr := strconv.Atoi(string(decoded))
		if err != nil || parseErr != nil || value < 0 {
			return 0, 0, "", time.Time{}, time.Time{}, errors.New("cursor is invalid")
		}
		offset = value
	}
	search := query.Get("q")
	if len(search) > 256 {
		return 0, 0, "", time.Time{}, time.Time{}, errors.New("q must be at most 256 characters")
	}
	parseTime := func(name string) (time.Time, error) {
		value := query.Get(name)
		if value == "" {
			return time.Time{}, nil
		}
		parsed, err := time.Parse(time.RFC3339, value)
		return parsed.UTC(), err
	}
	since, err := parseTime("since")
	if err != nil {
		return 0, 0, "", time.Time{}, time.Time{}, errors.New("since must be an RFC3339 timestamp")
	}
	until, err := parseTime("until")
	if err != nil {
		return 0, 0, "", time.Time{}, time.Time{}, errors.New("until must be an RFC3339 timestamp")
	}
	if !since.IsZero() && !until.IsZero() && !until.After(since) {
		return 0, 0, "", time.Time{}, time.Time{}, errors.New("until must be after since")
	}
	return limit, offset, search, since, until, nil
}

func filterLogEntries(entries []adminLogEntry, search string, since, until time.Time) []adminLogEntry {
	filtered := make([]adminLogEntry, 0, len(entries))
	for _, entry := range entries {
		if search != "" && !strings.Contains(strings.ToLower(entry.Message), strings.ToLower(search)) {
			continue
		}
		if !since.IsZero() || !until.IsZero() {
			parsed, err := time.Parse(time.RFC3339Nano, entry.Time)
			if err != nil || (!since.IsZero() && parsed.Before(since)) || (!until.IsZero() && !parsed.Before(until)) {
				continue
			}
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func pageLogEntries(entries []adminLogEntry, offset, limit int) ([]adminLogEntry, string) {
	if offset >= len(entries) {
		return []adminLogEntry{}, ""
	}
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	next := ""
	if end < len(entries) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return entries[offset:end], next
}

func (s *Server) adminLogListAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"logs": s.listAdminLogs()}})
}

func (s *Server) adminLogEntriesAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	kind := r.PathValue("type")
	if _, ok := adminLogNames[kind]; !ok {
		writeJSON(w, http.StatusNotFound, apiError("LOG_NOT_FOUND", "The requested log does not exist."))
		return
	}
	limit, offset, search, since, until, err := parseLogQuery(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_QUERY", err.Error()))
		return
	}
	entries, err := s.readAdminLog(kind)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, apiError("LOG_NOT_FOUND", "The requested log file is unavailable."))
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("LOG_READ_FAILED", "The log file could not be read."))
		return
	}
	filtered := filterLogEntries(entries, search, since, until)
	page, next := pageLogEntries(filtered, offset, limit)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": page, "next_cursor": next}})
}

func (s *Server) adminLogDownloadAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	s.writeAdminLogDownload(w, r)
}

func (s *Server) adminLogClearAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	kind := r.PathValue("type")
	if kind == "audit" {
		writeJSON(w, http.StatusForbidden, apiError("FORBIDDEN", "The audit log is append-only."))
		return
	}
	if err := s.clearAdminLog(kind); err != nil {
		writeJSON(w, http.StatusNotFound, apiError("LOG_NOT_FOUND", "The requested log file is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"cleared": kind}})
}

func (s *Server) adminLogDetailPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.adminLogsPage(w, r, admin, r.PathValue("type"))
}

func (s *Server) adminLogsPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, selected string) {
	if selected == "" {
		requested := r.URL.Query().Get("type")
		if _, ok := adminLogNames[requested]; ok {
			selected = requested
		}
	}
	if selected != "" {
		if _, ok := adminLogNames[selected]; !ok {
			http.NotFound(w, r)
			return
		}
	}
	files := s.listAdminLogs()
	if selected == "" && len(files) > 0 {
		selected = files[0].Type
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.logs.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.logs.lead")) + `</p></header>`)
	fmt.Fprintf(&body, `<form method="get" action="/server/%s/logs"><label for="log-type">%s</label><select class="input" id="log-type" name="type">`, html.EscapeString(s.adminPath), html.EscapeString(translateAdmin(r, "admin.logs.type")))
	for _, file := range files {
		selectedAttr := ""
		if selected == file.Type {
			selectedAttr = ` selected`
		}
		fmt.Fprintf(&body, `<option value="%s"%s>%s (%d %s)</option>`, html.EscapeString(file.Type), selectedAttr, html.EscapeString(translateAdmin(r, "admin.logs.kind."+file.Type)), file.Size, html.EscapeString(translateAdmin(r, "admin.logs.bytes")))
	}
	body.WriteString(`</select><button class="btn btn-secondary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.logs.view")) + `</button></form>`)
	if len(files) == 0 {
		body.WriteString(`<p class="status-banner" role="status">` + html.EscapeString(translateAdmin(r, "admin.logs.empty_files")) + `</p>`)
	}
	if selected != "" {
		limit, offset, search, since, until, err := parseLogQuery(r)
			if err != nil {
				http.Error(w, translateAdmin(r, "admin.logs.error.query"), http.StatusBadRequest)
			return
		}
		entries, err := s.readAdminLog(selected)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			http.Error(w, translateAdmin(r, "admin.logs.error.read"), http.StatusInternalServerError)
			return
		}
		filtered := filterLogEntries(entries, search, since, until)
		page, next := pageLogEntries(filtered, offset, limit)
		pageCount := (len(filtered) + limit - 1) / limit
		if pageCount == 0 {
			pageCount = 1
		}
		pageNumber := offset/limit + 1
		fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><form method="get"><label for="log-search">%s</label><input class="input" id="log-search" name="q" value="%s"><label for="log-limit">%s</label><select class="input" id="log-limit" name="limit">`, html.EscapeString(translateAdmin(r, "admin.logs.kind."+selected)), html.EscapeString(translateAdmin(r, "admin.logs.search")), html.EscapeString(search), html.EscapeString(translateAdmin(r, "admin.logs.entries")))
		for _, count := range []int{50, 100, 250, 500} {
			selectedAttr := ""
			if limit == count {
				selectedAttr = ` selected`
			}
			fmt.Fprintf(&body, `<option value="%d"%s>%d</option>`, count, selectedAttr, count)
		}
		body.WriteString(`</select><label for="log-since">` + html.EscapeString(translateAdmin(r, "admin.logs.since_utc")) + `</label><input class="input" id="log-since" name="since" value="` + html.EscapeString(r.URL.Query().Get("since")) + `"><label for="log-until">` + html.EscapeString(translateAdmin(r, "admin.logs.until_utc")) + `</label><input class="input" id="log-until" name="until" value="` + html.EscapeString(r.URL.Query().Get("until")) + `"><button class="btn btn-primary" type="submit">` + html.EscapeString(translateAdmin(r, "admin.logs.filter")) + `</button></form><ol class="log-entries">`)
		if len(page) == 0 {
			body.WriteString(`<li>` + html.EscapeString(translateAdmin(r, "admin.logs.empty_entries")) + `</li>`)
		}
		for _, entry := range page {
			fmt.Fprintf(&body, `<li><time datetime="%s">%s</time><pre>%s</pre></li>`, html.EscapeString(entry.Time), html.EscapeString(entry.Time), html.EscapeString(entry.Message))
		}
		body.WriteString(`</ol>`)
		if offset > 0 {
			query := r.URL.Query()
			previousOffset := offset - limit
			if previousOffset < 0 {
				previousOffset = 0
			}
			query.Set("cursor", base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(previousOffset))))
			fmt.Fprintf(&body, `<a href="?%s">&lt; %s</a> `, html.EscapeString(query.Encode()), html.EscapeString(translateAdmin(r, "admin.logs.previous")))
		}
		pageLabel := strings.NewReplacer("{page}", strconv.Itoa(pageNumber), "{total}", strconv.Itoa(pageCount)).Replace(translateAdmin(r, "admin.logs.page_count"))
		fmt.Fprintf(&body, `<span>%s</span>`, html.EscapeString(pageLabel))
		if next != "" {
			query := r.URL.Query()
			query.Set("cursor", next)
			fmt.Fprintf(&body, ` <a href="?%s">%s &gt;</a>`, html.EscapeString(query.Encode()), html.EscapeString(translateAdmin(r, "admin.logs.next")))
		}
		fmt.Fprintf(&body, `<p><a href="/server/%s/logs/%s/download">%s</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(selected), html.EscapeString(translateAdmin(r, "admin.logs.download")))
		if selected != "audit" {
			fmt.Fprintf(&body, `<form method="post" action="/server/%s/logs/%s/clear"><input type="hidden" name="csrf_token" value="%s"><label for="log-confirm">%s</label><input class="input" id="log-confirm" name="confirm" required><button class="btn btn-danger" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(selected), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.logs.confirm_clear")), html.EscapeString(translateAdmin(r, "admin.logs.clear")))
		}
		body.WriteString(`</section>`)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.logs.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "logs", Status: translateAdmin(r, "admin.logs.status"), Content: template.HTML(body.String())})
}

func (s *Server) adminLogDownload(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	s.writeAdminLogDownload(w, r)
}

func (s *Server) writeAdminLogDownload(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("type")
	path, err := s.adminLogPath(kind)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	name, _ := s.adminLogFileName(kind)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, path)
}

func (s *Server) adminLogClear(w http.ResponseWriter, r *http.Request) {
	_, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	kind := r.PathValue("type")
	if kind == "audit" {
		http.Error(w, translateAdmin(r, "admin.logs.error.audit_append_only"), http.StatusForbidden)
		return
	}
	if r.FormValue("confirm") != "CLEAR" {
		http.Error(w, translateAdmin(r, "admin.logs.error.confirm_clear"), http.StatusUnprocessableEntity)
		return
	}
	if err := s.clearAdminLog(kind); err != nil {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/logs/"+kind, http.StatusSeeOther)
}

func (s *Server) clearAdminLog(kind string) error {
	path, err := s.adminLogPath(kind)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	return file.Close()
}
