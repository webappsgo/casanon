package server

import (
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

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminSecurityPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, newToken, message string) {
	masked := s.operatorTokenDisplay()
	if masked == "" {
		masked = "Unavailable"
	}
	method := "password"
	if cookie, err := r.Cookie("casanon_admin_session"); err == nil {
		if value, err := s.store.AdminSessionAuthMethod(r.Context(), cookie.Value); err == nil {
			method = value
		}
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Security</h1><p class="page-lead">Manage the built-in operator credential.</p></header>`)
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(message))
	}
	if newToken != "" {
		fmt.Fprintf(&body, `<section class="section-card"><h2>Copy the new operator token now</h2><p>The previous value stopped working. This value will not be shown again.</p><output class="api-token"><code>%s</code></output></section>`, html.EscapeString(newToken))
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>Operator token</h2><p>Current value: <code>%s</code></p><form class="stack" method="post" action="/server/%s/security/token/regenerate"><input type="hidden" name="csrf_token" value="%s">`, html.EscapeString(masked), html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	if method == "server_token" {
		body.WriteString(`<label for="operator-reauth">Current operator token</label><input class="input" id="operator-reauth" name="server_token" type="password" autocomplete="current-password" required>`)
	} else {
		body.WriteString(`<label for="operator-reauth">Current password</label><input class="input" id="operator-reauth" name="current_password" type="password" autocomplete="current-password" required>`)
	}
	body.WriteString(`<button class="btn btn-secondary" type="submit">Regenerate operator token</button></form></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Security", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security", Status: "Status unavailable", Content: template.HTML(body.String())})
}

func (s *Server) regenerateOperatorTokenPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	session, err := r.Cookie("casanon_admin_session")
	if err != nil {
		http.Error(w, "The credentials could not be verified.", http.StatusUnauthorized)
		return
	}
	method, err := s.store.AdminSessionAuthMethod(r.Context(), session.Value)
	if err != nil {
		http.Error(w, "The credentials could not be verified.", http.StatusUnauthorized)
		return
	}
	verified := false
	switch method {
	case "password":
		verified = s.verifyProfilePassword(r, admin)
	case "server_token":
		verified = s.operatorTokenMatches(r.FormValue("server_token"))
	}
	if !verified {
		s.recordProfileAuthFailure(r, admin)
		s.adminSecurityPage(w, r, admin, "", "The credentials could not be verified.")
		return
	}
	if s.options.RegenerateOperatorToken == nil {
		s.adminSecurityPage(w, r, admin, "", "Operator token regeneration is unavailable.")
		return
	}
	value, err := s.options.RegenerateOperatorToken()
	if err != nil || len(value) != 36 || !strings.HasPrefix(value, "adm_") {
		slog.Error("regenerate operator token failed", "error", err)
		s.adminSecurityPage(w, r, admin, "", "The operator token could not be regenerated.")
		return
	}
	s.setOperatorToken(value)
	s.operatorTokenInvalid.Store(false)
	if err := s.store.RevokeOperatorTokenSessions(r.Context()); err != nil {
		slog.Error("revoke sessions authenticated with previous operator token", "error", err)
	}
	s.recordOperatorTokenAudit(r, admin)
	s.adminSecurityPage(w, r, admin, value, "")
}

func (s *Server) recordOperatorTokenAudit(r *http.Request, admin storage.Admin) {
	actorID := strconv.FormatInt(admin.ID, 10)
	details, _ := json.Marshal(map[string]string{"event": "security.operator_token_regenerated"})
	if err := s.store.RecordSecurityEvent(r.Context(), "security.operator_token_regenerated", actorID, clientIP(r), string(details)); err != nil {
		slog.Error("record operator token regeneration audit event", "error", err)
	}
	path := s.options.LogFiles["audit"]
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		slog.Error("create audit log directory", "error", err)
		return
	}
	entry, err := json.Marshal(map[string]any{"action": "security.operator_token_regenerated", "actor_id": actorID, "actor_ip": clientIP(r)})
	if err != nil {
		slog.Error("encode operator token audit event", "error", err)
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		slog.Error("open audit log", "error", err)
		return
	}
	if err := file.Chmod(0o600); err != nil {
		slog.Error("secure audit log permissions", "error", err)
	}
	if _, err := file.Write(append(entry, '\n')); err != nil {
		slog.Error("write operator token audit event", "error", err)
	}
	if err := file.Close(); err != nil {
		slog.Error("close audit log", "error", err)
	}
}
