package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminInvitesPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, translateAdmin(r, "admin.invites.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	count, err := s.store.AdminCount(r.Context())
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.admin_status"), http.StatusServiceUnavailable)
		return
	}
	invites, err := s.store.AdminInvites(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	csrf := html.EscapeString(adminCSRFValue(r))
	var body strings.Builder
	lead := strings.NewReplacer("{username}", admin.Username, "{count}", strconv.FormatInt(count, 10)).Replace(translateAdmin(r, "admin.invites.lead"))
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(translateAdmin(r, "admin.invites.title")), html.EscapeString(lead))
	if message := r.URL.Query().Get("status"); message == "created" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(translateAdmin(r, "admin.invites.created")) + `</p>`)
	} else if message == "error" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(adminInvitePageMessage(r, r.URL.Query().Get("message"))))
	}
	if raw, err := r.Cookie("casanon_admin_invite_once"); err == nil && raw.Value != "" {
		if decoded, err := url.QueryUnescape(raw.Value); err == nil && strings.Contains(decoded, "/server/auth/invite/server/") {
			fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p><code class="long-string" translate="no">%s</code></p></section>`, html.EscapeString(translateAdmin(r, "admin.invites.copy_link")), html.EscapeString(decoded))
		}
		http.SetCookie(w, &http.Cookie{Name: "casanon_admin_invite_once", Value: "", Path: "/server/", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><form class="stack" method="post" action="/server/%s/admins/invite"><input type="hidden" name="csrf_token" value="%s"><label for="invite-expiry">%s</label><input class="input" id="invite-expiry" name="expires_at" type="text" placeholder="2030-01-01T00:00:00Z"><label for="invite-uses">%s</label><input class="input" id="invite-uses" name="max_uses" type="number" min="0" max="100" value="1"><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "admin.invites.create_heading")), html.EscapeString(s.adminPath), csrf, html.EscapeString(translateAdmin(r, "admin.invites.expires_at")), html.EscapeString(translateAdmin(r, "admin.invites.maximum_uses")), html.EscapeString(translateAdmin(r, "admin.invites.create")))
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><div class="table-wrapper"><table class="data-table"><caption>%s</caption><thead><tr><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th></tr></thead><tbody>`, html.EscapeString(translateAdmin(r, "admin.invites.yours")), html.EscapeString(translateAdmin(r, "admin.invites.caption")), html.EscapeString(translateAdmin(r, "admin.invites.id")), html.EscapeString(translateAdmin(r, "admin.invites.status")), html.EscapeString(translateAdmin(r, "admin.invites.uses")), html.EscapeString(translateAdmin(r, "admin.invites.expires")), html.EscapeString(translateAdmin(r, "admin.invites.created_at")), html.EscapeString(translateAdmin(r, "admin.invites.action")))
	if len(invites) == 0 {
		body.WriteString(`<tr><td colspan="6">` + html.EscapeString(translateAdmin(r, "admin.invites.empty")) + `</td></tr>`)
	}
	for _, invite := range invites {
		expires := translateAdmin(r, "admin.invites.never")
		if invite.ExpiresAt != nil {
			expires = invite.ExpiresAt.Format(time.RFC3339)
		}
		uses := strconv.FormatInt(invite.UseCount, 10) + "/"
		if invite.MaxUses == 0 {
			uses += translateAdmin(r, "admin.invites.unlimited")
		} else {
			uses += strconv.FormatInt(invite.MaxUses, 10)
		}
		fmt.Fprintf(&body, `<tr><th scope="row"><code translate="no">%s</code></th><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>`, html.EscapeString(invite.ID), html.EscapeString(adminInviteState(r, invite.Status)), html.EscapeString(uses), html.EscapeString(expires), invite.CreatedAt.Format(time.RFC3339))
		if invite.Status == "active" {
			fmt.Fprintf(&body, `<form method="post" action="/server/%s/admins/invites/%s/revoke"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(invite.ID), csrf, html.EscapeString(translateAdmin(r, "admin.invites.revoke")))
		}
		body.WriteString(`</td></tr>`)
	}
	fmt.Fprintf(&body, `</tbody></table></div></section><section class="section-card"><h2>%s</h2><p>%s</p><form class="stack" method="post" action="/server/%s/admins/manage"><input type="hidden" name="csrf_token" value="%s"><label for="manage-username">%s</label><input class="input" id="manage-username" name="username" required><label for="manage-action">%s</label><select class="input" id="manage-action" name="action"><option value="disable">%s</option><option value="enable">%s</option><option value="delete">%s</option></select><label for="manage-reason">%s</label><textarea class="input" id="manage-reason" name="reason" minlength="10" maxlength="500"></textarea><label for="manage-confirm">%s</label><input class="input" id="manage-confirm" name="confirm"><button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "admin.invites.manage")), html.EscapeString(translateAdmin(r, "admin.invites.manage_help")), html.EscapeString(s.adminPath), csrf, html.EscapeString(translateAdmin(r, "admin.invites.username")), html.EscapeString(translateAdmin(r, "admin.invites.action")), html.EscapeString(translateAdmin(r, "admin.invites.disable")), html.EscapeString(translateAdmin(r, "admin.invites.enable")), html.EscapeString(translateAdmin(r, "admin.invites.delete")), html.EscapeString(translateAdmin(r, "admin.invites.reason")), html.EscapeString(translateAdmin(r, "admin.invites.confirm_username")), html.EscapeString(translateAdmin(r, "admin.invites.apply_action")))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.invites.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "admins", Content: template.HTML(body.String())})
}

func adminInvitePageMessage(r *http.Request, message string) string {
	switch message {
	case "Invitation settings are invalid.":
		return translateAdmin(r, "admin.invites.error.settings")
	case "No such administrator or not allowed.":
		return translateAdmin(r, "admin.invites.error.manage")
	default:
		return translateAdmin(r, "admin.invites.error.generic")
	}
}

func adminInviteState(r *http.Request, state string) string {
	key := "admin.invites.state." + state
	if value := translateAdmin(r, key); value != key {
		return value
	}
	return translateAdmin(r, "admin.invites.state.unknown")
}

func (s *Server) createAdminInvitePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	maxUses, expiresAt, err := parseAdminInviteForm(r)
	if err != nil {
		s.adminInvitesError(w, r, admin, http.StatusUnprocessableEntity, "Invitation settings are invalid.")
		return
	}
	invite, code, err := s.store.CreateAdminInvite(r.Context(), admin.ID, maxUses, expiresAt)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.create"), http.StatusServiceUnavailable)
		return
	}
	_ = invite
	path, ok := s.BuildStartupURL("/server/auth/invite/server/" + code)
	if !ok {
		http.Error(w, translateAdmin(r, "admin.invites.error.public_url"), http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_admin_invite_once", Value: url.QueryEscape(path), Path: "/server/", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 60})
	http.Redirect(w, r, "/server/"+s.adminPath+"/admins?status=created", http.StatusSeeOther)
}

func (s *Server) adminInvitesError(w http.ResponseWriter, r *http.Request, admin storage.Admin, status int, message string) {
	request := r.Clone(r.Context())
	requestURL := *r.URL
	query := requestURL.Query()
	query.Set("status", "error")
	query.Set("message", message)
	requestURL.RawQuery = query.Encode()
	request.URL = &requestURL
	request.Method = http.MethodGet
	w.WriteHeader(status)
	s.adminInvitesPage(w, request, admin)
}

func (s *Server) adminInviteCreatePageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.createAdminInvitePage(w, r, admin)
}

func (s *Server) adminInviteGetMethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Allow", http.MethodPost)
		http.Error(w, translateAdmin(r, "admin.invites.method_not_allowed"), http.StatusMethodNotAllowed)
}

func (s *Server) adminInviteRevokePageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	s.revokeAdminInvitePage(w, r, admin)
}

func (s *Server) adminManagePageRoute(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForRequest(w, r)
	if !ok {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	action := r.FormValue("action")
	reason := strings.TrimSpace(r.FormValue("reason"))
	if username == "" || (action != "disable" && action != "enable" && action != "delete") || (action != "delete" && (len(reason) < 10 || len(reason) > 500)) || (action == "delete" && r.FormValue("confirm") != username) {
		s.adminInvitesError(w, r, admin, http.StatusUnprocessableEntity, "No such administrator or not allowed.")
		return
	}
	var err error
	var revoked int64
	var changed bool
	switch action {
	case "disable":
		username, revoked, changed, err = s.store.SetAdminEnabled(r.Context(), admin.ID, username, false)
	case "enable":
		username, revoked, changed, err = s.store.SetAdminEnabled(r.Context(), admin.ID, username, true)
	case "delete":
		_, err = s.store.DeleteManagedAdmin(r.Context(), admin.ID, username)
	}
	if err != nil {
		s.adminInvitesError(w, r, admin, http.StatusForbidden, "No such administrator or not allowed.")
		return
	}
	if action != "delete" {
		event := "admin.disabled"
		if action == "enable" {
			event = "admin.enabled"
		}
		if err := s.store.RecordAdminAuditEvent(r.Context(), event, strconv.FormatInt(admin.ID, 10), clientIP(r), username, reason); err != nil {
			http.Error(w, translateAdmin(r, "admin.invites.error.audit"), http.StatusInternalServerError)
			return
		}
	} else if err := s.store.RecordAdminAuditEvent(r.Context(), "admin.deleted", strconv.FormatInt(admin.ID, 10), clientIP(r), username, ""); err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.audit"), http.StatusInternalServerError)
		return
	}
	_ = revoked
	_ = changed
	http.Redirect(w, r, "/server/"+s.adminPath+"/admins", http.StatusSeeOther)
}

func (s *Server) validateAdminInvitePage(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	expires, err := s.store.ValidateAdminInvite(r.Context(), r.PathValue("token"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	expiry := translateAdmin(r, "admin.invites.no_expiration")
	if !expires.IsZero() {
		expiry = strings.ReplaceAll(translateAdmin(r, "admin.invites.expires_on"), "{date}", expires.Format(time.RFC3339))
	}
	csrf := inviteCSRF(w, r, false)
	content := fmt.Sprintf(`<p>%s %s</p><form class="stack" method="post" action="/server/auth/invite/server/%s"><input type="hidden" name="csrf_token" value="%s"><label for="invite-username">%s</label><input class="input" id="invite-username" name="username" autocomplete="username" required minlength="3" maxlength="64"><label for="invite-email">%s</label><input class="input" id="invite-email" name="email" type="email" autocomplete="email" required><label for="invite-password">%s</label><input class="input" id="invite-password" name="password" type="password" autocomplete="new-password" required minlength="12"><button class="btn btn-primary" type="submit">%s</button></form>`, html.EscapeString(translateAdmin(r, "admin.invites.valid")), html.EscapeString(expiry), html.EscapeString(r.PathValue("token")), csrf, html.EscapeString(translateAdmin(r, "admin.invites.username")), html.EscapeString(translateAdmin(r, "admin.invites.email")), html.EscapeString(translateAdmin(r, "admin.invites.password")), html.EscapeString(translateAdmin(r, "admin.invites.create_account")))
	_, toastDuration, toastWarningDuration := s.runtimeCSSValues()
	RenderPublicPage(w, r, PublicPage{Kind: "admin-invite", Title: translateAdmin(r, "admin.invites.accept_title"), Description: translateAdmin(r, "admin.invites.accept_description"), Lead: translateAdmin(r, "admin.invites.accept_lead"), MainHTML: template.HTML(content), AssetStamp: buildAssetStamp(s.options.Version, s.options.Commit), RuntimeAssetStamp: s.runtimeCSSAssetStamp(), ToastDuration: toastDuration, ToastWarningDuration: toastWarningDuration, ToastPosition: s.toastPosition()}, "")
}

func (s *Server) acceptAdminInvitePage(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.ParseForm() != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.accept"), http.StatusBadRequest)
		return
	}
	if !sameOriginRequest(r) || !inviteCSRFValid(r) {
		http.Error(w, translateAdmin(r, "admin.invites.error.verify"), http.StatusForbidden)
		return
	}
	if _, err := s.store.ValidateAdminInvite(r.Context(), r.PathValue("token")); err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := mail.ParseAddress(strings.TrimSpace(r.FormValue("email"))); err != nil || len(r.FormValue("password")) < 12 || len(r.FormValue("password")) > 1024 || !validAdminUsername(r.FormValue("username")) {
		http.Error(w, translateAdmin(r, "admin.invites.error.accept"), http.StatusUnprocessableEntity)
		return
	}
	hash, err := auth.HashPassword(r.FormValue("password"))
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.accept"), http.StatusInternalServerError)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	accepted, err := s.acceptAdminInvite(r, username, r.FormValue("email"), hash)
	if err != nil {
		if accepted {
			http.Error(w, translateAdmin(r, "admin.invites.error.audit"), http.StatusInternalServerError)
			return
		}
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func parseAdminInviteForm(r *http.Request) (int64, *time.Time, error) {
	maxUses := int64(1)
	if raw := r.FormValue("max_uses"); raw != "" {
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || value < 0 || value > 100 {
			return 0, nil, fmt.Errorf("invalid max uses")
		}
		maxUses = value
	}
	var expires *time.Time
	if raw := strings.TrimSpace(r.FormValue("expires_at")); raw != "" {
		value, err := time.Parse(time.RFC3339, raw)
		if err != nil || !value.After(time.Now()) {
			return 0, nil, fmt.Errorf("invalid expiration")
		}
		value = value.UTC()
		expires = &value
	}
	return maxUses, expires, nil
}

func (s *Server) revokeAdminInvitePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	changed, err := s.store.RevokeAdminInvite(r.Context(), admin.ID, id)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.invites.error.revoke"), http.StatusServiceUnavailable)
		return
	}
	if !changed {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/admins", http.StatusSeeOther)
}

func (s *Server) adminInviteCountAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	count, err := s.store.AdminCount(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("ADMIN_UNAVAILABLE", "Administrator status is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"count": count}})
}

func (s *Server) adminInvitesAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		invites, err := s.store.AdminInvites(r.Context(), admin.ID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("INVITES_UNAVAILABLE", "Invitations are unavailable."))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"invites": invites}})
	case http.MethodPost:
		var input struct {
			ExpiresAt *string `json:"expires_at"`
			MaxUses   *int64  `json:"max_uses"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_INPUT", "Invitation settings are invalid."))
			return
		}
		if decoder.Decode(new(any)) == nil {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_INPUT", "Provide one JSON object."))
			return
		}
		maxUses := int64(1)
		if input.MaxUses != nil {
			maxUses = *input.MaxUses
		}
		if maxUses < 0 || maxUses > 100 {
			writeJSON(w, http.StatusBadRequest, apiError("INVALID_INPUT", "Invitation settings are invalid."))
			return
		}
		var expires *time.Time
		if input.ExpiresAt != nil {
			parsed, err := time.Parse(time.RFC3339, *input.ExpiresAt)
			if err != nil || !parsed.After(time.Now()) {
				writeJSON(w, http.StatusBadRequest, apiError("INVALID_INPUT", "Invitation settings are invalid."))
				return
			}
			parsed = parsed.UTC()
			expires = &parsed
		}
		invite, code, err := s.store.CreateAdminInvite(r.Context(), admin.ID, maxUses, expires)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("INVITE_CREATE_FAILED", "The invitation could not be created."))
			return
		}
		inviteURL, ok := s.BuildStartupURL("/server/auth/invite/server/" + code)
		if !ok {
			writeJSON(w, http.StatusServiceUnavailable, apiError("URL_UNAVAILABLE", "A public server URL is not available for this invitation."))
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": invite.ID, "url": inviteURL, "expires_at": invite.ExpiresAt, "max_uses": maxUses}})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET or POST."))
	}
}

func (s *Server) adminManageAPI(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	username := r.PathValue("username")
	var input struct {
		Reason  string `json:"reason"`
		Confirm bool   `json:"confirm"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_INPUT", "The administrator action is invalid."))
		return
	}
	if len(strings.TrimSpace(input.Reason)) < 10 || len(strings.TrimSpace(input.Reason)) > 500 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide a reason between 10 and 500 characters."))
		return
	}
	var target string
	var revoked int64
	var changed bool
	var err error
	enabled := strings.HasSuffix(r.URL.Path, "/enable")
	if enabled {
		target, revoked, changed, err = s.store.SetAdminEnabled(r.Context(), actor.ID, username, true)
	} else {
		target, revoked, changed, err = s.store.SetAdminEnabled(r.Context(), actor.ID, username, false)
	}
	if err != nil {
		status := http.StatusConflict
		code := "ADMIN_ACTION_REFUSED"
		if errors.Is(err, storage.ErrAdminNotFound) {
			status, code = http.StatusNotFound, "NOT_FOUND"
		}
		writeJSON(w, status, apiError(code, "The administrator action could not be completed."))
		return
	}
	status, action := "disabled", "admin.disabled"
	if enabled {
		status, action = "active", "admin.enabled"
	}
	if err := s.store.RecordAdminAuditEvent(r.Context(), action, strconv.FormatInt(actor.ID, 10), clientIP(r), target, strings.TrimSpace(input.Reason)); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("AUDIT_FAILED", "The administrator action could not be audited."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": target, "status": status, "changed": changed, "active_sessions_revoked": revoked}})
}

func (s *Server) deleteManagedAdminAPI(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	target, err := s.store.DeleteManagedAdmin(r.Context(), actor.ID, r.PathValue("username"))
	if err != nil {
		status, code := http.StatusForbidden, "ADMIN_ACTION_REFUSED"
		if errors.Is(err, storage.ErrAdminNotFound) {
			status, code = http.StatusNotFound, "NOT_FOUND"
		}
		writeJSON(w, status, apiError(code, "No such administrator or not allowed."))
		return
	}
	if err := s.store.RecordAdminAuditEvent(r.Context(), "admin.deleted", strconv.FormatInt(actor.ID, 10), clientIP(r), target, ""); err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("AUDIT_FAILED", "The administrator action could not be audited."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": target, "deleted": true}})
}

func (s *Server) revokeAdminInviteAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The invitation does not exist."))
		return
	}
	changed, err := s.store.RevokeAdminInvite(r.Context(), admin.ID, id)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("INVITE_REVOKE_FAILED", "The invitation could not be revoked."))
		return
	}
	if !changed {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The invitation does not exist."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": strconv.FormatInt(id, 10), "status": "revoked"}})
}

func (s *Server) validateAdminInviteAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("INVITES_UNAVAILABLE", "Invitations are unavailable."))
		return
	}
	expires, err := s.store.ValidateAdminInvite(r.Context(), r.PathValue("token"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, apiError("INVALID_INVITE", "The invitation is invalid."))
		return
	}
	var expiresValue any
	if !expires.IsZero() {
		expiresValue = expires.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "expires_at": expiresValue})
}

func (s *Server) acceptAdminInviteAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("INVITES_UNAVAILABLE", "Invitations are unavailable."))
		return
	}
	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_INVITE", "The invitation could not be accepted."))
		return
	}
	if len(input.Password) < 12 || len(input.Password) > 1024 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("INVALID_INVITE", "The invitation could not be accepted."))
		return
	}
	if _, err := mail.ParseAddress(strings.TrimSpace(input.Email)); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("INVALID_INVITE", "The invitation could not be accepted."))
		return
	}
	hash, err := auth.HashPassword(input.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("INVITE_FAILED", "The invitation could not be accepted."))
		return
	}
	accepted, err := s.acceptAdminInvite(r, strings.TrimSpace(input.Username), input.Email, hash)
	if err != nil {
		if accepted {
			writeJSON(w, http.StatusInternalServerError, apiError("AUDIT_FAILED", "The administrator account was created but could not be audited."))
			return
		}
		writeJSON(w, http.StatusNotFound, apiError("INVALID_INVITE", "The invitation could not be accepted."))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"admin": map[string]string{"username": strings.TrimSpace(input.Username), "email": maskedEmail(input.Email)}, "status": "active"}})
}

func (s *Server) acceptAdminInvite(r *http.Request, username, email, passwordHash string) (bool, error) {
	token := r.PathValue("token")
	creator, err := s.store.AdminInviteCreator(r.Context(), token)
	if err != nil {
		return false, err
	}
	if err := s.store.AcceptAdminInvite(r.Context(), token, username, email, passwordHash); err != nil {
		return false, err
	}
	return true, s.store.RecordAdminAuditEvent(r.Context(), "admin.created", creator.Username, clientIP(r), username, "created by "+creator.Username)
}

func maskedEmail(raw string) string {
	address, err := mail.ParseAddress(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(address.Address, "@")
	if len(parts) != 2 {
		return ""
	}
	name := parts[0]
	if len(name) > 1 {
		name = name[:1] + "***"
	} else {
		name = "*"
	}
	return name + "@" + parts[1]
}

func inviteCSRF(w http.ResponseWriter, r *http.Request, check bool) string {
	cookie, err := r.Cookie("casanon_invite_csrf")
	if check {
		if err != nil || !constantStringEqual(cookie.Value, r.FormValue("csrf_token")) {
			return ""
		}
		return cookie.Value
	}
	if err == nil && cookie.Value != "" {
		return html.EscapeString(cookie.Value)
	}
	value, err := randomHex(32)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_invite_csrf", Value: value, Path: "/server/auth/invite/server/", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 600})
	return html.EscapeString(value)
}

func inviteCSRFValid(r *http.Request) bool { return inviteCSRF(nil, r, true) != "" }
