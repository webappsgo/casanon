package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminTokensPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, created, message string) {
	tokens, err := s.store.AdminTokens(r.Context(), admin.ID)
	if err != nil {
		if message == "" {
			message = translateAdmin(r, "admin.tokens.load_error")
		}
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.tokens.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.tokens.lead")) + `</p></header>`)
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(message))
	}
	if created != "" {
		fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="new-token-heading"><h2 id="new-token-heading">%s</h2><p>%s</p><output class="api-token"><code>%s</code></output></section>`, html.EscapeString(translateAdmin(r, "admin.tokens.copy_now")), html.EscapeString(translateAdmin(r, "admin.tokens.one_time")), html.EscapeString(created))
	}
	operatorToken := s.operatorTokenDisplay()
	if operatorToken == "" {
		operatorToken = translateAdmin(r, "admin.tokens.unavailable")
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p>%s <code>%s</code>. %s</p></section>`, html.EscapeString(translateAdmin(r, "admin.tokens.operator_token")), html.EscapeString(translateAdmin(r, "admin.tokens.operator_credential")), html.EscapeString(operatorToken), html.EscapeString(translateAdmin(r, "admin.tokens.operator_rotation")))
	body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.tokens.administrator_tokens")) + `</h2>`)
	if len(tokens) == 0 {
		body.WriteString(`<p>` + html.EscapeString(translateAdmin(r, "admin.tokens.empty")) + `</p>`)
	} else {
		body.WriteString(`<div class="table-wrapper"><table class="data-table"><caption>` + html.EscapeString(translateAdmin(r, "admin.tokens.caption")) + `</caption><thead><tr><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.name")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.token")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.scope")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.created")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.expires")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.last_used")) + `</th><th scope="col">` + html.EscapeString(translateAdmin(r, "admin.tokens.actions")) + `</th></tr></thead><tbody>`)
		for _, token := range tokens {
			name := token.Name
			if token.Login {
				name = translateAdmin(r, "admin.tokens.api_login_24h")
			}
			createdAt := token.CreatedAt.UTC().Format(time.RFC3339)
			expires := translateAdmin(r, "admin.tokens.never")
			if token.ExpiresAt != nil {
				expires = token.ExpiresAt.UTC().Format(time.RFC3339)
			}
			lastUsed := translateAdmin(r, "admin.tokens.never")
			if token.LastUsedAt != nil {
				lastUsed = token.LastUsedAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&body, `<tr><th scope="row">%s</th><td><code>adm_••••••••••••••••••••••••%s</code></td><td>%s</td><td><time>%s</time></td><td><time>%s</time></td><td><time>%s</time></td><td><form method="post" action="/server/%s/security/tokens/%d/rotate"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form><form method="post" action="/server/%s/security/tokens/%d/revoke"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s</button></form></td></tr>`, html.EscapeString(name), html.EscapeString(token.TokenLast4), html.EscapeString(token.Scope), html.EscapeString(createdAt), html.EscapeString(expires), html.EscapeString(lastUsed), html.EscapeString(s.adminPath), token.ID, html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.tokens.rotate")), html.EscapeString(s.adminPath), token.ID, html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.tokens.revoke")))
		}
		body.WriteString(`</tbody></table></div>`)
	}
	body.WriteString(`</section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.tokens.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-tokens", Status: translateAdmin(r, "admin.tokens.status"), Content: template.HTML(body.String())})
}

func (s *Server) revokeAdminTokenPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, rawID string) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	tokens, err := s.store.AdminTokens(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.tokens.revoke_error"), http.StatusServiceUnavailable)
		return
	}
	var revokedToken storage.AdminToken
	for _, token := range tokens {
		if token.ID == id {
			revokedToken = token
			break
		}
	}
	if revokedToken.ID == 0 {
		s.adminTokensPage(w, r, admin, "", translateAdmin(r, "admin.tokens.not_found"))
		return
	}
	revoked, err := s.store.RevokeAdminToken(r.Context(), admin.ID, id)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.tokens.revoke_error"), http.StatusServiceUnavailable)
		return
	}
	message := translateAdmin(r, "admin.tokens.revoked")
	if !revoked {
		message = translateAdmin(r, "admin.tokens.not_found")
	} else {
		s.recordAdminTokenAudit(r, admin, "token.revoked", revokedToken)
	}
	s.adminTokensPage(w, r, admin, "", message)
}

func (s *Server) rotateAdminTokenPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, rawID string) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	token, metadata, rotated, err := s.store.RotateAdminToken(r.Context(), admin.ID, id, s.options.TokenMaxExpiry)
	if err != nil {
		http.Error(w, translateAdmin(r, "admin.tokens.rotate_error"), http.StatusServiceUnavailable)
		return
	}
	if !rotated {
		s.adminTokensPage(w, r, admin, "", translateAdmin(r, "admin.tokens.not_found"))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.rotated", metadata)
	s.adminTokensPage(w, r, admin, token, "")
}
