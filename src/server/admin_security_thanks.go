package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminSecurityThanksPage(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	sortBy := r.URL.Query().Get("sort")
	if sortBy != "severity" {
		sortBy = "disclosed_on"
	}
	if r.Method == http.MethodPost {
		s.saveAdminSecurityThanks(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, thanksText(r, "method_error"), http.StatusMethodNotAllowed)
		return
	}
	entries, err := s.store.ListSecurityThanksAdmin(r.Context(), sortBy)
	if err != nil {
		http.Error(w, thanksText(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	s.renderAdminSecurityThanks(w, r, admin, entries, sortBy, "")
}

func (s *Server) saveAdminSecurityThanks(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	if !s.validAdminCSRF(r) || r.ParseForm() != nil {
		http.Error(w, thanksText(r, "csrf_error"), http.StatusForbidden)
		return
	}
	sortBy := r.FormValue("sort")
	if sortBy != "severity" {
		sortBy = "disclosed_on"
	}
	trackingIDs := r.Form["tracking_id"]
	if len(trackingIDs) == 0 || len(trackingIDs) > 500 {
		http.Error(w, thanksText(r, "invalid"), http.StatusUnprocessableEntity)
		return
	}
	visible := make(map[string]bool, len(r.Form["visible"]))
	for _, trackingID := range r.Form["visible"] {
		visible[trackingID] = true
	}
	updates := make([]storage.SecurityThanksAdminUpdate, 0, len(trackingIDs))
	for _, trackingID := range trackingIDs {
		credit := r.FormValue("credit_" + trackingID)
		handle := r.FormValue("handle_" + trackingID)
		updates = append(updates, storage.SecurityThanksAdminUpdate{
			TrackingID: trackingID,
			Visible:    visible[trackingID],
			Credit:     credit,
			Handle:     handle,
		})
	}
	if err := s.store.UpdateSecurityThanks(r.Context(), updates); err != nil {
		entries, listErr := s.store.ListSecurityThanksAdmin(r.Context(), sortBy)
		if listErr != nil {
			http.Error(w, thanksText(r, "unavailable"), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderAdminSecurityThanks(w, r, admin, entries, sortBy, thanksText(r, "save_error"))
		return
	}
	if err := s.store.RecordSecurityThanksAdminEvent(r.Context(), strconv.FormatInt(admin.ID, 10), clientIP(r), len(updates)); err != nil {
		http.Error(w, thanksText(r, "audit_error"), http.StatusInternalServerError)
		return
	}
	query := url.Values{"saved": {"1"}, "sort": {sortBy}}
	http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/security/thanks?"+query.Encode(), http.StatusSeeOther)
}

func (s *Server) renderAdminSecurityThanks(w http.ResponseWriter, r *http.Request, admin storage.Admin, entries []storage.SecurityThanksAdminEntry, sortBy, problem string) {
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(thanksText(r, "title")), html.EscapeString(thanksText(r, "lead")))
	if problem != "" {
		body.WriteString(`<p class="status-banner status-error" role="alert">` + html.EscapeString(problem) + `</p>`)
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">` + html.EscapeString(thanksText(r, "saved")) + `</p>`)
	}
	fmt.Fprintf(&body, `<section class="section-card"><h2>%s</h2><p>%s</p><p>%s <a href="?sort=disclosed_on">%s</a> %s <a href="?sort=severity">%s</a>.</p>`, html.EscapeString(thanksText(r, "section")), html.EscapeString(thanksText(r, "description")), html.EscapeString(thanksText(r, "sort")), html.EscapeString(thanksText(r, "sort_date")), html.EscapeString(thanksText(r, "or")), html.EscapeString(thanksText(r, "sort_severity")))
	if len(entries) == 0 {
		body.WriteString(`<p>` + html.EscapeString(thanksText(r, "empty")) + `</p></section>`)
	} else {
		fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/security/thanks"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="sort" value="%s"><div class="table-wrap"><table><caption>%s</caption><thead><tr><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th><th scope="col">%s</th></tr></thead><tbody>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(sortBy), html.EscapeString(thanksText(r, "caption")), html.EscapeString(thanksText(r, "disclosed")), html.EscapeString(thanksText(r, "severity")), html.EscapeString(thanksText(r, "visible")), html.EscapeString(thanksText(r, "credit")), html.EscapeString(thanksText(r, "handle")))
		for _, entry := range entries {
			id := html.EscapeString(entry.TrackingID)
			fmt.Fprintf(&body, `<tr><td>%s<input type="hidden" name="tracking_id" value="%s"></td><td>%s</td><td><input type="checkbox" name="visible" value="%s" aria-label="%s"%s></td><td><label class="visually-hidden" for="credit-%s">%s</label><input class="input" id="credit-%s" name="credit_%s" value="%s" maxlength="120" required></td><td><label class="visually-hidden" for="handle-%s">%s</label><input class="input" id="handle-%s" name="handle_%s" maxlength="120"></td></tr>`, html.EscapeString(entry.DisclosedOn), id, html.EscapeString(entry.Severity), id, html.EscapeString(strings.ReplaceAll(thanksText(r, "show_credit"), "{credit}", entry.Credit)), checkedAttribute(entry.Visible), id, html.EscapeString(strings.ReplaceAll(thanksText(r, "credit_label"), "{credit}", entry.Credit)), id, id, html.EscapeString(entry.Credit), id, html.EscapeString(strings.ReplaceAll(thanksText(r, "handle_label"), "{credit}", entry.Credit)), id, id)
		}
		body.WriteString(`</tbody></table></div><button class="btn btn-primary" type="submit">` + html.EscapeString(thanksText(r, "save")) + `</button></form></section>`)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: thanksText(r, "title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-thanks", Content: template.HTML(body.String())})
}

func thanksText(r *http.Request, key string) string {
	return translateAdmin(r, "admin.security.thanks."+key)
}
