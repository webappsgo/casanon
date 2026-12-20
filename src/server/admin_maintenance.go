package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/common/i18n"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminMaintenancePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	health := s.HealthSnapshot()
	language := preferredLanguage(r)
	translate := func(key string) string { return i18n.T(language, key) }
	var content strings.Builder
	fmt.Fprintf(&content, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header>`, html.EscapeString(translate("maintenance.title")), html.EscapeString(translate("maintenance.admin.lead")))
	fmt.Fprintf(&content, `<section class="section-card" aria-labelledby="maintenance-state-heading"><h2 id="maintenance-state-heading">%s</h2>`, html.EscapeString(translate("maintenance.admin.current_state")))
	if health.Maintenance == nil {
		fmt.Fprintf(&content, `<p class="status-banner status-ok" role="status">%s</p>`, html.EscapeString(translate("maintenance.admin.inactive")))
	} else {
		m := health.Maintenance
		recovery := translate("maintenance.recovery.retrying")
		if m.SelfHealing.Exhausted {
			recovery = translate("maintenance.recovery.exhausted")
		}
		fmt.Fprintf(&content, `<p class="status-banner status-warning" role="status">%s</p><dl><dt>%s</dt><dd><code>%s</code></dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd><time datetime="%s">%s</time></dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%d</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl>`, html.EscapeString(translate("maintenance.admin.active")), html.EscapeString(translate("maintenance.reason_label")), html.EscapeString(m.Reason), html.EscapeString(translate("maintenance.message_label")), html.EscapeString(translate("maintenance.message."+m.Reason)), html.EscapeString(translate("maintenance.since_label")), m.Since.Format(time.RFC3339), html.EscapeString(m.Since.Format(time.RFC3339)), html.EscapeString(translate("maintenance.admin.self_healing")), html.EscapeString(recovery), html.EscapeString(translate("maintenance.attempts")), m.SelfHealing.Attempts, html.EscapeString(translate("maintenance.self_healing.last_attempt")), html.EscapeString(optionalHealthTime(m.SelfHealing.LastAttempt)), html.EscapeString(translate("maintenance.self_healing.next_attempt")), html.EscapeString(optionalHealthTime(m.SelfHealing.NextAttempt)))
	}
	fmt.Fprintf(&content, `</section><section class="section-card" aria-labelledby="maintenance-pacing-heading"><h2 id="maintenance-pacing-heading">%s</h2><p>%s <code>server.yml</code> %s</p><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%d</dd></dl></section>`, html.EscapeString(translate("maintenance.admin.pacing")), html.EscapeString(translate("maintenance.admin.read_only_before")), html.EscapeString(translate("maintenance.admin.read_only_after")), html.EscapeString(translate("maintenance.admin.retry_interval")), html.EscapeString(s.options.MaintenanceRetryInterval.String()), html.EscapeString(translate("maintenance.admin.max_attempts")), s.options.MaintenanceMaxAttempts)
	fmt.Fprintf(&content, `<section class="section-card" aria-labelledby="maintenance-guidance-heading"><h2 id="maintenance-guidance-heading">%s</h2><p>%s</p></section>`, html.EscapeString(translate("maintenance.guidance.title")), html.EscapeString(translate("maintenance.admin.guidance")))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translate("maintenance.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "maintenance", Status: "Status unavailable", Content: template.HTML(content.String())})
}
