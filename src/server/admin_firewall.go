package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminFirewallPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.firewall.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.firewall.lead")) + `</p></header>`)
	body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.firewall.rate_limits")) + `</h2><p>` + html.EscapeString(translateAdmin(r, "admin.firewall.rate_limit_detail")) + `</p><a class="btn btn-secondary" href="/server/` + html.EscapeString(s.adminPath) + `/security/ratelimit">` + html.EscapeString(translateAdmin(r, "admin.firewall.review_rate_limits")) + `</a></section>`)
	blocklists := s.blocklistData()
	blocklistStatus := strings.NewReplacer("{active}", fmt.Sprint(blocklists["active_sources"]), "{total}", fmt.Sprint(blocklists["total_sources"]), "{rules}", fmt.Sprint(blocklists["total_rules"]), "{blocked}", fmt.Sprint(blocklists["blocked_today"])).Replace(translateAdmin(r, "admin.firewall.blocklist_status"))
	if !blocklists["enabled"].(bool) {
		blocklistStatus = strings.NewReplacer("{status}", blocklistStatus).Replace(translateAdmin(r, "admin.firewall.blocklists_disabled"))
	}
	if lastUpdated, ok := blocklists["last_updated"].(*time.Time); ok && lastUpdated != nil {
		blocklistStatus += " " + strings.NewReplacer("{datetime}", lastUpdated.Format(time.RFC3339)).Replace(translateAdmin(r, "admin.firewall.last_update"))
	} else {
		blocklistStatus += " " + translateAdmin(r, "admin.firewall.no_update")
	}
	writeFirewallStatus(&body, translateAdmin(r, "admin.firewall.blocklists"), blocklistStatus, "/server/"+s.adminPath+"/network/blocklists", translateAdmin(r, "admin.firewall.view_blocklists"))
	policy := s.geoIPPolicy()
	geoIPStatus := strings.NewReplacer("{denied}", fmt.Sprint(len(policy.DenyCountries)), "{allowed}", fmt.Sprint(len(policy.AllowCountries)), "{presets}", fmt.Sprint(len(policy.Presets))).Replace(translateAdmin(r, "admin.firewall.geoip_counts"))
	if s.options.GeoIPManager == nil {
		geoIPStatus = translateAdmin(r, "admin.firewall.geoip_unavailable") + " " + geoIPStatus
	} else {
		states := s.options.GeoIPManager.States(time.Now())
		okCount := 0
		for _, state := range states {
			if state.Status == "ok" {
				okCount++
			}
		}
		geoIPStatus = strings.NewReplacer("{current}", fmt.Sprint(okCount), "{total}", fmt.Sprint(len(states)), "{status}", geoIPStatus).Replace(translateAdmin(r, "admin.firewall.geoip_current"))
	}
	writeFirewallStatus(&body, translateAdmin(r, "admin.firewall.geoip"), geoIPStatus, "/server/"+s.adminPath+"/network/geoip", translateAdmin(r, "admin.firewall.review_geoip"))
	body.WriteString(`<section class="section-card"><h2>` + html.EscapeString(translateAdmin(r, "admin.firewall.address_account_controls")) + `</h2><ul><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/blocked-ips">` + html.EscapeString(translateAdmin(r, "admin.firewall.blocked_ips")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/allowlist">` + html.EscapeString(translateAdmin(r, "admin.firewall.allowlist")) + `</a></li><li><a href="/server/` + html.EscapeString(s.adminPath) + `/security/locked-accounts">` + html.EscapeString(translateAdmin(r, "admin.firewall.locked_accounts")) + `</a></li></ul></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "admin.firewall.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-firewall", Status: translateAdmin(r, "admin.firewall.status"), Content: template.HTML(body.String())})
}

func writeFirewallStatus(body *strings.Builder, title, status, href, action string) {
	fmt.Fprintf(body, `<section class="section-card"><h2>%s</h2><p>%s</p><a class="btn btn-secondary" href="%s">%s</a></section>`, html.EscapeString(title), html.EscapeString(status), html.EscapeString(href), html.EscapeString(action))
}
