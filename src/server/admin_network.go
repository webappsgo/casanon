package server

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/casanon/src/storage"
)

const adminNetworkBodyLimit = 1 << 20

func (s *Server) adminNetworkPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	values := s.serverSettings()
	address := networkSettingString(values, "server.address")
	port := networkSettingString(values, "server.port")
	header, trustedValues := s.proxySettings()
	trusted := strings.Join(trustedValues, "\n")
	statusMessage := ""
	if r.URL.Query().Get("saved") == "1" {
		statusMessage = "Network settings saved."
		if r.URL.Query().Get("restart_required") == "1" {
			statusMessage = "Network settings saved. Listener address or port changes take effect after a server restart."
		}
	}
	s.renderAdminPage(w, r, admin, AdminPageData{
		Title: translateAdmin(r, "admin.network.title"), Username: admin.Username, Version: s.options.Version,
		AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "network",
		Status: translateAdmin(r, "admin.network.status"), Content: template.HTML(s.adminNetworkContent(r, address, port, trusted, header, statusMessage, "")),
	})
}

func (s *Server) saveAdminNetworkPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, adminNetworkBodyLimit)
	if err := r.ParseForm(); err != nil {
		s.renderAdminNetworkError(w, r, admin, "The network settings form could not be read.")
		return
	}
	allowed := map[string]bool{"csrf_token": true, "address": true, "port": true, "proxy.trusted": true, "proxy.ip_header": true}
	for key := range r.Form {
		if !allowed[key] {
			s.renderAdminNetworkError(w, r, admin, "The form contains an unsupported network setting.")
			return
		}
	}
	values := make(map[string]any, 4)
	if _, ok := r.Form["address"]; ok {
		values["server.address"] = strings.TrimSpace(r.FormValue("address"))
	}
	if _, ok := r.Form["port"]; ok {
		values["server.port"] = strings.TrimSpace(r.FormValue("port"))
	}
	if _, ok := r.Form["proxy.trusted"]; ok {
		values["proxy.trusted"] = splitSettingLines(r.FormValue("proxy.trusted"))
	}
	if _, ok := r.Form["proxy.ip_header"]; ok {
		values["proxy.ip_header"] = strings.TrimSpace(r.FormValue("proxy.ip_header"))
	}
	if len(values) == 0 {
		s.renderAdminNetworkError(w, r, admin, "Choose at least one network setting to save.")
		return
	}
	if raw, exists := values["proxy.trusted"]; exists {
		entries, _ := raw.([]string)
		normalized, err := normalizeNetworkProxyAddresses(entries)
		if err != nil {
			s.renderAdminNetworkError(w, r, admin, err.Error())
			return
		}
		values["proxy.trusted"] = normalized
	}
	if err := validateNetworkSettings(values); err != nil {
		s.renderAdminNetworkError(w, r, admin, err.Error())
		return
	}
	if s.options.SaveServerSettings == nil {
		s.renderAdminNetworkErrorStatus(w, r, admin, "Network settings cannot be saved in this process.", http.StatusServiceUnavailable)
		return
	}
	previous := s.serverSettings()
	if err := s.options.SaveServerSettings(values); err != nil {
		status := http.StatusServiceUnavailable
		message := "Network settings could not be saved."
		if strings.Contains(err.Error(), "overridden") {
			status = http.StatusConflict
			message = "A network setting is overridden by an environment variable or command-line flag."
		}
		s.renderAdminNetworkErrorStatus(w, r, admin, message, status)
		return
	}
	if err := s.applySavedSettings(values); err != nil {
		s.renderAdminNetworkErrorStatus(w, r, admin, "The trusted proxy settings were saved but could not be applied.", http.StatusInternalServerError)
		return
	}
	restartRequired := serverSettingsRequireRestart(previous, values)
	location := "/server/" + s.adminPath + "/network?saved=1"
	if restartRequired {
		location += "&restart_required=1"
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (s *Server) renderAdminNetworkError(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string) {
	s.renderAdminNetworkErrorStatus(w, r, admin, message, http.StatusUnprocessableEntity)
}

func (s *Server) renderAdminNetworkErrorStatus(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string, status int) {
	values := s.serverSettings()
	address := networkSettingString(values, "server.address")
	port := networkSettingString(values, "server.port")
	header, trustedValues := s.proxySettings()
	trusted := strings.Join(trustedValues, "\n")
	if submitted, ok := r.Form["address"]; ok && len(submitted) > 0 {
		address = submitted[0]
	}
	if submitted, ok := r.Form["port"]; ok && len(submitted) > 0 {
		port = submitted[0]
	}
	if submitted, ok := r.Form["proxy.trusted"]; ok && len(submitted) > 0 {
		trusted = submitted[0]
	}
	if submitted, ok := r.Form["proxy.ip_header"]; ok && len(submitted) > 0 {
		header = submitted[0]
	}
	s.renderAdminPage(w, r, admin, AdminPageData{
		StatusCode: status, Title: "Network settings", Username: admin.Username, Version: s.options.Version,
		AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "network",
		Status: translateAdmin(r, "admin.network.status"), Content: template.HTML(s.adminNetworkContent(r, address, port, trusted, header, "", networkPageMessage(r, message))),
	})
}

func (s *Server) adminNetworkContent(r *http.Request, address, port, trusted, header, notice, problem string) string {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">` + html.EscapeString(translateAdmin(r, "admin.network.title")) + `</h1><p class="page-lead">` + html.EscapeString(translateAdmin(r, "admin.network.lead")) + `</p></header>`)
	if notice != "" {
		notice = networkPageMessage(r, notice)
	}
	if notice != "" {
		fmt.Fprintf(&body, `<p class="status-banner" role="status">%s</p>`, html.EscapeString(notice))
	}
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(problem))
	}
	listenerAddress := s.options.Address
	if listenerAddress == "" {
		listenerAddress = translateAdmin(r, "admin.network.unavailable")
	}
	listenerPort := port
	if listenerPort == "" {
		listenerPort = translateAdmin(r, "admin.network.unavailable")
	}
	webProtocol := "HTTP"
	if s.options.TLSListenerEnabled {
		webProtocol = "HTTPS"
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="network-listener-heading"><h2 id="network-listener-heading">%s</h2><dl><dt>%s</dt><dd class="long-string">%s</dd><dt>%s</dt><dd class="long-string">%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl></section>`, html.EscapeString(translateAdmin(r, "admin.network.web_listener")), html.EscapeString(translateAdmin(r, "admin.network.active_address")), html.EscapeString(listenerAddress), html.EscapeString(translateAdmin(r, "admin.network.configured_address")), html.EscapeString(networkUnavailable(r, address)), html.EscapeString(translateAdmin(r, "admin.network.configured_port")), html.EscapeString(listenerPort), html.EscapeString(translateAdmin(r, "admin.network.protocol")), webProtocol, html.EscapeString(translateAdmin(r, "admin.network.tls_request")), tlsRequestStatusLocalized(r))
	socksStatus := translateAdmin(r, "admin.network.disabled")
	if s.options.SOCKSListenerEnabled {
		socksStatus = translateAdmin(r, "admin.network.enabled")
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="network-socks-heading"><h2>%s</h2><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd class="long-string">%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>SOCKS5</dd></dl><p>%s</p></section>`, html.EscapeString(translateAdmin(r, "admin.network.socks_listener")), html.EscapeString(translateAdmin(r, "admin.network.active_status")), socksStatus, html.EscapeString(translateAdmin(r, "admin.network.active_address")), html.EscapeString(networkUnavailable(r, s.options.SOCKSListenerAddress)), html.EscapeString(translateAdmin(r, "admin.network.active_port")), html.EscapeString(networkUnavailable(r, s.options.SOCKSListenerPort)), html.EscapeString(translateAdmin(r, "admin.network.protocol")), html.EscapeString(translateAdmin(r, "admin.network.socks_help")))
	httpProxyStatus := translateAdmin(r, "admin.network.disabled")
	if s.options.HTTPProxyListenerEnabled {
		httpProxyStatus = translateAdmin(r, "admin.network.enabled")
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="network-http-proxy-heading"><h2>%s</h2><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd class="long-string">%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl><p>%s</p></section>`, html.EscapeString(translateAdmin(r, "admin.network.http_proxy_listener")), html.EscapeString(translateAdmin(r, "admin.network.active_status")), httpProxyStatus, html.EscapeString(translateAdmin(r, "admin.network.active_address")), html.EscapeString(networkUnavailable(r, s.options.HTTPProxyListenerAddress)), html.EscapeString(translateAdmin(r, "admin.network.active_port")), html.EscapeString(networkUnavailable(r, s.options.HTTPProxyListenerPort)), html.EscapeString(translateAdmin(r, "admin.network.protocol")), html.EscapeString(translateAdmin(r, "admin.network.http_forward_proxy")), html.EscapeString(translateAdmin(r, "admin.network.http_proxy_help")))
	dnsState := translateAdmin(r, "admin.network.disabled")
	if s.options.DNSListenerEnabled {
		dnsState = translateAdmin(r, "admin.network.enabled")
	}
	dnsTransports := translateAdmin(r, "admin.network.udp_tcp")
	if s.options.DNSOverTLSListenerEnabled {
		dnsTransports += ", " + translateAdmin(r, "admin.network.dot_port")
	}
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="network-dns-heading"><h2>%s</h2><dl><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd><dt>%s</dt><dd>%s</dd></dl><p>%s</p></section>`, html.EscapeString(translateAdmin(r, "admin.network.dns_listener")), html.EscapeString(translateAdmin(r, "admin.network.active_status")), dnsState, html.EscapeString(translateAdmin(r, "admin.network.active_address")), html.EscapeString(networkUnavailable(r, s.options.DNSListenerAddress)), html.EscapeString(translateAdmin(r, "admin.network.active_port")), html.EscapeString(networkUnavailable(r, s.options.DNSListenerPort)), html.EscapeString(translateAdmin(r, "admin.network.transports")), html.EscapeString(dnsTransports), html.EscapeString(translateAdmin(r, "admin.network.dns_help")))
	torStatus := s.currentTorFeature().State
	i2pStatus := s.currentI2PFeature().State
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="network-overlay-heading"><h2>%s</h2><dl><dt>Tor</dt><dd>%s</dd><dt>I2P</dt><dd>%s</dd></dl><p><a href="/server/%s/network/i2p">%s</a></p></section>`, html.EscapeString(translateAdmin(r, "admin.network.overlay_status")), html.EscapeString(translateAdmin(r, "admin.i2p.state."+torStatus)), html.EscapeString(translateAdmin(r, "admin.i2p.state."+i2pStatus)), html.EscapeString(s.adminPath), html.EscapeString(translateAdmin(r, "admin.network.i2p_details")))
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/network"><input type="hidden" name="csrf_token" value="%s"><section class="section-card" aria-labelledby="network-edit-heading"><h2>%s</h2>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "admin.network.editable_settings")))
	writeNetworkInput(&body, "address", translateAdmin(r, "admin.network.listener_address"), address, translateAdmin(r, "admin.network.listener_address_help"), "text")
	writeNetworkInput(&body, "port", translateAdmin(r, "admin.network.listener_port"), port, translateAdmin(r, "admin.network.listener_port_help"), "number")
	fmt.Fprintf(&body, `<div class="form-field"><label for="network-trusted">%s</label><textarea class="input long-string" id="network-trusted" name="proxy.trusted" rows="5" aria-describedby="network-trusted-help">%s</textarea><p class="field-help" id="network-trusted-help">%s</p></div>`, html.EscapeString(translateAdmin(r, "admin.network.trusted_proxies")), html.EscapeString(trusted), html.EscapeString(translateAdmin(r, "admin.network.trusted_proxies_help")))
	fmt.Fprintf(&body, `<div class="form-field"><label for="network-header">%s</label><input class="input" id="network-header" name="proxy.ip_header" value="%s" required aria-describedby="network-header-help"><p class="field-help" id="network-header-help">%s</p></div><button class="btn btn-primary" type="submit">%s</button></section></form>`, html.EscapeString(translateAdmin(r, "admin.network.client_ip_header")), html.EscapeString(header), html.EscapeString(translateAdmin(r, "admin.network.client_ip_header_help")), html.EscapeString(translateAdmin(r, "admin.network.save")))
	return body.String()
}

func networkUnavailable(r *http.Request, value string) string {
	if value == "" {
		return translateAdmin(r, "admin.network.unavailable")
	}
	return value
}

func tlsRequestStatusLocalized(r *http.Request) string {
	if r.TLS != nil {
		return translateAdmin(r, "admin.network.tls_active")
	}
	return translateAdmin(r, "admin.network.no_tls")
}

func networkPageMessage(r *http.Request, message string) string {
	const proxyEntryPrefix = "trusted_proxies.additional entry "
	if strings.HasPrefix(message, proxyEntryPrefix) {
		entry := strings.TrimPrefix(message, proxyEntryPrefix)
		index, _, _ := strings.Cut(entry, " ")
		return strings.ReplaceAll(translateAdmin(r, "admin.network.error.proxy_entry"), "{index}", index)
	}
	keys := map[string]string{
		"Network settings saved.": "admin.network.message.saved",
		"Network settings saved. Listener address or port changes take effect after a server restart.": "admin.network.message.saved_restart",
		"The network settings form could not be read.": "admin.network.error.form",
		"The form contains an unsupported network setting.": "admin.network.error.unsupported",
		"Choose at least one network setting to save.": "admin.network.error.choose_setting",
		"Network settings cannot be saved in this process.": "admin.network.error.save_unavailable",
		"Network settings could not be saved.": "admin.network.error.save",
		"A network setting is overridden by an environment variable or command-line flag.": "admin.network.error.overridden",
		"The trusted proxy settings were saved but could not be applied.": "admin.network.error.apply",
	}
	if key, ok := keys[message]; ok {
		return translateAdmin(r, key)
	}
	return translateAdmin(r, "admin.network.error.invalid")
}

func writeNetworkInput(body *strings.Builder, name, label, value, help, inputType string) {
	fmt.Fprintf(body, `<div class="form-field"><label for="network-%s">%s</label><input class="input" id="network-%s" name="%s" type="%s" value="%s" required aria-describedby="network-%s-help"><p class="field-help" id="network-%s-help">%s</p></div>`, name, html.EscapeString(label), name, name, inputType, html.EscapeString(value), name, name, html.EscapeString(help))
}

func networkSettingString(values map[string]any, key string) string {
	value, ok := values[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

