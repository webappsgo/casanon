package server

import (
	"html/template"
	"net/http"

	"github.com/webappsgo/casanon/src/storage"
)

type torAdminStatus struct {
	State          string `json:"state"`
	Installed      bool   `json:"installed"`
	BinaryPath     string `json:"binary_path,omitempty"`
	BinaryVersion  string `json:"binary_version,omitempty"`
	OnionAddress   string `json:"onion_address,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	CircuitsActive int    `json:"circuits_active"`
}

func (s *Server) adminTorPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	feature := s.currentTorFeature()
	status := feature.State
	message := "The managed Tor process is connecting to the network."
	switch status {
	case "running":
		message = "The managed Tor hidden service is available."
	case "disabled":
		message = "Tor is disabled by configuration."
	case "no_provider":
		status = "Stopped"
		message = "Tor is not installed. This server continues to run without its hidden service."
	case "unavailable":
		message = "The Tor hidden service is unavailable. The web server continues to run."
	}
	onion := "Not available while Tor is not running."
	if feature.Hostname != "" {
		escaped := template.HTMLEscapeString(feature.Hostname)
		onion = `<p><code id="tor-onion-address">` + escaped + `</code></p><button class="btn copy-button" type="button" data-copy-target="tor-onion-address">Copy Address</button>`
	}
	content := `<header class="page-header"><h1 class="page-title">Tor configuration</h1><p class="page-lead">Hidden-service status for this Casanon server.</p></header>` +
		`<section class="section-card" aria-labelledby="tor-status-heading"><h2 id="tor-status-heading">Tor status</h2><p><strong>Status:</strong> ` + status + `</p><p role="status">` + message + `</p></section>` +
		`<section class="section-card" aria-labelledby="tor-onion-heading"><h2 id="tor-onion-heading">Onion address</h2>` + onion + `</section>`
	s.renderAdminPage(w, r, admin, AdminPageData{
		Title: "Tor configuration", Username: admin.Username,
		Version: s.options.Version, AdminPath: s.adminPath,
		CSRFToken: adminCSRFValue(r), ActiveNav: "network-tor",
		Status: status, Content: template.HTML(content),
	})
}

func (s *Server) adminTorStatusAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	feature := s.currentTorFeature()
	state := feature.State
	if state == "no_provider" || state == "disabled" {
		state = "stopped"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"status": torAdminStatus{State: state, Installed: s.options.TorInstalled, OnionAddress: feature.Hostname},
			"config": map[string]any{},
		},
	})
}

func (s *Server) adminTorActionAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusConflict, apiError("TOR_UNAVAILABLE", "This Tor action is not available."))
}

func (s *Server) adminTorVanityStatusAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForAPIToken(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"state": "idle", "attempts": 0, "rate": 0, "candidates": []string{},
		},
	})
}
