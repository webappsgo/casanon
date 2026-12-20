package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminDisclosurePolicyPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	policy := s.disclosurePolicySetting()
	if r.Method == http.MethodPost {
		if !s.validAdminCSRF(r) || r.ParseForm() != nil {
			http.Error(w, "The request could not be verified.", http.StatusForbidden)
			return
		}
		if err := s.saveDisclosurePolicy(r, admin, r.FormValue("policy")); err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			s.renderDisclosurePolicyEditor(w, r, admin, r.FormValue("policy"), err.Error())
			return
		}
		http.Redirect(w, r, "/server/"+s.adminPath+"/security/policy?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.TrimSpace(policy) == "" {
		policy = defaultSecurityPolicy(s.options.FQDN)
	}
	s.renderDisclosurePolicyEditor(w, r, admin, policy, "")
}

func (s *Server) renderDisclosurePolicyEditor(w http.ResponseWriter, r *http.Request, admin storage.Admin, policy, problem string) {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Disclosure policy</h1><p class="page-lead">Edit the Markdown shown on the public security policy page.</p></header>`)
	if problem != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-error" role="alert">%s</p>`, html.EscapeString(problem))
	}
	if r.URL.Query().Get("saved") == "1" {
		body.WriteString(`<p class="status-banner status-success" role="status">Disclosure policy saved.</p>`)
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/security/policy"><input type="hidden" name="csrf_token" value="%s"><section class="section-card stack"><h2>Policy source</h2><label for="security-policy">Policy Markdown</label><textarea class="input" id="security-policy" name="policy" rows="24" maxlength="65536" required>%s</textarea><button class="btn btn-primary" type="submit">Save policy</button></section></form><form method="post" action="/server/%s/security/policy/reset"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Reset to default</button></form>`, html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), html.EscapeString(policy), html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Disclosure policy", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security", Content: template.HTML(body.String())})
}

func (s *Server) adminDisclosurePolicyResetPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if !s.validAdminCSRF(r) || r.ParseForm() != nil {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if s.options.DeleteServerSettings == nil || s.options.DeleteServerSettings([]string{"web.security.policy"}) != nil {
		http.Error(w, "The disclosure policy could not be reset.", http.StatusServiceUnavailable)
		return
	}
	s.settingsMu.Lock()
	delete(s.options.ServerSettings, "web.security.policy")
	s.settingsMu.Unlock()
	s.recordPolicyAudit(r, admin, 0)
	http.Redirect(w, r, "/server/"+s.adminPath+"/security/policy?saved=1", http.StatusSeeOther)
}

func (s *Server) saveDisclosurePolicy(r *http.Request, admin storage.Admin, policy string) error {
	if len(policy) > 65536 || !utf8.ValidString(policy) {
		return errors.New("policy must be valid UTF-8 and at most 65,536 bytes")
	}
	if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(map[string]any{"web.security.policy": policy}) != nil {
		return errors.New("the disclosure policy could not be saved")
	}
	if err := s.applySavedSettings(map[string]any{"web.security.policy": policy}); err != nil {
		return errors.New("the disclosure policy could not be applied")
	}
	s.recordPolicyAudit(r, admin, len(policy))
	return nil
}

func (s *Server) recordPolicyAudit(r *http.Request, admin storage.Admin, size int) {
	if s.store != nil {
		_ = s.store.RecordAuditEvent(r.Context(), "config.updated", fmt.Sprint(admin.ID), clientIP(r), "web.security.policy", fmt.Sprintf("bytes=%d", size))
	}
}

func (s *Server) disclosurePolicySetting() string {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	policy, _ := s.options.ServerSettings["web.security.policy"].(string)
	return policy
}

func (s *Server) adminDisclosurePolicyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		policy := s.disclosurePolicySetting()
		writeJSON(w, http.StatusOK, apiEnvelope[map[string]any]{OK: true, Data: map[string]any{"policy": s.securityPolicySource(), "is_default": strings.TrimSpace(policy) == ""}})
		return
	}
	if r.Method == http.MethodPut {
		var input struct {
			Policy string `json:"policy"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 65536+1)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
			writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "The disclosure policy request is invalid."))
			return
		}
		if len(input.Policy) > 65536 || !utf8.ValidString(input.Policy) {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Policy must be valid UTF-8 and at most 65,536 bytes."))
			return
		}
		if s.options.SaveServerSettings == nil || s.options.SaveServerSettings(map[string]any{"web.security.policy": input.Policy}) != nil || s.applySavedSettings(map[string]any{"web.security.policy": input.Policy}) != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "The disclosure policy could not be saved."))
			return
		}
		s.recordPolicyAudit(r, admin, len(input.Policy))
		writeJSON(w, http.StatusOK, apiEnvelope[map[string]any]{OK: true, Data: map[string]any{"policy": s.securityPolicySource(), "is_default": strings.TrimSpace(input.Policy) == ""}})
		return
	}
	if r.Method == http.MethodDelete {
		if s.options.DeleteServerSettings == nil || s.options.DeleteServerSettings([]string{"web.security.policy"}) != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("SETTINGS_UNAVAILABLE", "The disclosure policy could not be reset."))
			return
		}
		s.settingsMu.Lock()
		delete(s.options.ServerSettings, "web.security.policy")
		s.settingsMu.Unlock()
		s.recordPolicyAudit(r, admin, 0)
		writeJSON(w, http.StatusOK, apiEnvelope[map[string]any]{OK: true, Data: map[string]any{"policy": s.securityPolicySource(), "is_default": true}})
		return
	}
	w.Header().Set("Allow", "GET, PUT, DELETE")
	writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use GET, PUT, or DELETE."))
}
