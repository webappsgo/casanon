package server

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Server) securityTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	body, overridden, err := s.securityTxtOverride(r)
	if err != nil {
		http.Error(w, "Security contact resource is unavailable.", http.StatusInternalServerError)
		return
	}
	if !overridden {
		body, err = s.renderSecurityTxt(r)
		if err != nil {
			http.Error(w, "Security contact resource is unavailable.", http.StatusInternalServerError)
			return
		}
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = fmt.Fprint(w, body)
}

func (s *Server) renderSecurityTxt(r *http.Request) (string, error) {
	var output strings.Builder
	torRequest := isTorRequest(r)
	i2pRequest := isI2PRequest(s, r)
	s.settingsMu.RLock()
	reportURL := settingString(s.options.ServerSettings, "web.security.report_url")
	s.settingsMu.RUnlock()
	if reportURL == "" && !torRequest && !i2pRequest {
		reportURL = s.defaultSecurityReportURL()
	}
	if reportURL != "" && !torRequest && !i2pRequest {
		fmt.Fprintf(&output, "Contact: %s\n", reportURL)
	}
	if _, fingerprint, keyErr := s.projectPGPPublicKey(); keyErr == nil {
		fmt.Fprintf(&output, "Encryption: %s\n", BuildURL(r, "/.well-known/pgp-key.asc"))
		fmt.Fprintf(&output, "# PGP fingerprint: %s\n", fingerprint)
	}
	if s.contactEnabled() {
		fmt.Fprintf(&output, "Contact: %s\n", BuildURL(r, "/server/contact?security_id="+s.contactSecurityID(time.Now())))
	}
	securityEmail := ""
	if torRequest {
		securityEmail = s.options.TorContactEmail
	} else if !i2pRequest {
		securityEmail = s.contactRoleEmail("security")
	}
	if validSecurityMailAddress(securityEmail) {
		fmt.Fprintf(&output, "Contact: mailto:%s\n", securityEmail)
	}
	fmt.Fprintf(&output, "Policy: %s\nExpires: %s\n",
		BuildURL(r, "/server/security/policy"), s.securityTxtExpiry(time.Now()).Format(time.RFC3339))
	return output.String(), nil
}

func (s *Server) securityTxtOverride(r *http.Request) (string, bool, error) {
	if isTorRequest(r) || isI2PRequest(s, r) || s.options.SecurityTxtFile == "" {
		return "", false, nil
	}
	file, err := os.ReadFile(filepath.Clean(s.options.SecurityTxtFile))
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(file), true, nil
}

func (s *Server) securityTxtMetadata(r *http.Request) (string, string) {
	if isTorRequest(r) || isI2PRequest(s, r) {
		return "available", "generated"
	}
	_, overridden, err := s.securityTxtOverride(r)
	if err != nil {
		return "unavailable", "unavailable"
	}
	if overridden {
		return "available", "operator file"
	}
	return "available", "generated"
}

func validSecurityMailAddress(value string) bool {
	if strings.ContainsAny(value, "\r\n") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}
