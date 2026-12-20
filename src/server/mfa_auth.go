package server

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

type totpSetupData struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
}

type totpEnrollmentData struct {
	RecoveryKeys      []string `json:"recovery_keys"`
	AcknowledgementID string   `json:"acknowledgement_id"`
}

type recoveryAcknowledgementRequest struct {
	AcknowledgementID string `json:"acknowledgement_id"`
	Acknowledged      bool   `json:"acknowledged"`
}

type recoveryKeyRegenerationRequest struct {
	CurrentPassword string          `json:"current_password"`
	TOTPCode        string          `json:"totp_code"`
	ChallengeID     string          `json:"challenge_id"`
	Credential      json.RawMessage `json:"credential"`
}

var (
	errRecoveryPassword = errors.New("recovery-key password verification failed")
	errRecoveryFactor   = errors.New("recovery-key second-factor verification failed")
	errRecoveryRequest  = errors.New("recovery-key regeneration request is invalid")
)

func (s *Server) adminTOTPSetupAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(r.PathValue("username"), admin.Username) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
	}
	if !decodeMFAJSON(w, r, &input) || !s.verifyAdminPassword(r, admin, input.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "The current password could not be verified."))
		return
	}
	if len(s.options.SecurityEncryptionKey) != 32 {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Two-factor setup is unavailable."))
		return
	}
	setup, err := s.startAdminTOTPEnrollment(r, admin)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Two-factor setup is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, apiEnvelope[totpSetupData]{OK: true, Data: setup})
}

func (s *Server) startAdminTOTPEnrollment(r *http.Request, admin storage.Admin) (totpSetupData, error) {
	if len(s.options.SecurityEncryptionKey) != 32 {
		return totpSetupData{}, errors.New("TOTP storage encryption is unavailable")
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Casanon", AccountName: admin.Username, Period: 30, SecretSize: 20, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		return totpSetupData{}, err
	}
	encrypted, err := encryptContactData(s.options.SecurityEncryptionKey, []byte(key.Secret()))
	if err != nil {
		return totpSetupData{}, err
	}
	value := "enc:v1:" + base64.StdEncoding.EncodeToString(encrypted)
	if _, err := s.store.SavePendingTOTP(r.Context(), "admin", admin.ID, value, time.Now().UTC().Add(15*time.Minute)); err != nil {
		return totpSetupData{}, err
	}
	s.recordMFAAudit(r, admin, "admin.totp_setup_started")
	return totpSetupData{Secret: key.Secret(), OTPAuthURL: key.URL()}, nil
}

func (s *Server) adminTOTPSetupPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	s.renderAdminTOTPSetupPage(w, r, admin, "")
}

func (s *Server) renderAdminTOTPSetupPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string) {
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Set up an authenticator app</h1><p class="page-lead">Scan the QR code or enter the key manually, then verify a current six-digit code.</p></header>`)
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(message))
	}
	fmt.Fprintf(&body, `<section class="section-card"><form class="stack" method="post" action="/server/%s/%s/profile/security/totp/setup"><input type="hidden" name="csrf_token" value="%s"><label for="totp-setup-password">Current password</label><input class="input" id="totp-setup-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit">Continue setup</button></form></section><p><a href="/server/%s/%s/profile/security">Return to account security</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(s.adminPath), html.EscapeString(admin.Username))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Set up authenticator app", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) adminTOTPSetupSubmitPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) || r.ParseForm() != nil {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if !s.verifyAdminPassword(r, admin, r.FormValue("current_password")) {
		s.recordProfileAuthFailure(r, admin)
		s.renderAdminTOTPSetupPage(w, r, admin, "The current password could not be verified.")
		return
	}
	setup, err := s.startAdminTOTPEnrollment(r, admin)
	if err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "Two-factor setup is unavailable or an active authenticator is already enrolled.")
		return
	}
	qrCode, err := qr.Encode(setup.OTPAuthURL, qr.M, qr.Auto)
	if err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "A setup QR code could not be generated.")
		return
	}
	qrCode, err = barcode.Scale(qrCode, 256, 256)
	if err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "A setup QR code could not be generated.")
		return
	}
	var image bytes.Buffer
	if err := png.Encode(&image, qrCode); err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "A setup QR code could not be generated.")
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Verify authenticator setup</h1><p class="page-lead">Setup expires in 15 minutes. Verify a code to receive recovery keys.</p></header><section class="section-card"><img width="256" height="256" alt="Authenticator setup QR code" src="data:image/png;base64,%s"><p>Manual entry key: <code>%s</code></p></section><form class="stack" method="post" action="/server/%s/%s/profile/security/totp/verify"><input type="hidden" name="csrf_token" value="%s"><label for="totp-setup-code">Authenticator code</label><input class="input" id="totp-setup-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required><button class="btn btn-primary" type="submit">Verify code</button></form>`, base64.StdEncoding.EncodeToString(image.Bytes()), html.EscapeString(setup.Secret), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Verify authenticator setup", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) adminTOTPVerifyPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) || r.ParseForm() != nil {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	id, encrypted, err := s.store.PendingTOTPSecret(r.Context(), "admin", admin.ID)
	secret, decryptErr := s.decryptMFASecret(encrypted)
	if err != nil || decryptErr != nil || !totp.Validate(strings.TrimSpace(r.FormValue("code")), secret) {
		s.renderAdminTOTPSetupPage(w, r, admin, "The authenticator code is invalid or setup has expired.")
		return
	}
	if err := s.store.MarkTOTPVerified(r.Context(), "admin", admin.ID, id); err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "The authenticator setup could not be verified.")
		return
	}
	enrollment, err := s.newRecoveryEnrollment(r, admin, "totp", fmt.Sprint(id))
	if err != nil {
		s.renderAdminTOTPSetupPage(w, r, admin, "Recovery keys could not be generated.")
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Save recovery keys</h1><p class="page-lead">Each key works once. Save them before enabling the authenticator.</p></header><section class="section-card"><ul aria-label="Recovery keys">`)
	for _, key := range enrollment.RecoveryKeys {
		fmt.Fprintf(&body, `<li><code>%s</code></li>`, html.EscapeString(key))
	}
	fmt.Fprintf(&body, `</ul><form class="stack" method="post" action="/server/%s/%s/profile/security/recovery-keys/ack"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="acknowledgement_id" value="%s"><label class="checkbox-row"><input type="checkbox" name="acknowledged" value="yes" required> I saved these recovery keys</label><button class="btn btn-primary" type="submit">Enable authenticator</button></form></section>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)), html.EscapeString(enrollment.AcknowledgementID))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Save recovery keys", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) adminRecoveryAcknowledgePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if !s.validAdminCSRF(r) || r.ParseForm() != nil || r.FormValue("acknowledged") != "yes" {
		http.Error(w, "Acknowledge saving the recovery keys before continuing.", http.StatusBadRequest)
		return
	}
	hash := sha256.Sum256([]byte(r.FormValue("acknowledgement_id")))
	if err := s.store.AcknowledgeRecoveryKeys(r.Context(), "admin", admin.ID, hex.EncodeToString(hash[:])); err != nil {
		http.Error(w, "The recovery-key acknowledgement is invalid or expired.", http.StatusBadRequest)
		return
	}
	s.recordMFAAudit(r, admin, "admin.mfa_enabled")
	s.notifyAdminTwoFactorChanged(r, admin, true, "totp")
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/profile/security", http.StatusSeeOther)
}

func (s *Server) adminTOTPVerifyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(r.PathValue("username"), admin.Username) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input struct {
		Code string `json:"code"`
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	id, encrypted, err := s.store.PendingTOTPSecret(r.Context(), "admin", admin.ID)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("MFA_INVALID", "The authenticator code is invalid or expired."))
		return
	}
	secret, err := s.decryptMFASecret(encrypted)
	if err != nil || !totp.Validate(input.Code, secret) {
		writeJSON(w, http.StatusUnauthorized, apiError("MFA_INVALID", "The authenticator code is invalid or expired."))
		return
	}
	if err := s.store.MarkTOTPVerified(r.Context(), "admin", admin.ID, id); err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("MFA_INVALID", "The authenticator code is invalid or expired."))
		return
	}
	enrollment, err := s.newRecoveryEnrollment(r, admin, "totp", fmt.Sprint(id))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Recovery keys could not be generated."))
		return
	}
	s.recordMFAAudit(r, admin, "admin.totp_setup_verified")
	writeJSON(w, http.StatusOK, apiEnvelope[totpEnrollmentData]{OK: true, Data: enrollment})
}

func (s *Server) adminRecoveryAcknowledgeAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(r.PathValue("username"), admin.Username) {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input recoveryAcknowledgementRequest
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	if !input.Acknowledged || input.AcknowledgementID == "" {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "Acknowledge saving the recovery keys."))
		return
	}
	hash := sha256.Sum256([]byte(input.AcknowledgementID))
	if err := s.store.AcknowledgeRecoveryKeys(r.Context(), "admin", admin.ID, hex.EncodeToString(hash[:])); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_ACKNOWLEDGEMENT", "The recovery-key acknowledgement is invalid or expired."))
		return
	}
	s.recordMFAAudit(r, admin, "admin.mfa_enabled")
	s.notifyAdminTwoFactorChanged(r, admin, true, "totp")
	writeJSON(w, http.StatusOK, apiEnvelope[map[string]bool]{OK: true, Data: map[string]bool{"mfa_enabled": true}})
}

func (s *Server) adminTOTPDisableAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"totp_code"`
		RecoveryKey     string `json:"recovery_key"`
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	if (input.Code == "") == (input.RecoveryKey == "") {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Provide exactly one authenticator code or recovery key."))
		return
	}
	if !s.verifyAdminPassword(r, admin, input.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "The current password could not be verified."))
		return
	}
	if input.Code != "" {
		_, encrypted, err := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		secret, decryptErr := s.decryptMFASecret(encrypted)
		if err != nil || decryptErr != nil || !totp.Validate(input.Code, secret) {
			writeJSON(w, http.StatusUnauthorized, apiError("MFA_INVALID", "The authenticator code is invalid."))
			return
		}
	}
	if err := s.store.DisableAdminTOTP(r.Context(), admin.ID, input.RecoveryKey); err != nil {
		status := http.StatusServiceUnavailable
		code, message := "MFA_UNAVAILABLE", "Two-factor authentication could not be disabled."
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, storage.ErrRecoveryKeyInvalid) {
			status, code, message = http.StatusUnauthorized, "MFA_INVALID", "The authenticator code or recovery key is invalid."
		}
		writeJSON(w, status, apiError(code, message))
		return
	}
	s.recordMFAAudit(r, admin, "admin.totp_disabled")
	method := "recovery_key"
	if input.Code != "" {
		method = "totp_code"
	}
	s.notifyAdminTwoFactorChanged(r, admin, false, method)
	writeJSON(w, http.StatusOK, apiEnvelope[map[string]bool]{OK: true, Data: map[string]bool{"totp_enabled": false}})
}

func (s *Server) adminTOTPDisablePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	if !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if r.ParseForm() != nil {
		s.renderAdminProfileSecurityPage(w, r, admin, "The authenticator disable request is invalid.")
		return
	}
	code := strings.TrimSpace(r.FormValue("totp_code"))
	recoveryKey := strings.TrimSpace(r.FormValue("recovery_key"))
	if (code == "") == (recoveryKey == "") {
		s.renderAdminProfileSecurityPage(w, r, admin, "Provide exactly one authenticator code or recovery key.")
		return
	}
	if !s.verifyAdminPassword(r, admin, r.FormValue("current_password")) {
		s.recordProfileAuthFailure(r, admin)
		s.renderAdminProfileSecurityPage(w, r, admin, "The credentials could not be verified.")
		return
	}
	if code != "" {
		_, encrypted, err := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		secret, decryptErr := s.decryptMFASecret(encrypted)
		if err != nil || decryptErr != nil || !totp.Validate(code, secret) {
			s.renderAdminProfileSecurityPage(w, r, admin, "The authenticator code is invalid.")
			return
		}
	}
	if err := s.store.DisableAdminTOTP(r.Context(), admin.ID, recoveryKey); err != nil {
		message := "Two-factor authentication could not be disabled."
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, storage.ErrRecoveryKeyInvalid) {
			message = "The authenticator code or recovery key is invalid."
		}
		s.renderAdminProfileSecurityPage(w, r, admin, message)
		return
	}
	s.recordMFAAudit(r, admin, "admin.totp_disabled")
	method := "recovery_key"
	if code != "" {
		method = "totp_code"
	}
	s.notifyAdminTwoFactorChanged(r, admin, false, method)
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/profile/security", http.StatusSeeOther)
}

func (s *Server) adminRecoveryKeysAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input recoveryKeyRegenerationRequest
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	keys, err := s.regenerateAdminRecoveryKeys(r, admin, input)
	if err != nil {
		s.writeRecoveryKeyRegenerationError(w, r, err)
		return
	}
	s.recordMFAAudit(r, admin, "admin.recovery_keys_regenerated")
	writeJSON(w, http.StatusOK, apiEnvelope[map[string][]string]{OK: true, Data: map[string][]string{"recovery_keys": keys}})
}

func (s *Server) adminRecoveryKeysPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) {
		s.renderAdminProfileSecurityPage(w, r, admin, translateAdmin(r, "mfa.recovery.error_invalid"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil {
		s.renderAdminProfileSecurityPage(w, r, admin, translateAdmin(r, "mfa.recovery.error_invalid"))
		return
	}
	input := recoveryKeyRegenerationRequest{
		CurrentPassword: r.FormValue("current_password"),
		TOTPCode:        strings.TrimSpace(r.FormValue("totp_code")),
		ChallengeID:     strings.TrimSpace(r.FormValue("challenge_id")),
		Credential:      json.RawMessage(r.FormValue("credential")),
	}
	keys, err := s.regenerateAdminRecoveryKeys(r, admin, input)
	if err != nil {
		if errors.Is(err, errRecoveryPassword) {
			s.recordProfileAuthFailure(r, admin)
		}
		s.renderAdminProfileSecurityPage(w, r, admin, s.recoveryKeyErrorMessage(r, err))
		return
	}
	s.recordMFAAudit(r, admin, "admin.recovery_keys_regenerated")
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">%s</h1><p class="page-lead">%s</p></header><section class="section-card"><ul aria-label="%s">`, html.EscapeString(translateAdmin(r, "mfa.recovery.title")), html.EscapeString(translateAdmin(r, "mfa.recovery.keys_once")), html.EscapeString(translateAdmin(r, "mfa.recovery.keys_aria")))
	for _, key := range keys {
		fmt.Fprintf(&body, `<li><code class="api-token">%s</code></li>`, html.EscapeString(key))
	}
	fmt.Fprintf(&body, `</ul><p><a href="/server/%s/%s/profile/security">%s</a></p></section>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(translateAdmin(r, "mfa.recovery.return")))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: translateAdmin(r, "mfa.recovery.title"), Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) regenerateAdminRecoveryKeys(r *http.Request, admin storage.Admin, input recoveryKeyRegenerationRequest) ([]string, error) {
	if strings.TrimSpace(string(input.Credential)) == "null" {
		input.Credential = nil
	}
	if !s.verifyAdminPassword(r, admin, input.CurrentPassword) {
		return nil, errRecoveryPassword
	}
	_, encryptedTOTP, totpErr := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
	if totpErr != nil && !errors.Is(totpErr, sql.ErrNoRows) {
		return nil, fmt.Errorf("read active authenticator: %w", totpErr)
	}
	hasTOTP := totpErr == nil
	hasPasskey, err := s.store.HasAdminPasskey(r.Context(), admin.ID)
	if err != nil {
		return nil, fmt.Errorf("read active passkeys: %w", err)
	}
	switch {
	case hasTOTP:
		if input.TOTPCode == "" || input.ChallengeID != "" || len(input.Credential) != 0 {
			return nil, errRecoveryRequest
		}
		secret, err := s.decryptMFASecret(encryptedTOTP)
		if err != nil {
			return nil, fmt.Errorf("decrypt authenticator: %w", err)
		}
		if !totp.Validate(input.TOTPCode, secret) {
			return nil, errRecoveryFactor
		}
	case hasPasskey:
		if input.TOTPCode != "" || input.ChallengeID == "" || len(input.Credential) == 0 || !json.Valid(input.Credential) {
			return nil, errRecoveryRequest
		}
		if err := s.verifyAdminReauthPasskey(r, admin, input.ChallengeID, input.Credential); err != nil {
			return nil, errRecoveryFactor
		}
	default:
		if input.TOTPCode != "" || input.ChallengeID != "" || len(input.Credential) != 0 {
			return nil, errRecoveryRequest
		}
	}
	keys, hashes, err := newRecoveryKeySet()
	if err != nil {
		return nil, fmt.Errorf("generate recovery keys: %w", err)
	}
	setID, err := randomHex(16)
	if err != nil {
		return nil, fmt.Errorf("generate recovery-key set id: %w", err)
	}
	if err := s.store.ReplaceAdminRecoveryKeys(r.Context(), admin.ID, setID, hashes); err != nil {
		return nil, fmt.Errorf("replace recovery keys: %w", err)
	}
	return keys, nil
}

func newRecoveryKeySet() ([]string, []string, error) {
	keys := make([]string, 10)
	hashes := make([]string, 10)
	for index := range keys {
		value, err := randomHex(10)
		if err != nil {
			return nil, nil, err
		}
		keys[index] = strings.ToUpper(value)
		hash := sha256.Sum256([]byte(keys[index]))
		hashes[index] = hex.EncodeToString(hash[:])
	}
	return keys, hashes, nil
}

func (s *Server) writeRecoveryKeyRegenerationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errRecoveryPassword):
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", translateAdmin(r, "mfa.recovery.error_password")))
	case errors.Is(err, errRecoveryFactor):
		writeJSON(w, http.StatusUnauthorized, apiError("MFA_INVALID", translateAdmin(r, "mfa.recovery.error_factor")))
	case errors.Is(err, errRecoveryRequest):
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", translateAdmin(r, "mfa.recovery.error_invalid")))
	default:
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_unavailable")))
	}
}

func (s *Server) recoveryKeyErrorMessage(r *http.Request, err error) string {
	switch {
	case errors.Is(err, errRecoveryPassword):
		return translateAdmin(r, "mfa.recovery.error_password")
	case errors.Is(err, errRecoveryFactor):
		return translateAdmin(r, "mfa.recovery.error_factor")
	case errors.Is(err, errRecoveryRequest):
		return translateAdmin(r, "mfa.recovery.error_invalid")
	default:
		return translateAdmin(r, "mfa.recovery.error_unavailable")
	}
}

func decodeMFAJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil || decoder.Decode(new(any)) != io.EOF {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "The two-factor request is invalid."))
		return false
	}
	return true
}

func (s *Server) verifyAdminPassword(r *http.Request, admin storage.Admin, password string) bool {
	if password == "" || s.store == nil {
		return false
	}
	hash, err := s.store.AdminPasswordHash(r.Context(), admin.ID)
	if err != nil {
		return false
	}
	valid, err := auth.VerifyPassword(hash, password)
	return err == nil && valid
}

func (s *Server) decryptMFASecret(value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") || len(s.options.SecurityEncryptionKey) != 32 {
		return "", errors.New("encrypted TOTP secret is invalid")
	}
	encoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", err
	}
	plain, err := decryptContactData(s.options.SecurityEncryptionKey, encoded)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Server) newRecoveryEnrollment(r *http.Request, admin storage.Admin, kind, credentialID string) (totpEnrollmentData, error) {
	keys := make([]string, 10)
	hashes := make([]string, 10)
	for index := range keys {
		value, err := randomHex(10)
		if err != nil {
			return totpEnrollmentData{}, err
		}
		keys[index] = strings.ToUpper(value)
		hash := sha256.Sum256([]byte(keys[index]))
		hashes[index] = hex.EncodeToString(hash[:])
	}
	sort.Strings(hashes)
	joined := strings.Join(hashes, "\n") + "\n"
	digest := sha256.Sum256([]byte(joined))
	setID, err := randomHex(16)
	if err != nil {
		return totpEnrollmentData{}, err
	}
	acknowledgementID, err := randomHex(32)
	if err != nil {
		return totpEnrollmentData{}, err
	}
	acknowledgementHash := sha256.Sum256([]byte(acknowledgementID))
	if err := s.store.PrepareRecoveryAcknowledgement(r.Context(), "admin", admin.ID, kind, credentialID, setID, hex.EncodeToString(acknowledgementHash[:]), hex.EncodeToString(digest[:]), hashes, time.Now().UTC().Add(15*time.Minute)); err != nil {
		return totpEnrollmentData{}, err
	}
	return totpEnrollmentData{RecoveryKeys: keys, AcknowledgementID: acknowledgementID}, nil
}

func (s *Server) recordMFAAudit(r *http.Request, admin storage.Admin, action string) {
	if s.store == nil {
		return
	}
	_ = s.store.RecordAuditEvent(r.Context(), action, fmt.Sprint(admin.ID), clientIP(r), "admin", "")
}

func (s *Server) partialSessionTTL() time.Duration {
	ttl := s.securityDuration("user.auth.partial_session_ttl", 5*time.Minute)
	if ttl < time.Minute || ttl > 15*time.Minute {
		return 5 * time.Minute
	}
	return ttl
}

func (s *Server) continueAdminLogin(w http.ResponseWriter, r *http.Request, admin storage.Admin, method string) {
	hasMFA, err := s.store.HasAdminMFA(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Unable to verify the administrator's second factor.", http.StatusServiceUnavailable)
		return
	}
	if hasMFA {
		_, encrypted, err := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		if err != nil {
			http.Error(w, "This administrator's second-factor method is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if _, err := s.decryptMFASecret(encrypted); err != nil {
			http.Error(w, "Unable to verify the administrator's second factor.", http.StatusServiceUnavailable)
			return
		}
		partial, err := randomHex(32)
		if err != nil || s.store.CreatePartialSessionWithSource(r.Context(), "admin", admin.ID, partial, s.partialSessionTTL(), method, "local") != nil {
			http.Error(w, "Unable to start the two-factor challenge.", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "casanon_partial_session", Value: partial, Path: "/server/auth/2fa", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: int(s.partialSessionTTL().Seconds())})
		http.SetCookie(w, &http.Cookie{Name: "casanon_partial_method", Value: method, Path: "/server/auth/2fa", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: int(s.partialSessionTTL().Seconds())})
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	s.createAdminSession(w, r, admin, method, false)
}

func (s *Server) loginTwoFactorPage(w http.ResponseWriter, r *http.Request) {
	partial, err := r.Cookie("casanon_partial_session")
	if err != nil || s.store == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if _, err := s.store.PartialSession(r.Context(), partial.Value); err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	csrf, err := randomHex(32)
	if err != nil {
		http.Error(w, "The two-factor page could not be initialized.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_2fa_csrf", Value: csrf, Path: "/server/auth", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: int(s.partialSessionTTL().Seconds())})
	var body strings.Builder
	body.WriteString(`<form class="stack" method="post" action="/server/auth/2fa"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="totp-code">Authenticator code</label><input class="input" id="totp-code" name="code" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}"><button class="btn btn-primary" type="submit">Verify and sign in</button></form>`)
	body.WriteString(`<form class="stack" method="post" action="/server/auth/recovery/use"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="recovery-key">Recovery key</label><input class="input" id="recovery-key" name="recovery_key" autocomplete="off" required><button class="btn btn-secondary" type="submit">Use a recovery key</button></form>`)
	s.renderPublicPage(w, r, PublicPage{Kind: "external-auth", Title: "Two-factor verification", Lead: "Enter a code from your authenticator app or use one recovery key.", MainHTML: template.HTML(body.String())})
}

func (s *Server) loginTwoFactorSubmit(w http.ResponseWriter, r *http.Request) {
	s.completeAdminTwoFactor(w, r, false)
}

func (s *Server) loginRecoverySubmit(w http.ResponseWriter, r *http.Request) {
	s.completeAdminTwoFactor(w, r, true)
}

func (s *Server) completeAdminTwoFactor(w http.ResponseWriter, r *http.Request, recovery bool) {
	if s.store == nil || r.ParseForm() != nil {
		http.Error(w, "The two-factor request is invalid.", http.StatusBadRequest)
		return
	}
	partialCookie, partialErr := r.Cookie("casanon_partial_session")
	csrfCookie, csrfErr := r.Cookie("casanon_2fa_csrf")
	if partialErr != nil || csrfErr != nil || !constantStringEqual(csrfCookie.Value, r.FormValue("csrf_token")) {
		http.Error(w, "The two-factor request could not be verified.", http.StatusForbidden)
		return
	}
	partial, err := s.store.PartialSession(r.Context(), partialCookie.Value)
	if err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	admin, err := s.store.AdminForPartialSession(r.Context(), partial)
	if err != nil {
		http.Error(w, "The two-factor challenge is invalid or expired.", http.StatusUnauthorized)
		return
	}
	if recovery {
		if err := s.store.ConsumeRecoveryKey(r.Context(), "admin", admin.ID, r.FormValue("recovery_key")); err != nil {
			_, _, _ = s.recordFailedAdminLogin(r, admin.Username)
			http.Error(w, "The recovery key is invalid.", http.StatusUnauthorized)
			return
		}
	} else {
		_, encrypted, secretErr := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
		secret, decryptErr := s.decryptMFASecret(encrypted)
		if secretErr != nil || decryptErr != nil || !totp.Validate(r.FormValue("code"), secret) {
			_, _, _ = s.recordFailedAdminLogin(r, admin.Username)
			http.Error(w, "The authenticator code is invalid.", http.StatusUnauthorized)
			return
		}
	}
	if _, err := s.store.ConsumePartialSession(r.Context(), partialCookie.Value); err != nil {
		http.Error(w, "The two-factor challenge is invalid or expired.", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_partial_session", Value: "", Path: "/server/auth/2fa", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "casanon_partial_method", Value: "", Path: "/server/auth/2fa", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	if recovery {
		s.recordMFAAudit(r, admin, "admin.recovery_key_used")
	}
	if partial.Source != "local" {
		s.createExternalAdminSession(w, r, admin, partial.AuthMethod, partial.Source, partial.IDPSID, partial.IDPSub, partial.IDPRefreshToken, boolPointer(true))
		return
	}
	s.createAdminSession(w, r, admin, partial.AuthMethod, true)
}

func (s *Server) continueExternalAdminLogin(w http.ResponseWriter, r *http.Request, admin storage.Admin, identity auth.ExternalIdentity) {
	family, source := "", identity.Source
	family, _, _ = strings.Cut(source, ":")
	encryptedRefreshToken, err := s.encryptOIDCRefreshToken(identity.RefreshToken)
	if err != nil {
		http.Error(w, "Unable to store the external authentication session.", http.StatusServiceUnavailable)
		return
	}
	hasMFA, err := s.store.HasAdminMFA(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Unable to verify the administrator's second factor.", http.StatusServiceUnavailable)
		return
	}
	if !hasMFA {
		s.createExternalAdminSession(w, r, admin, family, source, identity.IDPSID, identity.ExternalID, encryptedRefreshToken, nil)
		return
	}
	_, encrypted, err := s.store.ActiveTOTPSecret(r.Context(), "admin", admin.ID)
	if err != nil {
		http.Error(w, "This administrator's second-factor method is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if _, err := s.decryptMFASecret(encrypted); err != nil {
		http.Error(w, "Unable to verify the administrator's second factor.", http.StatusServiceUnavailable)
		return
	}
	partial, err := randomHex(32)
	if err != nil || s.store.CreatePartialSessionWithOIDCIdentity(r.Context(), "admin", admin.ID, partial, s.partialSessionTTL(), family, source, identity.IDPSID, identity.ExternalID, encryptedRefreshToken) != nil {
		http.Error(w, "Unable to start the two-factor challenge.", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_partial_session", Value: partial, Path: "/server/auth/2fa", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: int(s.partialSessionTTL().Seconds())})
	http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
}
