package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	webauthn "github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/casanon/src/storage"
)

type webAuthnAdmin struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u webAuthnAdmin) WebAuthnID() []byte                         { return u.id }
func (u webAuthnAdmin) WebAuthnName() string                       { return u.name }
func (u webAuthnAdmin) WebAuthnDisplayName() string                { return u.displayName }
func (u webAuthnAdmin) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func (s *Server) webAuthnForRequest(r *http.Request) (*webauthn.WebAuthn, string, string, error) {
	parsed, err := url.Parse(BuildURL(r, "/"))
	if err != nil || parsed.Hostname() == "" {
		return nil, "", "", errors.New("resolved request origin is unavailable")
	}
	rpID := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if net.ParseIP(rpID) != nil {
		return nil, "", "", errors.New("passkeys require a host name")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	instance, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "Casanon", RPOrigins: []string{origin}})
	return instance, rpID, origin, err
}

func (s *Server) adminProfileSecurityAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	_, rpID, _, err := s.webAuthnForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkeys": []any{}, "passkeys_available": false, "reason": "Passkeys require a host name."}})
		return
	}
	keys, err := s.store.AdminPasskeys(r.Context(), admin.ID, rpID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Account security information is unavailable."))
		return
	}
	totpEnabled, recoveryKeysRemaining, err := s.store.AdminMFAStatus(r.Context(), admin.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Account security information is unavailable."))
		return
	}
	items := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		items = append(items, map[string]any{"id": key.ID, "name": key.Name, "created_at": time.Unix(key.CreatedAt, 0).UTC(), "last_used_at": passkeyLastUsedAt(key.LastUsed)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": totpEnabled, "passkeys": items, "recovery_keys_remaining": recoveryKeysRemaining, "passkeys_available": true}})
}

func passkeyLastUsedAt(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	result := time.Unix(value.Int64, 0).UTC()
	return &result
}

func (s *Server) adminPasskeySetupAPI(w http.ResponseWriter, r *http.Request) {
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
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	if !s.verifyAdminPassword(r, admin, input.CurrentPassword) {
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "The current password could not be verified."))
		return
	}
	s.passkeyBeginRegistration(w, r, admin)
}

func (s *Server) adminPasskeySetupPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) {
		writeJSON(w, http.StatusForbidden, apiError("CSRF_INVALID", translateAdmin(r, "mfa.recovery.error_invalid")))
		return
	}
	var input struct {
		CurrentPassword string `json:"current_password"`
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	if !s.verifyAdminPassword(r, admin, input.CurrentPassword) {
		s.recordProfileAuthFailure(r, admin)
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "The current password could not be verified."))
		return
	}
	s.passkeyBeginRegistration(w, r, admin)
}

func (s *Server) adminPasskeySetupFormPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	_, _, _, err := s.webAuthnForRequest(r)
	if err != nil {
		s.renderAdminProfileSecurityPage(w, r, admin, "Passkeys require a host name. TOTP remains available.")
		return
	}
	csrf := adminCSRFValue(r)
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Set up a passkey</h1><p class="page-lead">Register a passkey, then save and acknowledge the recovery keys to activate it.</p></header>`)
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/%s/%s/profile/security/passkey/setup" data-passkey-enrollment data-csrf="%s" data-setup="/server/%s/%s/profile/security/passkey/setup" data-register="/server/%s/%s/profile/security/passkey/register" data-ack="/server/%s/%s/profile/security/recovery-keys/ack"><section class="section-card stack"><input type="hidden" name="csrf_token" value="%s"><label for="passkey-setup-password">Current password</label><input class="input" id="passkey-setup-password" name="current_password" type="password" autocomplete="current-password" required><label for="passkey-setup-name">Passkey name</label><input class="input" id="passkey-setup-name" name="name" maxlength="64" value="Passkey" required><button class="btn btn-primary" type="submit" disabled>Continue with passkey setup</button><p data-passkey-enrollment-status role="status">Passkey enrollment requires JavaScript and a compatible authenticator. TOTP remains available.</p><div data-passkey-recovery></div></section></form><p><a href="/server/%s/%s/profile/security">Return to account security</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(csrf), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(csrf), html.EscapeString(s.adminPath), html.EscapeString(admin.Username))
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Set up a passkey", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrf, ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) adminPasskeyRegisterPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) {
		writeJSON(w, http.StatusForbidden, apiError("CSRF_INVALID", "The request could not be verified."))
		return
	}
	var input struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name"`
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 64 || hasControlCharacters(name) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Use a passkey name between 1 and 64 characters."))
		return
	}
	s.finishPasskeyRegistration(w, r, admin, input.ChallengeID, input.Credential, name)
}

func (s *Server) passkeyBeginRegistration(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	service, rpID, origin, err := s.webAuthnForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("PASSKEY_UNAVAILABLE", "Passkeys require a request host name."))
		return
	}
	handle, err := newWebAuthnHandle()
	if err == nil {
		handle, err = s.store.WebAuthnUserHandle(r.Context(), "admin", admin.ID, rpID, handle)
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey setup is unavailable."))
		return
	}
	creation, session, err := service.BeginRegistration(webAuthnAdmin{id: []byte(handle), name: admin.Username, displayName: admin.Username}, webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey setup is unavailable."))
		return
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("MFA_UNAVAILABLE", "Passkey setup is unavailable."))
		return
	}
	id, err := randomHex(32)
	if err == nil {
		err = s.store.CreateWebAuthnChallenge(r.Context(), id, "register", admin.ID, "", session.Challenge, rpID, origin, string(encoded), time.Now().UTC().Add(5*time.Minute))
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey setup is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": id, "public_key": creation.Response}})
}

func (s *Server) adminPasskeyRegisterAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	var input struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name"`
	}
	if !decodeMFAJSON(w, r, &input) {
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 64 || hasControlCharacters(name) {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Use a passkey name between 1 and 64 characters."))
		return
	}
	s.finishPasskeyRegistration(w, r, admin, input.ChallengeID, input.Credential, name)
}

func (s *Server) adminPasskeyManagementAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	id := r.PathValue("id")
	switch r.Method {
	case http.MethodPatch:
		var input struct {
			Name string `json:"name"`
		}
		if !decodeMFAJSON(w, r, &input) {
			return
		}
		name := strings.TrimSpace(input.Name)
		if name == "" || len([]rune(name)) > 64 || hasControlCharacters(name) {
			writeJSON(w, http.StatusUnprocessableEntity, apiError("VALIDATION_FAILED", "Use a passkey name between 1 and 64 characters."))
			return
		}
		old, err := s.store.RenameAdminPasskey(r.Context(), admin.ID, id, name)
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The passkey was not found."))
			return
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "The passkey could not be renamed."))
			return
		}
		_ = s.store.RecordAuditEvent(r.Context(), "admin.passkey_renamed", fmt.Sprint(admin.ID), clientIP(r), "passkey:"+id, fmt.Sprintf("old_name=%q new_name=%q", old, name))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "name": name}})
	case http.MethodDelete:
		if err := s.store.DeleteAdminPasskey(r.Context(), admin.ID, id); errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The passkey was not found."))
			return
		} else if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "The passkey could not be revoked."))
			return
		}
		s.recordMFAAudit(r, admin, "admin.passkey_revoked")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"revoked": true}})
	default:
		w.Header().Set("Allow", "PATCH, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, apiError("METHOD_NOT_ALLOWED", "Use PATCH or DELETE."))
	}
}

func (s *Server) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request, admin storage.Admin, challengeID string, credentialJSON json.RawMessage, name string) {
	if len(s.options.SecurityEncryptionKey) != 32 {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey storage encryption is unavailable."))
		return
	}
	challenge, err := s.store.ConsumeWebAuthnChallenge(r.Context(), challengeID, "register", admin.ID, "")
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("PASSKEY_INVALID", "The passkey registration could not be verified."))
		return
	}
	service, _, _, err := s.webAuthnForChallenge(r, challenge.RPID, challenge.Origin)
	var session webauthn.SessionData
	if err == nil {
		err = json.Unmarshal([]byte(challenge.SessionData), &session)
	}
	var handle string
	if err == nil {
		handle, err = s.store.WebAuthnUserHandle(r.Context(), "admin", admin.ID, challenge.RPID, "")
	}
	if err == nil && handle == "" {
		err = errors.New("WebAuthn account handle unavailable")
	}
	var credential *webauthn.Credential
	if err == nil {
		request := r.Clone(r.Context())
		request.Body = io.NopCloser(strings.NewReader(string(credentialJSON)))
		request.Header = r.Header.Clone()
		request.Header.Set("Content-Type", "application/json")
		credential, err = service.FinishRegistration(webAuthnAdmin{id: []byte(handle), name: admin.Username, displayName: admin.Username}, session, request)
	}
	if err != nil || credential == nil {
		writeJSON(w, http.StatusUnauthorized, apiError("PASSKEY_INVALID", "The passkey registration could not be verified."))
		return
	}
	encoded, err := json.Marshal(credential)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("MFA_UNAVAILABLE", "Passkey registration could not be saved."))
		return
	}
	encrypted, err := encryptContactData(s.options.SecurityEncryptionKey, encoded)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey registration could not be saved."))
		return
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	passkeyID, err := randomHex(16)
	if err == nil {
		err = s.store.CreatePendingPasskey(r.Context(), storage.PasskeyRecord{ID: passkeyID, CredentialID: credentialID, Name: name, PublicKey: base64.RawURLEncoding.EncodeToString(credential.PublicKey), CredentialJSON: "enc:v1:" + base64.StdEncoding.EncodeToString(encrypted), RPID: challenge.RPID}, admin.ID, time.Now().UTC().Add(15*time.Minute))
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Passkey registration could not be saved."))
		return
	}
	enrollment, err := s.newRecoveryEnrollment(r, admin, "passkey", passkeyID)
	if err != nil {
		_ = s.store.DeleteAdminPasskey(r.Context(), admin.ID, passkeyID)
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", "Recovery keys could not be generated."))
		return
	}
	s.recordMFAAudit(r, admin, "admin.passkey_setup_verified")
	writeJSON(w, http.StatusOK, apiEnvelope[totpEnrollmentData]{OK: true, Data: enrollment})
}

func (s *Server) webAuthnForChallenge(r *http.Request, rpID, origin string) (*webauthn.WebAuthn, string, string, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() != rpID {
		return nil, "", "", errors.New("WebAuthn challenge origin mismatch")
	}
	service, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "Casanon", RPOrigins: []string{origin}})
	return service, rpID, origin, err
}

func newWebAuthnHandle() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func hasControlCharacters(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (s *Server) adminProfileSecurityPage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	s.renderAdminProfileSecurityPage(w, r, admin, "")
}

func (s *Server) adminPasskeyManagementPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, path string) {
	if r.ParseForm() != nil {
		s.renderAdminProfileSecurityPage(w, r, admin, "The passkey request is invalid.")
		return
	}
	remainder := strings.TrimPrefix(path, admin.Username+"/profile/security/passkey/")
	id, action, found := strings.Cut(remainder, "/")
	if !found || id == "" || strings.Contains(action, "/") {
		http.NotFound(w, r)
		return
	}
	id, err := url.PathUnescape(id)
	if err != nil || id == "" || strings.ContainsAny(id, "/\\\x00") {
		http.NotFound(w, r)
		return
	}
	switch action {
	case "rename":
		name := strings.TrimSpace(r.FormValue("name"))
		if len([]rune(name)) == 0 || len([]rune(name)) > 64 || hasControlCharacters(name) {
			s.renderAdminProfileSecurityPage(w, r, admin, "Use a passkey name between 1 and 64 characters.")
			return
		}
		old, err := s.store.RenameAdminPasskey(r.Context(), admin.ID, id, name)
		if err != nil {
			s.renderAdminProfileSecurityPage(w, r, admin, "The passkey could not be renamed.")
			return
		}
		_ = s.store.RecordAuditEvent(r.Context(), "admin.passkey_renamed", fmt.Sprint(admin.ID), clientIP(r), "passkey:"+id, fmt.Sprintf("old_name=%q new_name=%q", old, name))
	case "delete":
		if !s.verifyAdminPassword(r, admin, r.FormValue("current_password")) {
			s.recordProfileAuthFailure(r, admin)
			s.renderAdminProfileSecurityPage(w, r, admin, "The current password could not be verified.")
			return
		}
		if err := s.store.DeleteAdminPasskey(r.Context(), admin.ID, id); err != nil {
			s.renderAdminProfileSecurityPage(w, r, admin, "The passkey could not be revoked.")
			return
		}
		s.recordMFAAudit(r, admin, "admin.passkey_revoked")
	default:
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/"+url.PathEscape(admin.Username)+"/profile/security", http.StatusSeeOther)
}

func (s *Server) renderAdminProfileSecurityPage(w http.ResponseWriter, r *http.Request, admin storage.Admin, message string) {
	_, rpID, _, err := s.webAuthnForRequest(r)
	available := err == nil
	var keys []storage.PasskeyRecord
	if available {
		keys, err = s.store.AdminPasskeys(r.Context(), admin.ID, rpID)
	}
	if err != nil && available {
		http.Error(w, "Account security information is unavailable.", http.StatusServiceUnavailable)
		return
	}
	totpEnabled, recoveryKeysRemaining, err := s.store.AdminMFAStatus(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Account security information is unavailable.", http.StatusServiceUnavailable)
		return
	}
	hasPasskey, err := s.store.HasAdminPasskey(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Account security information is unavailable.", http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	passkeyStatus := "unavailable because this request uses an IP address"
	if available {
		passkeyStatus = "available for this host"
	}
	totpStatus := "not enabled"
	if totpEnabled {
		totpStatus = "enabled"
	}
	body.WriteString(`<header class="page-header"><h1 class="page-title">Account security</h1><p class="page-lead">Manage your sign-in factors and recovery options.</p></header>`)
	if message != "" {
		fmt.Fprintf(&body, `<p class="status-banner status-warning" role="alert">%s</p>`, html.EscapeString(message))
	}
	body.WriteString(`<section class="section-card"><h2>Two-factor authentication</h2><p>Authenticator app: ` + html.EscapeString(totpStatus) + `.</p><p>Recovery keys remaining: ` + fmt.Sprint(recoveryKeysRemaining) + `.</p><p>Passkeys: ` + html.EscapeString(passkeyStatus) + `</p>`)
	passkeyRequired := hasPasskey && !totpEnabled
	challengePath := "/server/" + url.PathEscape(s.adminPath) + "/" + url.PathEscape(admin.Username) + "/profile/security/reauthenticate/passkey/challenge"
	regenerationPath := "/server/" + url.PathEscape(s.adminPath) + "/" + url.PathEscape(admin.Username) + "/profile/security/totp/recovery-keys"
	dataPasskeyRequired := ""
	if passkeyRequired {
		dataPasskeyRequired = ` data-recovery-key-passkey data-challenge="` + html.EscapeString(challengePath) + `" data-waiting="` + html.EscapeString(translateAdmin(r, "mfa.recovery.waiting")) + `" data-failure="` + html.EscapeString(translateAdmin(r, "mfa.recovery.error_passkey")) + `"`
	}
	fmt.Fprintf(&body, `<section class="section-card"><h3>%s</h3><p>%s</p><form class="stack" method="post" action="%s"%s><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="challenge_id"><input type="hidden" name="credential"><label for="recovery-keys-password">%s</label><input class="input" id="recovery-keys-password" name="current_password" type="password" autocomplete="current-password" required>`, html.EscapeString(translateAdmin(r, "mfa.recovery.title")), html.EscapeString(translateAdmin(r, "mfa.recovery.help")), html.EscapeString(regenerationPath), dataPasskeyRequired, html.EscapeString(adminCSRFValue(r)), html.EscapeString(translateAdmin(r, "mfa.recovery.password")))
	if totpEnabled {
		fmt.Fprintf(&body, `<label for="recovery-keys-totp">%s</label><input class="input" id="recovery-keys-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required>`, html.EscapeString(translateAdmin(r, "mfa.recovery.totp")))
	} else if passkeyRequired {
		fmt.Fprintf(&body, `<p data-recovery-key-status role="status">%s</p>`, html.EscapeString(translateAdmin(r, "mfa.recovery.passkey_help")))
	}
	fmt.Fprintf(&body, `<button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(translateAdmin(r, "mfa.recovery.generate")))
	if totpEnabled {
		fmt.Fprintf(&body, `<section class="section-card"><h3>Disable authenticator app</h3><form class="stack" method="post" action="/server/%s/%s/profile/security/totp/disable"><input type="hidden" name="csrf_token" value="%s"><label for="totp-disable-password">Current password</label><input class="input" id="totp-disable-password" name="current_password" type="password" autocomplete="current-password" required><label for="totp-disable-code">Authenticator code (provide this or a recovery key)</label><input class="input" id="totp-disable-code" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><label for="totp-disable-recovery">Recovery key</label><input class="input" id="totp-disable-recovery" name="recovery_key" autocomplete="off"><button class="btn btn-secondary" type="submit">Disable authenticator app</button></form></section>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username), html.EscapeString(adminCSRFValue(r)))
	}
	if available {
		body.WriteString(`<ul aria-label="Registered passkeys">`)
		for _, key := range keys {
			fmt.Fprintf(&body, `<li><span>%s</span> <span>Added %s</span><form class="stack" method="post" action="/server/%s/%s/profile/security/passkey/%s/rename"><input type="hidden" name="csrf_token" value="%s"><label for="passkey-name-%s">Passkey name</label><input class="input" id="passkey-name-%s" name="name" value="%s" maxlength="64" required><button class="btn btn-secondary" type="submit">Rename</button></form><form class="stack" method="post" action="/server/%s/%s/profile/security/passkey/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="passkey-password-%s">Current password</label><input class="input" id="passkey-password-%s" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-secondary" type="submit">Revoke passkey</button></form></li>`, html.EscapeString(key.Name), time.Unix(key.CreatedAt, 0).UTC().Format("2006-01-02"), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), url.PathEscape(key.ID), html.EscapeString(adminCSRFValue(r)), html.EscapeString(key.ID), html.EscapeString(key.ID), html.EscapeString(key.Name), html.EscapeString(s.adminPath), html.EscapeString(admin.Username), url.PathEscape(key.ID), html.EscapeString(adminCSRFValue(r)), html.EscapeString(key.ID), html.EscapeString(key.ID))
		}
		fmt.Fprintf(&body, `</ul><p><a class="btn btn-primary" href="/server/%s/%s/profile/security/passkey/setup">Add a passkey</a></p><p><a class="btn btn-secondary" href="/server/auth/passkey">Sign in with a passkey</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username))
	}
	if !totpEnabled {
		fmt.Fprintf(&body, `<p><a class="btn btn-primary" href="/server/%s/%s/profile/security/totp/setup">Set up an authenticator app</a></p>`, html.EscapeString(s.adminPath), html.EscapeString(admin.Username))
	}
	body.WriteString(`<p><a href="/server/` + html.EscapeString(s.adminPath) + `/` + html.EscapeString(admin.Username) + `/profile">Return to profile</a></p></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Account security", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "profile", Content: template.HTML(body.String())})
}

func (s *Server) passkeyLoginPage(w http.ResponseWriter, r *http.Request) {
	csrf, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if err != nil {
		http.Error(w, "Passkey sign-in could not be initialized.", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "casanon_login_csrf", Value: "", Path: "/server/auth", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	body := `<p data-passkey-status role="status">Passkey sign-in requires JavaScript and a compatible authenticator. Enable JavaScript to continue, or use password sign-in.</p><button class="btn btn-primary" type="button" data-passkey-login data-csrf="` + html.EscapeString(csrf) + `">Continue with a passkey</button><p><a class="btn btn-secondary" href="/server/auth/login">Use password sign in</a></p>`
	s.renderPublicPage(w, r, PublicPage{Title: "Passkey sign in", Description: "Sign in with a registered passkey.", Lead: "Use a registered passkey to sign in.", MainHTMLHeading: "Passkey authentication", MainHTML: template.HTML(body), AssetStamp: s.options.Version})
}

func (s *Server) passkeyLoginChallengeAPI(w http.ResponseWriter, r *http.Request) {
	if !s.allowPasskeyLogin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		authMethodNotAllowed(w, r, http.MethodPost)
		return
	}
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4096)); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", translateAdmin(r, "mfa.recovery.error_empty")))
		return
	}
	s.beginPasskeyLogin(w, r)
}

func (s *Server) passkeyLoginVerifyAPI(w http.ResponseWriter, r *http.Request) {
	if !s.allowPasskeyLogin(w, r) {
		return
	}
	admin, err := s.verifyPasskeyLogin(w, r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "Invalid username or password."))
		return
	}
	s.recordAdminLoginNotification(r, admin, "passkey", boolPointer(false))
	if err := s.store.UpdateLastLogin(r.Context(), admin.ID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	token, metadata, err := s.store.CreateAdminLoginToken(r.Context(), admin.ID, time.Now())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("LOGIN_TOKEN_UNAVAILABLE", "A login token could not be issued."))
		return
	}
	s.recordAdminTokenAudit(r, admin, "token.created", metadata)
	writeJSON(w, http.StatusOK, apiEnvelope[apiLoginData]{OK: true, Data: apiLoginData{Token: token}})
}

func (s *Server) passkeyLoginChallengePage(w http.ResponseWriter, r *http.Request) {
	if !s.verifyPasskeyPageCSRF(w, r) {
		return
	}
	s.passkeyLoginChallengeAPI(w, r)
}

func (s *Server) passkeyLoginVerifyPage(w http.ResponseWriter, r *http.Request) {
	if !s.verifyPasskeyPageCSRF(w, r) || !s.allowPasskeyLogin(w, r) {
		return
	}
	admin, err := s.verifyPasskeyLogin(w, r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("INVALID_CREDENTIALS", "Invalid username or password."))
		return
	}
	session, err := randomHex(32)
	if err == nil {
		err = s.store.CreateSessionWithMethod(r.Context(), admin, session, clientIP(r), r.UserAgent(), "passkey")
		if err == nil {
			s.recordAdminLoginNotification(r, admin, "passkey", boolPointer(false))
			err = s.store.UpdateLastLogin(r.Context(), admin.ID)
		}
		if err == nil {
			err = setCSRFToken(s.csrfSecretSnapshot(), w, r)
		}
		if err == nil {
			http.SetCookie(w, &http.Cookie{Name: "casanon_admin_session", Value: session, Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: 30 * 24 * 60 * 60})
			http.SetCookie(w, &http.Cookie{Name: "casanon_admin_csrf", Value: "", Path: "/server", HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
		}
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"redirect": "/server/" + s.adminPath})
}

func (s *Server) verifyPasskeyPageCSRF(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost || !sameOriginRequest(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return false
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil || !s.csrfTokenValid(cookie.Value, r.Header.Get("X-CSRF-Token")) {
		s.logCSRFFailure(r, "token_validation_failed")
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) allowPasskeyLogin(w http.ResponseWriter, r *http.Request) bool {
	if s.store == nil || s.loginLimiter == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("AUTH_UNAVAILABLE", "Authentication is unavailable."))
		return false
	}
	allowed, retry := s.loginLimiter.allow(clientIP(r), "passkey", time.Now())
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(retry)))
		writeJSON(w, http.StatusTooManyRequests, apiError("RATE_LIMITED", "Too many attempts. Try again later."))
		return false
	}
	return true
}

func (s *Server) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	service, rpID, origin, err := s.webAuthnForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PASSKEY_UNAVAILABLE", "Passkey sign-in is unavailable."))
		return
	}
	options, session, err := service.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PASSKEY_UNAVAILABLE", "Passkey sign-in is unavailable."))
		return
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("PASSKEY_UNAVAILABLE", "Passkey sign-in is unavailable."))
		return
	}
	id, err := randomHex(32)
	if err == nil {
		err = s.store.CreateWebAuthnChallenge(r.Context(), id, "login", 0, clientIP(r), session.Challenge, rpID, origin, string(encoded), time.Now().UTC().Add(5*time.Minute))
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("PASSKEY_UNAVAILABLE", "Passkey sign-in is unavailable."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": id, "public_key": options.Response}})
}

func (s *Server) verifyPasskeyLogin(w http.ResponseWriter, r *http.Request) (storage.Admin, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var input struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
	}
	if !decodeMFAJSON(w, r, &input) || input.ChallengeID == "" || len(input.Credential) == 0 {
		return storage.Admin{}, errors.New("invalid passkey assertion")
	}
	challenge, err := s.store.ConsumeWebAuthnChallenge(r.Context(), input.ChallengeID, "login", 0, clientIP(r))
	if err != nil {
		return storage.Admin{}, err
	}
	service, _, _, err := s.webAuthnForChallenge(r, challenge.RPID, challenge.Origin)
	var session webauthn.SessionData
	if err == nil {
		err = json.Unmarshal([]byte(challenge.SessionData), &session)
	}
	if err != nil {
		return storage.Admin{}, err
	}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(strings.NewReader(string(input.Credential)))
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	var matched storage.Admin
	user, credential, err := service.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		admin, lookupErr := s.store.AdminForWebAuthnHandle(r.Context(), challenge.RPID, string(userHandle))
		if lookupErr != nil {
			return nil, lookupErr
		}
		keys, lookupErr := s.store.AdminPasskeys(r.Context(), admin.ID, challenge.RPID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		credentialID := base64.RawURLEncoding.EncodeToString(rawID)
		for _, key := range keys {
			if key.CredentialID != credentialID {
				continue
			}
			stored, decodeErr := s.decodePasskeyCredential(key.CredentialJSON)
			if decodeErr != nil {
				return nil, decodeErr
			}
			matched = admin
			return webAuthnAdmin{id: userHandle, name: admin.Username, displayName: admin.Username, credentials: []webauthn.Credential{stored}}, nil
		}
		return nil, errors.New("passkey is not registered")
	}, session, request)
	if err != nil || user == nil || credential == nil || matched.ID == 0 {
		return storage.Admin{}, errors.New("passkey assertion is invalid")
	}
	locked, err := s.store.AdminLoginLocked(r.Context(), matched.ID)
	if err != nil || locked {
		return storage.Admin{}, errors.New("administrator login is unavailable")
	}
	encoded, err := json.Marshal(credential)
	if err != nil {
		return storage.Admin{}, err
	}
	encrypted, err := encryptContactData(s.options.SecurityEncryptionKey, encoded)
	if err != nil {
		return storage.Admin{}, err
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	if err := s.store.UpdateAdminPasskey(r.Context(), matched.ID, credentialID, base64.RawURLEncoding.EncodeToString(credential.PublicKey), "enc:v1:"+base64.StdEncoding.EncodeToString(encrypted), credential.Authenticator.SignCount); err != nil {
		return storage.Admin{}, err
	}
	return matched, nil
}

func (s *Server) decodePasskeyCredential(value string) (webauthn.Credential, error) {
	if !strings.HasPrefix(value, "enc:v1:") || len(s.options.SecurityEncryptionKey) != 32 {
		return webauthn.Credential{}, errors.New("passkey credential is unavailable")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return webauthn.Credential{}, err
	}
	plain, err := decryptContactData(s.options.SecurityEncryptionKey, ciphertext)
	if err != nil {
		return webauthn.Credential{}, err
	}
	var credential webauthn.Credential
	if err := json.Unmarshal(plain, &credential); err != nil {
		return webauthn.Credential{}, err
	}
	return credential, nil
}

func (s *Server) adminReauthPasskeyChallengeAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.PathValue("username") != admin.Username {
		writeJSON(w, http.StatusNotFound, apiError("NOT_FOUND", "The administrator was not found."))
		return
	}
	if !emptyPasskeyChallengeBody(w, r) {
		return
	}
	s.beginAdminReauthPasskey(w, r, admin)
}

func (s *Server) adminReauthPasskeyChallengePage(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.validAdminCSRF(r) {
		writeJSON(w, http.StatusForbidden, apiError("CSRF_INVALID", "The request could not be verified."))
		return
	}
	if !emptyPasskeyChallengeBody(w, r) {
		return
	}
	s.beginAdminReauthPasskey(w, r, admin)
}

func emptyPasskeyChallengeBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4096)); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("VALIDATION_FAILED", "The passkey challenge request must be empty."))
		return false
	}
	return true
}

func (s *Server) beginAdminReauthPasskey(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	binding, err := adminReauthBinding(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError("UNAUTHORIZED", translateAdmin(r, "mfa.recovery.error_session")))
		return
	}
	service, rpID, origin, err := s.webAuthnForRequest(r)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("PASSKEY_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_host")))
		return
	}
	passkeys, err := s.store.AdminPasskeys(r.Context(), admin.ID, rpID)
	if err != nil || len(passkeys) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("PASSKEY_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
		return
	}
	credentials := make([]webauthn.Credential, 0, len(passkeys))
	for _, passkey := range passkeys {
		credential, decodeErr := s.decodePasskeyCredential(passkey.CredentialJSON)
		if decodeErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
			return
		}
		credentials = append(credentials, credential)
	}
	handle, err := s.store.WebAuthnUserHandle(r.Context(), "admin", admin.ID, rpID, "")
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
		return
	}
	user := webAuthnAdmin{id: []byte(handle), name: admin.Username, displayName: admin.Username, credentials: credentials}
	options, session, err := service.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
		return
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
		return
	}
	id, err := randomHex(32)
	if err == nil {
		err = s.store.CreateWebAuthnChallenge(r.Context(), id, "reauth", admin.ID, binding, session.Challenge, rpID, origin, string(encoded), time.Now().UTC().Add(5*time.Minute))
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("MFA_UNAVAILABLE", translateAdmin(r, "mfa.recovery.error_passkey")))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": id, "public_key": options.Response}})
}

func adminReauthBinding(r *http.Request) (string, error) {
	value := bearerToken(r)
	kind := "bearer:"
	if value == "" {
		cookie, err := r.Cookie("casanon_admin_session")
		if err != nil || cookie.Value == "" {
			return "", errors.New("administrator authentication binding is unavailable")
		}
		value = cookie.Value
		kind = "session:"
	}
	fingerprint := sha256.Sum256([]byte(value))
	return kind + fmt.Sprintf("%x", fingerprint[:]), nil
}

func (s *Server) verifyAdminReauthPasskey(r *http.Request, admin storage.Admin, challengeID string, rawCredential json.RawMessage) error {
	binding, err := adminReauthBinding(r)
	if err != nil {
		return err
	}
	challenge, err := s.store.ConsumeWebAuthnChallenge(r.Context(), challengeID, "reauth", admin.ID, binding)
	if err != nil {
		return err
	}
	service, _, _, err := s.webAuthnForChallenge(r, challenge.RPID, challenge.Origin)
	var session webauthn.SessionData
	if err == nil {
		err = json.Unmarshal([]byte(challenge.SessionData), &session)
	}
	if err != nil {
		return err
	}
	passkeys, err := s.store.AdminPasskeys(r.Context(), admin.ID, challenge.RPID)
	if err != nil || len(passkeys) == 0 {
		return errors.New("passkey is unavailable")
	}
	credentials := make([]webauthn.Credential, 0, len(passkeys))
	for _, passkey := range passkeys {
		credential, decodeErr := s.decodePasskeyCredential(passkey.CredentialJSON)
		if decodeErr != nil {
			return errors.New("passkey is unavailable")
		}
		credentials = append(credentials, credential)
	}
	handle, err := s.store.WebAuthnUserHandle(r.Context(), "admin", admin.ID, challenge.RPID, "")
	if err != nil {
		return err
	}
	user := webAuthnAdmin{id: []byte(handle), name: admin.Username, displayName: admin.Username, credentials: credentials}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(strings.NewReader(string(rawCredential)))
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	credential, err := service.FinishLogin(user, session, request)
	if err != nil || credential == nil {
		return errors.New("passkey assertion is invalid")
	}
	encoded, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	encrypted, err := encryptContactData(s.options.SecurityEncryptionKey, encoded)
	if err != nil {
		return err
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	return s.store.UpdateAdminPasskey(r.Context(), admin.ID, credentialID, base64.RawURLEncoding.EncodeToString(credential.PublicKey), "enc:v1:"+base64.StdEncoding.EncodeToString(encrypted), credential.Authenticator.SignCount)
}
