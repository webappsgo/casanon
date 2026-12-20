package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/auth"
)

func setPasswordResetHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func (s *Server) passwordForgotPage(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	s.renderPasswordForgotForm(w, r, http.StatusOK, "")
}

func (s *Server) renderPasswordForgotForm(w http.ResponseWriter, r *http.Request, status int, message string) {
	if !s.csrfSecretReady() {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.security_unavailable"), http.StatusServiceUnavailable)
		return
	}
	csrf, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if err != nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.security_unavailable"), http.StatusInternalServerError)
		return
	}
	text := func(key string) string { return translateAdmin(r, "public.auth.password_reset."+key) }
	body := `<form class="stack" method="post" action="/server/auth/password/forgot"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><label for="reset-email">` + html.EscapeString(text("forgot.email")) + `</label><input class="input" id="reset-email" name="email" type="email" autocomplete="email"><label for="reset-username">` + html.EscapeString(text("forgot.username")) + `</label><input class="input" id="reset-username" name="username" autocomplete="username"><p>` + html.EscapeString(text("forgot.exactly_one")) + `</p><button class="btn btn-primary" type="submit">` + html.EscapeString(text("forgot.submit")) + `</button></form>`
	if message != "" {
		body = `<p class="status-banner status-warning" role="alert">` + html.EscapeString(message) + `</p>` + body
	}
	s.renderPublicPageStatus(w, r, PublicPage{Kind: "auth", Title: text("forgot.title"), Description: text("forgot.lead"), Lead: text("forgot.lead"), MainHTML: template.HTML(body), MainHTMLHeading: text("forgot.title")}, status)
}

func (s *Server) passwordForgotSubmit(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	started := time.Now()
	defer padAuthResponse(started)
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if !sameOriginRequest(r) || r.ParseForm() != nil || !s.csrfFormValid(r) {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.csrf"), http.StatusForbidden)
		return
	}
	identity, ok := resetIdentity(r.Form.Get("username"), r.Form.Get("email"))
	if !ok {
		s.renderPasswordForgotForm(w, r, http.StatusOK, translateAdmin(r, "public.auth.password_reset.forgot.exactly_one"))
		return
	}
	s.recordPasswordResetEvent(r, "user.password_reset_requested", "")
	s.requestPasswordReset(r.Context(), r, identity)
	http.Redirect(w, r, "/server/auth/login?password_reset_requested=1", http.StatusSeeOther)
}

func (s *Server) passwordForgotAPI(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	started := time.Now()
	defer padAuthResponse(started)
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SERVICE_UNAVAILABLE", translateAdmin(r, "public.auth.password_reset.error.unavailable")))
		return
	}
	var request struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4097))
	decoder.DisallowUnknownFields()
	invalidRequest := translateAdmin(r, "public.auth.password_reset.error.invalid_request")
	if err := decoder.Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", invalidRequest))
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", invalidRequest))
		return
	}
	identity, ok := resetIdentity(request.Username, request.Email)
	if !ok {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", invalidRequest))
		return
	}
	s.recordPasswordResetEvent(r, "user.password_reset_requested", "")
	s.requestPasswordReset(r.Context(), r, identity)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"message": translateAdmin(r, "public.auth.password_reset.forgot.generic")}})
}

func resetIdentity(username, email string) (string, bool) {
	username, email = strings.TrimSpace(username), strings.TrimSpace(email)
	if (username == "") == (email == "") || len(username) > 254 || len(email) > 254 {
		return "", false
	}
	if email != "" {
		if _, err := mailParseAddress(email); err != nil {
			return "", false
		}
		return email, true
	}
	return username, true
}

func (s *Server) requestPasswordReset(ctx context.Context, r *http.Request, identity string) {
	if !s.emailAvailable() || s.options.SendContactEmail == nil {
		return
	}
	admin, err := s.store.PasswordResetAdmin(ctx, identity)
	if err != nil || !admin.EmailVerified || strings.TrimSpace(admin.Email) == "" {
		return
	}
	token, err := newPasswordResetToken()
	if err != nil {
		slog.Error("generate administrator password reset token", "error", err)
		return
	}
	link, ok := BuildAbsoluteURL(r, "/server/auth/password/reset/"+url.PathEscape(token))
	if !ok {
		return
	}
	ttl := s.passwordResetTTL()
	expires := time.Now().UTC().Add(ttl)
	if err := s.store.CreatePasswordReset(ctx, admin.ID, token, expires); err != nil {
		slog.Error("store administrator password reset token", "error", err)
		return
	}
	variables := templateSampleData(s, r)
	variables["reset_link"] = link
	variables["expires"] = ttl.String()
	variables["ip"] = clientIP(r)
	variables["recipient_email"] = admin.Email
	variables["recipient_username"] = admin.Username
	variables["admin_email"] = admin.Email
	subject, body, err := RenderConfiguredEmailTemplate(s.options.ConfigDir, "password_reset", variables)
	if err != nil {
		_ = s.store.DeletePasswordReset(ctx, token)
		slog.Error("render administrator password reset email", "error", err)
		return
	}
	go s.sendPasswordResetEmail(admin.Email, subject, body, token)
}

func (s *Server) sendPasswordResetEmail(recipient, subject, body, token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.options.SendContactEmail(ctx, recipient, "", subject, body); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cleanupCancel()
		if cleanupErr := s.store.DeletePasswordReset(cleanupCtx, token); cleanupErr != nil {
			slog.Error("remove undelivered administrator password reset", "error", cleanupErr)
		}
		slog.Error("send administrator password reset email")
	}
}

func mailParseAddress(value string) (string, error) {
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return "", fmt.Errorf("invalid email address")
	}
	return address.Address, nil
}

func newPasswordResetToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func (s *Server) passwordResetTTL() time.Duration {
	value := s.options.ServerSettings["user.password_reset_ttl"]
	if text, ok := value.(string); ok {
		if duration, err := time.ParseDuration(text); err == nil && duration > 0 {
			return duration
		}
	}
	return time.Hour
}

func (s *Server) passwordResetPage(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	started := time.Now()
	token := r.PathValue("token")
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if _, err := s.store.ValidatePasswordReset(r.Context(), token, time.Now()); err != nil {
		padAuthResponse(started)
		http.NotFound(w, r)
		return
	}
	padAuthResponse(started)
	if !s.csrfSecretReady() {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.security_unavailable"), http.StatusServiceUnavailable)
		return
	}
	s.renderPasswordResetForm(w, r, token, http.StatusOK, "")
}

func (s *Server) renderPasswordResetForm(w http.ResponseWriter, r *http.Request, token string, status int, message string) {
	csrfValue, err := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if err != nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.security_unavailable"), http.StatusInternalServerError)
		return
	}
	csrf := html.EscapeString(csrfValue)
	text := func(key string) string { return translateAdmin(r, "public.auth.password_reset."+key) }
	title := text("reset.title")
	body := `<form class="stack" method="post" action="/server/auth/password/reset/` + url.PathEscape(token) + `"><input type="hidden" name="csrf_token" value="` + csrf + `"><label for="new-password">` + html.EscapeString(text("reset.password")) + `</label><input class="input" id="new-password" name="password" type="password" autocomplete="new-password" required><label for="confirm-password">` + html.EscapeString(text("reset.confirm")) + `</label><input class="input" id="confirm-password" name="confirm_password" type="password" autocomplete="new-password" required><button class="btn btn-primary" type="submit">` + html.EscapeString(text("reset.submit")) + `</button></form>`
	if message != "" {
		body = `<p class="status-banner status-warning" role="alert">` + html.EscapeString(message) + `</p>` + body
	}
	s.renderPublicPageStatus(w, r, PublicPage{Kind: "auth", Title: title, Description: text("reset.lead"), Lead: text("reset.lead"), MainHTML: template.HTML(body), MainHTMLHeading: title}, status)
}

func (s *Server) passwordResetSubmit(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	started := time.Now()
	defer padAuthResponse(started)
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if !sameOriginRequest(r) || r.ParseForm() != nil || !s.csrfFormValid(r) {
		http.Error(w, translateAdmin(r, "public.auth.password_reset.error.csrf"), http.StatusForbidden)
		return
	}
	token := r.PathValue("token")
	adminID, err := s.store.ValidatePasswordReset(r.Context(), token, time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	password := r.Form.Get("password")
	if password != r.Form.Get("confirm_password") || s.adminPasswordPolicy().validate(password) != "" {
		s.renderPasswordResetForm(w, r, token, http.StatusOK, translateAdmin(r, "public.auth.password_reset.reset.policy_error"))
		return
	}
	if err := s.completePasswordReset(r.Context(), r, token, adminID, password); err != nil {
		s.renderPasswordResetForm(w, r, token, http.StatusOK, translateAdmin(r, "public.auth.password_reset.error.failed"))
		return
	}
	http.Redirect(w, r, "/server/auth/login?password_reset=1", http.StatusSeeOther)
}

func (s *Server) passwordResetAPI(w http.ResponseWriter, r *http.Request) {
	setPasswordResetHeaders(w)
	started := time.Now()
	defer padAuthResponse(started)
	if s.store == nil {
		writeJSON(w, http.StatusServiceUnavailable, apiError("SERVICE_UNAVAILABLE", translateAdmin(r, "public.auth.password_reset.error.unavailable")))
		return
	}
	var request struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 4097))
	decoder.DisallowUnknownFields()
	invalidRequest := translateAdmin(r, "public.auth.password_reset.error.invalid_request")
	if err := decoder.Decode(&request); err != nil || request.Token == "" || decoder.Decode(new(any)) != io.EOF {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_REQUEST", invalidRequest))
		return
	}
	adminID, err := s.store.ValidatePasswordReset(r.Context(), request.Token, time.Now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_PASSWORD_RESET", translateAdmin(r, "public.auth.password_reset.error.invalid_token")))
		return
	}
	if message := s.adminPasswordPolicy().validate(request.Password); message != "" {
		writeJSON(w, http.StatusUnprocessableEntity, apiError("PASSWORD_POLICY", translateAdmin(r, "public.auth.password_reset.reset.policy_error")))
		return
	}
	if err := s.completePasswordReset(r.Context(), r, request.Token, adminID, request.Password); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError("INVALID_PASSWORD_RESET", translateAdmin(r, "public.auth.password_reset.error.invalid_token")))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"reset": true}})
}

func (s *Server) completePasswordReset(ctx context.Context, r *http.Request, token string, adminID int64, password string) error {
	oldHash, err := s.store.AdminPasswordHash(ctx, adminID)
	if err != nil {
		return err
	}
	if reused, err := auth.VerifyPassword(oldHash, password); err != nil || reused {
		return fmt.Errorf("password was reused")
	}
	if count := s.adminPasswordPolicy().historyCount; count > 0 {
		history, err := s.store.AdminPasswordHistory(ctx, adminID, count)
		if err != nil {
			return err
		}
		for _, previous := range history {
			reused, err := auth.VerifyPassword(previous, password)
			if err != nil || reused {
				return fmt.Errorf("password was reused")
			}
		}
	}
	newHash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if _, err := s.store.ConsumePasswordReset(ctx, token, newHash, s.adminPasswordPolicy().historyCount, time.Now()); err != nil {
		return err
	}
	s.recordPasswordResetEvent(r, "user.password_reset_completed", fmt.Sprint(adminID))
	admin, err := s.store.PasswordResetAdminByID(ctx, adminID)
	if err == nil {
		s.finishAdminPasswordChange(r, admin.Admin)
	}
	return nil
}

func (s *Server) recordPasswordResetEvent(r *http.Request, action, adminID string) {
	if err := s.store.RecordPasswordResetEvent(r.Context(), action, clientIP(r), adminID); err != nil {
		slog.Error("record password reset audit event", "action", action, "error", err)
	}
}

func (s *Server) csrfFormValid(r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	return err == nil && s.csrfTokenValid(cookie.Value, r.FormValue("csrf_token"))
}

func padAuthResponse(started time.Time) {
	if remaining := 100*time.Millisecond - time.Since(started); remaining > 0 {
		time.Sleep(remaining)
	}
}

