package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/webappsgo/casanon/src/auth"
	"github.com/webappsgo/casanon/src/storage"
)

func TestAdminTOTPBrowserEnrollmentAndDisable(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	password := "correct horse battery staple"
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	sessionBytes := make([]byte, 32)
	if _, err := rand.Read(sessionBytes); err != nil {
		t.Fatal(err)
	}
	session := hex.EncodeToString(sessionBytes)
	if err := store.CreateSessionWithMethod(ctx, admin, session, "127.0.0.1", "mfa-test", "password"); err != nil {
		t.Fatal(err)
	}
	var emailSubjects []string
	var emailBodies []string
	server := New(Options{
		Store: store, AdminPath: "administration", SecurityEncryptionKey: bytesOf(32, 7), FQDN: "example.test",
		EmailAvailable: func() bool { return true },
		SendContactEmail: func(_ context.Context, _, _, subject, body string) error {
			emailSubjects = append(emailSubjects, subject)
			emailBodies = append(emailBodies, body)
			return nil
		},
	})
	basePath := "/server/administration/steward/profile/security"
	security := httptest.NewRecorder()
	server.ServeHTTP(security, adminRequest(http.MethodGet, basePath, nil, session, ""))
	if security.Code != http.StatusOK || !strings.Contains(security.Body.String(), "Set up an authenticator app") {
		t.Fatalf("security page status = %d; body missing TOTP setup action", security.Code)
	}
	csrf := ""
	for _, cookie := range security.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("security page did not issue the signed CSRF cookie")
	}
	setupForm := url.Values{"csrf_token": {csrf}, "current_password": {password}}
	setup := httptest.NewRecorder()
	server.ServeHTTP(setup, adminRequest(http.MethodPost, basePath+"/totp/setup", strings.NewReader(setupForm.Encode()), session, csrf))
	if setup.Code != http.StatusOK || !strings.Contains(setup.Header().Get("Cache-Control"), "no-store") || !strings.Contains(setup.Body.String(), "data:image/png;base64,") {
		t.Fatalf("TOTP setup status = %d, cache = %q, body missing QR code", setup.Code, setup.Header().Get("Cache-Control"))
	}
	manualKey := regexp.MustCompile(`Manual entry key: <code>([^<]+)</code>`).FindStringSubmatch(setup.Body.String())
	if len(manualKey) != 2 {
		t.Fatal("TOTP setup response did not include a manual entry key")
	}
	code, err := totp.GenerateCode(manualKey[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyForm := url.Values{"csrf_token": {csrf}, "code": {code}}
	verify := httptest.NewRecorder()
	server.ServeHTTP(verify, adminRequest(http.MethodPost, basePath+"/totp/verify", strings.NewReader(verifyForm.Encode()), session, csrf))
	if verify.Code != http.StatusOK || !strings.Contains(verify.Header().Get("Cache-Control"), "no-store") || !strings.Contains(verify.Body.String(), "Save recovery keys") {
		t.Fatalf("TOTP verification status = %d, cache = %q, body missing recovery keys", verify.Code, verify.Header().Get("Cache-Control"))
	}
	if enabled, err := store.HasAdminMFA(ctx, admin.ID); err != nil || enabled {
		t.Fatalf("MFA before acknowledgement = %t, err = %v; want disabled", enabled, err)
	}
	acknowledgement := regexp.MustCompile(`name="acknowledgement_id" value="([^"]+)"`).FindStringSubmatch(verify.Body.String())
	if len(acknowledgement) != 2 {
		t.Fatal("recovery-key response omitted its acknowledgement ID")
	}
	ackForm := url.Values{"csrf_token": {csrf}, "acknowledgement_id": {acknowledgement[1]}, "acknowledged": {"yes"}}
	ack := httptest.NewRecorder()
	server.ServeHTTP(ack, adminRequest(http.MethodPost, basePath+"/recovery-keys/ack", strings.NewReader(ackForm.Encode()), session, csrf))
	if ack.Code != http.StatusSeeOther {
		t.Fatalf("recovery acknowledgement status = %d, want %d: %s", ack.Code, http.StatusSeeOther, ack.Body.String())
	}
	if enabled, err := store.HasAdminMFA(ctx, admin.ID); err != nil || !enabled {
		t.Fatalf("MFA after acknowledgement = %t, err = %v; want enabled", enabled, err)
	}
	notifications, err := store.AdminNotifications(ctx, admin.ID, false, storage.DefaultAdminNotificationRetentionDays)
	if err != nil || len(notifications) != 1 || notifications[0].Title != "Two-factor authentication enabled" || len(emailSubjects) != 1 || !strings.Contains(emailBodies[0], "http://example.test/") {
		t.Fatalf("MFA enable notifications = %#v, email subjects = %#v, bodies = %#v, err=%v", notifications, emailSubjects, emailBodies, err)
	}
	recoveryKeys := regexp.MustCompile(`<li><code>([^<]+)</code></li>`).FindAllStringSubmatch(verify.Body.String(), -1)
	if len(recoveryKeys) != 10 {
		t.Fatalf("initial enrollment returned %d recovery keys, want 10", len(recoveryKeys))
	}
	code, err = totp.GenerateCode(manualKey[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	regenerateForm := url.Values{"csrf_token": {csrf}, "current_password": {password}, "totp_code": {code}}
	regenerated := httptest.NewRecorder()
	server.ServeHTTP(regenerated, adminRequest(http.MethodPost, basePath+"/totp/recovery-keys", strings.NewReader(regenerateForm.Encode()), session, csrf))
	if regenerated.Code != http.StatusOK || !strings.Contains(regenerated.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("recovery regeneration status = %d, cache = %q: %s", regenerated.Code, regenerated.Header().Get("Cache-Control"), regenerated.Body.String())
	}
	newRecoveryKeys := regexp.MustCompile(`<li><code class="api-token">([^<]+)</code></li>`).FindAllStringSubmatch(regenerated.Body.String(), -1)
	if len(newRecoveryKeys) != 10 || newRecoveryKeys[0][1] == recoveryKeys[0][1] {
		t.Fatalf("recovery regeneration returned %d keys or reused an old key", len(newRecoveryKeys))
	}
	if err := store.ConsumeRecoveryKey(ctx, "admin", admin.ID, recoveryKeys[0][1]); !errors.Is(err, storage.ErrRecoveryKeyInvalid) {
		t.Fatalf("replaced recovery key error = %v, want ErrRecoveryKeyInvalid", err)
	}
	_, remaining, err := store.AdminMFAStatus(ctx, admin.ID)
	if err != nil || remaining != 10 {
		t.Fatalf("recovery keys after replacement = %d, err = %v; want 10", remaining, err)
	}
	code, err = totp.GenerateCode(manualKey[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	disableForm := url.Values{"csrf_token": {csrf}, "current_password": {password}, "totp_code": {code}}
	disabled := httptest.NewRecorder()
	server.ServeHTTP(disabled, adminRequest(http.MethodPost, basePath+"/totp/disable", strings.NewReader(disableForm.Encode()), session, csrf))
	if disabled.Code != http.StatusSeeOther {
		t.Fatalf("TOTP disable status = %d, want %d: %s", disabled.Code, http.StatusSeeOther, disabled.Body.String())
	}
	if enabled, err := store.HasAdminMFA(ctx, admin.ID); err != nil || enabled {
		t.Fatalf("MFA after disable = %t, err = %v; want disabled", enabled, err)
	}
	notifications, err = store.AdminNotifications(ctx, admin.ID, false, storage.DefaultAdminNotificationRetentionDays)
	if err != nil || len(notifications) != 2 || notifications[0].Title != "Two-factor authentication disabled" || len(emailSubjects) != 2 || !strings.Contains(emailBodies[1], "using totp_code") {
		t.Fatalf("MFA disable notifications = %#v, email subjects = %#v, bodies = %#v, err=%v", notifications, emailSubjects, emailBodies, err)
	}
}

func TestAdminPasskeyBrowserSetupRequiresPasswordAndReturnsCreationOptions(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	password := "correct horse battery staple"
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	session := strings.Repeat("a", 64)
	if err := store.CreateSessionWithMethod(ctx, admin, session, "127.0.0.1", "passkey-test", "password"); err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration", SecurityEncryptionKey: bytesOf(32, 7)})
	basePath := "/server/administration/steward/profile/security"
	page := httptest.NewRecorder()
	server.ServeHTTP(page, adminRequest(http.MethodGet, basePath, nil, session, ""))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `/server/administration/steward/profile/security/passkey/setup`) {
		t.Fatalf("security page status = %d; browser enrollment form missing", page.Code)
	}
	setupPage := httptest.NewRecorder()
	server.ServeHTTP(setupPage, adminRequest(http.MethodGet, basePath+"/passkey/setup", nil, session, ""))
	if setupPage.Code != http.StatusOK || !strings.Contains(setupPage.Body.String(), `data-passkey-enrollment`) || !strings.Contains(setupPage.Body.String(), `data-register="/server/administration/steward/profile/security/passkey/register"`) {
		t.Fatalf("passkey setup page status = %d; enrollment form missing", setupPage.Code)
	}
	setupBody := `{"current_password":"` + password + `"}`
	request := adminRequest(http.MethodPost, basePath+"/passkey/setup", strings.NewReader(setupBody), session, "")
	request.Header.Set("Content-Type", "application/json")
	setup := httptest.NewRecorder()
	server.ServeHTTP(setup, request)
	if setup.Code != http.StatusOK || !strings.Contains(setup.Body.String(), `"challenge_id"`) || !strings.Contains(setup.Body.String(), `"public_key"`) || setup.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("passkey setup status = %d, cache = %q; response missing creation options: %s", setup.Code, setup.Header().Get("Cache-Control"), setup.Body.String())
	}
	wrongPassword := strings.Replace(setupBody, password, "incorrect password", 1)
	request = adminRequest(http.MethodPost, basePath+"/passkey/setup", strings.NewReader(wrongPassword), session, "")
	request.Header.Set("Content-Type", "application/json")
	failed := httptest.NewRecorder()
	server.ServeHTTP(failed, request)
	if failed.Code != http.StatusUnauthorized {
		t.Fatalf("passkey setup with incorrect password status = %d, want %d", failed.Code, http.StatusUnauthorized)
	}
}

func TestAdminTOTPDisableAPIRequiresExactlyOneFactor(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", "unused-password-hash")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateNamedAdminToken(ctx, admin.ID, "mfa-test", "global", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration"})
	for _, body := range []string{
		`{"current_password":"unused","totp_code":"123456","recovery_key":"ABCD"}`,
		`{"current_password":"unused"}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/steward/profile/security/totp/disable", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("disable request %s status = %d, want %d: %s", body, response.Code, http.StatusUnprocessableEntity, response.Body.String())
		}
	}
}

func TestAdminRecoveryKeyRegenerationAPIRequiresPasswordAndDisclosesOnce(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	password := "correct horse battery staple"
	passwordHash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := store.CreateAdmin(ctx, "steward", "steward@example.net", passwordHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	token, err := store.CreateNamedAdminToken(ctx, admin.ID, "mfa-test", "global", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := New(Options{Store: store, AdminPath: "administration"})
	path := "/api/v1/server/administration/steward/profile/security/totp/recovery-keys"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"incorrect password"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	failed := httptest.NewRecorder()
	server.ServeHTTP(failed, request)
	if failed.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-password recovery regeneration status = %d, want %d", failed.Code, http.StatusUnauthorized)
	}
	wrongFactor := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"current_password":"`+password+`","totp_code":"123456"}`))
	wrongFactor.Header.Set("Authorization", "Bearer "+token)
	wrongFactor.Header.Set("Content-Type", "application/json")
	factorResponse := httptest.NewRecorder()
	server.ServeHTTP(factorResponse, wrongFactor)
	if factorResponse.Code != http.StatusBadRequest {
		t.Fatalf("unexpected second-factor request status = %d, want %d", factorResponse.Code, http.StatusBadRequest)
	}
	body, err := json.Marshal(recoveryKeyRegenerationRequest{CurrentPassword: password})
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("recovery regeneration status = %d, cache = %q: %s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var envelope struct {
		Data struct {
			RecoveryKeys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || len(envelope.Data.RecoveryKeys) != 10 {
		t.Fatalf("recovery regeneration returned %d keys, err = %v", len(envelope.Data.RecoveryKeys), err)
	}
	_, remaining, err := store.AdminMFAStatus(ctx, admin.ID)
	if err != nil || remaining != 10 {
		t.Fatalf("active recovery keys = %d, err = %v; want 10", remaining, err)
	}
	for _, key := range envelope.Data.RecoveryKeys {
		request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/steward/profile/security", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		profile := httptest.NewRecorder()
		server.ServeHTTP(profile, request)
		if profile.Code != http.StatusOK || strings.Contains(profile.Body.String(), key) {
			t.Fatal("a previously disclosed recovery key was retrievable from the security status API")
		}
	}
}

func adminRequest(method, target string, body io.Reader, session, csrf string) *http.Request {
	request := httptest.NewRequest(method, "http://example.test"+target, body)
	request.AddCookie(&http.Cookie{Name: "casanon_admin_session", Value: session})
	if csrf != "" {
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	}
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.test")
	}
	return request
}

func bytesOf(size int, value byte) []byte {
	result := make([]byte, size)
	for i := range result {
		result[i] = value
	}
	return result
}
