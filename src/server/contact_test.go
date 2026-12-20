package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/storage"
	"github.com/webappsgo/casanon/src/tor"
)

func TestSecurityIDAcceptsCurrentAndPreviousWindow(t *testing.T) {
	server := &Server{installationSecret: bytes.Repeat([]byte{0x5a}, 32)}
	now := time.Unix(1_800_000_000, 0).UTC()
	window := now.Unix() / int64(48*time.Hour/time.Second)
	for _, candidate := range []int64{window, window - 1} {
		id := server.securityIDForWindow(candidate)
		gotWindow, valid := server.validSecurityID(id, now)
		if !valid || gotWindow != candidate {
			t.Fatalf("security ID for window %d was rejected: got window %d", candidate, gotWindow)
		}
	}
	if _, valid := server.validSecurityID("0000000000000000", now); valid {
		t.Fatal("forged security ID was accepted")
	}
}

func TestContactReviewTokenBindsFieldsAndIsSingleUse(t *testing.T) {
	now := time.Now().UTC()
	server := &Server{installationSecret: bytes.Repeat([]byte{0xa5}, 32)}
	server.initContactState()
	submission := contactSubmission{Values: map[string]string{"type": "abuse", "email": "reporter@example.net", "subject": "Report", "message": "Details"}}
	token := server.makeReviewToken(submission, now.Add(-3*time.Second), false)
	if valid, _ := server.verifyReviewToken(token, submission, now); !valid {
		t.Fatal("valid review token was rejected")
	}
	if valid, _ := server.verifyReviewToken(token, submission, now); valid {
		t.Fatal("review token was accepted more than once")
	}
	other := contactSubmission{Values: map[string]string{"type": "abuse", "email": "reporter@example.net", "subject": "Changed", "message": "Details"}}
	if valid, _ := server.verifyReviewToken(token, other, now); valid {
		t.Fatal("review token accepted changed form fields")
	}
}

func TestContactReviewPageUsesSharedTitleAndAccessibleCard(t *testing.T) {
	server := New(Options{})
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	response := httptest.NewRecorder()
	submission := contactSubmission{Values: map[string]string{"type": "abuse", "email": "reporter@example.net", "subject": "Report", "message": "Details"}}
	server.renderContactReview(response, request, submission, "review-token")
	body := response.Body.String()
	assertHTMLFieldsHaveLabels(t, body)
	for _, expected := range []string{"Review your report", "Confirm report", "reporter@example.net", "Report abuse"} {
		if !strings.Contains(body, expected) {
			t.Errorf("review page is missing %q", expected)
		}
	}
}

func TestContactTypeValidationRequiresTypeSpecificFields(t *testing.T) {
	validAbuse := contactSubmission{Values: map[string]string{"type": "abuse", "name": "Reporter", "email": "reporter@example.net", "reported_url": "https://example.test/page", "reason": "terms_violation", "subject": "Report", "message": "Details"}}
	if !validContactFieldSet(validAbuse) {
		t.Fatal("valid abuse report was rejected")
	}
	delete(validAbuse.Values, "reported_url")
	if validContactFieldSet(validAbuse) {
		t.Fatal("abuse report without a reported URL was accepted")
	}
	validAbuse.Values["reported_url"] = "https://example.test/page"
	validAbuse.Values["general"] = "unsupported"
	if validContactFieldSet(validAbuse) {
		t.Fatal("unknown form field was accepted")
	}
	dmca := contactSubmission{Values: map[string]string{"type": "dmca", "name": "Reporter", "email": "reporter@example.net", "reported_url": "https://example.test/page", "copyrighted_work": "Original work", "good_faith": "true", "accuracy_statement": "true", "signature": "Reporter", "subject": "Notice", "message": "Details"}}
	if !validContactFieldSet(dmca) {
		t.Fatal("complete DMCA notice was rejected")
	}
	delete(dmca.Values, "accuracy_statement")
	if validContactFieldSet(dmca) {
		t.Fatal("DMCA notice without the accuracy statement was accepted")
	}
	privacy := contactSubmission{Values: map[string]string{"type": "privacy", "name": "Reporter", "email": "reporter@example.net", "request_kind": "deletion", "subject": "Request", "message": "Details"}}
	if !validContactFieldSet(privacy) {
		t.Fatal("complete privacy request was rejected")
	}
	privacy.Values["request_kind"] = "unknown"
	if validContactFieldSet(privacy) {
		t.Fatal("unknown privacy request kind was accepted")
	}
	security := contactSubmission{Values: map[string]string{"type": "security", "name": "Researcher", "email": "researcher@example.net", "component": "DNS", "severity": "high", "summary": "Resolver issue", "steps_to_reproduce": "Send a query", "impact": "Data exposure", "credit_preference": "no", "coordinated_disclosure": "on"}}
	if !validContactFieldSet(security) {
		t.Fatal("complete security report was rejected")
	}
	security.Values["credit_preference"] = "handle"
	if validContactFieldSet(security) {
		t.Fatal("security report with a missing requested credit handle was accepted")
	}
}

func TestSecurityThanksPageRendersVisibleResearcherYearAndSeverity(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	credit := "Researcher Example"
	hash := sha256.Sum256([]byte("thanks-status-token"))
	const trackingID = "sec_0123456789abcdef"
	if err := store.CreateSecurityReport(ctx, storage.NewSecurityReport{
		TrackingID: trackingID, IDWindow: 1, Severity: "high", Component: "server",
		BodyEncrypted: []byte("encrypted-report"), BodyAlgorithm: "aes-256-gcm",
		ContactEncrypted: []byte("encrypted-contact"), CreditPreference: "name", CreditName: &credit,
		TokenHash: hex.EncodeToString(hash[:]),
	}); err != nil {
		t.Fatalf("CreateSecurityReport(): %v", err)
	}
	if _, err := store.UpdateSecurityReport(ctx, trackingID, storage.SecurityReportUpdate{
		Status: "disclosed", Severity: "high", ResearcherComment: "Fix released",
	}); err != nil {
		t.Fatalf("UpdateSecurityReport(): %v", err)
	}
	server := New(Options{Store: store, AdminPath: "administration"})
	request := httptest.NewRequest(http.MethodGet, "/server/security/thanks", nil)
	response := httptest.NewRecorder()
	server.securityThanksPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, credit) || !strings.Contains(body, time.Now().UTC().Format("2006")) || !strings.Contains(body, "high") {
		t.Fatalf("security acknowledgments page status=%d does not show researcher, year, and severity: %s", response.Code, body)
	}
	if strings.Contains(body, `[{"credit"`) {
		t.Fatalf("security acknowledgments page exposed serialized JSON instead of a readable list: %s", body)
	}
	if err := store.UpdateSecurityThanks(ctx, []storage.SecurityThanksAdminUpdate{{TrackingID: trackingID, Credit: credit, Visible: false}}); err != nil {
		t.Fatalf("hide acknowledgment: %v", err)
	}
	hidden := httptest.NewRecorder()
	server.securityThanksPage(hidden, request)
	if hidden.Code != http.StatusOK || strings.Contains(hidden.Body.String(), credit) {
		t.Fatalf("hidden acknowledgment leaked on the public page: status=%d body=%s", hidden.Code, hidden.Body.String())
	}
}

func TestContactReportEncryptionRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x3c}, 32)
	plain := []byte(`{"summary":"private vulnerability details"}`)
	encrypted, err := encryptContactData(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, plain) {
		t.Fatal("ciphertext contains the plaintext report")
	}
	decrypted, err := decryptContactData(key, encrypted)
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted report = %q, err = %v", decrypted, err)
	}
}

func TestProjectPGPKeyEncryptsAndDecryptsReports(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	server := &Server{
		store:              store,
		configDir:          t.TempDir(),
		installationSecret: bytes.Repeat([]byte{0x42}, 32),
		options:            Options{ContactSettings: map[string]any{"contact.security.email": "security@example.test"}},
	}
	if err := server.generateProjectPGPKey(); err != nil {
		t.Fatalf("generate project key: %v", err)
	}
	if info, err := os.Stat(filepath.Join(server.configDir, "security", "pgp.priv.asc.enc")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private key file mode = %v, err = %v", info, err)
	}
	input := []byte("private test security report")
	ciphertext, algorithm, err := server.encryptSecurityReport(input)
	if err != nil {
		t.Fatalf("encrypt report: %v", err)
	}
	if algorithm != "pgp" {
		t.Fatalf("report algorithm = %q, want pgp", algorithm)
	}
	output, err := server.decryptSecurityReport(storage.SecurityReport{BodyEncrypted: ciphertext, BodyAlgorithm: algorithm})
	if err != nil {
		t.Fatalf("decrypt report: %v", err)
	}
	if !bytes.Equal(output, input) {
		t.Fatalf("decrypted report = %q, want %q", output, input)
	}
}

func TestProjectPGPRotationSignsNewKeyAndReencryptsReports(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	server := &Server{
		store:              store,
		configDir:          t.TempDir(),
		installationSecret: bytes.Repeat([]byte{0x56}, 32),
		options:            Options{ContactSettings: map[string]any{"contact.security.email": "security@example.test"}},
	}
	if err := server.generateProjectPGPKey(); err != nil {
		t.Fatalf("generate project key: %v", err)
	}
	oldKey, err := server.loadProjectPGPKey()
	if err != nil {
		t.Fatalf("load original key: %v", err)
	}
	plain := []byte("report stays readable after key rotation")
	ciphertext, algorithm, err := server.encryptSecurityReport(plain)
	if err != nil {
		t.Fatalf("encrypt report: %v", err)
	}
	token := sha256.Sum256([]byte("status-token"))
	if err := store.CreateSecurityReport(ctx, storage.NewSecurityReport{
		TrackingID: "sec_0123456789abcdef", IDWindow: 1, Severity: "high", Component: "server",
		BodyEncrypted: ciphertext, BodyAlgorithm: algorithm, ContactEncrypted: []byte("encrypted-contact"),
		TokenHash: hex.EncodeToString(token[:]),
	}); err != nil {
		t.Fatalf("store report: %v", err)
	}
	if err := server.rotateProjectPGPKey(ctx); err != nil {
		t.Fatalf("rotate project key: %v", err)
	}
	rotated, err := server.loadProjectPGPKey()
	if err != nil {
		t.Fatalf("load rotated key: %v", err)
	}
	if bytes.Equal(oldKey[0].PrimaryKey.Fingerprint, rotated[0].PrimaryKey.Fingerprint) {
		t.Fatal("rotation retained the old fingerprint")
	}
	identity := rotated[0].PrimaryIdentity()
	if identity == nil || len(identity.Signatures) < 2 {
		t.Fatal("rotated public key does not carry the prior-key certification")
	}
	stored, err := store.SecurityReport(ctx, "sec_0123456789abcdef")
	if err != nil {
		t.Fatalf("read rotated report: %v", err)
	}
	decrypted, err := server.decryptSecurityReport(stored)
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("report after rotation = %q, err = %v", decrypted, err)
	}
	oldPath := filepath.Join(server.configDir, "security", "pgp.priv.old.asc.enc")
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("retired private key was not retained: %v", err)
	}
	metadata, err := store.PGPKeyMetadata(ctx)
	if err != nil || metadata.Fingerprint != strings.ToUpper(hex.EncodeToString(rotated[0].PrimaryKey.Fingerprint)) {
		t.Fatalf("rotated metadata = %+v, err = %v", metadata, err)
	}
	var encrypted encryptedPGPKey
	data, err := os.ReadFile(filepath.Join(server.configDir, "security", "pgp.priv.asc.enc"))
	if err != nil || json.Unmarshal(data, &encrypted) != nil || encrypted.Version != 2 {
		t.Fatalf("rotated private key metadata is invalid: err = %v", err)
	}
}

func TestSecurityReportViewIsAuditedWithoutReportContent(t *testing.T) {
	ctx := context.Background()
	store, err := storage.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	securityLog := filepath.Join(t.TempDir(), "security.log")
	server := &Server{store: store, options: Options{LogFiles: map[string]string{"security": securityLog}}}
	server.recordSecurityReportView(ctx, storage.Admin{ID: 9, Username: "steward"}, "sec_123", "192.0.2.8")
	data, err := os.ReadFile(securityLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"action":"security.report_viewed"`, `"tracking_id":"sec_123"`, `"admin_username":"steward"`} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("security log %q does not include %s", data, expected)
		}
	}
	if strings.Contains(string(data), "report body") {
		t.Fatal("security report view audit exposed report content")
	}
}

func TestContactFormsDescribeSupportedFieldsAndTypes(t *testing.T) {
	cases := []struct {
		name     string
		security bool
		contains []string
		absent   []string
	}{
		{name: "abuse", contains: []string{"name", "email", "reported_url", "reason", "subject", "message"}, absent: []string{"request_kind", "component"}},
		{name: "dmca", contains: []string{"copyrighted_work", "good_faith", "accuracy_statement", "signature"}, absent: []string{"request_kind", "component"}},
		{name: "privacy", contains: []string{"request_kind", "subject", "message"}, absent: []string{"reported_url", "component"}},
		{name: "security", security: true, contains: []string{"component", "severity", "summary", "steps_to_reproduce", "impact", "credit_preference"}, absent: []string{"type", "subject", "message"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			fields := contactFormFields(test.name, test.security)
			names := make(map[string]bool, len(fields))
			for _, field := range fields {
				names[field.Name] = true
			}
			for _, name := range test.contains {
				if !names[name] {
					t.Errorf("field %q is missing", name)
				}
			}
			for _, name := range test.absent {
				if names[name] {
					t.Errorf("field %q does not belong to this form", name)
				}
			}
		})
	}
	if !offeredContactType("security", true) || offeredContactType("abuse", true) || offeredContactType("security", false) {
		t.Fatal("security mode exposed an unsupported report type")
	}
	if contactTypeTitle("unknown") != "Contact" || contactTypeTitle("privacy") != "Make a privacy request" {
		t.Fatal("contact type title fallback or privacy label is incorrect")
	}
	if publicContactEmail("abuse@example.test", "general@example.test") != "abuse@example.test" || publicContactEmail("", "general@example.test") != "general@example.test" || publicContactEmail("", "") != "" {
		t.Fatal("public contact email precedence is incorrect")
	}
}

func TestContactFormTokenIsFreshAndSingleUse(t *testing.T) {
	server := &Server{installationSecret: bytes.Repeat([]byte{0x72}, 32)}
	server.initContactState()
	now := time.Now().UTC()
	token := server.issueContactFormToken(now.Add(-4 * time.Second))
	if !server.verifyContactFormToken(token, now) {
		t.Fatal("valid contact form token was rejected")
	}
	if server.verifyContactFormToken(token, now) {
		t.Fatal("contact form token was reusable")
	}
	if server.verifyContactFormToken("malformed", now) || server.verifyContactFormToken(server.issueContactFormToken(now), now) {
		t.Fatal("malformed or too-new contact form token was accepted")
	}
	if server.verifyContactFormToken(server.issueContactFormToken(now.Add(-contactTokenLifetime-time.Second)), now) {
		t.Fatal("expired contact form token was accepted")
	}
}

func TestContactContentLengthsAndURLRules(t *testing.T) {
	server := &Server{options: Options{FQDN: "example.test"}, adminPath: "administration", registry: &RouteRegistry{routes: []Route{{Path: "/article"}, {Path: "/items/{id}"}}}}
	if !server.contactURLMatches("https://example.test/article") || !server.contactURLMatches("http://example.test/items/123") {
		t.Fatal("valid same-site content URL was rejected")
	}
	for _, value := range []string{"https://elsewhere.test/article", "https://user@example.test/article", "javascript://example.test/article", "https://example.test/", "https://example.test/server/administration/settings", "https://example.test/missing"} {
		if server.contactURLMatches(value) {
			t.Errorf("unsafe or unknown URL was accepted: %q", value)
		}
	}
	values := map[string]string{"name": "Reporter", "email": "person@example.test", "type": "abuse", "reported_url": "https://example.test/article", "reason": "terms_violation", "subject": "Report", "message": "Details"}
	if !validateContactContent(server, values) {
		t.Fatal("valid abuse report content was rejected")
	}
	values["message"] = "<script>alert(1)</script>"
	if validateContactContent(server, values) {
		t.Fatal("markup in a report was accepted")
	}
	values["message"] = "Details"
	values["reported_url"] = "https://elsewhere.test/article"
	if validateContactContent(server, values) {
		t.Fatal("report URL outside the current site was accepted")
	}
	dmca := map[string]string{"type": "dmca", "reported_url": "https://example.test/article", "copyrighted_work": "Original work", "good_faith": "on", "accuracy_statement": "on", "signature": "Reporter"}
	if !validateContactContent(server, dmca) {
		t.Fatal("valid DMCA content was rejected")
	}
	dmca["good_faith"] = "false"
	if validateContactContent(server, dmca) {
		t.Fatal("DMCA content without the good-faith statement was accepted")
	}
	if !validateContactContent(server, map[string]string{"type": "privacy", "request_kind": "access"}) || validateContactContent(server, map[string]string{"type": "privacy", "request_kind": "unknown"}) {
		t.Fatal("privacy request kind validation is incorrect")
	}
	if err := validateContactLengths(map[string]string{"name": "  " + strings.Repeat("é", 100) + "  "}); err != nil {
		t.Fatalf("Unicode character length was counted as bytes: %v", err)
	}
	if validateContactLengths(map[string]string{"name": strings.Repeat("é", 101)}) == nil {
		t.Fatal("overlong Unicode field was accepted")
	}
}

func TestContactCaptchaUsesConfiguredProviderAndTorFallback(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	const onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz234567.onion"
	handler := New(Options{
		Store: store, ContactEnabled: true, ContactSettings: map[string]any{}, ContactCaptcha: "recaptcha",
		ContactCaptchaSiteKey: "public-site-key", TorExpose: true,
		TorStatus: func() tor.State { return tor.State{Running: true, OnionHostname: onion} },
	})
	clearnet := httptest.NewRequest("GET", "http://example.test/server/contact?type=abuse", nil)
	clearnet.Host = "example.test"
	clearnetResponse := httptest.NewRecorder()
	handler.ServeHTTP(clearnetResponse, clearnet)
	if clearnetResponse.Code != 200 || !strings.Contains(clearnetResponse.Body.String(), `data-sitekey="public-site-key"`) || !strings.Contains(clearnetResponse.Body.String(), "<noscript>") {
		t.Fatalf("clearnet CAPTCHA form = %d %s", clearnetResponse.Code, clearnetResponse.Body.String())
	}
	torRequest := httptest.NewRequest("GET", "http://"+onion+"/server/contact?type=abuse", nil)
	torRequest.RemoteAddr = "tor:1234"
	torResponse := httptest.NewRecorder()
	handler.ServeHTTP(torResponse, torRequest)
	if torResponse.Code != 200 || strings.Contains(torResponse.Body.String(), "g-recaptcha") || !strings.Contains(torResponse.Body.String(), `name="captcha_id"`) {
		t.Fatalf("Tor CAPTCHA form did not use the simple fallback: %d %s", torResponse.Code, torResponse.Body.String())
	}
}

func TestContactRateAndDuplicateLimits(t *testing.T) {
	server := &Server{}
	server.initContactState()
	now := time.Now().UTC()
	for index := 0; index < 5; index++ {
		email := []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test"}[index]
		if !server.contactRateCount("192.0.2.1", email, now, false) {
			t.Fatalf("request %d was rejected before the IP limit", index+1)
		}
	}
	if server.contactRateCheck("192.0.2.1", "sixth@example.test", now, false) || server.contactRateCount("192.0.2.1", "sixth@example.test", now, false) {
		t.Fatal("IP request limit was not enforced")
	}
	emailServer := &Server{}
	emailServer.initContactState()
	for index := 0; index < 3; index++ {
		if !emailServer.contactRateCount("192.0.2.2", "same@example.test", now, false) {
			t.Fatalf("email request %d was rejected before the email limit", index+1)
		}
	}
	if emailServer.contactRateCheck("192.0.2.2", "SAME@example.test", now, false) {
		t.Fatal("email request limit was not enforced case-insensitively")
	}
	if !server.contactRateCount("198.51.100.1", "tor@example.test", now, true) {
		t.Fatal("Tor request should not be counted by client IP")
	}
	if !server.contactRateCheck("198.51.100.1", "TOR@example.test", now, true) {
		t.Fatal("Tor request was incorrectly blocked by the prior clearnet IP limit")
	}
	values := map[string]string{"email": "person@example.test", "subject": "Report", "message": "Two   spaces"}
	if server.contactDuplicate(values, now) || !server.contactDuplicate(map[string]string{"email": "PERSON@example.test", "subject": "Report", "message": "Two spaces"}, now.Add(time.Minute)) {
		t.Fatal("duplicate contact submissions were not normalized")
	}
}

func TestContactAPIDescriptionAndPrivacyForm(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	handler := New(Options{Store: store, ContactEnabled: true, ContactSettings: map[string]any{}, FQDN: "example.test"})
	apiRequest := httptest.NewRequest("GET", "http://example.test/api/v1/server/contact?type=abuse", nil)
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != 200 || !strings.Contains(apiResponse.Body.String(), `"form_token"`) || !strings.Contains(apiResponse.Body.String(), `"captcha"`) {
		t.Fatalf("contact API descriptor = %d %s", apiResponse.Code, apiResponse.Body.String())
	}
	pageRequest := httptest.NewRequest("GET", "http://example.test/server/contact?type=privacy", nil)
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != 200 || !strings.Contains(pageResponse.Body.String(), `name="request_kind"`) || strings.Contains(pageResponse.Body.String(), `name="reported_url"`) {
		t.Fatalf("privacy contact form contains the wrong fields: %d %s", pageResponse.Code, pageResponse.Body.String())
	}
}

func TestContactAPIReviewAndConfirmation(t *testing.T) {
	store, err := storage.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	delivered := false
	handler := New(Options{Store: store, ContactEnabled: true, ContactSettings: map[string]any{"contact.abuse.email": "abuse@example.test"}, ContactCaptcha: "recaptcha", FQDN: "example.test", SendContactEmail: func(context.Context, string, string, string, string) error {
		delivered = true
		return nil
	}})
	fields := map[string]any{
		"type": "abuse", "name": "Automated spam", "email": "spam@example.test",
		"reported_url": "https://example.test/server/about", "reason": "terms_violation",
		"subject": "Spam report", "message": "Automated submission",
	}
	formResponse := httptest.NewRecorder()
	formRequest := httptest.NewRequest("GET", "http://example.test/api/v1/server/contact?type=abuse", nil)
	handler.ServeHTTP(formResponse, formRequest)
	var descriptor struct {
		Data struct {
			FormToken string `json:"form_token"`
			Captcha   struct {
				Fallback struct {
					CaptchaID string `json:"captcha_id"`
					Question  string `json:"question"`
				} `json:"fallback"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if formResponse.Code != http.StatusOK || json.Unmarshal(formResponse.Body.Bytes(), &descriptor) != nil || descriptor.Data.FormToken == "" {
		t.Fatalf("contact descriptor = %d: %s", formResponse.Code, formResponse.Body.String())
	}
	question := strings.Fields(descriptor.Data.Captcha.Fallback.Question)
	if len(question) != 5 {
		t.Fatalf("unexpected CAPTCHA question %q", descriptor.Data.Captcha.Fallback.Question)
	}
	left, leftErr := strconv.Atoi(question[2])
	right, rightErr := strconv.Atoi(strings.TrimSuffix(question[4], "?"))
	if leftErr != nil || rightErr != nil {
		t.Fatalf("invalid CAPTCHA question %q", descriptor.Data.Captcha.Fallback.Question)
	}
	answer := left + right
	if question[3] == "-" {
		answer = left - right
	}
	fields["captcha_id"] = descriptor.Data.Captcha.Fallback.CaptchaID
	fields["captcha_answer"] = strconv.Itoa(answer)
	fields["form_token"] = descriptor.Data.FormToken
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3*time.Second + 50*time.Millisecond)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "http://example.test/api/v1/server/contact", bytes.NewReader(body)))
	var review struct {
		Data struct {
			ReviewToken string `json:"review_token"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &review) != nil || review.Data.ReviewToken == "" {
		t.Fatalf("contact review = %d: %s", response.Code, response.Body.String())
	}
	fields["step"] = "confirm"
	fields["confirmed"] = true
	fields["review_token"] = review.Data.ReviewToken
	body, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(contactReviewMin + 50*time.Millisecond)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "http://example.test/api/v1/server/contact", bytes.NewReader(body)))
	if response.Code != http.StatusOK || !delivered || !strings.Contains(response.Body.String(), "Thank you for your message") {
		t.Fatalf("contact confirmation = %d: %s", response.Code, response.Body.String())
	}
}
