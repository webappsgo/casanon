package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/webappsgo/casanon/src/storage"
	"golang.org/x/crypto/argon2"
)

const contactTokenLifetime = 12 * time.Hour
const contactReviewMin = 2 * time.Second
const contactReviewMax = 15 * time.Minute

type contactState struct {
	mu          sync.Mutex
	formUsed    map[string]time.Time
	reviewUsed  map[string]time.Time
	requests    map[string][]time.Time
	duplicates  map[string]time.Time
	strikes     map[string][]time.Time
	bannedUntil map[string]time.Time
}

type contactField struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	Required      bool   `json:"required"`
	MaxLength     *int   `json:"max_length"`
	RequiredWhen  any    `json:"required_when"`
	MaxLengthWhen any    `json:"max_length_when"`
}

type captchaDescriptor struct {
	Provider  string             `json:"provider"`
	CaptchaID string             `json:"captcha_id,omitempty"`
	Question  string             `json:"question,omitempty"`
	SiteKey   string             `json:"site_key,omitempty"`
	Fallback  *captchaDescriptor `json:"fallback,omitempty"`
}

type contactSubmission struct {
	Values          map[string]string
	Step            string
	FormToken       string
	ReviewToken     string
	Confirmed       bool
	Honeypot        bool
	CaptchaID       string
	CaptchaAnswer   string
	CaptchaResponse string
}

type contactReview struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

func (s *Server) initContactState() {
	s.contact = &contactState{
		formUsed: make(map[string]time.Time), reviewUsed: make(map[string]time.Time),
		requests: make(map[string][]time.Time), duplicates: make(map[string]time.Time),
		strikes: make(map[string][]time.Time), bannedUntil: make(map[string]time.Time),
	}
}

func (s *Server) contactEnabled() bool {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.options.ContactEnabled
}

func writePreferenceAPIJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Server) contactRoleEmail(role string) string {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	value, _ := s.options.ContactSettings["contact."+role+".email"].(string)
	return strings.TrimSpace(value)
}

func (s *Server) contactProviderSettings() (provider, siteKey, secret, success string) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.options.ContactCaptcha, s.options.ContactCaptchaSiteKey, s.options.ContactCaptchaSecretKey, s.options.ContactSuccessMessage
}

type encryptedPGPKey struct {
	Version int    `json:"version"`
	KDF     string `json:"kdf,omitempty"`
	Profile string `json:"profile,omitempty"`
	Salt    string `json:"salt"`
	Nonce   string `json:"nonce"`
	Data    string `json:"data"`
}

func (s *Server) pgpKeyPaths() (string, string) {
	dir := filepath.Join(s.configDir, "security")
	return filepath.Join(dir, "pgp.pub.asc"), filepath.Join(dir, "pgp.priv.asc.enc")
}

func (s *Server) loadProjectPGPKey() (openpgp.EntityList, error) {
	publicPath, privatePath := s.pgpKeyPaths()
	publicData, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, err
	}
	privateData, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, err
	}
	var encoded encryptedPGPKey
	if err := json.Unmarshal(privateData, &encoded); err != nil || (encoded.Version != 1 && encoded.Version != 2) || (encoded.Version == 2 && (encoded.KDF != "argon2id-v1.3" || encoded.Profile != "rfc9106-64m-3p-4l")) || len(s.installationSecret) == 0 {
		return nil, errors.New("encrypted project PGP key is invalid")
	}
	salt, err := base64.StdEncoding.DecodeString(encoded.Salt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("encrypted project PGP key salt is invalid")
	}
	key := argon2.IDKey(s.installationSecret, salt, 3, 64*1024, 4, 32)
	nonce, err := base64.StdEncoding.DecodeString(encoded.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encoded.Data)
	if err != nil {
		return nil, err
	}
	privatePlain, err := decryptContactData(key, append(nonce, ciphertext...))
	if err != nil {
		return nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privatePlain))
	if err != nil || len(entities) == 0 {
		return nil, errors.New("decrypted project PGP key is invalid")
	}
	publicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(publicData))
	if err != nil || len(publicEntities) == 0 || !bytes.Equal(entities[0].PrimaryKey.Fingerprint, publicEntities[0].PrimaryKey.Fingerprint) {
		return nil, errors.New("project PGP keypair does not match")
	}
	return entities, nil
}

func (s *Server) projectPGPPublicKey() ([]byte, string, error) {
	publicPath, _ := s.pgpKeyPaths()
	data, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) == 0 {
		return nil, "", errors.New("project PGP public key is invalid")
	}
	return data, strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)), nil
}

func (s *Server) projectPGPKey(w http.ResponseWriter, r *http.Request) {
	data, _, err := s.projectPGPPublicKey()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) adminPGPKey(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if !s.validAdminCSRF(r) {
			http.Error(w, "The request could not be verified.", http.StatusForbidden)
			return
		}
		if r.FormValue("action") == "generate" {
			if err := s.generateProjectPGPKey(); err != nil {
				http.Error(w, "The keypair could not be generated.", http.StatusConflict)
				return
			}
		}
		http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/security/keypair", http.StatusSeeOther)
		return
	}
	_, fingerprint, err := s.projectPGPPublicKey()
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Security keypair</h1></header><section class="section-card">`)
	if err == nil {
		fmt.Fprintf(&body, `<p>Project security key fingerprint: <code>%s</code></p><p><a href="/.well-known/pgp-key.asc">Download public key</a></p>`, html.EscapeString(fingerprint))
	} else {
		body.WriteString(`<p>No project security keypair is configured.</p><form method="post" action="/server/` + html.EscapeString(s.adminPath) + `/security/keypair/generate"><input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><input type="hidden" name="action" value="generate"><button type="submit">Generate keypair</button></form>`)
	}
	s.renderPGPKeyActions(&body, r)
	body.WriteString(`</section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Security keypair", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-keypair", Content: template.HTML(body.String())})
}

func (s *Server) generateProjectPGPKey() error {
	if s.configDir == "" || len(s.installationSecret) == 0 {
		return errors.New("project PGP key storage is unavailable")
	}
	publicPath, privatePath := s.pgpKeyPaths()
	if _, err := os.Stat(publicPath); err == nil {
		return errors.New("project PGP key already exists")
	}
	address := s.contactRoleEmail("security")
	if address == "" {
		return errors.New("security contact email is required to generate the project PGP key")
	}
	entity, err := openpgp.NewEntity("Casanon Security", "", address, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA256, KeyLifetimeSecs: 2 * 365 * 24 * 60 * 60})
	if err != nil {
		return err
	}
	var publicData, privateData bytes.Buffer
	publicArmor, err := armor.Encode(&publicData, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := entity.Serialize(publicArmor); err != nil {
		return err
	}
	if err := publicArmor.Close(); err != nil {
		return err
	}
	privateArmor, err := armor.Encode(&privateData, openpgp.PrivateKeyType, nil)
	if err != nil {
		return err
	}
	if err := entity.SerializePrivate(privateArmor, nil); err != nil {
		return err
	}
	if err := privateArmor.Close(); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	key := argon2.IDKey(s.installationSecret, salt, 3, 64*1024, 4, 32)
	ciphertext, err := encryptContactData(key, privateData.Bytes())
	if err != nil {
		return err
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	encoded, err := json.Marshal(encryptedPGPKey{Version: 2, KDF: "argon2id-v1.3", Profile: "rfc9106-64m-3p-4l", Salt: base64.StdEncoding.EncodeToString(salt), Nonce: base64.StdEncoding.EncodeToString(ciphertext[:aead.NonceSize()]), Data: base64.StdEncoding.EncodeToString(ciphertext[aead.NonceSize():])})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(publicPath), 0700); err != nil {
		return err
	}
	if err := writeAtomicKeyFile(publicPath, publicData.Bytes(), 0644); err != nil {
		return err
	}
	if err := writeAtomicKeyFile(privatePath, encoded, 0600); err != nil {
		_ = os.Remove(publicPath)
		return err
	}
	if s.store == nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return errors.New("security key metadata storage is unavailable")
	}
	metadata := storage.PGPKeyMetadata{Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)), CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().AddDate(2, 0, 0), KeyserversPublished: "[]"}
	if err := s.store.StorePGPKeyMetadata(context.Background(), metadata); err != nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return err
	}
	if s.registry != nil && s.mux != nil {
		s.register("GET /.well-known/pgp-key.asc", s.projectPGPKey)
	}
	if err := s.publishProjectPGPKey(context.Background(), false); err != nil {
		slog.Warn("initial PGP key publication is pending retry", "error", err)
	}
	return nil
}

func writeAtomicKeyFile(path string, data []byte, mode os.FileMode) error {
	temp := path + ".new"
	file, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(temp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(temp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return os.Rename(temp, path)
}

func (s *Server) contactSecurityID(now time.Time) string {
	if len(s.installationSecret) == 0 {
		return ""
	}
	window := now.Unix() / int64(48*time.Hour/time.Second)
	return s.securityIDForWindow(window)
}

func (s *Server) securityIDForWindow(window int64) string {
	mac := hmac.New(sha256.New, s.installationSecret)
	_, _ = fmt.Fprintf(mac, "%d", window)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (s *Server) validSecurityID(value string, now time.Time) (int64, bool) {
	if len(value) != 16 || !isHexString(value) {
		return 0, false
	}
	window := now.Unix() / int64(48*time.Hour/time.Second)
	current := s.securityIDForWindow(window)
	previous := s.securityIDForWindow(window - 1)
	validCurrent := subtle.ConstantTimeCompare([]byte(value), []byte(current)) == 1
	validPrevious := subtle.ConstantTimeCompare([]byte(value), []byte(previous)) == 1
	if validCurrent {
		return window, true
	}
	if validPrevious {
		return window - 1, true
	}
	return 0, false
}

func isHexString(value string) bool {
	_, err := hex.DecodeString(value)
	return err == nil
}

func (s *Server) issueContactFormToken(now time.Time) string {
	if len(s.installationSecret) == 0 {
		return ""
	}
	nonce := randomContactNonce()
	issued := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, s.installationSecret)
	_, _ = fmt.Fprintf(mac, "contact-form|%s|%s", issued, nonce)
	return issued + "." + nonce + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyContactFormToken(value string, now time.Time) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(s.installationSecret) == 0 {
		return false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Sub(time.Unix(issued, 0)) < 3*time.Second || now.Sub(time.Unix(issued, 0)) > contactTokenLifetime {
		return false
	}
	mac := hmac.New(sha256.New, s.installationSecret)
	_, _ = fmt.Fprintf(mac, "contact-form|%s|%s", parts[0], parts[1])
	signature, err := hex.DecodeString(parts[2])
	if err != nil || !hmac.Equal(signature, mac.Sum(nil)) {
		return false
	}
	s.contact.mu.Lock()
	defer s.contact.mu.Unlock()
	for nonce, expiry := range s.contact.formUsed {
		if now.After(expiry) {
			delete(s.contact.formUsed, nonce)
		}
	}
	if _, used := s.contact.formUsed[parts[1]]; used {
		return false
	}
	if len(s.contact.formUsed) >= 50000 {
		return false
	}
	s.contact.formUsed[parts[1]] = time.Unix(issued, 0).Add(contactTokenLifetime)
	return true
}

func (s *Server) makeReviewToken(sub contactSubmission, now time.Time, honeypot bool) string {
	if len(s.installationSecret) == 0 {
		return ""
	}
	issued, nonce := strconv.FormatInt(now.Unix(), 10), randomContactNonce()
	flags := "-"
	if honeypot {
		flags = "d"
	}
	digest := contactValuesDigest(sub.Values)
	mac := hmac.New(sha256.New, s.installationSecret)
	_, _ = fmt.Fprintf(mac, "contact-review|%s|%s|%s|%s", issued, nonce, flags, digest)
	return issued + "." + nonce + "." + flags + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyReviewToken(value string, sub contactSubmission, now time.Time) (bool, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 || len(s.installationSecret) == 0 {
		return false, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, false
	}
	age := now.Sub(time.Unix(issued, 0))
	if age < contactReviewMin || age > contactReviewMax {
		return false, false
	}
	mac := hmac.New(sha256.New, s.installationSecret)
	_, _ = fmt.Fprintf(mac, "contact-review|%s|%s|%s|%s", parts[0], parts[1], parts[2], contactValuesDigest(sub.Values))
	signature, err := hex.DecodeString(parts[3])
	if err != nil || !hmac.Equal(signature, mac.Sum(nil)) {
		return false, false
	}
	s.contact.mu.Lock()
	defer s.contact.mu.Unlock()
	for nonce, expiry := range s.contact.reviewUsed {
		if now.After(expiry) {
			delete(s.contact.reviewUsed, nonce)
		}
	}
	if _, used := s.contact.reviewUsed[parts[1]]; used || len(s.contact.reviewUsed) >= 50000 {
		return false, false
	}
	s.contact.reviewUsed[parts[1]] = time.Unix(issued, 0).Add(contactReviewMax)
	return true, parts[2] == "d"
}

func contactValuesDigest(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		switch key {
		case "csrf_token", "form_token", "step", "review_token", "confirmed", "captcha_id", "captcha_answer", "captcha_response", "g-recaptcha-response", "h-captcha-response", "website":
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = fmt.Fprintf(hash, "%s\x00%s\x00", key, strings.TrimSpace(values[key]))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func randomContactNonce() string {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return ""
	}
	return hex.EncodeToString(value)
}

func contactFields(kind string, security bool) []contactField {
	limit := func(value int) *int { return &value }
	fields := []contactField{
		{Name: "name", Type: "text", Required: true, MaxLength: limit(100)},
		{Name: "email", Type: "email", Required: true, MaxLength: limit(254)},
	}
	if security {
		fields = append(fields,
			contactField{Name: "researcher_gpg", Type: "text", MaxLength: limit(16384), MaxLengthWhen: []map[string]any{{"prefix": "https://", "max_length": 2048}}},
			contactField{Name: "component", Type: "text", Required: true, MaxLength: limit(255)},
			contactField{Name: "affected_url", Type: "url", MaxLength: limit(2048)},
			contactField{Name: "severity", Type: "select", Required: true},
			contactField{Name: "summary", Type: "text", Required: true, MaxLength: limit(200)},
			contactField{Name: "steps_to_reproduce", Type: "textarea", Required: true, MaxLength: limit(10000)},
			contactField{Name: "impact", Type: "textarea", Required: true, MaxLength: limit(5000)},
			contactField{Name: "suggested_fix", Type: "textarea", MaxLength: limit(5000)},
			contactField{Name: "cve_requested", Type: "checkbox"},
			contactField{Name: "disclosure_days", Type: "number"},
			contactField{Name: "credit_preference", Type: "select", Required: true},
			contactField{Name: "credit_handle", Type: "text", MaxLength: limit(100), RequiredWhen: map[string]string{"field": "credit_preference", "equals": "handle"}},
			contactField{Name: "coordinated_disclosure", Type: "checkbox", Required: true},
		)
		return fields
	}
	fields = append(fields,
		contactField{Name: "type", Type: "hidden", Required: true},
		contactField{Name: "reported_url", Type: "url", RequiredWhen: map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}, MaxLength: limit(2048)},
		contactField{Name: "reason", Type: "select", RequiredWhen: map[string]string{"field": "type", "equals": "abuse"}},
		contactField{Name: "copyrighted_work", Type: "textarea", MaxLength: limit(2000), RequiredWhen: map[string]string{"field": "type", "equals": "dmca"}},
		contactField{Name: "good_faith", Type: "checkbox", RequiredWhen: map[string]string{"field": "type", "equals": "dmca"}},
		contactField{Name: "accuracy_statement", Type: "checkbox", RequiredWhen: map[string]string{"field": "type", "equals": "dmca"}},
		contactField{Name: "signature", Type: "text", MaxLength: limit(100), RequiredWhen: map[string]string{"field": "type", "equals": "dmca"}},
		contactField{Name: "request_kind", Type: "select", RequiredWhen: map[string]string{"field": "type", "equals": "privacy"}},
		contactField{Name: "subject", Type: "text", Required: true, MaxLength: limit(200)},
		contactField{Name: "message", Type: "textarea", Required: true, MaxLength: limit(5000)},
	)
	return fields
}

func contactFormFields(kind string, security bool) []contactField {
	if security {
		return contactFields(kind, true)
	}
	if kind != "abuse" && kind != "dmca" && kind != "privacy" {
		return nil
	}
	fields := make([]contactField, 0)
	for _, field := range contactFields(kind, false) {
		switch field.Name {
		case "name", "email", "type", "subject", "message":
			fields = append(fields, field)
		case "reported_url":
			if kind == "abuse" || kind == "dmca" {
				field.Required, field.RequiredWhen = true, nil
				fields = append(fields, field)
			}
		case "reason":
			if kind == "abuse" {
				field.Required, field.RequiredWhen = true, nil
				fields = append(fields, field)
			}
		case "copyrighted_work", "good_faith", "accuracy_statement", "signature":
			if kind == "dmca" {
				field.Required, field.RequiredWhen = true, nil
				fields = append(fields, field)
			}
		case "request_kind":
			if kind == "privacy" {
				field.Required, field.RequiredWhen = true, nil
				fields = append(fields, field)
			}
		}
	}
	return fields
}

func (s *Server) newCaptcha(r *http.Request) (captchaDescriptor, error) {
	provider, siteKey, _, _ := s.contactProviderSettings()
	if provider != "recaptcha" && provider != "hcaptcha" {
		provider = "simple"
	}
	if isTorRequest(r) {
		provider = "simple"
	}
	if provider == "simple" {
		return s.newSimpleCaptcha(r)
	}
	fallback, err := s.newSimpleCaptcha(r)
	if err != nil {
		return captchaDescriptor{}, err
	}
	return captchaDescriptor{Provider: provider, SiteKey: siteKey, Fallback: &fallback}, nil
}

func (s *Server) newSimpleCaptcha(r *http.Request) (captchaDescriptor, error) {
	a, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return captchaDescriptor{}, err
	}
	b, err := rand.Int(rand.Reader, big.NewInt(20))
	if err != nil {
		return captchaDescriptor{}, err
	}
	left, right, operation := int(a.Int64()+1), int(b.Int64()+1), "+"
	answer := left + right
	if right > left && b.Int64()%2 == 0 {
		left, right = right, left
	}
	if (a.Int64()+b.Int64())%2 == 0 {
		operation = "-"
		answer = left - right
	}
	if operation == "-" && right > left {
		left, right = right, left
		answer = left - right
	}
	id := randomContactNonce()
	if len(id) > 32 {
		id = id[:32]
	}
	if s.store == nil {
		return captchaDescriptor{}, errors.New("captcha storage is unavailable")
	}
	if err := s.store.PutCaptchaChallenge(r.Context(), storage.CaptchaChallenge{ID: id, Answer: strconv.Itoa(answer), ExpiresAt: time.Now().Add(10 * time.Minute)}); err != nil {
		return captchaDescriptor{}, err
	}
	return captchaDescriptor{Provider: "simple", CaptchaID: id, Question: fmt.Sprintf("What is %d %s %d?", left, operation, right)}, nil
}

func (s *Server) contactGET(w http.ResponseWriter, r *http.Request) {
	if !s.contactEnabled() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	securityWindow, security := s.validSecurityID(r.URL.Query().Get("security_id"), time.Now())
	_ = securityWindow
	typeName := r.URL.Query().Get("type")
	if security {
		typeName = "security"
	}
	if typeName != "" && !offeredContactType(typeName, security) {
		typeName = ""
	}
	if typeName == "" {
		s.renderContactChooser(w, r, security)
		return
	}
	captcha, err := s.newCaptcha(r)
	if err != nil {
		slog.Error("issue contact captcha", "error", err)
		http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
		return
	}
	fields := contactFormFields(typeName, security)
	var body strings.Builder
	csrf, csrfErr := issueCSRF(s.csrfSecretSnapshot(), w, r)
	if csrfErr != nil {
		http.Error(w, "Page security could not be initialized.", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintf(&body, `<form class="stack" method="post" action="/server/contact"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="type" value="%s"><input type="hidden" name="form_token" value="%s">`, html.EscapeString(csrf), html.EscapeString(typeName), html.EscapeString(s.issueContactFormToken(time.Now())))
	if captcha.Provider == "simple" {
		fmt.Fprintf(&body, `<input type="hidden" name="captcha_id" value="%s">`, html.EscapeString(captcha.CaptchaID))
	}
	if security {
		fmt.Fprintf(&body, `<input type="hidden" name="security_id" value="%s">`, html.EscapeString(r.URL.Query().Get("security_id")))
	}
	for _, field := range fields {
		if field.Name == "type" {
			continue
		}
		_, siteKey, _, _ := s.contactProviderSettings()
		renderContactField(&body, field, captcha, siteKey)
	}
	if captcha.Provider == "simple" {
		fmt.Fprintf(&body, `<label for="captcha-answer">Captcha: %s</label><input class="input" id="captcha-answer" name="captcha_answer" type="text" inputmode="numeric" autocomplete="off" required>`, html.EscapeString(captcha.Question))
	} else {
		fmt.Fprintf(&body, `<div class="g-recaptcha" data-sitekey="%s"></div><noscript><p>Captcha: %s</p><label for="captcha-answer">Answer</label><input class="input" id="captcha-answer" name="captcha_answer" type="text" inputmode="numeric" autocomplete="off"><input type="hidden" name="captcha_id" value="%s"></noscript>`, html.EscapeString(captcha.SiteKey), html.EscapeString(captcha.Fallback.Question), html.EscapeString(captcha.Fallback.CaptchaID))
	}
	body.WriteString(`<div aria-hidden="true" class="contact-honeypot"><label for="contact-website">Leave this field empty</label><input id="contact-website" name="website" type="text" tabindex="-1" autocomplete="off"></div><button class="btn btn-primary" type="submit">Send report</button></form>`)
	body.WriteString(`<p><a href="/server/security">To report a security vulnerability, consult our security policy.</a></p>`)
	s.renderPublicPage(w, r, PublicPage{Title: contactTypeTitle(typeName), Description: "Submit a private report.", Lead: "This form is only for security reports, terms violations at a URL on this site, DMCA notices and privacy requests. It cannot be used for support, bug reports, feature requests or general questions.", MainHTMLHeading: "Report details", NoIndex: true, MainHTML: template.HTML(body.String())})
}

func offeredContactType(value string, security bool) bool {
	if security {
		return value == "security"
	}
	return value == "abuse" || value == "dmca" || value == "privacy"
}

func contactTypeTitle(value string) string {
	switch value {
	case "abuse":
		return "Report abuse"
	case "dmca":
		return "Send a DMCA notice"
	case "privacy":
		return "Make a privacy request"
	case "security":
		return "Report a security vulnerability"
	default:
		return "Contact"
	}
}

func (s *Server) renderContactChooser(w http.ResponseWriter, r *http.Request, security bool) {
	var body strings.Builder
	body.WriteString(`<section class="section-card"><h2>Choose a report type</h2><ul class="hub-list">`)
	for _, item := range []struct{ kind, title string }{{"abuse", "Report abuse"}, {"dmca", "Send a DMCA notice"}, {"privacy", "Make a privacy request"}} {
		fmt.Fprintf(&body, `<li><a href="/server/contact?type=%s">%s</a></li>`, item.kind, item.title)
	}
	if security {
		fmt.Fprintf(&body, `<li><a href="/server/contact?security_id=%s">Report a security vulnerability</a></li>`, html.EscapeString(s.contactSecurityID(time.Now())))
	}
	body.WriteString(`</ul></section><section class="section-card"><h2>Security Issues</h2><p><a href="/server/security">To report a security vulnerability, consult our security policy.</a></p></section><section class="section-card"><h2>Abuse Reports</h2><p>To report abusive content or a terms violation, choose the type Abuse above. To send a DMCA notice, choose the type DMCA.`)
	abuseEmail := s.contactRoleEmail("abuse")
	if abuseEmail == "" {
		abuseEmail = s.contactRoleEmail("general")
	}
	if abuseEmail != "" {
		fmt.Fprintf(&body, ` Or email <a href="mailto:%s">%s</a>.`, html.EscapeString(abuseEmail), html.EscapeString(abuseEmail))
	}
	body.WriteString(`</p></section>`)
	s.renderPublicPage(w, r, PublicPage{Title: "Report to Casanon", Description: "Submit a private report.", Lead: "This form is only for security reports, terms violations at a URL on this site, DMCA notices and privacy requests. It cannot be used for support, bug reports, feature requests or general questions.", NoIndex: true, MainHTML: template.HTML(body.String())})
}

func renderContactField(out *strings.Builder, field contactField, captcha captchaDescriptor, siteKey string) {
	label := contactLabel(field.Name)
	required := ""
	if field.Required {
		required = " required"
	}
	max := ""
	if field.MaxLength != nil {
		max = fmt.Sprintf(` maxlength="%d"`, *field.MaxLength)
	}
	if field.Type == "checkbox" {
		fmt.Fprintf(out, `<label><input type="checkbox" name="%s" value="true"%s> %s</label>`, field.Name, required, label)
		return
	}
	if field.Name == "captcha_answer" {
		return
	}
	if field.Name == "captcha_id" {
		return
	}
	if field.Name == "captcha" {
		return
	}
	if field.Name == "researcher_gpg" || field.Type == "text" || field.Type == "email" || field.Type == "url" || field.Type == "number" {
		typeName := field.Type
		if typeName == "text" {
			typeName = "text"
		}
		fmt.Fprintf(out, `<label for="contact-%s">%s</label><input class="input" id="contact-%s" name="%s" type="%s"%s%s>`, field.Name, label, field.Name, field.Name, typeName, required, max)
		return
	}
	if field.Type == "textarea" {
		fmt.Fprintf(out, `<label for="contact-%s">%s</label><textarea class="input" id="contact-%s" name="%s" rows="6"%s%s></textarea>`, field.Name, label, field.Name, field.Name, required, max)
		return
	}
	if field.Type == "select" {
		fmt.Fprintf(out, `<label for="contact-%s">%s</label><select class="input" id="contact-%s" name="%s"%s><option value="">Choose one</option>`, field.Name, label, field.Name, field.Name, required)
		for _, value := range contactOptions(field.Name) {
			fmt.Fprintf(out, `<option value="%s">%s</option>`, value, value)
		}
		out.WriteString(`</select>`)
		return
	}
	if field.Name == "captcha_answer" {
		return
	}
	if field.Name == "captcha_id" {
		return
	}
	_ = captcha
	_ = siteKey
}

func contactLabel(name string) string {
	labels := map[string]string{"name": "Name", "email": "Email", "reported_url": "Reported URL", "reason": "Reason", "copyrighted_work": "Copyrighted work", "good_faith": "I have a good-faith belief that this use is not authorized by the copyright owner, its agent or the law", "accuracy_statement": "The information is accurate and, under penalty of perjury, I am the owner or authorized to act for the owner", "signature": "Signature", "request_kind": "Request kind", "subject": "Subject", "message": "Message", "researcher_gpg": "Researcher GPG", "component": "Affected component", "affected_url": "Affected endpoint / URL", "severity": "Severity", "summary": "Vulnerability summary", "steps_to_reproduce": "Steps to reproduce", "impact": "Impact", "suggested_fix": "Suggested fix", "cve_requested": "CVE requested?", "disclosure_days": "Disclosure timeline preference", "credit_preference": "Credit preference", "credit_handle": "Credit handle", "coordinated_disclosure": "I agree to coordinated disclosure"}
	return labels[name]
}

func contactOptions(field string) []string {
	switch field {
	case "reason":
		return []string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}
	case "request_kind":
		return []string{"access", "export", "deletion", "correction", "opt_out", "other"}
	case "severity":
		return []string{"critical", "high", "medium", "low", "informational"}
	case "credit_preference":
		return []string{"name", "handle", "no", "anonymous"}
	default:
		return nil
	}
}

func (s *Server) contactAPIGet(w http.ResponseWriter, r *http.Request) {
	if !s.contactEnabled() {
		writePreferenceAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested endpoint was not found.")
		return
	}
	securityWindow, security := s.validSecurityID(r.URL.Query().Get("security_id"), time.Now())
	_ = securityWindow
	typeName := r.URL.Query().Get("type")
	if !offeredContactType(typeName, security) {
		typeName = "abuse"
		if security {
			typeName = "security"
		}
	}
	captcha, err := s.newCaptcha(r)
	if err != nil {
		writePreferenceAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The contact form is unavailable.")
		return
	}
	fields := contactFields(typeName, security)
	data := map[string]any{"fields": fields, "captcha": captcha, "form_token": s.issueContactFormToken(time.Now()), "types": []string{"abuse", "dmca", "privacy"}, "security_url": BuildURL(r, "/server/security"), "abuse_email": publicContactEmail(s.contactRoleEmail("abuse"), s.contactRoleEmail("general"))}
	if security {
		data["types"] = []string{"security"}
		data["security_id"] = r.URL.Query().Get("security_id")
	}
	writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func publicContactEmail(abuse, general string) string {
	if abuse != "" {
		return abuse
	}
	return general
}

func (s *Server) contactPOST(w http.ResponseWriter, r *http.Request) {
	if !s.contactEnabled() {
		http.NotFound(w, r)
		return
	}
	api := strings.HasPrefix(r.URL.Path, "/api/")
	sub, err := parseContactSubmission(w, r, api)
	if err != nil {
		if api {
			writePreferenceAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The submitted contact fields are invalid.")
		} else {
			http.Error(w, "The submitted fields are invalid.", http.StatusBadRequest)
		}
		return
	}
	now := time.Now()
	securityWindow, security := s.validSecurityID(sub.Values["security_id"], now)
	if security && sub.Values["type"] != "security" {
		security = false
	}
	if _, validID := s.validSecurityID(sub.Values["security_id"], now); validID && sub.Values["type"] != "security" {
		s.contactError(w, api, http.StatusBadRequest, "type", "The selected report type is invalid.")
		return
	}
	if !security && !offeredContactType(sub.Values["type"], false) {
		s.contactError(w, api, http.StatusBadRequest, "type", "Choose an available report type.")
		return
	}
	if !s.checkContactShape(sub, api, r) {
		s.contactError(w, api, http.StatusBadRequest, "form_token", "Please submit the form from this site")
		return
	}
	if sub.Step == "edit" {
		if api {
			s.contactReviewResponse(w, sub, "", 0)
			return
		}
		s.renderContactEdit(w, r, sub)
		return
	}
	if sub.Step == "submit" {
		if !s.verifyContactFormToken(sub.FormToken, now) {
			s.contactStrike(clientIP(r), now, "replay")
			s.contactError(w, api, http.StatusBadRequest, "form_token", "Please wait a moment and submit again")
			return
		}
		if !s.contactRateCheck(clientIP(r), sub.Values["email"], now, isTorRequest(r)) {
			s.contactStrike(clientIP(r), now, "rate_ip")
			s.contactError(w, api, http.StatusTooManyRequests, "rate", "Please try again later.")
			return
		}
		if !sub.Honeypot && !s.checkContactCaptcha(r, sub) {
			s.contactStrike(clientIP(r), now, "captcha")
			s.contactError(w, api, http.StatusBadRequest, "captcha", "The captcha answer is incorrect.")
			return
		}
		if !security && !validateContactContent(s, sub.Values) {
			s.contactStrike(clientIP(r), now, "content")
			s.contactError(w, api, http.StatusBadRequest, "message", "Your message could not be sent")
			return
		}
		if security && sub.Values["researcher_gpg"] != "" {
			if _, err := s.researcherPGPKey(r.Context(), sub.Values["researcher_gpg"]); err != nil {
				s.contactStrike(clientIP(r), now, "content")
				s.contactError(w, api, http.StatusBadRequest, "researcher_gpg", "The OpenPGP public key could not be validated.")
				return
			}
		}
		review := s.makeReviewToken(sub, now, sub.Honeypot)
		if review == "" {
			http.Error(w, "Contact form unavailable", http.StatusServiceUnavailable)
			return
		}
		if api {
			s.contactReviewResponse(w, sub, review, int(contactReviewMin.Seconds()))
			return
		}
		s.renderContactReview(w, r, sub, review)
		return
	}
	if sub.Step != "confirm" || !sub.Confirmed {
		s.contactError(w, api, http.StatusBadRequest, "confirmed", "Please read the details and confirm")
		return
	}
	valid, honeypot := s.verifyReviewToken(sub.ReviewToken, sub, now)
	if !valid {
		s.contactStrike(clientIP(r), now, "review")
		s.contactError(w, api, http.StatusBadRequest, "review_token", "Please read the details and confirm")
		return
	}
	if !s.contactRateCount(clientIP(r), sub.Values["email"], now, isTorRequest(r)) {
		s.contactError(w, api, http.StatusTooManyRequests, "rate", "Please try again later.")
		return
	}
	if !honeypot && s.contactDuplicate(sub.Values, now) {
		s.contactStrike(clientIP(r), now, "duplicate")
		s.contactSuccess(w, r, api, sub, "")
		return
	}
	if honeypot {
		s.contactStrike(clientIP(r), now, "honeypot")
		s.contactSuccess(w, r, api, sub, "")
		return
	}
	if security {
		s.submitSecurityReport(w, r, api, sub, securityWindow)
		return
	}
	if err := s.deliverContact(r.Context(), sub.Values); err != nil {
		slog.Error("deliver contact report", "error", err)
		s.contactError(w, api, http.StatusServiceUnavailable, "delivery", "The report could not be delivered. Please retry.")
		return
	}
	_, _, _, successMessage := s.contactProviderSettings()
	s.contactSuccess(w, r, api, sub, successMessage)
}

func parseContactSubmission(w http.ResponseWriter, r *http.Request, api bool) (contactSubmission, error) {
	sub := contactSubmission{Values: make(map[string]string), Step: "submit"}
	if api {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var raw map[string]any
		if err := decoder.Decode(&raw); err != nil {
			return sub, err
		}
		for key, value := range raw {
			if key == "website" {
				return sub, errors.New("website is not accepted by the API")
			}
			switch typed := value.(type) {
			case string:
				sub.Values[key] = typed
			case bool:
				sub.Values[key] = strconv.FormatBool(typed)
			case float64:
				sub.Values[key] = strconv.FormatFloat(typed, 'f', -1, 64)
			default:
				return sub, fmt.Errorf("field %s has invalid type", key)
			}
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
		if err := r.ParseForm(); err != nil {
			return sub, err
		}
		for key, values := range r.PostForm {
			if len(values) > 1 {
				return sub, fmt.Errorf("field %s was repeated", key)
			}
			if len(values) == 1 {
				sub.Values[key] = values[0]
			}
		}
	}
	sub.Step = sub.Values["step"]
	if sub.Step == "" {
		sub.Step = "submit"
	}
	sub.FormToken = sub.Values["form_token"]
	sub.ReviewToken = sub.Values["review_token"]
	sub.Confirmed = sub.Values["confirmed"] == "true" || sub.Values["confirmed"] == "on"
	sub.Honeypot = sub.Values["website"] != ""
	sub.CaptchaID = sub.Values["captcha_id"]
	sub.CaptchaAnswer = sub.Values["captcha_answer"]
	sub.CaptchaResponse = sub.Values["captcha_response"]
	allowed := map[string]bool{"name": true, "email": true, "type": true, "subject": true, "message": true, "reported_url": true, "reason": true, "copyrighted_work": true, "good_faith": true, "accuracy_statement": true, "signature": true, "request_kind": true, "website": !api, "form_token": true, "step": true, "review_token": true, "confirmed": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "security_id": true, "researcher_gpg": true, "component": true, "affected_url": true, "severity": true, "summary": true, "steps_to_reproduce": true, "impact": true, "suggested_fix": true, "cve_requested": true, "disclosure_days": true, "credit_preference": true, "credit_handle": true, "coordinated_disclosure": true}
	allowed["csrf_token"] = !api
	for key, value := range sub.Values {
		if !allowed[key] || !utf8Valid(value) || strings.ContainsAny(value, "\x00\u200b\u200c\u200d\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") {
			return sub, fmt.Errorf("field %s is not allowed", key)
		}
	}
	if strings.ContainsAny(sub.Values["name"]+sub.Values["email"]+sub.Values["subject"], "\r\n") {
		return sub, errors.New("header control character")
	}
	if err := validateContactLengths(sub.Values); err != nil {
		return sub, err
	}
	return sub, nil
}

func utf8Valid(value string) bool { return strings.ToValidUTF8(value, "\uFFFD") == value }

func validateContactLengths(values map[string]string) error {
	limits := map[string]int{"name": 100, "email": 254, "subject": 200, "message": 5000, "reported_url": 2048, "copyrighted_work": 2000, "signature": 100, "researcher_gpg": 16384, "component": 255, "affected_url": 2048, "summary": 200, "steps_to_reproduce": 10000, "impact": 5000, "suggested_fix": 5000, "credit_handle": 100, "website": 200}
	for key, limit := range limits {
		if len([]rune(strings.TrimSpace(values[key]))) > limit {
			return fmt.Errorf("field %s exceeds its maximum length", key)
		}
	}
	if strings.HasPrefix(values["researcher_gpg"], "https://") && len([]rune(values["researcher_gpg"])) > 2048 {
		return errors.New("researcher GPG URL exceeds its maximum length")
	}
	return nil
}

func (s *Server) checkContactShape(sub contactSubmission, api bool, r *http.Request) bool {
	if !api {
		origin := r.Header.Get("Origin")
		referer := r.Header.Get("Referer")
		fetch := r.Header.Get("Sec-Fetch-Site")
		if origin == "" && referer == "" && fetch == "" {
			s.contactStrike(clientIP(r), time.Now(), "origin")
			return false
		}
		if origin != "" && !sameRequestOrigin(r, origin) {
			s.contactStrike(clientIP(r), time.Now(), "origin")
			return false
		}
		if origin == "" && referer != "" && !sameRequestOrigin(r, referer) {
			s.contactStrike(clientIP(r), time.Now(), "origin")
			return false
		}
		if fetch != "" && fetch != "same-origin" {
			s.contactStrike(clientIP(r), time.Now(), "origin")
			return false
		}
		cookie, cookieErr := r.Cookie("csrf_token")
		if cookieErr != nil || !s.csrfTokenValid(cookie.Value, sub.Values["csrf_token"]) {
			s.logCSRFFailure(r, "token_validation_failed")
			return false
		}
	}
	if _, err := mail.ParseAddress(sub.Values["email"]); err != nil || strings.ContainsAny(sub.Values["email"], ",;<>") {
		return false
	}
	return validContactFieldSet(sub)
}

func validContactFieldSet(sub contactSubmission) bool {
	v := sub.Values
	security := v["type"] == "security"
	allowed := map[string]bool{"name": true, "email": true, "type": true, "form_token": true, "csrf_token": true, "step": true, "review_token": true, "confirmed": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "website": true, "security_id": true}
	if security {
		for _, key := range []string{"researcher_gpg", "component", "affected_url", "severity", "summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"} {
			allowed[key] = true
		}
	} else {
		if v["subject"] == "" || v["message"] == "" {
			return false
		}
		for _, key := range []string{"reported_url", "reason", "copyrighted_work", "good_faith", "accuracy_statement", "signature", "request_kind", "subject", "message"} {
			allowed[key] = true
		}
	}
	for key := range v {
		if !allowed[key] {
			return false
		}
	}
	if strings.TrimSpace(v["name"]) == "" || strings.TrimSpace(v["email"]) == "" {
		return false
	}
	if security {
		return validSecuritySubmission(v)
	}
	switch v["type"] {
	case "abuse":
		return v["reported_url"] != "" && v["reason"] != ""
	case "dmca":
		return v["reported_url"] != "" && v["copyrighted_work"] != "" && (v["good_faith"] == "true" || v["good_faith"] == "on") && (v["accuracy_statement"] == "true" || v["accuracy_statement"] == "on") && v["signature"] != ""
	case "privacy":
		return contains([]string{"access", "export", "deletion", "correction", "opt_out", "other"}, v["request_kind"])
	default:
		return false
	}
}

func sameRequestOrigin(r *http.Request, value string) bool {
	u, err := url.Parse(value)
	if err != nil {
		return false
	}
	host := r.Host
	if !strings.EqualFold(u.Host, host) {
		return false
	}
	return (u.Scheme == "https" && requestIsHTTPS(r)) || (u.Scheme == "http" && !requestIsHTTPS(r))
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) checkContactCaptcha(r *http.Request, sub contactSubmission) bool {
	if sub.CaptchaID != "" && sub.CaptchaAnswer != "" && s.store != nil {
		valid, err := s.store.ConsumeCaptchaChallenge(r.Context(), sub.CaptchaID, sub.CaptchaAnswer, time.Now())
		return err == nil && valid
	}
	provider, _, secret, _ := s.contactProviderSettings()
	response := sub.Values["g-recaptcha-response"]
	if response == "" {
		response = sub.Values["h-captcha-response"]
	}
	if response == "" {
		response = sub.CaptchaResponse
	}
	if (provider == "recaptcha" || provider == "hcaptcha") && response != "" {
		endpoint := "https://www.google.com/recaptcha/api/siteverify"
		if provider == "hcaptcha" {
			endpoint = "https://api.hcaptcha.com/siteverify"
		}
		form := url.Values{"secret": {secret}, "response": {response}}
		if ip := net.ParseIP(clientIP(r)); ip != nil {
			form.Set("remoteip", ip.String())
		}
		request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		client := &http.Client{Timeout: 5 * time.Second}
		result, err := client.Do(request)
		if err != nil {
			return false
		}
		defer func() {
			if err := result.Body.Close(); err != nil {
				slog.Debug("close CAPTCHA verification response", "error", err)
			}
		}()
		if result.StatusCode != http.StatusOK {
			return false
		}
		var verification struct {
			Success bool `json:"success"`
		}
		decoder := json.NewDecoder(io.LimitReader(result.Body, 64<<10))
		if decoder.Decode(&verification) != nil {
			return false
		}
		return verification.Success
	}
	return false
}

func (s *Server) contactRateCheck(ip, email string, now time.Time, tor bool) bool {
	s.contact.mu.Lock()
	defer s.contact.mu.Unlock()
	if !tor && s.contact.bannedUntil[ip].After(now) {
		return false
	}
	if !tor && countRecent(s.contact.requests["ip:"+ip], now, time.Hour) >= 5 {
		return false
	}
	if countRecent(s.contact.requests["email:"+strings.ToLower(email)], now, time.Hour) >= 3 {
		return false
	}
	if countRecent(s.contact.requests["global"], now, time.Hour) >= 60 {
		return false
	}
	return true
}

func (s *Server) contactRateCount(ip, email string, now time.Time, tor bool) bool {
	s.contact.mu.Lock()
	defer s.contact.mu.Unlock()
	for key := range s.contact.requests {
		s.contact.requests[key] = recentTimes(s.contact.requests[key], now, time.Hour)
	}
	if !tor && len(recentTimes(s.contact.requests["ip:"+ip], now, time.Hour)) >= 5 {
		return false
	}
	if len(recentTimes(s.contact.requests["email:"+strings.ToLower(email)], now, time.Hour)) >= 3 || len(recentTimes(s.contact.requests["global"], now, time.Hour)) >= 60 {
		return false
	}
	s.contact.requests["email:"+strings.ToLower(email)] = append(s.contact.requests["email:"+strings.ToLower(email)], now)
	s.contact.requests["global"] = append(s.contact.requests["global"], now)
	if !tor {
		s.contact.requests["ip:"+ip] = append(s.contact.requests["ip:"+ip], now)
	}
	return true
}

func countRecent(values []time.Time, now time.Time, window time.Duration) int {
	return len(recentTimes(values, now, window))
}
func recentTimes(values []time.Time, now time.Time, window time.Duration) []time.Time {
	kept := values[:0]
	for _, value := range values {
		if now.Sub(value) < window {
			kept = append(kept, value)
		}
	}
	return kept
}

func (s *Server) contactStrike(ip string, now time.Time, reason string) {
	if s.contact == nil {
		return
	}
	s.contact.mu.Lock()
	times := recentTimes(s.contact.strikes[ip], now, time.Hour)
	times = append(times, now)
	s.contact.strikes[ip] = times
	if len(times) >= 3 {
		s.contact.bannedUntil[ip] = now.Add(24 * time.Hour)
	}
	s.contact.mu.Unlock()
	s.logContactBlock(ip, reason)
}

func (s *Server) contactDuplicate(values map[string]string, now time.Time) bool {
	normalized := strings.ToLower(strings.Join([]string{strings.TrimSpace(values["email"]), strings.TrimSpace(values["subject"]), strings.Join(strings.Fields(values["message"]), " ")}, "\x00"))
	sum := sha256.Sum256([]byte(normalized))
	key := hex.EncodeToString(sum[:])
	s.contact.mu.Lock()
	defer s.contact.mu.Unlock()
	for item, expiry := range s.contact.duplicates {
		if now.After(expiry) {
			delete(s.contact.duplicates, item)
		}
	}
	if _, found := s.contact.duplicates[key]; found {
		return true
	}
	if len(s.contact.duplicates) >= 10000 {
		var oldest string
		var oldestAt time.Time
		for item, expiry := range s.contact.duplicates {
			if oldest == "" || expiry.Before(oldestAt) {
				oldest, oldestAt = item, expiry
			}
		}
		delete(s.contact.duplicates, oldest)
	}
	s.contact.duplicates[key] = now.Add(24 * time.Hour)
	return false
}

func validateContactContent(s *Server, values map[string]string) bool {
	typeName := values["type"]
	if typeName == "abuse" || typeName == "dmca" {
		if values["reported_url"] == "" || !s.contactURLMatches(values["reported_url"]) {
			return false
		}
	}
	if typeName == "abuse" {
		if !contains([]string{"illegal_content", "terms_violation", "harassment", "malware_phishing", "other"}, values["reason"]) {
			return false
		}
	}
	if typeName == "dmca" && (values["copyrighted_work"] == "" || values["good_faith"] != "true" && values["good_faith"] != "on" || values["accuracy_statement"] != "true" && values["accuracy_statement"] != "on" || values["signature"] == "") {
		return false
	}
	if typeName == "privacy" && !contains([]string{"access", "export", "deletion", "correction", "opt_out", "other"}, values["request_kind"]) {
		return false
	}
	if typeName == "abuse" || typeName == "dmca" || typeName == "privacy" {
		for _, value := range values {
			if markupPattern.MatchString(value) {
				return false
			}
		}
		if externalLinkPattern.MatchString(values["name"] + " " + values["subject"]) {
			return false
		}
	}
	return true
}

var markupPattern = regexp.MustCompile(`(?i)(</?[a-z][^>]*>|<!|&(?:lt|gt|#0*60|#0*62);|\[(?:/?(?:url|img|b)\b))`)
var externalLinkPattern = regexp.MustCompile(`(?i)(?:https?://|www\.)`)

func contains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func (s *Server) contactURLMatches(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	fqdn := strings.ToLower(s.options.FQDN)
	if host != fqdn {
		return false
	}
	if u.Path == "/" || u.Path == "/server/contact" || strings.HasPrefix(u.Path, "/api/") || strings.HasPrefix(u.Path, "/server/"+s.adminPath) {
		return false
	}
	for _, route := range s.registry.Routes() {
		candidate := route.Path
		if strings.Contains(candidate, "{") {
			candidate = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(candidate, "[^/]+")
		}
		if matched, _ := regexp.MatchString("^"+candidate+"$", u.Path); matched {
			return true
		}
	}
	return false
}

func (s *Server) deliverContact(ctx context.Context, values map[string]string) error {
	if s.options.SendContactEmail == nil {
		return errors.New("contact email sender is unavailable")
	}
	role := "abuse"
	if values["type"] == "privacy" {
		role = "dpo"
	}
	recipient := s.contactRoleEmail(role)
	if recipient == "" {
		recipient = s.contactRoleEmail("general")
	}
	if recipient == "" {
		recipient = s.contactRoleEmail("admin")
	}
	if recipient == "" {
		return errors.New("contact recipient is not configured")
	}
	var body strings.Builder
	for _, key := range []string{"type", "name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy_statement", "signature", "request_kind", "subject", "message"} {
		if value := strings.TrimSpace(values[key]); value != "" {
			fmt.Fprintf(&body, "%s: %s\n", contactLabel(key), value)
		}
	}
	return s.options.SendContactEmail(ctx, recipient, values["email"], "[Casanon contact] "+contactTypeTitle(values["type"]), body.String())
}

func (s *Server) submitSecurityReport(w http.ResponseWriter, r *http.Request, api bool, sub contactSubmission, idWindow int64) {
	if s.store == nil || len(s.options.SecurityEncryptionKey) != 32 {
		s.contactError(w, api, http.StatusServiceUnavailable, "storage", "Security reporting is unavailable.")
		return
	}
	if !validSecuritySubmission(sub.Values) {
		s.contactError(w, api, http.StatusBadRequest, "fields", "The security report fields are invalid.")
		return
	}
	trackingBytes := make([]byte, 8)
	if _, err := rand.Read(trackingBytes); err != nil {
		s.contactError(w, api, http.StatusInternalServerError, "report", "The report could not be stored.")
		return
	}
	trackingID := "sec_" + hex.EncodeToString(trackingBytes)
	contactData, _ := json.Marshal(map[string]string{"email": sub.Values["email"], "gpg": sub.Values["researcher_gpg"]})
	contactEncrypted, err := encryptContactData(s.options.SecurityEncryptionKey, contactData)
	if err != nil {
		s.contactError(w, api, http.StatusInternalServerError, "report", "The report could not be stored.")
		return
	}
	bodyData := make(map[string]string, len(sub.Values))
	for key, value := range sub.Values {
		if key != "security_id" && key != "form_token" && key != "captcha_id" && key != "captcha_answer" && key != "review_token" && key != "step" && key != "confirmed" && key != "email" && key != "name" {
			bodyData[key] = value
		}
	}
	plain, _ := json.Marshal(bodyData)
	bodyEncrypted, bodyAlgorithm, err := s.encryptSecurityReport(plain)
	if err != nil {
		s.contactError(w, api, http.StatusInternalServerError, "report", "The report could not be stored.")
		return
	}
	statusToken := randomContactNonce() + randomContactNonce()
	tokenHash := sha256.Sum256([]byte(statusToken))
	creditPref := sub.Values["credit_preference"]
	if creditPref == "anonymous" {
		creditPref = "anon"
	}
	var creditName *string
	switch creditPref {
	case "name":
		name := sub.Values["name"]
		creditName = &name
	case "handle":
		handle := sub.Values["credit_handle"]
		creditName = &handle
	}
	err = s.store.CreateSecurityReport(r.Context(), storage.NewSecurityReport{TrackingID: trackingID, IDWindow: idWindow, Severity: sub.Values["severity"], Component: sanitizeComponent(sub.Values["component"]), BodyEncrypted: bodyEncrypted, BodyAlgorithm: bodyAlgorithm, ContactEncrypted: contactEncrypted, ResearcherLanguage: preferredLanguage(r), CreditPreference: creditPref, CreditName: creditName, CVERequested: sub.Values["cve_requested"] == "true" || sub.Values["cve_requested"] == "on", TokenHash: hex.EncodeToString(tokenHash[:])})
	if err != nil {
		slog.Error("store encrypted security report", "error", err)
		s.contactError(w, api, http.StatusInternalServerError, "report", "The report could not be stored.")
		return
	}
	notified := false
	if s.options.SendContactEmail != nil {
		recipient := s.contactRoleEmail("security")
		if recipient == "" {
			recipient = s.contactRoleEmail("admin")
		}
		if recipient != "" {
			ciphertext := base64.StdEncoding.EncodeToString(bodyEncrypted)
			message := "Encrypted security report (AES-256-GCM; decrypt with the installation security.encryption_key):\n" + ciphertext
			if bodyAlgorithm == "pgp" {
				message = string(bodyEncrypted)
			}
			if err := s.options.SendContactEmail(r.Context(), recipient, "", "[Casanon security report] "+trackingID, message); err == nil {
				notified = true
			}
		}
	}
	statusURL := BuildURL(r, "/server/security/report/"+trackingID+"?token="+url.QueryEscape(statusToken))
	ackBody := "We received your report. Tracking ID: " + trackingID + "\nStatus: " + statusURL
	ackAllowed := true
	if researcherKey := sub.Values["researcher_gpg"]; researcherKey != "" {
		entities, keyErr := s.researcherPGPKey(r.Context(), researcherKey)
		if keyErr != nil {
			ackAllowed = false
		} else {
			var encrypted bytes.Buffer
			writer, encryptErr := openpgp.Encrypt(&encrypted, entities, nil, nil, nil)
			if encryptErr == nil {
				_, encryptErr = writer.Write([]byte(ackBody))
				if encryptErr == nil {
					encryptErr = writer.Close()
				}
			}
			if encryptErr != nil {
				ackAllowed = false
			} else {
				ackBody = "OpenPGP-encrypted status message (base64):\n" + base64.StdEncoding.EncodeToString(encrypted.Bytes())
			}
		}
	}
	ackSent := false
	if ackAllowed && s.options.SendContactEmail != nil {
		if err := s.options.SendContactEmail(r.Context(), sub.Values["email"], "", "Your Casanon security report", ackBody); err == nil {
			ackSent = true
		}
	}
	s.logSecurityReportReceived(trackingID, notified, sub.Values["severity"], sanitizeComponent(sub.Values["component"]))
	message := "We received your report. Your tracking ID is " + trackingID + "."
	if ackSent {
		message += " A confirmation email is on its way."
	}
	if api {
		writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tracking_id": trackingID, "message": message}})
		return
	}
	s.renderPublicPage(w, r, PublicPage{Title: "Report received", Description: message, NoIndex: true, Lead: message})
}

func encryptContactData(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func (s *Server) encryptSecurityReport(plain []byte) ([]byte, string, error) {
	if s.pgpRecoveryErr != nil {
		return nil, "", errors.New("project PGP key recovery is incomplete")
	}
	projectPGPKeyLock.Lock()
	defer projectPGPKeyLock.Unlock()
	entities, err := s.loadProjectPGPKey()
	if err == nil {
		var encrypted bytes.Buffer
		writer, err := openpgp.Encrypt(&encrypted, entities, nil, nil, nil)
		if err != nil {
			return nil, "", err
		}
		if _, err := writer.Write(plain); err != nil {
			return nil, "", err
		}
		if err := writer.Close(); err != nil {
			return nil, "", err
		}
		return encrypted.Bytes(), "pgp", nil
	}
	ciphertext, err := encryptContactData(s.options.SecurityEncryptionKey, plain)
	return ciphertext, "aes-256-gcm", err
}

func (s *Server) decryptSecurityReport(report storage.SecurityReport) ([]byte, error) {
	if report.BodyAlgorithm != "pgp" {
		return decryptContactData(s.options.SecurityEncryptionKey, report.BodyEncrypted)
	}
	projectPGPKeyLock.Lock()
	defer projectPGPKeyLock.Unlock()
	entities, err := s.loadProjectPGPKey()
	if err != nil || len(entities) == 0 {
		return nil, errors.New("project PGP key is unavailable")
	}
	message, err := openpgp.ReadMessage(bytes.NewReader(report.BodyEncrypted), entities, nil, nil)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(message.UnverifiedBody)
}

func (s *Server) researcherPGPKey(ctx context.Context, value string) (openpgp.EntityList, error) {
	keyData := []byte(value)
	if strings.HasPrefix(value, "https://") {
		downloaded, err := fetchPublicPGPKey(ctx, value)
		if err != nil {
			return nil, err
		}
		keyData = downloaded
	}
	if len(keyData) > 64<<10 {
		return nil, errors.New("OpenPGP key is too large")
	}
	if !bytes.Contains(keyData, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		return nil, errors.New("OpenPGP public key armor is missing")
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(keyData))
	if err != nil || len(entities) == 0 {
		return nil, errors.New("OpenPGP public key is invalid")
	}
	for _, entity := range entities {
		if entity.PrivateKey != nil {
			return nil, errors.New("private OpenPGP keys are not accepted")
		}
		for _, subkey := range entity.Subkeys {
			if subkey.PrivateKey != nil {
				return nil, errors.New("private OpenPGP keys are not accepted")
			}
		}
	}
	return entities, nil
}

func fetchPublicPGPKey(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("OpenPGP URL must be HTTPS")
	}
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("OpenPGP host could not be resolved")
		}
		for _, candidate := range ips {
			ip, parseErr := netip.ParseAddr(candidate.IP.String())
			if parseErr != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				return nil, errors.New("OpenPGP host resolves to a prohibited address")
			}
		}
		dialer := net.Dialer{Timeout: 5 * time.Second}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 3 || request.URL.Scheme != "https" {
			return errors.New("OpenPGP redirect is not allowed")
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			slog.Debug("close OpenPGP key-server response", "error", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenPGP key server returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 64<<10 {
		return nil, errors.New("OpenPGP key is too large")
	}
	return data, nil
}

func validSecuritySubmission(values map[string]string) bool {
	if values["summary"] == "" || values["steps_to_reproduce"] == "" || values["impact"] == "" || values["component"] == "" || !contains([]string{"critical", "high", "medium", "low", "informational"}, values["severity"]) {
		return false
	}
	if values["credit_preference"] == "handle" && values["credit_handle"] == "" {
		return false
	}
	return values["coordinated_disclosure"] == "true" || values["coordinated_disclosure"] == "on"
}

func sanitizeComponent(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return -1
		}
		return r
	}, value)
	return strings.TrimSpace(value)
}

func (s *Server) logSecurityReportReceived(trackingID string, notified bool, severity, component string) {
	entry, _ := json.Marshal(map[string]any{"action": "security.report_received", "tracking_id": trackingID, "notified": notified, "severity": severity, "component": component})
	s.writeSecurityLog(entry)
	slog.Info("security.report_received", "tracking_id", trackingID, "notified", notified, "severity", severity, "component", component)
}

func (s *Server) logContactBlock(ip, reason string) {
	path := s.options.LogFiles["security"]
	if path == "" {
		slog.Warn("contact.spam_blocked", "reason", reason, "client_ip", ip)
		return
	}
	entry, _ := json.Marshal(map[string]string{"action": "contact.spam_blocked", "reason": reason, "client_ip": ip})
	s.writeSecurityLog(entry)
}

func (s *Server) writeSecurityLog(entry []byte) {
	path := s.options.LogFiles["security"]
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		slog.Error("create security log directory", "error", err)
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		slog.Error("open security log", "error", err)
		return
	}
	if err := file.Chmod(0600); err != nil {
		slog.Error("secure security log", "error", err)
	}
	if _, err := file.Write(append(entry, '\n')); err != nil {
		slog.Error("write security log", "error", err)
	}
	if err := file.Close(); err != nil {
		slog.Error("close security log", "error", err)
	}
}

func (s *Server) recordSecurityReportUpdate(ctx context.Context, admin storage.Admin, trackingID, oldStatus, newStatus, ip string) {
	details, _ := json.Marshal(map[string]string{"tracking_id": trackingID, "old_status": oldStatus, "new_status": newStatus})
	if err := s.store.RecordSecurityEvent(ctx, "security.report_updated", strconv.FormatInt(admin.ID, 10), ip, string(details)); err != nil {
		slog.Error("record security report update", "error", err)
	}
}

func (s *Server) recordSecurityReportView(ctx context.Context, admin storage.Admin, trackingID, ip string) {
	details, _ := json.Marshal(map[string]string{"tracking_id": trackingID, "admin_username": admin.Username})
	actor := strconv.FormatInt(admin.ID, 10)
	if err := s.store.RecordSecurityEvent(ctx, "security.report_viewed", actor, ip, string(details)); err != nil {
		slog.Error("record security report view", "error", err)
	}
	entry, _ := json.Marshal(map[string]string{"action": "security.report_viewed", "tracking_id": trackingID, "admin_username": admin.Username, "source_ip": ip})
	s.writeSecurityLog(entry)
}

func (s *Server) notifySecurityReportUpdate(ctx context.Context, report storage.SecurityReport, status string, cveID *string) {
	if s.options.SendContactEmail == nil || len(report.ContactEncrypted) == 0 || len(s.options.SecurityEncryptionKey) != 32 {
		return
	}
	contactBytes, err := decryptContactData(s.options.SecurityEncryptionKey, report.ContactEncrypted)
	if err != nil {
		slog.Error("decrypt security report contact for notification", "tracking_id", report.TrackingID, "error", err)
		return
	}
	var contact map[string]string
	if err := json.Unmarshal(contactBytes, &contact); err != nil || strings.TrimSpace(contact["email"]) == "" {
		slog.Error("read security report contact for notification", "tracking_id", report.TrackingID)
		return
	}
	body := "Your security report " + report.TrackingID + " status is now " + status + "."
	if cveID != nil && *cveID != "" && (report.CVEID == nil || *report.CVEID != *cveID) {
		body += " CVE: " + *cveID + "."
	}
	if researcherKey := strings.TrimSpace(contact["gpg"]); researcherKey != "" {
		entities, keyErr := s.researcherPGPKey(ctx, researcherKey)
		if keyErr != nil {
			slog.Warn("skip security report notification because the researcher's key is unavailable", "tracking_id", report.TrackingID)
			return
		}
		var encrypted bytes.Buffer
		writer, encryptErr := openpgp.Encrypt(&encrypted, entities, nil, nil, nil)
		if encryptErr == nil {
			_, encryptErr = writer.Write([]byte(body))
			if encryptErr == nil {
				encryptErr = writer.Close()
			}
		}
		if encryptErr != nil {
			slog.Error("encrypt security report notification", "tracking_id", report.TrackingID, "error", encryptErr)
			return
		}
		body = encrypted.String()
	}
	if err := s.options.SendContactEmail(ctx, contact["email"], "", "Security report status update", body); err != nil {
		slog.Error("send security report update notification", "tracking_id", report.TrackingID, "error", err)
	}
}

func (s *Server) contactReviewResponse(w http.ResponseWriter, sub contactSubmission, token string, seconds int) {
	subject := sub.Values["subject"]
	if subject == "" {
		subject = sub.Values["summary"]
	}
	writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"review": contactReview{Type: sub.Values["type"], Email: sub.Values["email"], Subject: subject}, "review_token": token, "confirm_after_seconds": seconds}})
}

func (s *Server) contactSuccess(w http.ResponseWriter, r *http.Request, api bool, sub contactSubmission, message string) {
	if api {
		writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"message": message}})
		return
	}
	s.renderPublicPage(w, r, PublicPage{Title: "Report received", Description: "Your report was received.", NoIndex: true, Lead: message})
}

func (s *Server) contactError(w http.ResponseWriter, api bool, status int, field, message string) {
	if api {
		writePreferenceAPIJSON(w, status, map[string]any{"ok": false, "error": map[string]any{"code": "VALIDATION_FAILED", "message": message, "field": field}})
		return
	}
	http.Error(w, message, status)
}

func (s *Server) renderContactReview(w http.ResponseWriter, r *http.Request, sub contactSubmission, token string) {
	var body strings.Builder
	fmt.Fprintf(&body, `<p><strong>Report type:</strong> %s</p><p><strong>Email:</strong> %s</p><form method="post" class="stack" action="/server/contact">`, html.EscapeString(contactTypeTitle(sub.Values["type"])), html.EscapeString(sub.Values["email"]))
	for key, value := range sub.Values {
		if key == "website" || key == "captcha_answer" || key == "captcha_response" {
			continue
		}
		fmt.Fprintf(&body, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(key), html.EscapeString(value))
	}
	fmt.Fprintf(&body, `<input type="hidden" name="step" value="confirm"><input type="hidden" name="review_token" value="%s"><label><input type="checkbox" name="confirmed" value="true" required> This email address is correct, and this is a genuine report, not an advertisement, a solicitation or spam</label><button class="btn btn-primary" type="submit">Confirm report</button></form><form method="post" action="/server/contact"><input type="hidden" name="step" value="edit"><input type="hidden" name="form_token" value="%s"><button class="btn btn-secondary" type="submit">Edit</button></form>`, html.EscapeString(token), html.EscapeString(s.issueContactFormToken(time.Now())))
	s.renderPublicPage(w, r, PublicPage{Title: "Review your report", Description: "Review and confirm the report.", Lead: "Check these details before confirming your report.", MainHTMLHeading: "Confirm report", NoIndex: true, MainHTML: template.HTML(body.String())})
}

func (s *Server) renderContactEdit(w http.ResponseWriter, r *http.Request, sub contactSubmission) {
	http.Redirect(w, r, "/server/contact?type="+url.QueryEscape(sub.Values["type"]), http.StatusSeeOther)
}

func (s *Server) securityOverview(w http.ResponseWriter, r *http.Request) {
	contacts := s.adminWebSecuritySettings(r).Contact
	var body strings.Builder
	body.WriteString(`<section class="section-card"><h2>Report a vulnerability</h2>`)
	for _, contact := range contacts {
		if strings.HasPrefix(contact, "mailto:") {
			address := strings.TrimPrefix(contact, "mailto:")
			fmt.Fprintf(&body, `<p>Security email: <a href="mailto:%s">%s</a>.</p>`, html.EscapeString(address), html.EscapeString(address))
		} else if strings.Contains(contact, "/server/contact?") {
			fmt.Fprintf(&body, `<p><a href="%s">Submit a private security report</a>.</p>`, html.EscapeString(contact))
		} else {
			fmt.Fprintf(&body, `<p>Source-code vulnerabilities: <a href="%s">private vulnerability reporting</a>.</p>`, html.EscapeString(contact))
		}
	}
	if !s.contactEnabled() {
		body.WriteString(`<p>The private report form is disabled.</p>`)
	}
	expires := s.securityTxtExpiry(time.Now()).Format(time.RFC3339)
	fmt.Fprintf(&body, `<p>Expires: <time datetime="%s">%s</time></p>`, html.EscapeString(expires), html.EscapeString(expires))
	if _, fingerprint, keyErr := s.projectPGPPublicKey(); keyErr == nil {
		fmt.Fprintf(&body, `<p>Encryption key: <a href="/.well-known/pgp-key.asc">download the OpenPGP public key</a> (fingerprint <code>%s</code>).</p>`, html.EscapeString(fingerprint))
	}
	body.WriteString(`<p><a href="/server/security/policy">Disclosure policy</a> · <a href="/server/security/thanks">Acknowledgments</a> · <a href="/.well-known/security.txt">security.txt</a></p></section><section class="section-card"><h2>Other reports</h2>`)
	if s.contactEnabled() {
		body.WriteString(`<p>For terms violations, DMCA notices and privacy requests, <a href="/server/contact">use the report form</a>.</p>`)
	} else {
		body.WriteString(`<p>The report form is disabled.</p>`)
	}
	body.WriteString(`</section>`)
	s.renderPublicPage(w, r, PublicPage{Title: "Security", Description: "Security reporting and disclosure policy.", Lead: "Report vulnerabilities affecting this deployed instance privately. Please allow up to 90 days for coordinated disclosure.", MainHTML: template.HTML(body.String())})
}

func (s *Server) securityPolicy(w http.ResponseWriter, r *http.Request) {
	policy := s.securityPolicySource()
	s.renderPublicPage(w, r, PublicPage{Title: "Security disclosure policy", Description: "Coordinated disclosure policy.", MainHTMLHeading: "Policy", MainHTML: renderPolicyMarkdown(policy)})
}

func (s *Server) securityPolicySource() string {
	policy := s.disclosurePolicySetting()
	if strings.TrimSpace(policy) == "" {
		policy = defaultSecurityPolicy(s.options.FQDN)
	}
	return strings.ReplaceAll(strings.ReplaceAll(policy, "{app_name}", s.options.ProjectName), "{fqdn}", s.options.FQDN)
}

func defaultSecurityPolicy(fqdn string) string {
	return fmt.Sprintf("Scope: the application served at %s, including its API.\n\nOut of scope: denial of service, social engineering, physical attacks, and findings without an exploitable path here.\n\nCoordinated disclosure: please allow 90 days from a private report before publication; the window ends early when a fix is released.\n\nSafe harbor: good-faith research that follows this policy, avoids privacy violations and service disruption, and stops after demonstrating impact is authorized.\n\nReport privately at /server/security.", fqdn)
}

func (s *Server) securityThanksPage(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.Error(w, translateAdmin(r, "public.security.thanks.unavailable"), http.StatusServiceUnavailable)
		return
	}
	entries, err := s.store.SecurityThanks(r.Context())
	if err != nil {
		http.Error(w, translateAdmin(r, "public.security.thanks.unavailable"), http.StatusServiceUnavailable)
		return
	}
	items := make([]PublicItem, 0, len(entries))
	for _, entry := range entries {
		year := entry["date"]
		if len(year) >= 4 {
			year = year[:4]
		}
		description := strings.ReplaceAll(translateAdmin(r, "public.security.thanks.entry"), "{year}", year)
		description = strings.ReplaceAll(description, "{severity}", entry["severity"])
		items = append(items, PublicItem{Title: entry["credit"], Description: description})
	}
	title := translateAdmin(r, "public.security.thanks.title")
	s.renderPublicPage(w, r, PublicPage{
		Title:       title,
		Description: translateAdmin(r, "public.security.thanks.description"),
		Sections: []PublicSection{{
			ID:    "researchers",
			Title: translateAdmin(r, "public.security.thanks.researchers"),
			Items: items,
		}},
	})
}

func (s *Server) securityReportStatus(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		http.NotFound(w, r)
		return
	}
	trackingID := r.PathValue("tracking_id")
	token := r.URL.Query().Get("token")
	hash := sha256.Sum256([]byte(token))
	report, err := s.store.ConsumeSecurityStatusToken(r.Context(), trackingID, hex.EncodeToString(hash[:]), time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.renderPublicPage(w, r, PublicPage{Title: "Security report status", Description: "Private report status.", NoIndex: true, Sections: []PublicSection{{ID: "status", Title: "Status", Description: report.Status}, {ID: "comment", Title: "Maintainer update", Description: report.ResearcherComment}}})
}

func (s *Server) securityThanksAPI(w http.ResponseWriter, r *http.Request) {
	if s.store == nil {
		writePreferenceAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Acknowledgments are unavailable.")
		return
	}
	entries, err := s.store.SecurityThanks(r.Context())
	if err != nil {
		writePreferenceAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Acknowledgments are unavailable.")
		return
	}
	writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": entries}})
}

func (s *Server) securityOverviewAPI(w http.ResponseWriter, r *http.Request) {
	var pgp any = map[string]any{"available": false, "url": nil, "fingerprint": nil}
	if _, fingerprint, err := s.projectPGPPublicKey(); err == nil {
		pgp = map[string]any{"available": true, "url": BuildURL(r, "/.well-known/pgp-key.asc"), "fingerprint": fingerprint}
	}
	contacts := make([]map[string]string, 0, 3)
	for _, value := range s.adminWebSecuritySettings(r).Contact {
		if strings.HasPrefix(value, "mailto:") {
			contacts = append(contacts, map[string]string{"type": "email", "value": strings.TrimPrefix(value, "mailto:")})
		} else if strings.Contains(value, "/server/contact?") {
			contacts = append(contacts, map[string]string{"type": "contact_form", "value": value})
		} else {
			contacts = append(contacts, map[string]string{"type": "github", "value": value})
		}
	}
	data := map[string]any{"contacts": contacts, "expires": s.securityTxtExpiry(time.Now()).Format(time.RFC3339), "pgp": pgp, "policy_url": BuildURL(r, "/server/security/policy"), "thanks_url": BuildURL(r, "/server/security/thanks"), "report_url": BuildURL(r, "/server/contact")}
	writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) securityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"policy": s.securityPolicySource()}})
}

func (s *Server) adminSecurityReports(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	reports, err := s.store.ListSecurityReports(r.Context(), status, 200)
	if err != nil {
		http.Error(w, "Security reports are unavailable.", http.StatusServiceUnavailable)
		return
	}
	var body strings.Builder
	body.WriteString(`<header class="page-header"><h1 class="page-title">Security reports</h1></header><section class="section-card"><h2>Submitted reports</h2><div class="table-wrapper"><table class="data-table"><caption>Security reports received by this server</caption><thead><tr><th scope="col">Tracking ID</th><th scope="col">Severity</th><th scope="col">Component</th><th scope="col">Status</th></tr></thead><tbody>`)
	for _, report := range reports {
		fmt.Fprintf(&body, `<tr><td><a href="/server/%s/security/reports/%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>`, html.EscapeString(s.adminPath), html.EscapeString(report.TrackingID), html.EscapeString(report.TrackingID), html.EscapeString(report.Severity), html.EscapeString(report.Component), html.EscapeString(report.Status))
	}
	body.WriteString(`</tbody></table></div></section>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Security reports", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-reports", Content: template.HTML(body.String())})
}

func (s *Server) adminSecurityReport(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	report, err := s.store.SecurityReport(r.Context(), r.PathValue("tracking_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	plain, err := s.decryptSecurityReport(report)
	if err != nil {
		http.Error(w, "The encrypted report could not be opened.", http.StatusInternalServerError)
		return
	}
	s.recordSecurityReportView(r.Context(), admin, report.TrackingID, clientIP(r))
	var body strings.Builder
	fmt.Fprintf(&body, `<header class="page-header"><h1 class="page-title">Security report %s</h1><p>%s · %s · %s</p></header><pre>%s</pre><form method="post" action="/server/%s/security/reports/%s">`, html.EscapeString(report.TrackingID), html.EscapeString(report.Severity), html.EscapeString(report.Component), html.EscapeString(report.Status), html.EscapeString(string(plain)), html.EscapeString(s.adminPath), html.EscapeString(report.TrackingID))
	disclosureDate, cveID := "", ""
	if report.DisclosureDate != nil {
		disclosureDate = *report.DisclosureDate
	}
	if report.CVEID != nil {
		cveID = *report.CVEID
	}
	body.WriteString(`<input type="hidden" name="csrf_token" value="` + html.EscapeString(adminCSRFValue(r)) + `"><label>Status <input name="status" value="` + html.EscapeString(report.Status) + `"></label><label>Severity <input name="severity" value="` + html.EscapeString(report.Severity) + `"></label><label>Researcher comment <textarea name="researcher_comment">` + html.EscapeString(report.ResearcherComment) + `</textarea></label><label>Disclosure date <input name="disclosure_date" type="date" value="` + html.EscapeString(disclosureDate) + `"></label><label>CVE ID <input name="cve_id" value="` + html.EscapeString(cveID) + `"></label><button type="submit">Save</button></form>`)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Security report", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: adminCSRFValue(r), ActiveNav: "security-reports", Content: template.HTML(body.String())})
}

func decryptContactData(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("ciphertext is truncated")
	}
	nonce := ciphertext[:aead.NonceSize()]
	return aead.Open(nil, nonce, ciphertext[aead.NonceSize():], nil)
}

func (s *Server) adminSecurityReportUpdate(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	if !s.validAdminCSRF(r) {
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid report update.", http.StatusBadRequest)
		return
	}
	var disclosure *string
	if value := r.FormValue("disclosure_date"); value != "" {
		disclosure = &value
	}
	var cve *string
	if value := r.FormValue("cve_id"); value != "" {
		cve = &value
	}
	trackingID := r.PathValue("tracking_id")
	newStatus := r.FormValue("status")
	report, err := s.store.SecurityReport(r.Context(), trackingID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	old, err := s.store.UpdateSecurityReport(r.Context(), trackingID, storage.SecurityReportUpdate{Status: newStatus, Severity: r.FormValue("severity"), ResearcherComment: r.FormValue("researcher_comment"), DisclosureDate: disclosure, CVEID: cve})
	if err != nil {
		http.Error(w, "The report update was invalid.", http.StatusUnprocessableEntity)
		return
	}
	s.recordSecurityReportUpdate(r.Context(), admin, trackingID, old, newStatus, clientIP(r))
	s.notifySecurityReportUpdate(r.Context(), report, newStatus, cve)
	http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/security/reports/"+url.PathEscape(trackingID), http.StatusSeeOther)
}

func (s *Server) requireAdminPage(w http.ResponseWriter, r *http.Request) (storage.Admin, bool) {
	if s.store == nil {
		http.Error(w, "Authentication unavailable.", http.StatusServiceUnavailable)
		return storage.Admin{}, false
	}
	return s.adminForRequest(w, r)
}

func (s *Server) contactReportAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.adminForAPIToken(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		reports, err := s.store.ListSecurityReports(r.Context(), r.URL.Query().Get("status"), 200)
		if err != nil {
			writePreferenceAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Reports are unavailable.")
			return
		}
		for index := range reports {
			reports[index].BodyEncrypted = nil
			reports[index].ContactEncrypted = nil
			reports[index].TokenHash = ""
		}
		writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"reports": reports}})
		return
	}
	if r.Method == http.MethodPatch {
		var body struct {
			Status            string  `json:"status"`
			Severity          string  `json:"severity"`
			ResearcherComment string  `json:"researcher_comment"`
			DisclosureDate    *string `json:"disclosure_date"`
			CVEID             *string `json:"cve_id"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			writePreferenceAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "The report update is invalid.")
			return
		}
		trackingID := r.PathValue("tracking_id")
		report, err := s.store.SecurityReport(r.Context(), trackingID)
		if err != nil {
			writePreferenceAPIError(w, http.StatusNotFound, "REPORT_NOT_FOUND", "The report does not exist.")
			return
		}
		old, err := s.store.UpdateSecurityReport(r.Context(), trackingID, storage.SecurityReportUpdate{Status: body.Status, Severity: body.Severity, ResearcherComment: body.ResearcherComment, DisclosureDate: body.DisclosureDate, CVEID: body.CVEID})
		if err != nil {
			writePreferenceAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The report update is invalid.")
			return
		}
		s.recordSecurityReportUpdate(r.Context(), admin, trackingID, old, body.Status, clientIP(r))
		s.notifySecurityReportUpdate(r.Context(), report, body.Status, body.CVEID)
		writePreferenceAPIJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": body.Status}})
		return
	}
}

func (s *Server) registerContactAdminRoutes() {
	if s.store != nil && s.configDir != "" {
		if err := s.recoverStagedPGPKey(context.Background()); err != nil {
			s.pgpRecoveryErr = err
			slog.Error("recover staged project PGP key", "error", err)
		}
	}
	root := "/server/" + s.adminPath
	api := "/api/v1/server/" + s.adminPath
	s.register("GET "+root+"/security/reports", s.adminSecurityReports)
	s.register("GET "+root+"/security/reports/{tracking_id}", s.adminSecurityReport)
	s.register("POST "+root+"/security/reports/{tracking_id}", s.adminSecurityReportUpdate)
	s.register("GET "+root+"/security/thanks", s.adminSecurityThanksPage)
	s.register("POST "+root+"/security/thanks", s.adminSecurityThanksPage)
	s.register("GET "+root+"/security/keypair", s.adminPGPKey)
	s.register("POST "+root+"/security/keypair/generate", s.adminPGPKey)
	s.register("GET "+root+"/tracking", s.adminTrackingPage)
	s.register("POST "+root+"/tracking", s.adminTrackingPage)
	s.register("POST "+root+"/tracking/test", s.adminTrackingTestPage)
	for _, action := range []string{"rotate", "export", "import", "delete", "publish"} {
		s.register("POST "+root+"/security/keypair/"+action, s.adminPGPLifecycleAction)
	}
	s.register("GET "+api+"/security/reports", s.contactReportAPI)
	s.register("PATCH "+api+"/security/reports/{tracking_id}", s.contactReportAPI)
}
