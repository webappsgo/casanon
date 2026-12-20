package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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

const (
	pgpExportConfirmation = "EXPORT PGP KEY"
	pgpImportConfirmation = "IMPORT PGP KEY"
	pgpRotateConfirmation = "ROTATE PGP KEY"
	pgpDeleteConfirmation = "DELETE PGP KEY"
)

var projectPGPKeyLock sync.Mutex

type keyserverPublishState struct {
	Fingerprint string    `json:"fingerprint"`
	Host        string    `json:"host"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	Permanent   bool      `json:"permanent,omitempty"`
}

func (s *Server) adminPGPLifecycleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	admin, ok := s.requireAdminPage(w, r)
	if !ok {
		return
	}
	if r.ContentLength > 6<<20 {
		http.Error(w, "The uploaded key is too large.", http.StatusRequestEntityTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 6<<20)
	if err := r.ParseMultipartForm(6 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		http.Error(w, "The key request is invalid.", http.StatusBadRequest)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "The key request is invalid.", http.StatusBadRequest)
		return
	}
	if !s.validAdminCSRF(r) {
		s.recordPGPSensitiveAction(r, admin, pgpActionName(r), r.FormValue("reason"), "rejected_csrf")
		http.Error(w, "The request could not be verified.", http.StatusForbidden)
		return
	}
	action := strings.TrimSuffix(r.URL.Path, "/")
	action = action[strings.LastIndex(action, "/")+1:]
	actor := strconv.FormatInt(admin.ID, 10)
	if authMethod, authErr := s.adminAuthMethod(r); authErr == nil && authMethod == "server_token" {
		actor = "server_token"
	}
	limit := 5
	if action == "export" {
		limit = 1
	}
	allowed, err := s.store.RecordSensitiveActionAttempt(r.Context(), actor, "pgp_"+action, time.Now().UTC(), limit, time.Hour)
	if err != nil {
		s.recordPGPSensitiveAction(r, admin, action, r.FormValue("reason"), "rejected_storage")
		http.Error(w, "Sensitive key actions are temporarily unavailable.", http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		s.recordPGPSensitiveAction(r, admin, action, r.FormValue("reason"), "rejected_rate_limit")
		http.Error(w, "The hourly sensitive-action limit has been reached.", http.StatusTooManyRequests)
		return
	}
	if authErr := s.authorizePGPSensitiveAction(r, admin); authErr != nil {
		s.recordPGPSensitiveAction(r, admin, action, r.FormValue("reason"), "rejected_authentication")
		http.Error(w, "Fresh administrator authentication is required.", http.StatusUnauthorized)
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	confirmation := pgpConfirmation(action)
	if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 || r.FormValue("confirm") != confirmation {
		s.recordPGPSensitiveAction(r, admin, action, reason, "rejected_confirmation")
		http.Error(w, "The confirmation phrase or reason is invalid.", http.StatusBadRequest)
		return
	}
	var actionErr error
	switch action {
	case "export":
		actionErr = s.exportProjectPGPPrivateKey(w, r)
	case "import":
		actionErr = s.importProjectPGPPrivateKey(w, r)
	case "rotate":
		actionErr = s.rotateProjectPGPKey(r.Context())
	case "delete":
		actionErr = s.deleteProjectPGPKey(r.Context())
	case "publish":
		actionErr = s.publishProjectPGPKey(r.Context(), true)
	default:
		actionErr = errors.New("unknown key action")
	}
	outcome := "accepted"
	if actionErr != nil {
		outcome = "rejected_operation"
	}
	s.recordPGPSensitiveAction(r, admin, action, reason, outcome)
	if actionErr != nil {
		message := "The key action could not be completed."
		status := http.StatusConflict
		if errors.Is(actionErr, errPGPIdentityMismatch) {
			s.renderPGPIdentityReview(w, r, admin, expectedPGPIdentity(s), actionErr.Error())
			return
		}
		if errors.Is(actionErr, errPGPKeyNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, message, status)
		return
	}
	if action == "export" {
		return
	}
	http.Redirect(w, r, "/server/"+url.PathEscape(s.adminPath)+"/security/keypair", http.StatusSeeOther)
}

var errPGPIdentityMismatch = errors.New("PGP key identity does not match the project identity")
var errPGPKeyNotFound = errors.New("PGP key is unavailable")

func pgpActionName(r *http.Request) string {
	path := strings.TrimSuffix(r.URL.Path, "/")
	return path[strings.LastIndex(path, "/")+1:]
}

func pgpConfirmation(action string) string {
	switch action {
	case "export":
		return pgpExportConfirmation
	case "import":
		return pgpImportConfirmation
	case "rotate":
		return pgpRotateConfirmation
	case "delete":
		return pgpDeleteConfirmation
	default:
		return "PUBLISH PGP KEY"
	}
}

func (s *Server) adminAuthMethod(r *http.Request) (string, error) {
	cookie, err := r.Cookie("casanon_admin_session")
	if err != nil {
		return "", err
	}
	return s.store.AdminSessionAuthMethod(r.Context(), cookie.Value)
}

func (s *Server) authorizePGPSensitiveAction(r *http.Request, admin storage.Admin) error {
	method, err := s.adminAuthMethod(r)
	if err != nil {
		return err
	}
	switch method {
	case "password":
		if r.FormValue("current_password") == "" {
			r.Form.Set("current_password", r.FormValue("password"))
		}
		if !s.verifyProfilePassword(r, admin) {
			return errors.New("administrator password verification failed")
		}
	case "server_token":
		if !s.operatorTokenMatches(r.FormValue("server_token")) {
			return errors.New("operator token verification failed")
		}
	default:
		return errors.New("unsupported administrator authentication method")
	}
	return nil
}

func (s *Server) recordPGPSensitiveAction(r *http.Request, admin storage.Admin, action, reason, outcome string) {
	actor := strconv.FormatInt(admin.ID, 10)
	actorType := "admin"
	if method, err := s.adminAuthMethod(r); err == nil && method == "server_token" {
		actor = "server_token"
		actorType = "server_token"
	}
	ip := clientIP(r)
	if ip == "" {
		ip = "local"
	}
	details, _ := json.Marshal(map[string]string{"action": action, "actor_type": actorType, "reason": reason, "outcome": outcome, "identity_override": strconv.FormatBool(r.FormValue("override_identity") == "1"), "identity_expected": r.FormValue("identity_expected"), "identity_found": r.FormValue("identity_found")})
	event := "security.pgp_" + action
	if action == "export" {
		event = "security.private_key_exported"
	}
	if s.store != nil {
		if err := s.store.RecordSecurityEvent(r.Context(), event, actor, ip, string(details)); err != nil {
			slog.Error("record PGP sensitive-action audit event", "error", err)
		}
	}
	entry, _ := json.Marshal(map[string]string{"action": event, "actor": actor, "source_ip": ip, "reason": reason, "outcome": outcome, "identity_override": strconv.FormatBool(r.FormValue("override_identity") == "1"), "identity_expected": r.FormValue("identity_expected"), "identity_found": r.FormValue("identity_found")})
	s.writeSecurityLog(entry)
	if path := s.options.LogFiles["audit"]; path != "" {
		if err := appendPrivateAuditLog(path, entry); err != nil {
			slog.Error("write PGP sensitive-action audit event", "error", err)
		}
	}
}

func appendPrivateAuditLog(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(0600); err != nil {
		return err
	}
	_, err = file.Write(append(data, '\n'))
	return err
}

func (s *Server) renderPGPIdentityReview(w http.ResponseWriter, r *http.Request, admin storage.Admin, expected, found string) {
	reauthField := `<label for="pgp-review-password">Current password</label><input class="input" id="pgp-review-password" name="current_password" type="password" autocomplete="current-password" required>`
	if method, err := s.adminAuthMethod(r); err == nil && method == "server_token" {
		reauthField = `<label for="pgp-review-token">Current operator token</label><input class="input" id="pgp-review-token" name="server_token" type="password" autocomplete="current-password" required>`
	}
	content := fmt.Sprintf(`<header class="page-header"><h1 class="page-title">Review imported key identity</h1><p>The uploaded key identity differs from this project.</p></header><section class="section-card"><dl><dt>Expected</dt><dd>%s</dd><dt>Found</dt><dd>%s</dd></dl><p>To override, submit the same key again with the identity override checkbox. The mismatch and override are audited.</p><form class="stack" enctype="multipart/form-data" method="post" action="/server/%s/security/keypair/import"><input type="hidden" name="csrf_token" value="%s"><label for="pgp-import-confirm">Type IMPORT PGP KEY</label><input id="pgp-import-confirm" name="confirm" required><label for="pgp-import-reason">Reason (10–500 characters)</label><textarea id="pgp-import-reason" name="reason" minlength="10" maxlength="500" required></textarea>%s<label for="pgp-import-file">Private key</label><input id="pgp-import-file" name="key" type="file" accept=".asc,.pgp" required><label><input type="checkbox" name="override_identity" value="1"> Override identity mismatch</label><button class="btn btn-primary" type="submit">Import key</button></form></section>`, html.EscapeString(expected), html.EscapeString(found), html.EscapeString(s.adminPath), html.EscapeString(adminCSRFValue(r)), reauthField)
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Review imported key identity", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, ActiveNav: "security", Content: template.HTML(content)})
}

func expectedPGPIdentity(s *Server) string {
	name := "Casanon Security"
	address := s.contactRoleEmail("security")
	return name + " <" + address + ">"
}

func (s *Server) exportProjectPGPPrivateKey(w http.ResponseWriter, _ *http.Request) error {
	_, privatePath := s.pgpKeyPaths()
	data, err := os.ReadFile(privatePath)
	if err != nil {
		return errPGPKeyNotFound
	}
	var encoded encryptedPGPKey
	if err := json.Unmarshal(data, &encoded); err != nil {
		return err
	}
	private, err := s.decryptPGPPrivateKey(encoded)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(private)
	return err
}

func (s *Server) decryptPGPPrivateKey(encoded encryptedPGPKey) ([]byte, error) {
	if len(s.installationSecret) == 0 || encoded.Version != 1 && encoded.Version != 2 {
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
	if len(nonce) != 12 || len(ciphertext) < 16 {
		return nil, errors.New("encrypted project PGP key payload is invalid")
	}
	return decryptContactData(key, append(nonce, ciphertext...))
}

func (s *Server) importProjectPGPPrivateKey(w http.ResponseWriter, r *http.Request) error {
	projectPGPKeyLock.Lock()
	defer projectPGPKeyLock.Unlock()
	publicPath, privatePath := s.pgpKeyPaths()
	if _, err := os.Stat(publicPath); err == nil {
		return errors.New("delete or rotate the existing key before importing another key")
	}
	file, _, err := r.FormFile("key")
	if err != nil {
		return errors.New("private key upload is required")
	}
	defer func() { _ = file.Close() }()
	armored, err := io.ReadAll(io.LimitReader(file, 5<<20+1))
	if err != nil || len(armored) > 5<<20 {
		return errors.New("private key upload is invalid or too large")
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return errors.New("uploaded private key is invalid")
	}
	entity := entities[0]
	expected := expectedPGPIdentity(s)
	found := entity.PrimaryIdentity()
	r.Form.Set("identity_expected", expected)
	r.Form.Set("identity_found", pgpIdentityDisplay(found))
	foundUser := (*packet.UserId)(nil)
	if found != nil {
		foundUser = found.UserId
	}
	if foundUser == nil || foundUser.Email != s.contactRoleEmail("security") || foundUser.Name != "Casanon Security" {
		if r.FormValue("override_identity") != "1" {
			return fmt.Errorf("%w: found %s, expected %s", errPGPIdentityMismatch, pgpIdentityDisplay(found), expected)
		}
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
	encoded, err := s.encryptPGPPrivateKey(privateData.Bytes())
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
	now := time.Now().UTC()
	metadata := storage.PGPKeyMetadata{Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)), CreatedAt: now, ExpiresAt: now.AddDate(2, 0, 0), KeyserversPublished: "[]"}
	if err := s.store.StorePGPKeyMetadata(r.Context(), metadata); err != nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return err
	}
	return s.publishProjectPGPKey(r.Context(), false)
}

func pgpIdentityDisplay(id *openpgp.Identity) string {
	if id == nil || id.UserId == nil {
		return "unknown identity"
	}
	return id.UserId.Id
}

func (s *Server) encryptPGPPrivateKey(private []byte) ([]byte, error) {
	if len(s.installationSecret) == 0 {
		return nil, errors.New("installation secret is unavailable")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey(s.installationSecret, salt, 3, 64*1024, 4, 32)
	ciphertext, err := encryptContactData(key, private)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return json.Marshal(encryptedPGPKey{Version: 2, KDF: "argon2id-v1.3", Profile: "rfc9106-64m-3p-4l", Salt: base64.StdEncoding.EncodeToString(salt), Nonce: base64.StdEncoding.EncodeToString(ciphertext[:aead.NonceSize()]), Data: base64.StdEncoding.EncodeToString(ciphertext[aead.NonceSize():])})
}

func (s *Server) rotateProjectPGPKey(ctx context.Context) error {
	projectPGPKeyLock.Lock()
	defer projectPGPKeyLock.Unlock()
	if err := s.recoverStagedPGPKey(ctx); err != nil {
		return err
	}
	oldEntities, err := s.loadProjectPGPKey()
	if err != nil || len(oldEntities) == 0 {
		return errPGPKeyNotFound
	}
	publicPath, privatePath := s.pgpKeyPaths()
	newEntity, _, _, err := s.newProjectPGPKey()
	if err != nil {
		return err
	}
	identity := newEntity.PrimaryIdentity()
	if identity == nil || identity.UserId == nil {
		return errors.New("new project PGP key identity is missing")
	}
	if err := newEntity.SignIdentity(identity.UserId.Id, oldEntities[0], nil); err != nil {
		return fmt.Errorf("sign rotated PGP key with prior key: %w", err)
	}
	publicData, privateArmor, err := serializeProjectPGPKey(s, newEntity)
	if err != nil {
		return err
	}
	oldPrivateData, err := os.ReadFile(privatePath)
	if err != nil {
		return err
	}
	publicStage, privateStage := publicPath+".new", privatePath+".new"
	if err := writeExclusiveFile(publicStage, publicData, 0644); err != nil {
		return err
	}
	if err := writeExclusiveFile(privateStage, privateArmor, 0600); err != nil {
		_ = os.Remove(publicStage)
		return err
	}
	newEntities := openpgp.EntityList{newEntity}
	createdAt := time.Now().UTC()
	metadata := storage.PGPKeyMetadata{Fingerprint: strings.ToUpper(hex.EncodeToString(newEntity.PrimaryKey.Fingerprint)), CreatedAt: createdAt, ExpiresAt: createdAt.AddDate(2, 0, 0), LastRotatedAt: &createdAt, KeyserversPublished: "[]"}
	if err := s.store.RotatePGPReports(ctx, metadata, func(ciphertext []byte) ([]byte, error) {
		message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), oldEntities, nil, nil)
		if err != nil {
			return nil, err
		}
		plain, err := io.ReadAll(message.UnverifiedBody)
		if err != nil {
			return nil, err
		}
		var result bytes.Buffer
		writer, err := openpgp.Encrypt(&result, newEntities, nil, nil, nil)
		if err != nil {
			return nil, err
		}
		if _, err := writer.Write(plain); err != nil {
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		return result.Bytes(), nil
	}); err != nil {
		_ = os.Remove(publicStage)
		_ = os.Remove(privateStage)
		return err
	}
	if err := s.finishStagedPGPKey(oldPrivateData); err != nil {
		return err
	}
	return s.publishProjectPGPKey(ctx, false)
}

func (s *Server) newProjectPGPKey() (*openpgp.Entity, []byte, []byte, error) {
	address := s.contactRoleEmail("security")
	if address == "" {
		return nil, nil, nil, errors.New("security contact email is required to generate the project PGP key")
	}
	entity, err := openpgp.NewEntity("Casanon Security", "", address, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA256, KeyLifetimeSecs: uint32(2 * 365 * 24 * 60 * 60)})
	if err != nil {
		return nil, nil, nil, err
	}
	publicData, privateArmor, err := serializeProjectPGPKey(s, entity)
	if err != nil {
		return nil, nil, nil, err
	}
	return entity, publicData, privateArmor, nil
}

func serializeProjectPGPKey(s *Server, entity *openpgp.Entity) ([]byte, []byte, error) {
	var publicData, privateData bytes.Buffer
	publicArmor, err := armor.Encode(&publicData, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.Serialize(publicArmor); err != nil {
		return nil, nil, err
	}
	if err := publicArmor.Close(); err != nil {
		return nil, nil, err
	}
	privateArmor, err := armor.Encode(&privateData, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.SerializePrivate(privateArmor, nil); err != nil {
		return nil, nil, err
	}
	if err := privateArmor.Close(); err != nil {
		return nil, nil, err
	}
	encoded, err := s.encryptPGPPrivateKey(privateData.Bytes())
	return publicData.Bytes(), encoded, err
}

func writeExclusiveFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func (s *Server) finishStagedPGPKey(oldPrivateData []byte) error {
	publicPath, privatePath := s.pgpKeyPaths()
	oldPath := filepath.Join(filepath.Dir(privatePath), "pgp.priv.old.asc.enc")
	if len(oldPrivateData) == 0 {
		if _, err := os.Stat(privatePath + ".new"); err == nil {
			oldPrivateData, err = os.ReadFile(privatePath)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else if _, oldErr := os.Stat(oldPath); errors.Is(oldErr, os.ErrNotExist) {
			return errors.New("retired private key is unavailable during staged recovery")
		} else if oldErr != nil {
			return oldErr
		}
	}
	if len(oldPrivateData) > 0 {
		if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := writeAtomicKeyFile(oldPath, oldPrivateData, 0600); err != nil {
			return err
		}
	}
	if _, err := os.Stat(publicPath + ".new"); err == nil {
		if err := os.Rename(publicPath+".new", publicPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(privatePath + ".new"); err == nil {
		if err := os.Rename(privatePath+".new", privatePath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Server) recoverStagedPGPKey(ctx context.Context) error {
	publicPath, privatePath := s.pgpKeyPaths()
	publicStage, privateStage := publicPath+".new", privatePath+".new"
	_, pubErr := os.Stat(publicStage)
	_, privErr := os.Stat(privateStage)
	if errors.Is(pubErr, os.ErrNotExist) && errors.Is(privErr, os.ErrNotExist) {
		return nil
	}
	if pubErr != nil || privErr != nil {
		_ = os.Remove(publicStage)
		_ = os.Remove(privateStage)
		return errors.New("staged project PGP key is incomplete")
	}
	metadata, err := s.store.PGPKeyMetadata(ctx)
	if err != nil {
		return err
	}
	publicKeyPath := publicStage
	if _, err := os.Stat(publicKeyPath); errors.Is(err, os.ErrNotExist) {
		publicKeyPath = filepath.Join(filepath.Dir(publicStage), "pgp.pub.asc")
	} else if err != nil {
		return err
	}
	data, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) == 0 {
		return errors.New("staged project PGP public key is invalid")
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint))
	if metadata.Fingerprint != fingerprint {
		_ = os.Remove(publicStage)
		_ = os.Remove(privateStage)
		return nil
	}
	privateKeyPath := privateStage
	if _, err := os.Stat(privateKeyPath); errors.Is(err, os.ErrNotExist) {
		privateKeyPath = filepath.Join(filepath.Dir(privateStage), "pgp.priv.asc.enc")
	} else if err != nil {
		return err
	}
	privateData, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return err
	}
	var encrypted encryptedPGPKey
	if err := json.Unmarshal(privateData, &encrypted); err != nil {
		return errors.New("staged project PGP private key is invalid")
	}
	privateArmor, err := s.decryptPGPPrivateKey(encrypted)
	if err != nil {
		return errors.New("staged project PGP private key could not be decrypted")
	}
	privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateArmor))
	if err != nil || len(privateEntities) == 0 || strings.ToUpper(hex.EncodeToString(privateEntities[0].PrimaryKey.Fingerprint)) != fingerprint {
		return errors.New("staged project PGP keypair does not match")
	}
	return s.finishStagedPGPKey(nil)
}

func (s *Server) deleteProjectPGPKey(ctx context.Context) error {
	projectPGPKeyLock.Lock()
	defer projectPGPKeyLock.Unlock()
	publicPath, privatePath := s.pgpKeyPaths()
	metadata, err := s.store.PGPKeyMetadata(ctx)
	if err != nil {
		return err
	}
	oldPath := filepath.Join(filepath.Dir(privatePath), "pgp.priv.old.asc.enc")
	for _, path := range []string{publicPath, privatePath, oldPath, publicPath + ".new", privatePath + ".new"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if metadata.Fingerprint != "" {
		metadata.Revoked = true
		return s.store.StorePGPKeyMetadata(ctx, metadata)
	}
	return nil
}

func (s *Server) publishProjectPGPKey(ctx context.Context, force bool) error {
	public, fingerprint, err := s.projectPGPPublicKey()
	if err != nil {
		return nil
	}
	hosts := configuredPGPKeyservers(s.options.ContactSettings["web.security.keyservers"])
	if len(hosts) == 0 {
		return nil
	}
	states, err := s.readKeyserverState()
	if err != nil {
		return err
	}
	var failures []error
	now := time.Now().UTC()
	for _, host := range hosts {
		state := findKeyserverState(states, fingerprint, host)
		if state != nil && (!state.PublishedAt.IsZero() || state.Permanent || state.Attempts >= 8) {
			continue
		}
		if state != nil && !force && !state.NextAttempt.IsZero() && state.NextAttempt.After(now) {
			continue
		}
		if state == nil {
			state = &keyserverPublishState{Fingerprint: fingerprint, Host: host}
			states = append(states, state)
		}
		publishErr, permanent := postPGPKeyserver(ctx, host, public)
		state.Attempts++
		if publishErr == nil {
			state.PublishedAt = time.Now().UTC()
			state.NextAttempt = time.Time{}
			state.Permanent = false
		} else {
			failures = append(failures, fmt.Errorf("keyserver %s: %w", host, publishErr))
			state.Permanent = permanent || state.Attempts >= 8
			if !state.Permanent {
				state.NextAttempt = time.Now().UTC().Add(keyserverRetryDelay(state.Attempts))
			}
		}
		if err := s.writeKeyserverState(states); err != nil {
			failures = append(failures, err)
			break
		}
	}
	if s.store != nil {
		metadata, metadataErr := s.store.PGPKeyMetadata(ctx)
		if metadataErr == nil && metadata.Fingerprint == fingerprint {
			published := make([]keyserverPublishState, 0, len(hosts))
			for _, state := range states {
				if state.Fingerprint == fingerprint && !state.PublishedAt.IsZero() {
					published = append(published, *state)
				}
			}
			if data, marshalErr := json.Marshal(published); marshalErr == nil {
				metadata.KeyserversPublished = string(data)
				metadataErr = s.store.StorePGPKeyMetadata(ctx, metadata)
			} else {
				metadataErr = marshalErr
			}
		}
		if metadataErr != nil {
			failures = append(failures, fmt.Errorf("store PGP key publication metadata: %w", metadataErr))
		}
	}
	return errors.Join(failures...)
}

func configuredPGPKeyservers(value any) []string {
	var hosts []string
	switch values := value.(type) {
	case []string:
		hosts = values
	case []any:
		for _, raw := range values {
			if host, ok := raw.(string); ok {
				hosts = append(hosts, host)
			}
		}
	case string:
		hosts = strings.Split(values, ",")
	}
	seen := make(map[string]struct{})
	result := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if !validPGPKeyserverHost(host) {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		result = append(result, host)
	}
	return result
}

func validPGPKeyserverHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "/:@?#\\") || net.ParseIP(host) != nil {
		return false
	}
	parsed, err := url.Parse("https://" + host)
	return err == nil && parsed.Host == host && parsed.Hostname() != "" && parsed.Port() == ""
}

func postPGPKeyserver(ctx context.Context, host string, public []byte) (error, bool) {
	endpoint := "https://" + host + "/pks/add"
	var body io.Reader
	contentType := "application/x-www-form-urlencoded"
	if host == "keys.openpgp.org" {
		endpoint = "https://keys.openpgp.org/vks/v1/upload"
		encoded, _ := json.Marshal(map[string]string{"keytext": string(public)})
		body = bytes.NewReader(encoded)
		contentType = "application/json"
	} else {
		body = strings.NewReader("keytext=" + url.QueryEscape(string(public)))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return err, true
	}
	request.Header.Set("Content-Type", contentType)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("request failed"), false
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		return fmt.Errorf("temporary HTTP status %d", response.StatusCode), false
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("permanent HTTP status %d", response.StatusCode), true
	}
	if host == "keys.openpgp.org" {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result); err != nil || result.Fingerprint == "" || result.Status == "" {
			return errors.New("keyserver response is invalid"), true
		}
	}
	return nil, false
}

func keyserverRetryDelay(attempt int) time.Duration {
	delay := time.Minute
	for index := 1; index < attempt && delay < 6*time.Hour; index++ {
		delay *= 2
	}
	if delay > 6*time.Hour {
		return 6 * time.Hour
	}
	return delay
}

func (s *Server) readKeyserverState() ([]*keyserverPublishState, error) {
	path := filepath.Join(s.configDir, "security", "keyservers.state")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []*keyserverPublishState{}, nil
	}
	if err != nil {
		return nil, err
	}
	var states []*keyserverPublishState
	if err := json.Unmarshal(data, &states); err != nil {
		return nil, errors.New("keyserver state file is invalid")
	}
	return states, nil
}

func (s *Server) writeKeyserverState(states []*keyserverPublishState) error {
	path := filepath.Join(s.configDir, "security", "keyservers.state")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(states)
	if err != nil {
		return err
	}
	return writeAtomicKeyFile(path, append(data, '\n'), 0600)
}

func findKeyserverState(states []*keyserverPublishState, fingerprint, host string) *keyserverPublishState {
	for _, state := range states {
		if state.Fingerprint == fingerprint && state.Host == host {
			return state
		}
	}
	return nil
}

func (s *Server) renderPGPKeyActions(body *strings.Builder, r *http.Request) {
	_, _, keyErr := s.projectPGPPublicKey()
	csrf := html.EscapeString(adminCSRFValue(r))
	reauthField := `<label for="pgp-reauth">Current password</label><input class="input" id="pgp-reauth" name="current_password" type="password" autocomplete="current-password" required>`
	if method, err := s.adminAuthMethod(r); err == nil && method == "server_token" {
		reauthField = `<label for="pgp-reauth">Current operator token</label><input class="input" id="pgp-reauth" name="server_token" type="password" autocomplete="current-password" required>`
	}
	if keyErr == nil {
		for _, action := range []struct{ path, phrase, label string }{{"export", pgpExportConfirmation, "Export private key"}, {"rotate", pgpRotateConfirmation, "Rotate keypair"}, {"delete", pgpDeleteConfirmation, "Delete keypair"}, {"publish", "PUBLISH PGP KEY", "Publish public key"}} {
			actionReauth := strings.ReplaceAll(reauthField, "pgp-reauth", "pgp-"+action.path+"-reauth")
			fmt.Fprintf(body, `<section class="section-card"><h2>%s</h2>`, html.EscapeString(action.label))
			if action.path == "delete" {
				body.WriteString(`<p>Existing PGP-encrypted reports will become unreadable after deletion.</p>`)
			}
			fmt.Fprintf(body, `<form class="stack" method="post" action="/server/%s/security/keypair/%s"><input type="hidden" name="csrf_token" value="%s"><label for="pgp-%s-confirm">Type %s</label><input class="input" id="pgp-%s-confirm" name="confirm" required><label for="pgp-%s-reason">Reason (10–500 characters)</label><textarea class="input" id="pgp-%s-reason" name="reason" minlength="10" maxlength="500" required></textarea>%s<button class="btn btn-secondary" type="submit">%s</button></form></section>`, html.EscapeString(s.adminPath), action.path, csrf, action.path, html.EscapeString(action.phrase), action.path, action.path, action.path, actionReauth, html.EscapeString(action.label))
		}
	}
	importReauth := strings.ReplaceAll(reauthField, "pgp-reauth", "pgp-import-reauth")
	fmt.Fprintf(body, `<section class="section-card"><h2>Import private key</h2><form class="stack" enctype="multipart/form-data" method="post" action="/server/%s/security/keypair/import"><input type="hidden" name="csrf_token" value="%s"><label for="pgp-import-confirm">Type %s</label><input class="input" id="pgp-import-confirm" name="confirm" required><label for="pgp-import-reason">Reason (10–500 characters)</label><textarea class="input" id="pgp-import-reason" name="reason" minlength="10" maxlength="500" required></textarea>%s<label for="pgp-import-file">Private key</label><input class="input" id="pgp-import-file" name="key" type="file" accept=".asc,.pgp" required><button class="btn btn-secondary" type="submit">Import private key</button></form></section>`, html.EscapeString(s.adminPath), csrf, pgpImportConfirmation, importReauth)
}

func (s *Server) RunKeyserverRetry(ctx context.Context) error {
	states, err := s.readKeyserverState()
	if err != nil {
		return err
	}
	if len(states) == 0 {
		return nil
	}
	return s.publishProjectPGPKey(ctx, false)
}
