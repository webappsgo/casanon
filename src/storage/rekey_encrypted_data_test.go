package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReencryptEncryptedDataMixedKeysAndIdempotence(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	current, previous := bytesOf(1), bytesOf(2)
	oldTOTP := "enc:v1:" + base64.StdEncoding.EncodeToString(testEncrypt(t, previous, []byte("totp-old")))
	newTOTP := "enc:v1:" + base64.StdEncoding.EncodeToString(testEncrypt(t, current, []byte("totp-current")))
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',1,?,'active'),('admin',2,?,'active')`, oldTOTP, newTOTP); err != nil {
		t.Fatal(err)
	}
	oldBody := testEncrypt(t, previous, []byte("old body"))
	newBody := testEncrypt(t, current, []byte("new body"))
	oldContact := testEncrypt(t, previous, []byte("old contact"))
	newContact := testEncrypt(t, current, []byte("new contact"))
	_, err = store.serverWrite.ExecContext(ctx, `INSERT INTO security_reports(tracking_id,id_window,severity,component,body_enc,body_alg,contact_enc,token_hash) VALUES('a',1,'low','test',?,'aes-256-gcm',?,'x'),('b',2,'low','test',?,'aes-256-gcm',?,'x'),('c',3,'low','test',?,'pgp',NULL,'x')`, oldBody, oldContact, newBody, newContact, []byte("opaque pgp"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReencryptEncryptedData(ctx, current, previous); err != nil {
		t.Fatal(err)
	}
	assertStoredAESPlaintext(t, current, readTOTP(t, store, 1), []byte("totp-old"))
	assertStoredAESPlaintext(t, current, readTOTP(t, store, 2), []byte("totp-current"))
	assertAESPlaintext(t, current, readReportField(t, store, "a", "body_enc"), []byte("old body"))
	assertAESPlaintext(t, current, readReportField(t, store, "a", "contact_enc"), []byte("old contact"))
	before := readReportField(t, store, "a", "body_enc")
	if err := store.ReencryptEncryptedData(ctx, current, previous); err != nil {
		t.Fatal(err)
	}
	if after := readReportField(t, store, "a", "body_enc"); string(after) != string(before) {
		t.Fatal("second re-encryption changed an already-current ciphertext")
	}
	if got := readReportField(t, store, "c", "body_enc"); string(got) != "opaque pgp" {
		t.Fatal("PGP body changed during AES key rotation")
	}
}

func TestReencryptEncryptedDataRollsBackCorruptTableTransaction(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	current, previous := bytesOf(3), bytesOf(4)
	first := "enc:v1:" + base64.StdEncoding.EncodeToString(testEncrypt(t, previous, []byte("secret")))
	if _, err := store.usersWrite.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('admin',1,?,'active'),('admin',2,'enc:v1:broken','active')`, first); err != nil {
		t.Fatal(err)
	}
	err = store.ReencryptEncryptedData(ctx, current, previous)
	if err == nil || !strings.Contains(err.Error(), "totp_secrets row 2") {
		t.Fatalf("error = %v, want row identifier", err)
	}
	if strings.Contains(err.Error(), "broken") {
		t.Fatalf("error exposed row content: %v", err)
	}
	got := readTOTP(t, store, 1)
	if got != first {
		t.Fatal("TOTP transaction did not roll back the earlier row update")
	}
}

func TestReencryptEncryptedDataRollsBackCorruptSecurityReportTransaction(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	current, previous := bytesOf(5), bytesOf(6)
	goodBody, badContact := testEncrypt(t, previous, []byte("body")), []byte("invalid-contact")
	if _, err := store.serverWrite.ExecContext(ctx, `INSERT INTO security_reports(tracking_id,id_window,severity,component,body_enc,body_alg,contact_enc,token_hash) VALUES('a',1,'low','test',?,'aes-256-gcm',NULL,'x'),('b',2,'low','test',?,'pgp',?,'x')`, goodBody, []byte("pgp"), badContact); err != nil {
		t.Fatal(err)
	}
	err = store.ReencryptEncryptedData(ctx, current, previous)
	if err == nil || !strings.Contains(err.Error(), "security_reports row b") {
		t.Fatalf("error = %v, want report identifier", err)
	}
	if strings.Contains(err.Error(), "invalid-contact") {
		t.Fatalf("error exposed row content: %v", err)
	}
	if got := readReportField(t, store, "a", "body_enc"); string(got) != string(goodBody) {
		t.Fatal("security report transaction did not roll back earlier row update")
	}
}

func bytesOf(value byte) []byte {
	result := make([]byte, 32)
	for i := range result {
		result[i] = value
	}
	return result
}

func testEncrypt(t *testing.T, key, plaintext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nonce, nonce, plaintext, nil)
}

func assertAESPlaintext(t *testing.T, key, ciphertext, expected []byte) {
	t.Helper()
	got, err := decryptAESGCM(key, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(expected) {
		t.Fatalf("plaintext = %q, want %q", got, expected)
	}
}

func assertStoredAESPlaintext(t *testing.T, key []byte, stored string, expected []byte) {
	t.Helper()
	if !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatal("stored TOTP value has no encryption version prefix")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, "enc:v1:"))
	if err != nil {
		t.Fatal(err)
	}
	assertAESPlaintext(t, key, ciphertext, expected)
}

func readTOTP(t *testing.T, store *Store, id int64) string {
	t.Helper()
	var value string
	err := store.usersRead.QueryRow(`SELECT secret FROM totp_secrets WHERE id = ?`, id).Scan(&value)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func readReportField(t *testing.T, store *Store, id, field string) []byte {
	t.Helper()
	if field != "body_enc" && field != "contact_enc" {
		t.Fatal(errors.New("invalid test field"))
	}
	var value []byte
	err := store.serverRead.QueryRow(`SELECT `+field+` FROM security_reports WHERE tracking_id = ?`, id).Scan(&value)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
