package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const encryptedSecretPrefix = "enc:v1:"

// ReadBackupPassword returns the decrypted scheduled-backup password and
// migrates a legacy plaintext value in secrets.yml before returning it.
func ReadBackupPassword(configDir string) (string, error) {
	path, values, err := readSecrets(configDir)
	if err != nil {
		return "", err
	}
	password := stringValue(nestedMap(values, "backup", "encryption")["password"])
	if password == "" {
		return "", nil
	}
	if strings.HasPrefix(password, encryptedSecretPrefix) {
		key, err := secretEncryptionKey(path, values, false)
		if err != nil {
			return "", err
		}
		return decryptSecret(key, password)
	}
	key, err := secretEncryptionKey(path, values, true)
	if err != nil {
		return "", err
	}
	encoded, err := encryptSecret(key, password)
	if err != nil {
		return "", err
	}
	if err := writeSecretValue(path, []string{"backup", "encryption", "password"}, encoded); err != nil {
		return "", err
	}
	return password, nil
}

// SaveBackupPassword stores a scheduled-backup password encrypted with the
// configured security.encryption_key.
func SaveBackupPassword(configDir, password string) error {
	path, values, err := readSecrets(configDir)
	if err != nil {
		return err
	}
	if password == "" {
		return writeSecretValue(path, []string{"backup", "encryption", "password"}, "")
	}
	key, err := secretEncryptionKey(path, values, true)
	if err != nil {
		return err
	}
	encoded, err := encryptSecret(key, password)
	if err != nil {
		return err
	}
	return writeSecretValue(path, []string{"backup", "encryption", "password"}, encoded)
}

func readSecrets(configDir string) (string, map[string]any, error) {
	if configDir == "" {
		return "", nil, errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(data, &values); err != nil {
		return "", nil, err
	}
	return path, values, nil
}

func secretEncryptionKey(path string, values map[string]any, create bool) ([]byte, error) {
	security := nestedMap(values, "security")
	encoded := stringValue(security["encryption_key"])
	if encoded != "" {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != 32 {
			return nil, errors.New("security.encryption_key is invalid")
		}
		version := strings.TrimSpace(fmt.Sprint(security["encryption_key_version"]))
		if version == "<nil>" || version == "" {
			if create {
				if err := writeSecretScalar(path, []string{"security", "encryption_key_version"}, "1", "!!int"); err != nil {
					return nil, fmt.Errorf("persist security.encryption_key_version: %w", err)
				}
			}
		} else if parsed, err := strconv.ParseUint(version, 10, 64); err != nil || parsed == 0 {
			return nil, errors.New("security.encryption_key_version is invalid")
		}
		return key, nil
	}
	if !create {
		return nil, errors.New("security.encryption_key is missing")
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate security.encryption_key: %w", err)
	}
	encoded = base64.StdEncoding.EncodeToString(key)
	if err := writeSecretValue(path, []string{"security", "encryption_key"}, encoded); err != nil {
		return nil, fmt.Errorf("persist security.encryption_key: %w", err)
	}
	if err := writeSecretScalar(path, []string{"security", "encryption_key_version"}, "1", "!!int"); err != nil {
		return nil, fmt.Errorf("persist security.encryption_key_version: %w", err)
	}
	return key, nil
}

func writeSecretScalar(path string, keys []string, value, tag string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a mapping")
	}
	if err := setSecretScalar(document.Content[0], keys, value, tag); err != nil {
		return err
	}
	return writeYAMLNode(path, &document)
}

func encryptSecret(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedSecretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptSecret(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, encryptedSecretPrefix) {
		return "", errors.New("encrypted secret version is unsupported")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, encryptedSecretPrefix))
	if err != nil {
		return "", errors.New("encrypted secret encoding is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("encrypted secret is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("encrypted secret authentication failed")
	}
	return string(plaintext), nil
}
