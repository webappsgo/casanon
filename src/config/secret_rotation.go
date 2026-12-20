package config

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// StageSecurityEncryptionKey writes a versioned replacement to secrets.yml.new
// without activating it. The caller must persist the wrapped previous key and
// recovery intent before promoting this staged file.
func StageSecurityEncryptionKey(configDir string, key []byte, nextVersion uint64) error {
	if configDir == "" || len(key) != 32 || nextVersion < 2 {
		return errors.New("invalid encryption key rotation input")
	}
	path := filepath.Join(configDir, "secrets.yml")
	stagePath := path + ".new"
	if _, err := os.Lstat(stagePath); err == nil {
		return errors.New("a staged secrets file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect staged secrets file: %w", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read secrets file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse secrets file: %w", err)
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets file root must be a mapping")
	}
	currentVersion, err := encryptionKeyVersion(document.Content[0])
	if err != nil || nextVersion != currentVersion+1 {
		return errors.New("next encryption key version must increment the current version by one")
	}
	if err := setSecretScalar(document.Content[0], []string{"security", "encryption_key"}, base64.StdEncoding.EncodeToString(key), "!!str"); err != nil {
		return err
	}
	if err := setSecretScalar(document.Content[0], []string{"security", "encryption_key_version"}, strconv.FormatUint(nextVersion, 10), "!!int"); err != nil {
		return err
	}
	if err := writeYAMLNode(stagePath, &document); err != nil {
		return fmt.Errorf("write staged secrets file: %w", err)
	}
	return nil
}

// StagedSecurityEncryptionKey reads the replacement key and version without
// promoting the staged secrets file.
func StagedSecurityEncryptionKey(configDir string) ([]byte, uint64, bool, error) {
	if configDir == "" {
		return nil, 0, false, errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml.new")
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, fmt.Errorf("read staged secrets file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, 0, false, errors.New("staged secrets file is invalid")
	}
	security := mappingValue(document.Content[0], "security")
	keyNode := mappingValue(security, "encryption_key")
	if keyNode == nil || keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
		return nil, 0, false, errors.New("staged encryption key is invalid")
	}
	encoded := keyNode.Value
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, 0, false, errors.New("staged encryption key is invalid")
	}
	version, err := encryptionKeyVersion(document.Content[0])
	if err != nil {
		return nil, 0, false, errors.New("staged encryption key version is invalid")
	}
	return key, version, true, nil
}

// PromoteStagedSecrets atomically replaces secrets.yml with its validated
// secrets.yml.new sibling and synchronizes the containing directory.
func PromoteStagedSecrets(configDir string) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	if _, _, found, err := StagedSecurityEncryptionKey(configDir); err != nil {
		return err
	} else if !found {
		return os.ErrNotExist
	}
	path := filepath.Join(configDir, "secrets.yml")
	stagePath := path + ".new"
	if err := os.Rename(stagePath, path); err != nil {
		return fmt.Errorf("promote staged secrets file: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure promoted secrets file: %w", err)
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return fmt.Errorf("open secrets directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("synchronize secrets directory: %w", err)
	}
	return nil
}

// ReencryptSecretFile migrates every enc:v1 value in a secrets YAML file to
// the new key, leaving plaintext and unrelated configuration values intact.
func ReencryptSecretFile(path string, oldKey, newKey []byte) error {
	if len(oldKey) != 32 || len(newKey) != 32 || subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return errors.New("invalid secret-file re-encryption keys")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read secret file: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("parse secret file: %w", err)
	}
	changed, err := reencryptSecretNode(document.Content, oldKey, newKey)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if err := writeYAMLNode(path, &document); err != nil {
		return fmt.Errorf("write re-encrypted secret file: %w", err)
	}
	return nil
}

func reencryptSecretNode(nodes []*yaml.Node, oldKey, newKey []byte) (bool, error) {
	changed := false
	for _, node := range nodes {
		if node.Kind == yaml.ScalarNode && strings.HasPrefix(node.Value, "enc:") {
			if !strings.HasPrefix(node.Value, encryptedSecretPrefix) {
				return false, errors.New("secret file contains an unsupported encrypted value")
			}
			if _, err := decryptSecret(newKey, node.Value); err == nil {
				continue
			}
			plain, err := decryptSecret(oldKey, node.Value)
			if err != nil {
				return false, errors.New("secret file contains an unreadable encrypted value")
			}
			reencrypted, err := encryptSecret(newKey, plain)
			if err != nil {
				return false, fmt.Errorf("reencrypt secret-file value: %w", err)
			}
			node.Value = reencrypted
			changed = true
			continue
		}
		childChanged, err := reencryptSecretNode(node.Content, oldKey, newKey)
		if err != nil {
			return false, err
		}
		changed = changed || childChanged
	}
	return changed, nil
}

func setSecretScalar(root *yaml.Node, path []string, value, tag string) error {
	if root == nil || root.Kind != yaml.MappingNode || len(path) == 0 {
		return errors.New("invalid secret setting path")
	}
	node := root
	for _, key := range path[:len(path)-1] {
		child := mappingValue(node, key)
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		}
		if child.Kind != yaml.MappingNode {
			return fmt.Errorf("secrets %s value must be a mapping", key)
		}
		node = child
	}
	key := path[len(path)-1]
	child := mappingValue(node, key)
	if child == nil {
		child = &yaml.Node{Kind: yaml.ScalarNode}
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
	}
	child.Kind = yaml.ScalarNode
	child.Tag = tag
	child.Value = value
	return nil
}

func encryptionKeyVersion(root *yaml.Node) (uint64, error) {
	security := mappingValue(root, "security")
	version := mappingValue(security, "encryption_key_version")
	if version == nil {
		return 1, nil
	}
	value, err := strconv.ParseUint(strings.TrimSpace(version.Value), 10, 64)
	if err != nil || value == 0 {
		return 0, errors.New("invalid encryption key version")
	}
	return value, nil
}
