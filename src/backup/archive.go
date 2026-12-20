// Package backup implements the portable archive and encryption format used by
// Casanon backups. Gathering live application state is handled by callers.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
)

const (
	manifestName       = "manifest.json"
	magic              = "BKUP1"
	keyLength          = 32
	defaultMemory      = uint32(65536)
	defaultIterations  = uint32(3)
	defaultParallelism = uint32(4)
	maxBaseName        = 255
)

var (
	ErrInvalidArchive = errors.New("invalid backup archive")
	ErrPassword       = errors.New("backup password is invalid")
	ErrRestoreLimit   = errors.New("ERR_RESTORE_LIMIT")
)

// Manifest describes the content files in one full or differential archive.
type Manifest struct {
	Version          string       `json:"version"`
	CreatedAt        time.Time    `json:"created_at"`
	CreatedBy        string       `json:"created_by"`
	AppVersion       string       `json:"app_version"`
	Contents         []string     `json:"contents"`
	SourceDriver     string       `json:"source_driver,omitempty"`
	Encrypted        bool         `json:"encrypted"`
	EncryptionMethod string       `json:"encryption_method,omitempty"`
	Type             string       `json:"type"`
	SnapshotAt       time.Time    `json:"snapshot_at"`
	Files            []FileRecord `json:"files"`
	SHA256           string       `json:"sha256"`
	BaseBackup       string       `json:"base_backup,omitempty"`
	BaseSHA256       string       `json:"base_sha256,omitempty"`
	Deleted          []string     `json:"deleted,omitempty"`
}

// FileRecord is the canonical inventory record for a content file.
type FileRecord struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

// File is an archive member supplied by the application. Sensitive files are
// written with owner-only permissions. secrets.yml is always sanitized.
type File struct {
	Path      string
	Data      []byte
	Mode      int64
	ModTime   time.Time
	Sensitive bool
}

// Options supplies manifest metadata and optional encryption/incremental data.
type Options struct {
	Version      string
	CreatedAt    time.Time
	CreatedBy    string
	AppVersion   string
	SourceDriver string
	SnapshotAt   time.Time
	Type         string
	BaseBackup   string
	BaseSHA256   string
	Deleted      []string
	Password     string
}

// Header exposes only authenticated-format metadata useful for backup
// selection and retention; it contains no password or key material.
type Header struct {
	Encrypted   bool
	KeyID       string
	BaseName    string
	Memory      uint32
	Iterations  uint32
	Parallelism uint32
	Salt        [16]byte
}

// Limits constrain archive parsing and expansion. Zero fields use the
// specification defaults.
type Limits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int64
	MaxPathLength   int
}

// Archive is a verified archive's manifest and file contents.
type Archive struct {
	Manifest Manifest
	Files    map[string]File
}

// Create builds a tar.gz in memory and optionally encrypts it using the BKUP1
// format. It never writes plaintext archive bytes to disk.
func Create(files []File, options Options) ([]byte, Manifest, error) {
	manifest, content, err := makeManifest(files, options)
	if err != nil {
		return nil, Manifest{}, err
	}
	metadata := make(map[string]File, len(files))
	for _, f := range files {
		metadata[f.Path] = f
	}
	plain, err := encodeTarGzip(content, manifest, metadata)
	if err != nil {
		return nil, Manifest{}, err
	}
	if options.Password == "" {
		return plain, manifest, nil
	}
	base := options.BaseBackup
	encoded, err := encrypt(plain, options.Password, base)
	return encoded, manifest, err
}

// CreateIncremental selects files changed since the supplied full archive and
// records paths removed from that base. Incrementals never form a chain.
func CreateIncremental(base *Archive, current []File, options Options) ([]byte, Manifest, error) {
	if base == nil || base.Manifest.Type != "full" || base.Manifest.SHA256 == "" {
		return nil, Manifest{}, fmt.Errorf("%w: incremental requires a verified full base", ErrInvalidArchive)
	}
	baseRecords := make(map[string]FileRecord, len(base.Manifest.Files))
	for _, record := range base.Manifest.Files {
		baseRecords[record.Path] = record
	}
	seen := make(map[string]struct{}, len(current))
	changed := make([]File, 0, len(current))
	for _, file := range current {
		if !validPath(file.Path) {
			return nil, Manifest{}, fmt.Errorf("%w: unsafe path", ErrInvalidArchive)
		}
		if _, ok := seen[file.Path]; ok {
			return nil, Manifest{}, fmt.Errorf("%w: duplicate path", ErrInvalidArchive)
		}
		seen[file.Path] = struct{}{}
		old, exists := baseRecords[file.Path]
		if !exists || old.Size != int64(len(file.Data)) || old.MTime != file.ModTime.Unix() || old.SHA256 != hashHex(file.Data) {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for p := range baseRecords {
		if _, ok := seen[p]; !ok {
			deleted = append(deleted, p)
		}
	}
	sort.Strings(deleted)
	options.Type = "incremental"
	options.BaseSHA256 = base.Manifest.SHA256
	options.Deleted = deleted
	return Create(changed, options)
}

// ApplyIncremental applies a verified differential archive to its full base.
func ApplyIncremental(base, incremental *Archive) (*Archive, error) {
	if base == nil || incremental == nil || base.Manifest.Type != "full" || incremental.Manifest.Type != "incremental" {
		return nil, fmt.Errorf("%w: invalid base/incremental pair", ErrInvalidArchive)
	}
	if base.Manifest.SHA256 != incremental.Manifest.BaseSHA256 {
		return nil, fmt.Errorf("ERR_BASE_CORRUPT: %w", ErrInvalidArchive)
	}
	files := make(map[string]File, len(base.Files)+len(incremental.Files))
	for p, f := range base.Files {
		files[p] = f
	}
	for p, f := range incremental.Files {
		files[p] = f
	}
	for _, p := range incremental.Manifest.Deleted {
		if !validPath(p) {
			return nil, fmt.Errorf("%w: unsafe deleted path", ErrInvalidArchive)
		}
		delete(files, p)
	}
	return &Archive{Manifest: incremental.Manifest, Files: files}, nil
}

// InspectHeader parses an encrypted header without deriving a key.
func InspectHeader(data []byte) (Header, error) {
	if !bytes.HasPrefix(data, []byte(magic)) {
		return Header{}, ErrInvalidArchive
	}
	if len(data) < 55 {
		return Header{}, ErrInvalidArchive
	}
	var h Header
	copy(h.Salt[:], data[5:21])
	h.Memory = binary.BigEndian.Uint32(data[21:25])
	h.Iterations = binary.BigEndian.Uint32(data[25:29])
	h.Parallelism = binary.BigEndian.Uint32(data[29:33])
	keyID := data[45:53]
	for _, c := range keyID {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return Header{}, ErrInvalidArchive
		}
	}
	h.KeyID = string(keyID)
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	if baseLen > maxBaseName || len(data) < 55+baseLen {
		return Header{}, ErrInvalidArchive
	}
	h.BaseName = string(data[55 : 55+baseLen])
	if !utf8Valid(data[55:55+baseLen]) || strings.ContainsAny(h.BaseName, `/\\`) || h.BaseName == "." || h.BaseName == ".." {
		return Header{}, ErrInvalidArchive
	}
	if h.Memory < 8192 || h.Memory > 1048576 || h.Iterations < 1 || h.Iterations > 10 || h.Parallelism < 1 || h.Parallelism > 16 || h.Memory < 8*h.Parallelism {
		return Header{}, ErrInvalidArchive
	}
	h.Encrypted = true
	return h, nil
}

// Read verifies/decrypts an archive and validates every file against its
// manifest. It returns content in memory and does not modify the filesystem.
func Read(data []byte, password string, limits Limits) (*Archive, error) {
	limits = withDefaults(limits)
	if int64(len(data)) > limits.MaxArchiveSize {
		return nil, ErrRestoreLimit
	}
	encrypted := false
	headerBase := ""
	if bytes.HasPrefix(data, []byte(magic)) {
		header, err := InspectHeader(data)
		if err != nil {
			return nil, err
		}
		encrypted = true
		headerBase = header.BaseName
		data, err = decrypt(data, password, header)
		if err != nil {
			return nil, err
		}
	} else if password != "" {
		return nil, ErrInvalidArchive
	}
	files, err := decodeTarGzip(data, limits)
	if err != nil {
		return nil, err
	}
	manifestBytes, ok := files[manifestName]
	if !ok {
		return nil, fmt.Errorf("%w: manifest missing", ErrInvalidArchive)
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes.Data, &manifest); err != nil {
		return nil, fmt.Errorf("%w: manifest malformed", ErrInvalidArchive)
	}
	if manifest.Encrypted != encrypted || encrypted && manifest.BaseBackup != headerBase || !encrypted && manifest.EncryptionMethod != "" {
		return nil, fmt.Errorf("%w: encryption metadata mismatch", ErrInvalidArchive)
	}
	if err := validateManifest(manifest, files); err != nil {
		return nil, err
	}
	delete(files, manifestName)
	return &Archive{Manifest: manifest, Files: files}, nil
}

// ValidatePassword checks a password against an encrypted backup's key ID.
func ValidatePassword(data []byte, password string) (bool, error) {
	h, err := InspectHeader(data)
	if err != nil {
		return false, err
	}
	key := derive([]byte(password), h.Salt[:], h.Memory, h.Iterations, h.Parallelism)
	return hmacKeyID(key) == h.KeyID, nil
}

func makeManifest(files []File, o Options) (Manifest, map[string][]byte, error) {
	if o.Type == "" {
		o.Type = "full"
	}
	if o.Type != "full" && o.Type != "incremental" {
		return Manifest{}, nil, fmt.Errorf("%w: invalid type", ErrInvalidArchive)
	}
	if o.Type == "incremental" && (o.BaseBackup == "" || o.BaseSHA256 == "") {
		return Manifest{}, nil, fmt.Errorf("%w: incremental base is required", ErrInvalidArchive)
	}
	if o.Type == "full" && (o.BaseBackup != "" || o.BaseSHA256 != "" || len(o.Deleted) != 0) {
		return Manifest{}, nil, fmt.Errorf("%w: full backup cannot contain incremental metadata", ErrInvalidArchive)
	}
	if o.CreatedAt.IsZero() {
		o.CreatedAt = time.Now().UTC()
	}
	if o.SnapshotAt.IsZero() {
		o.SnapshotAt = o.CreatedAt
	}
	content := make(map[string][]byte, len(files)+1)
	records := make([]FileRecord, 0, len(files))
	contents := make([]string, 0, len(files))
	for _, f := range files {
		if !validPath(f.Path) || f.Path == manifestName {
			return Manifest{}, nil, fmt.Errorf("%w: unsafe path", ErrInvalidArchive)
		}
		if f.ModTime.IsZero() {
			return Manifest{}, nil, fmt.Errorf("%w: missing file mtime", ErrInvalidArchive)
		}
		if _, exists := content[f.Path]; exists {
			return Manifest{}, nil, fmt.Errorf("%w: duplicate path", ErrInvalidArchive)
		}
		data := append([]byte(nil), f.Data...)
		if f.Path == "secrets.yml" {
			var err error
			data, err = sanitizeSecrets(data)
			if err != nil {
				return Manifest{}, nil, err
			}
		}
		content[f.Path] = data
		records = append(records, FileRecord{Path: f.Path, Size: int64(len(data)), MTime: f.ModTime.Unix(), SHA256: hashHex(data)})
		contents = append(contents, f.Path)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Path < records[j].Path })
	sort.Strings(contents)
	manifest := Manifest{Version: o.Version, CreatedAt: o.CreatedAt.UTC(), CreatedBy: o.CreatedBy, AppVersion: o.AppVersion, Contents: contents, SourceDriver: o.SourceDriver, Encrypted: o.Password != "", Type: o.Type, SnapshotAt: o.SnapshotAt.UTC(), Files: records, BaseBackup: o.BaseBackup, BaseSHA256: o.BaseSHA256, Deleted: append([]string(nil), o.Deleted...)}
	if manifest.Encrypted {
		manifest.EncryptionMethod = "AES-256-GCM"
	}
	manifest.SHA256 = inventoryHash(records)
	b, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, nil, err
	}
	content[manifestName] = b
	return manifest, content, nil
}

func encodeTarGzip(files map[string][]byte, m Manifest, metadata map[string]File) ([]byte, error) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		mode := int64(0600)
		if p != manifestName && !sensitivePath(p) {
			mode = 0644
		}
		modTime := m.SnapshotAt.UTC()
		if source, ok := metadata[p]; ok {
			if source.Sensitive || sensitivePath(p) {
				mode = 0600
			} else if source.Mode != 0 {
				mode = source.Mode & 0777
			}
			if !source.ModTime.IsZero() {
				modTime = source.ModTime.UTC()
			}
		}
		b := files[p]
		if p == manifestName {
			modTime = m.SnapshotAt.UTC()
		}
		if err := tw.WriteHeader(&tar.Header{Name: p, Mode: mode, Size: int64(len(b)), ModTime: modTime, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func encrypt(plain []byte, password, base string) ([]byte, error) {
	if len(base) > maxBaseName || !utf8Valid([]byte(base)) || strings.ContainsAny(base, `/\\`) {
		return nil, fmt.Errorf("%w: invalid base name", ErrInvalidArchive)
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	key := derive([]byte(password), salt[:], defaultMemory, defaultIterations, defaultParallelism)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	header := make([]byte, 55+len(base))
	copy(header, magic)
	copy(header[5:21], salt[:])
	binary.BigEndian.PutUint32(header[21:25], defaultMemory)
	binary.BigEndian.PutUint32(header[25:29], defaultIterations)
	binary.BigEndian.PutUint32(header[29:33], defaultParallelism)
	copy(header[33:45], nonce[:])
	copy(header[45:53], hmacKeyID(key))
	binary.BigEndian.PutUint16(header[53:55], uint16(len(base)))
	copy(header[55:], base)
	return append(header, aead.Seal(nil, nonce[:], plain, header)...), nil
}

func decrypt(data []byte, password string, h Header) ([]byte, error) {
	baseLen := int(binary.BigEndian.Uint16(data[53:55]))
	header := data[:55+baseLen]
	key := derive([]byte(password), h.Salt[:], h.Memory, h.Iterations, h.Parallelism)
	if !hmac.Equal([]byte(hmacKeyID(key)), []byte(h.KeyID)) {
		return nil, ErrPassword
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, data[33:45], data[len(header):], header)
	if err != nil {
		return nil, ErrPassword
	}
	return plain, nil
}

func decodeTarGzip(data []byte, l Limits) (map[string]File, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: gzip", ErrInvalidArchive)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	out := map[string]File{}
	var total int64
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, fmt.Errorf("%w: tar", ErrInvalidArchive)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != 0 {
			return nil, fmt.Errorf("%w: unsupported tar entry", ErrInvalidArchive)
		}
		if !validPath(h.Name) || len(h.Name) > l.MaxPathLength || h.Size < 0 {
			return nil, ErrRestoreLimit
		}
		if _, ok := out[h.Name]; ok {
			return nil, fmt.Errorf("%w: duplicate entry", ErrInvalidArchive)
		}
		if int64(len(out))+1 > l.MaxFiles || h.Size > l.MaxExpandedSize-total {
			return nil, ErrRestoreLimit
		}
		b, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if err != nil || int64(len(b)) != h.Size {
			return nil, fmt.Errorf("%w: truncated entry", ErrInvalidArchive)
		}
		total += h.Size
		out[h.Name] = File{Path: h.Name, Data: b, Mode: h.Mode, ModTime: h.ModTime}
	}
	return out, nil
}

func validateManifest(m Manifest, files map[string]File) error {
	if m.Type != "full" && m.Type != "incremental" || m.SHA256 == "" || m.SnapshotAt.IsZero() {
		return fmt.Errorf("%w: invalid manifest fields", ErrInvalidArchive)
	}
	if m.Type == "incremental" {
		if m.BaseBackup == "" || m.BaseSHA256 == "" || !validBaseName(m.BaseBackup) {
			return fmt.Errorf("%w: invalid incremental metadata", ErrInvalidArchive)
		}
	}
	if m.Encrypted && m.EncryptionMethod != "AES-256-GCM" {
		return fmt.Errorf("%w: invalid encryption metadata", ErrInvalidArchive)
	}
	if len(m.Files) != len(files)-1 {
		return fmt.Errorf("%w: file inventory mismatch", ErrInvalidArchive)
	}
	for i, r := range m.Files {
		if !validPath(r.Path) || r.Path == manifestName || i > 0 && m.Files[i-1].Path >= r.Path {
			return fmt.Errorf("%w: invalid file inventory", ErrInvalidArchive)
		}
		f, ok := files[r.Path]
		if !ok || r.Size != int64(len(f.Data)) || r.SHA256 != hashHex(f.Data) {
			return fmt.Errorf("%w: content checksum mismatch", ErrInvalidArchive)
		}
	}
	if inventoryHash(m.Files) != m.SHA256 {
		return fmt.Errorf("%w: manifest checksum mismatch", ErrInvalidArchive)
	}
	return nil
}

func sanitizeSecrets(data []byte) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%w: secrets.yml is invalid", ErrInvalidArchive)
	}
	if len(root.Content) == 0 {
		return data, nil
	}
	blank := func(parent *yaml.Node, key string) {
		for i := 0; i+1 < len(parent.Content); i += 2 {
			if parent.Content[i].Value == key && parent.Content[i+1].Kind == yaml.ScalarNode {
				parent.Content[i+1].Value = ""
				parent.Content[i+1].Tag = "!!str"
			}
		}
	}
	rootMap := root.Content[0]
	if rootMap.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(rootMap.Content); i += 2 {
			key := rootMap.Content[i].Value
			val := rootMap.Content[i+1]
			if key == "server" || key == "backup" {
				if val.Kind != yaml.MappingNode {
					continue
				}
				if key == "server" {
					blank(val, "token")
				} else {
					enc := findMap(val, "encryption")
					if enc != nil {
						blank(enc, "password")
					}
				}
			}
		}
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func findMap(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func validPath(p string) bool {
	return p != "" && utf8Valid([]byte(p)) && !strings.Contains(p, "\\") && !strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "." && !strings.HasPrefix(p, "../") && p != ".."
}
func validBaseName(s string) bool {
	return s != "" && len(s) <= maxBaseName && utf8Valid([]byte(s)) && !strings.ContainsAny(s, `/\\`) && s != "." && s != ".."
}
func sensitivePath(p string) bool {
	return p == "secrets.yml" || p == "app_secrets.json" || p == "server.db" || p == "users.db" || strings.Contains(p, "/private") || strings.HasSuffix(p, ".key") || strings.HasSuffix(p, ".key.pem") || strings.Contains(p, "client_key")
}
func inventoryHash(records []FileRecord) string {
	var b strings.Builder
	for _, r := range records {
		fmt.Fprintf(&b, "%s  %s\n", r.SHA256, r.Path)
	}
	return hashHex([]byte(b.String()))
}
func hashHex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func derive(p, s []byte, m, t, parallel uint32) []byte {
	return argon2.IDKey(p, s, t, m, uint8(parallel), keyLength)
}
func hmacKeyID(key []byte) string {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("key-id"))
	return hex.EncodeToString(h.Sum(nil))[:8]
}
func utf8Valid(b []byte) bool { return utf8.Valid(b) }
func withDefaults(l Limits) Limits {
	if l.MaxArchiveSize <= 0 {
		l.MaxArchiveSize = 20 << 30
	}
	if l.MaxExpandedSize <= 0 {
		l.MaxExpandedSize = 50 << 30
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = 1000000
	}
	if l.MaxPathLength <= 0 {
		l.MaxPathLength = 4096
	}
	return l
}
