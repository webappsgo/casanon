package update

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxUpdateBinarySize = 256 << 20

var updateVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// PendingRecord holds the protected state required to finalize or roll back
// one binary replacement. Paths are checked against the caller's resolved
// install path before any operation uses them.
type PendingRecord struct {
	PreviousVersion  string    `json:"previous_version"`
	AttemptedVersion string    `json:"attempted_version"`
	InstallPath      string    `json:"install_path"`
	Attempt          string    `json:"attempt,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// StartupRecovery describes the result of checking a pending update before
// normal startup continues.
type StartupRecovery struct {
	Pending    bool
	Candidate  bool
	Finalized  bool
	RolledBack bool
	Record     PendingRecord
}

// ProtectStagedBinary opens the service-writable staging file without
// following symlinks, validates its owner and digest, then writes a protected
// executable beside the installed binary. The protected file is never linked
// back to the staging directory.
func ProtectStagedBinary(stagedPath, currentPath, expectedSHA256, expectedOwner string) (string, error) {
	if stagedPath == "" || currentPath == "" {
		return "", errors.New("staged and installed binary paths are required")
	}
	if len(expectedSHA256) != sha256.Size*2 {
		return "", errors.New("expected SHA-256 digest is invalid")
	}
	if _, err := hex.DecodeString(expectedSHA256); err != nil {
		return "", errors.New("expected SHA-256 digest is invalid")
	}
	currentInfo, err := os.Lstat(currentPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return "", errors.New("installed binary is not a regular file")
	}
	input, err := openStagedFile(stagedPath, expectedOwner)
	if err != nil {
		return "", err
	}
	defer func() { _ = input.Close() }()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxUpdateBinarySize {
		return "", errors.New("staged binary is not a valid regular file")
	}
	targetDir := filepath.Dir(currentPath)
	base := filepath.Base(currentPath)
	protected, err := os.CreateTemp(targetDir, "."+base+".new-")
	if err != nil {
		return "", fmt.Errorf("create protected update copy: %w", err)
	}
	protectedPath := protected.Name()
	removeOnError := true
	defer func() {
		if removeOnError {
			_ = os.Remove(protectedPath)
		}
	}()
	if err := protected.Chmod(0o600); err != nil {
		_ = protected.Close()
		return "", fmt.Errorf("secure protected update copy: %w", err)
	}
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(protected, hash), io.LimitReader(input, maxUpdateBinarySize+1))
	if err != nil {
		_ = protected.Close()
		return "", fmt.Errorf("copy staged binary: %w", err)
	}
	if written == 0 || written > maxUpdateBinarySize || written != info.Size() {
		_ = protected.Close()
		return "", errors.New("staged binary size changed or exceeds the limit")
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), expectedSHA256) {
		_ = protected.Close()
		return "", errors.New("protected update copy does not match the official SHA-256 digest")
	}
	mode := currentInfo.Mode().Perm() & 0o755
	if mode&0o111 == 0 {
		mode |= 0o100
	}
	if err := protected.Chmod(mode); err != nil {
		_ = protected.Close()
		return "", fmt.Errorf("set protected binary mode: %w", err)
	}
	if err := protected.Sync(); err != nil {
		_ = protected.Close()
		return "", fmt.Errorf("sync protected update copy: %w", err)
	}
	if err := protected.Close(); err != nil {
		return "", fmt.Errorf("close protected update copy: %w", err)
	}
	if err := syncDirectory(targetDir); err != nil {
		return "", fmt.Errorf("sync install directory: %w", err)
	}
	removeOnError = false
	return protectedPath, nil
}

// WritePendingRecord atomically persists the attempt record beside the
// installed executable with owner-only permissions.
func WritePendingRecord(currentPath string, record PendingRecord) error {
	if err := validatePendingRecord(currentPath, record); err != nil {
		return err
	}
	recordPath := currentPath + ".update-pending.json"
	tmp, err := os.CreateTemp(filepath.Dir(currentPath), ".update-pending-")
	if err != nil {
		return fmt.Errorf("create update record: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure update record: %w", err)
	}
	encoder := json.NewEncoder(tmp)
	if err := encoder.Encode(record); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write update record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync update record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close update record: %w", err)
	}
	if err := os.Rename(tmpPath, recordPath); err != nil {
		return fmt.Errorf("publish update record: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}

// ReadPendingRecord loads and validates the root-owned update record without
// accepting symlinks, malformed fields or a different install path.
func ReadPendingRecord(currentPath string) (PendingRecord, error) {
	path := currentPath + ".update-pending.json"
	info, err := os.Lstat(path)
	if err != nil {
		return PendingRecord{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return PendingRecord{}, errors.New("update record permissions or file type are invalid")
	}
	recordOwner, ownerErr := FileOwnerIdentity(path)
	binaryOwner, binaryOwnerErr := FileOwnerIdentity(currentPath)
	if ownerErr != nil || binaryOwnerErr != nil || recordOwner != binaryOwner {
		return PendingRecord{}, errors.New("update record owner does not match the installed binary")
	}
	file, err := openPendingFile(path)
	if err != nil {
		return PendingRecord{}, err
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(io.LimitReader(file, 16<<10))
	decoder.DisallowUnknownFields()
	var record PendingRecord
	if err := decoder.Decode(&record); err != nil {
		return PendingRecord{}, fmt.Errorf("decode update record: %w", err)
	}
	if err := validatePendingRecord(currentPath, record); err != nil {
		return PendingRecord{}, err
	}
	return record, nil
}

// WriteAttemptMarker creates the service-writable one-shot marker used by
// service managers that cannot pass the update-attempt environment value.
func WriteAttemptMarker(updateDir, version string) error {
	return writeMarker(updateDir, version, version+".attempt")
}

// ConsumeAttemptMarker atomically claims a matching attempt marker. Only one
// startup can consume it; the consumed marker is retained for recovery.
func ConsumeAttemptMarker(updateDir, version string) (bool, error) {
	if !validUpdateVersion(version) {
		return false, errors.New("update version is invalid")
	}
	from := filepath.Join(updateDir, version+".attempt")
	to := filepath.Join(updateDir, version+".attempt.consumed")
	if _, err := os.Lstat(to); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	file, err := openMarker(from)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, 256))
	closeErr := file.Close()
	if readErr != nil {
		return false, readErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	if strings.TrimSpace(string(contents)) != version {
		return false, errors.New("update attempt marker does not match pending version")
	}
	if err := os.Rename(from, to); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("consume update attempt marker: %w", err)
	}
	return true, nil
}

// WriteReadyMarker records that the candidate passed local readiness.
func WriteReadyMarker(updateDir, version string) error {
	return writeMarker(updateDir, version, version+".ready")
}

// ClearReadyMarker removes stale readiness state before a binary replacement.
func ClearReadyMarker(updateDir, version string) error {
	if !validUpdateVersion(version) {
		return errors.New("update version is invalid")
	}
	path := filepath.Join(updateDir, version+".ready")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		return errors.New("stale readiness marker is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale readiness marker: %w", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("stale readiness marker remains after removal")
		}
		return err
	}
	return nil
}

// ReadStagedVersion reads the exact release tag from the fixed staging
// metadata path without following a symlink or accepting unbounded input.
func ReadStagedVersion(path string) (string, error) {
	file, err := openMarker(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(contents))
	if !validUpdateVersion(version) {
		return "", errors.New("staged update version is invalid")
	}
	return version, nil
}

// HasReadyMarker confirms that a marker contains the exact candidate version.
// The marker is an availability signal only and is never checksum evidence.
func HasReadyMarker(updateDir, version, expectedOwner string) (bool, error) {
	if !validUpdateVersion(version) {
		return false, errors.New("update version is invalid")
	}
	path := filepath.Join(updateDir, version+".ready")
	owner, err := FileOwnerIdentity(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if expectedOwner != "" && owner != expectedOwner {
		return false, errors.New("readiness marker owner does not match the service account")
	}
	file, err := openMarker(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(contents)) != version {
		return false, errors.New("readiness marker does not match the attempted version")
	}
	return true, nil
}

// FinalizeUpdate removes rollback state only when the exact candidate's ready
// marker exists and the pending record names the same resolved binary path.
func FinalizeUpdate(updateDir, currentPath string) error {
	record, err := ReadPendingRecord(currentPath)
	if err != nil {
		return err
	}
	ready, err := markerMatches(updateDir, record.AttemptedVersion+".ready", record.AttemptedVersion)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("candidate has no matching readiness marker")
	}
	if err := os.Remove(currentPath + ".previous"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove preserved binary: %w", err)
	}
	if err := os.Remove(currentPath + ".update-pending.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove finalized update record: %w", err)
	}
	for _, path := range updateMarkerPaths(updateDir, record.AttemptedVersion) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove finalized update state: %w", err)
		}
	}
	return syncDirectory(filepath.Dir(currentPath))
}

// RollbackUpdate restores the preserved executable. The pending record remains
// when restoration fails, allowing a later elevated startup to recover.
func RollbackUpdate(updateDir, currentPath string) (PendingRecord, error) {
	record, err := ReadPendingRecord(currentPath)
	if err != nil {
		return PendingRecord{}, err
	}
	previous := currentPath + ".previous"
	if err := restorePreviousBinary(currentPath, previous); err != nil {
		return record, err
	}
	for _, path := range updateMarkerPaths(updateDir, record.AttemptedVersion) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return record, fmt.Errorf("remove rolled-back update state: %w", err)
		}
	}
	if err := os.Remove(currentPath + ".update-pending.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return record, fmt.Errorf("remove rolled-back update record: %w", err)
	}
	if err := syncDirectory(filepath.Dir(currentPath)); err != nil {
		return record, err
	}
	return record, nil
}

// PrepareStartup resolves one pending attempt. The matching environment value
// is accepted only for the candidate binary; services that cannot receive the
// environment value consume a one-shot marker instead. A candidate without a
// readiness marker on its next ordinary start is rolled back.
func PrepareStartup(updateDir, currentPath, runningVersion, attemptValue string) (StartupRecovery, error) {
	record, err := ReadPendingRecord(currentPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StartupRecovery{}, nil
		}
		return StartupRecovery{}, err
	}
	result := StartupRecovery{Pending: true, Record: record}
	if runningVersion == record.PreviousVersion {
		if err := clearRolledBackState(updateDir, currentPath, record); err != nil {
			return result, fmt.Errorf("finish pending rollback cleanup: %w", err)
		}
		result.Pending = false
		result.RolledBack = true
		return result, nil
	}
	if runningVersion != record.AttemptedVersion {
		return rollbackStartup(updateDir, currentPath, record, result)
	}
	ready, err := markerMatches(updateDir, record.AttemptedVersion+".ready", record.AttemptedVersion)
	if err != nil {
		return result, err
	}
	if ready {
		if err := FinalizeUpdate(updateDir, currentPath); err != nil {
			return result, err
		}
		result.Pending = false
		result.Finalized = true
		return result, nil
	}
	if attemptValue == record.AttemptedVersion {
		result.Candidate = true
		return result, nil
	}
	consumed, err := ConsumeAttemptMarker(updateDir, record.AttemptedVersion)
	if err != nil {
		return result, err
	}
	if consumed {
		result.Candidate = true
		return result, nil
	}
	if _, err := os.Lstat(filepath.Join(updateDir, record.AttemptedVersion+".attempt.consumed")); err == nil {
		return rollbackStartup(updateDir, currentPath, record, result)
	} else if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	return rollbackStartup(updateDir, currentPath, record, result)
}

func clearRolledBackState(updateDir, currentPath string, record PendingRecord) error {
	for _, path := range updateMarkerPaths(updateDir, record.AttemptedVersion) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove rolled-back update marker: %w", err)
		}
	}
	if err := os.Remove(currentPath + ".update-pending.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove rolled-back update record: %w", err)
	}
	return syncDirectory(filepath.Dir(currentPath))
}

func rollbackStartup(updateDir, currentPath string, record PendingRecord, result StartupRecovery) (StartupRecovery, error) {
	if _, err := RollbackUpdate(updateDir, currentPath); err != nil {
		return result, fmt.Errorf("recover pending update by rollback: %w", err)
	}
	result.Pending = false
	result.RolledBack = true
	result.Candidate = false
	return result, nil
}

// ReplaceBinary preserves the current executable, writes the pending record,
// and atomically installs the verified same-directory copy. The caller must
// have finalized any earlier update and must run with install-directory write
// permission.
func ReplaceBinary(currentPath, protectedPath string, record PendingRecord) error {
	if filepath.Dir(currentPath) != filepath.Dir(protectedPath) {
		return errors.New("protected update copy must be beside the installed binary")
	}
	if err := validatePendingRecord(currentPath, record); err != nil {
		return err
	}
	currentInfo, err := os.Lstat(currentPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return errors.New("installed binary is not a regular file")
	}
	protectedInfo, err := os.Lstat(protectedPath)
	if err != nil || !protectedInfo.Mode().IsRegular() {
		return errors.New("protected update copy is not a regular file")
	}
	previous := currentPath + ".previous"
	if _, err := os.Lstat(previous); err == nil {
		return errors.New("previous binary exists while no update is finalized")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(currentPath, previous); err != nil {
		return fmt.Errorf("preserve current binary: %w", err)
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	if record.Attempt == "" {
		record.Attempt = record.AttemptedVersion
	}
	if err := WritePendingRecord(currentPath, record); err != nil {
		if restoreErr := restorePreviousBinary(currentPath, previous); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore current binary: %w", restoreErr))
		}
		return err
	}
	if err := os.Rename(protectedPath, currentPath); err != nil {
		if restoreErr := restorePreviousBinary(currentPath, previous); restoreErr != nil {
			return errors.Join(fmt.Errorf("install verified update: %w", err), fmt.Errorf("restore current binary: %w", restoreErr))
		}
		_ = os.Remove(currentPath + ".update-pending.json")
		return fmt.Errorf("install verified update: %w", err)
	}
	if err := syncDirectory(filepath.Dir(currentPath)); err != nil {
		return fmt.Errorf("sync installed update: %w", err)
	}
	return nil
}

func validatePendingRecord(currentPath string, record PendingRecord) error {
	if !validUpdateVersion(record.PreviousVersion) || !validUpdateVersion(record.AttemptedVersion) || record.PreviousVersion == record.AttemptedVersion {
		return errors.New("update record versions are invalid")
	}
	if record.InstallPath != currentPath {
		return errors.New("update record install path does not match the running binary")
	}
	if !filepath.IsAbs(currentPath) || filepath.Clean(currentPath) != currentPath {
		return errors.New("update record install path must be absolute and normalized")
	}
	if !record.CreatedAt.IsZero() {
		_, offset := record.CreatedAt.Zone()
		if offset != 0 {
			return errors.New("update record timestamp must be UTC")
		}
	}
	if record.Attempt != "" && record.Attempt != record.AttemptedVersion {
		return errors.New("update record attempt does not match attempted version")
	}
	return nil
}

func validUpdateVersion(version string) bool {
	return version != "" && updateVersionPattern.MatchString(version) && !strings.Contains(version, "..")
}

func writeMarker(updateDir, version, name string) error {
	if !validUpdateVersion(version) || filepath.Base(name) != name {
		return errors.New("update marker name or version is invalid")
	}
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return fmt.Errorf("create update marker directory: %w", err)
	}
	path := filepath.Join(updateDir, name)
	tmp, err := os.CreateTemp(updateDir, ".marker-")
	if err != nil {
		return fmt.Errorf("create update marker: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, version+"\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish update marker: %w", err)
	}
	return syncDirectory(updateDir)
}

func markerMatches(updateDir, name, version string) (bool, error) {
	path := filepath.Join(updateDir, name)
	file, err := openMarker(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, 256))
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(contents)) == version, nil
}

func updateMarkerPaths(updateDir, version string) []string {
	return []string{
		filepath.Join(updateDir, version+".attempt"),
		filepath.Join(updateDir, version+".attempt.consumed"),
		filepath.Join(updateDir, version+".ready"),
		filepath.Join(updateDir, version+".rolled_back"),
	}
}
