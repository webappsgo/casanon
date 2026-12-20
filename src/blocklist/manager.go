package blocklist

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Download and freshness limits are fixed by the blocklist contract.
const (
	MaxTransferredBytes   int64 = 64 << 20
	MaxExpandedBytes      int64 = 256 << 20
	MaxAge                      = 72 * time.Hour
	MinimumUpdateInterval       = time.Hour
)

// ErrorCode identifies a stable class of blocklist operation failure.
type ErrorCode string

const (
	// CodeInvalidSource identifies source validation failures.
	CodeInvalidSource ErrorCode = "invalid_source"
	// CodeTooLarge identifies an exceeded transfer or expansion limit.
	CodeTooLarge ErrorCode = "too_large"
	// CodeUnavailable identifies network or upstream failures.
	CodeUnavailable ErrorCode = "unavailable"
	// CodeInvalidData identifies malformed or empty source contents.
	CodeInvalidData ErrorCode = "invalid_data"
	// CodeRateLimited identifies an update attempt inside the hourly interval.
	CodeRateLimited ErrorCode = "rate_limited"
	// CodeIO identifies local file and directory failures.
	CodeIO ErrorCode = "io_error"
)

// ManagerError carries a stable failure code and the underlying cause.
type ManagerError struct {
	Code ErrorCode
	Err  error
}

func (err *ManagerError) Error() string {
	if err == nil || err.Err == nil {
		return string(err.Code)
	}
	return string(err.Code) + ": " + err.Err.Error()
}

func (err *ManagerError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.Err
}

// ManagerOptions configure the storage location and trusted outbound client.
type ManagerOptions struct {
	Directory  string
	UserAgent  string
	HTTPClient *http.Client
	Now        func() time.Time
}

// Freshness reports the age and health state of one source's last good copy.
type Freshness struct {
	SourceID  string        `json:"source_id"`
	FileSize  int64         `json:"file_size"`
	UpdatedAt time.Time     `json:"updated_at,omitempty"`
	Age       time.Duration `json:"age,omitempty"`
	Degraded  bool          `json:"degraded"`
	LastError ErrorCode     `json:"last_error,omitempty"`
}

// Manager updates, loads, and reports independently stored blocklist sources.
type Manager struct {
	directory   string
	userAgent   string
	client      *http.Client
	now         func() time.Time
	mu          sync.Mutex
	lastTry     map[string]time.Time
	lastError   map[string]ErrorCode
	sourceLocks map[string]*sync.Mutex
}

// NewManager creates a blocklist manager with bounded HTTPS update behavior.
func NewManager(options ManagerOptions) (*Manager, error) {
	if strings.TrimSpace(options.Directory) == "" {
		return nil, errors.New("blocklist directory is required")
	}
	if strings.TrimSpace(options.UserAgent) == "" {
		return nil, errors.New("application User-Agent is required")
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	client := options.HTTPClient
	if client == nil {
		transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			resolved, err := sourceURLAddressAllowed(ctx, address)
			if err != nil {
				return nil, err
			}
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			return dialer.DialContext(ctx, network, net.JoinHostPort(resolved.String(), port))
		}}
		client = &http.Client{Timeout: 5 * time.Minute, Transport: transport}
	}
	copyClient := *client
	priorRedirect := copyClient.CheckRedirect
	copyClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if !strings.EqualFold(request.URL.Scheme, "https") {
			return errors.New("blocklist redirects must remain HTTPS")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if priorRedirect != nil {
			return priorRedirect(request, via)
		}
		return nil
	}
	return &Manager{
		directory:   options.Directory,
		userAgent:   strings.TrimSpace(options.UserAgent),
		client:      &copyClient,
		now:         now,
		lastTry:     make(map[string]time.Time),
		lastError:   make(map[string]ErrorCode),
		sourceLocks: make(map[string]*sync.Mutex),
	}, nil
}

// Update downloads, validates, and atomically replaces one source.
func (manager *Manager) Update(ctx context.Context, source Source, trusted []string, force bool) (*List, error) {
	if manager == nil {
		return nil, managerError(CodeUnavailable, errors.New("blocklist manager is nil"))
	}
	if source.ID == BuiltinID {
		if source.URL != BuiltinURL || source.Type != IPSource {
			return nil, managerError(CodeInvalidSource, errors.New("built-in source is immutable"))
		}
	} else {
		validated, err := ValidateSource(source)
		if err != nil {
			return nil, managerError(CodeInvalidSource, err)
		}
		source = validated
	}
	sourceLock := manager.lockForSource(source.ID)
	sourceLock.Lock()
	defer sourceLock.Unlock()
	manager.mu.Lock()
	last := manager.lastTry[source.ID]
	now := manager.now().UTC()
	if !force && !last.IsZero() && now.Sub(last) < MinimumUpdateInterval {
		manager.mu.Unlock()
		return nil, managerError(CodeRateLimited, errors.New("source update is limited to one attempt per hour"))
	}
	manager.lastTry[source.ID] = now
	manager.mu.Unlock()

	contents, err := manager.download(ctx, source.URL)
	if err != nil {
		manager.recordError(source.ID, managerErrorCode(err))
		return nil, err
	}
	list, err := Parse(source, contents, trusted)
	if err != nil {
		wrapped := managerError(CodeInvalidData, err)
		manager.recordError(source.ID, CodeInvalidData)
		return nil, wrapped
	}
	updatedAt := manager.now().UTC()
	if err := manager.writeAtomic(source.ID, contents, updatedAt); err != nil {
		wrapped := managerError(CodeIO, err)
		manager.recordError(source.ID, CodeIO)
		return nil, wrapped
	}
	manager.recordError(source.ID, "")
	return list, nil
}

// Load parses the last stored copy of a source without making a network request.
func (manager *Manager) Load(source Source, trusted []string) (*List, error) {
	if manager == nil {
		return nil, errors.New("blocklist manager is nil")
	}
	path, err := manager.sourcePath(source.ID)
	if err != nil {
		return nil, err
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		manager.recordError(source.ID, CodeIO)
		return nil, err
	}
	list, err := Parse(source, contents, trusted)
	if err != nil {
		manager.recordError(source.ID, CodeInvalidData)
		return nil, managerError(CodeInvalidData, err)
	}
	return list, nil
}

// Freshness reports degraded status for missing or older-than-72-hour copies.
func (manager *Manager) Freshness(sourceID string) Freshness {
	result := Freshness{SourceID: sourceID, Degraded: true}
	if manager == nil {
		result.LastError = CodeUnavailable
		return result
	}
	path, err := manager.markerPath(sourceID)
	if err != nil {
		result.LastError = CodeInvalidSource
		return result
	}
	dataPath, err := manager.sourcePath(sourceID)
	if err != nil {
		result.LastError = CodeInvalidSource
		return result
	}
	info, err := os.Stat(dataPath)
	if err != nil {
		manager.mu.Lock()
		result.LastError = manager.lastError[sourceID]
		manager.mu.Unlock()
		return result
	}
	result.FileSize = info.Size()
	contents, err := os.ReadFile(path)
	if err != nil {
		manager.mu.Lock()
		result.LastError = manager.lastError[sourceID]
		manager.mu.Unlock()
		return result
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(contents)))
	if err != nil {
		result.LastError = CodeInvalidData
		return result
	}
	result.UpdatedAt = updatedAt.UTC()
	result.Age = manager.now().UTC().Sub(result.UpdatedAt)
	manager.mu.Lock()
	result.LastError = manager.lastError[sourceID]
	manager.mu.Unlock()
	result.Degraded = result.Age > MaxAge || result.Age < 0 || result.LastError != ""
	return result
}

func (manager *Manager) download(ctx context.Context, source string) ([]byte, error) {
	parsed, err := url.Parse(source)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return nil, managerError(CodeInvalidSource, errors.New("source URL must use HTTPS"))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, managerError(CodeInvalidSource, err)
	}
	request.Header.Set("Accept-Encoding", "gzip")
	request.Header.Set("User-Agent", manager.userAgent)
	response, err := manager.client.Do(request)
	if err != nil {
		return nil, managerError(CodeUnavailable, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.Request == nil || !strings.EqualFold(response.Request.URL.Scheme, "https") {
		return nil, managerError(CodeInvalidSource, errors.New("final source URL must use HTTPS"))
	}
	if response.StatusCode != http.StatusOK {
		return nil, managerError(CodeUnavailable, fmt.Errorf("source returned HTTP %d", response.StatusCode))
	}
	if response.ContentLength > MaxTransferredBytes {
		return nil, managerError(CodeTooLarge, errors.New("compressed response exceeds 64 MiB"))
	}
	transferred, err := io.ReadAll(io.LimitReader(response.Body, MaxTransferredBytes+1))
	if err != nil {
		return nil, managerError(CodeUnavailable, err)
	}
	if int64(len(transferred)) > MaxTransferredBytes {
		return nil, managerError(CodeTooLarge, errors.New("compressed response exceeds 64 MiB"))
	}
	encoding := strings.TrimSpace(strings.ToLower(response.Header.Get("Content-Encoding")))
	if encoding == "" || encoding == "identity" {
		if int64(len(transferred)) > MaxExpandedBytes {
			return nil, managerError(CodeTooLarge, errors.New("expanded response exceeds 256 MiB"))
		}
		return transferred, nil
	}
	if encoding != "gzip" {
		return nil, managerError(CodeInvalidData, fmt.Errorf("unsupported content encoding %q", encoding))
	}
	reader, err := gzip.NewReader(bytes.NewReader(transferred))
	if err != nil {
		return nil, managerError(CodeInvalidData, err)
	}
	defer func() { _ = reader.Close() }()
	expanded, err := io.ReadAll(io.LimitReader(reader, MaxExpandedBytes+1))
	if err != nil {
		return nil, managerError(CodeInvalidData, err)
	}
	if int64(len(expanded)) > MaxExpandedBytes {
		return nil, managerError(CodeTooLarge, errors.New("expanded response exceeds 256 MiB"))
	}
	return expanded, nil
}

func (manager *Manager) writeAtomic(id string, contents []byte, updatedAt time.Time) error {
	path, err := manager.sourcePath(id)
	if err != nil {
		return err
	}
	marker, err := manager.markerPath(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(manager.directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(manager.directory, 0700); err != nil {
		return err
	}
	dataTemp, err := os.CreateTemp(manager.directory, ".blocklist-*.tmp")
	if err != nil {
		return err
	}
	dataTempPath := dataTemp.Name()
	defer func() { _ = os.Remove(dataTempPath) }()
	if err := dataTemp.Chmod(0600); err != nil {
		_ = dataTemp.Close()
		return err
	}
	if _, err := dataTemp.Write(contents); err != nil {
		_ = dataTemp.Close()
		return err
	}
	if err := dataTemp.Sync(); err != nil {
		_ = dataTemp.Close()
		return err
	}
	if err := dataTemp.Close(); err != nil {
		return err
	}

	markerTemp, err := os.CreateTemp(manager.directory, ".blocklist-marker-*.tmp")
	if err != nil {
		return err
	}
	markerTempPath := markerTemp.Name()
	defer func() { _ = os.Remove(markerTempPath) }()
	if err := markerTemp.Chmod(0600); err != nil {
		_ = markerTemp.Close()
		return err
	}
	if _, err := io.WriteString(markerTemp, updatedAt.UTC().Format(time.RFC3339)+"\n"); err != nil {
		_ = markerTemp.Close()
		return err
	}
	if err := markerTemp.Sync(); err != nil {
		_ = markerTemp.Close()
		return err
	}
	if err := markerTemp.Close(); err != nil {
		return err
	}

	var previous []byte
	previousErr := error(nil)
	if previous, previousErr = os.ReadFile(path); previousErr != nil && !errors.Is(previousErr, os.ErrNotExist) {
		return previousErr
	}
	previousExists := previousErr == nil
	var restorePath string
	if previousExists {
		restoreTemp, createErr := os.CreateTemp(manager.directory, ".blocklist-restore-*.tmp")
		if createErr != nil {
			return createErr
		}
		restorePath = restoreTemp.Name()
		defer func() { _ = os.Remove(restorePath) }()
		if chmodErr := restoreTemp.Chmod(0600); chmodErr != nil {
			_ = restoreTemp.Close()
			return chmodErr
		}
		if _, writeErr := restoreTemp.Write(previous); writeErr != nil {
			_ = restoreTemp.Close()
			return writeErr
		}
		if syncErr := restoreTemp.Sync(); syncErr != nil {
			_ = restoreTemp.Close()
			return syncErr
		}
		if closeErr := restoreTemp.Close(); closeErr != nil {
			return closeErr
		}
	}
	if err := replaceFile(dataTempPath, path); err != nil {
		return err
	}
	if err := replaceFile(markerTempPath, marker); err != nil {
		if previousExists {
			if restoreErr := replaceFile(restorePath, path); restoreErr != nil {
				return fmt.Errorf("write freshness marker: %v; restore previous blocklist: %w", err, restoreErr)
			}
		} else if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("write freshness marker: %v; remove new blocklist: %w", err, removeErr)
		}
		return err
	}
	return nil
}

func (manager *Manager) sourcePath(id string) (string, error) {
	if id == "" || !sourceIDPattern.MatchString(id) && id != BuiltinID {
		return "", errors.New("invalid blocklist id")
	}
	return filepath.Join(manager.directory, id+".txt"), nil
}

func (manager *Manager) markerPath(id string) (string, error) {
	if id == "" || !sourceIDPattern.MatchString(id) && id != BuiltinID {
		return "", errors.New("invalid blocklist id")
	}
	return filepath.Join(manager.directory, id+".last_updated"), nil
}

func (manager *Manager) recordError(id string, code ErrorCode) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if code == "" {
		delete(manager.lastError, id)
		return
	}
	manager.lastError[id] = code
}

func (manager *Manager) lockForSource(id string) *sync.Mutex {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	lock := manager.sourceLocks[id]
	if lock == nil {
		lock = &sync.Mutex{}
		manager.sourceLocks[id] = lock
	}
	return lock
}

func managerError(code ErrorCode, err error) error {
	return &ManagerError{Code: code, Err: err}
}

func managerErrorCode(err error) ErrorCode {
	var typed *ManagerError
	if errors.As(err, &typed) {
		return typed.Code
	}
	return CodeUnavailable
}
