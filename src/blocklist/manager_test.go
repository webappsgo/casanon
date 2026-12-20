package blocklist

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type blocklistRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip blocklistRoundTrip) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func blocklistResponse(request *http.Request, status int, header http.Header, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: request}
}

func TestManagerUpdateGzipAndUserAgent(t *testing.T) {
	var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var compressed bytes.Buffer
	compressor := gzip.NewWriter(&compressed)
	_, _ = io.WriteString(compressor, "203.0.113.9\n")
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: blocklistRoundTrip(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("User-Agent") != "casanon/test" {
			t.Errorf("User-Agent = %q", request.Header.Get("User-Agent"))
		}
		return blocklistResponse(request, http.StatusOK, http.Header{"Content-Encoding": []string{"gzip"}}, compressed.String()), nil
	})}
	manager, err := NewManager(ManagerOptions{Directory: t.TempDir(), UserAgent: "casanon/test", HTTPClient: client, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "test", Type: IPSource, URL: "https://feeds.example.test/list.txt", Format: PlainFormat}
	list, err := manager.Update(context.Background(), source, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if list.Stats.Loaded != 1 {
		t.Fatalf("loaded = %d, want 1", list.Stats.Loaded)
	}
	if status := manager.Freshness(source.ID); status.Degraded || !status.UpdatedAt.Equal(now) {
		t.Fatalf("freshness = %+v, want current healthy marker", status)
	}
}

func TestManagerKeepsPriorDataAndMarkerOnInvalidUpdate(t *testing.T) {
	var now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	invalid := false
	client := &http.Client{Transport: blocklistRoundTrip(func(request *http.Request) (*http.Response, error) {
		if invalid {
			return blocklistResponse(request, http.StatusOK, make(http.Header), "10.0.0.1\n"), nil
		}
		return blocklistResponse(request, http.StatusOK, make(http.Header), "203.0.113.10\n"), nil
	})}
	directory := t.TempDir()
	manager, err := NewManager(ManagerOptions{Directory: directory, UserAgent: "casanon/test", HTTPClient: client, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "test", Type: IPSource, URL: "https://feeds.example.test/list.txt", Format: PlainFormat}
	if _, err := manager.Update(context.Background(), source, nil, false); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(directory, source.ID+".txt")
	markerPath := filepath.Join(directory, source.ID+".last_updated")
	oldData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	oldMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	invalid = true
	now = now.Add(time.Hour)
	_, err = manager.Update(context.Background(), source, nil, true)
	var updateErr *ManagerError
	if !errors.As(err, &updateErr) || updateErr.Code != CodeInvalidData {
		t.Fatalf("error = %v, want invalid_data", err)
	}
	newData, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	newMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(newData) != string(oldData) || string(newMarker) != string(oldMarker) {
		t.Fatal("failed validation must leave the previous data and freshness marker unchanged")
	}
	if status := manager.Freshness(source.ID); status.LastError != CodeInvalidData || !status.Degraded {
		t.Fatalf("freshness = %+v, want degraded status with current update error", status)
	}
}

func TestManagerUpdateThrottleAndForce(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: blocklistRoundTrip(func(request *http.Request) (*http.Response, error) {
		requests++
		return blocklistResponse(request, http.StatusOK, make(http.Header), "203.0.113.5\n"), nil
	})}
	manager, err := NewManager(ManagerOptions{Directory: t.TempDir(), UserAgent: "casanon/test", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	source := Source{ID: "test", Type: IPSource, URL: "https://feeds.example.test/list.txt"}
	if _, err := manager.Update(context.Background(), source, nil, false); err != nil {
		t.Fatal(err)
	}
	_, err = manager.Update(context.Background(), source, nil, false)
	var updateErr *ManagerError
	if !errors.As(err, &updateErr) || updateErr.Code != CodeRateLimited {
		t.Fatalf("error = %v, want rate_limited", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1 before force", requests)
	}
	if _, err := manager.Update(context.Background(), source, nil, true); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2 after force", requests)
	}
}

func TestManagerFreshnessAgesOutAfterThreeDailyRuns(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	directory := t.TempDir()
	manager, err := NewManager(ManagerOptions{Directory: directory, UserAgent: "casanon/test", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(directory, "feed.last_updated")
	dataPath := filepath.Join(directory, "feed.txt")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataPath, []byte("203.0.113.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte(now.Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := manager.Freshness("feed"); got.Degraded {
		t.Fatalf("fresh marker degraded: %+v", got)
	}
	now = now.Add(MaxAge + time.Second)
	if got := manager.Freshness("feed"); !got.Degraded {
		t.Fatalf("stale marker not degraded: %+v", got)
	}
}

func TestDownloadRejectsOversizedTransfer(t *testing.T) {
	client := &http.Client{Transport: blocklistRoundTrip(func(request *http.Request) (*http.Response, error) {
		response := blocklistResponse(request, http.StatusOK, http.Header{"Content-Length": []string{"67108865"}}, strings.Repeat("x", 1024))
		response.ContentLength = MaxTransferredBytes + 1
		return response, nil
	})}
	manager, err := NewManager(ManagerOptions{Directory: t.TempDir(), UserAgent: "casanon/test", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	_, err = manager.download(context.Background(), "https://feeds.example.test/list.txt")
	var updateErr *ManagerError
	if !errors.As(err, &updateErr) || updateErr.Code != CodeTooLarge {
		t.Fatalf("error = %v, want too_large", err)
	}
}
