package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBackupRestoreMaintenancePublishesHealthAndBlocksWrites(t *testing.T) {
	handler := New(Options{})
	handler.SetBackupRestoreMaintenance(true)
	if health := handler.HealthSnapshot(); health.Status != "maintenance" || health.Maintenance == nil || health.Maintenance.Reason != "backup_restore" {
		t.Fatalf("restore health = %+v, want backup_restore maintenance", health)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/settings", nil)
	response := httptest.NewRecorder()
	handler.maintenanceMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("write reached the application during restore maintenance")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("X-Maintenance-Reason") != "backup_restore" {
		t.Fatalf("maintenance response = %d, reason %q", response.Code, response.Header().Get("X-Maintenance-Reason"))
	}
	handler.SetBackupRestoreMaintenance(false)
	if health := handler.HealthSnapshot(); health.Status == "maintenance" && health.Maintenance != nil && health.Maintenance.Reason == "backup_restore" {
		t.Fatalf("restore maintenance remained active: %+v", health)
	}
}

func TestWaitForRestoreWritersDrainsExistingRequests(t *testing.T) {
	handler := New(Options{})
	entered := make(chan struct{})
	release := make(chan struct{})
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		request := httptest.NewRequest(http.MethodGet, "/account/profile", nil)
		response := httptest.NewRecorder()
		handler.maintenanceMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			close(entered)
			<-release
		})).ServeHTTP(response, request)
	}()
	<-entered
	handler.SetBackupRestoreMaintenance(true)
	waitDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		waitDone <- handler.WaitForRestoreWriters(ctx, 0)
	}()
	select {
	case err := <-waitDone:
		t.Fatalf("writer drain returned before the request completed: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("writer drain error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("writer drain did not finish after the request completed")
	}
	<-requestDone
}
