//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/casanon/src/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func WindowsServiceInstalled(cfg config.ServerConfig) (bool, error) {
	configureServiceIdentity(cfg)
	manager, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return false, nil
		}
		return false, fmt.Errorf("open Windows service: %w", err)
	}
	_ = service.Close()
	return true, nil
}

func StopWindowsService(ctx context.Context, cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open Windows service: %w", err)
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service: %w", err)
	}
	if status.State != svc.Stopped {
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop Windows service: %w", err)
		}
	}
	return waitWindowsServiceState(ctx, service, svc.Stopped)
}

func StartWindowsService(ctx context.Context, cfg config.ServerConfig) error {
	configureServiceIdentity(cfg)
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open Windows service: %w", err)
	}
	defer service.Close()
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start Windows service: %w", err)
	}
	return waitWindowsServiceState(ctx, service, svc.Running)
}

func waitWindowsServiceState(ctx context.Context, service *mgr.Service, expected svc.State) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w", err)
		}
		if status.State == expected {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for Windows service state %v: %w", expected, ctx.Err())
		case <-ticker.C:
		}
	}
}
