//go:build windows

package config

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func isPrivileged() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}
