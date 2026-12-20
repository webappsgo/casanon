//go:build windows

package app

import "golang.org/x/sys/windows"

func processStartedElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
