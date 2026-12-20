//go:build !windows

package service

import (
	"context"
	"errors"

	"github.com/webappsgo/casanon/src/config"
)

func WindowsServiceInstalled(config.ServerConfig) (bool, error) {
	return false, errors.New("windows services are unavailable on this platform")
}

func StopWindowsService(context.Context, config.ServerConfig) error {
	return errors.New("windows services are unavailable on this platform")
}

func StartWindowsService(context.Context, config.ServerConfig) error {
	return errors.New("windows services are unavailable on this platform")
}
