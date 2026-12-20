//go:build !windows

package service

import (
	"context"
	"errors"
	"os"

	"github.com/webappsgo/casanon/src/config"
)

func RunServer(_ config.ServerConfig, run func(context.Context) error) error {
	for {
		err := run(context.Background())
		if errors.Is(err, ErrRestartRequested) {
			continue
		}
		return err
	}
}

func platformIsElevated() bool { return os.Geteuid() == 0 }
func platformUID() int         { return os.Getuid() }
