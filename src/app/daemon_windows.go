//go:build windows

package app

import (
	"fmt"
	"os"

	"github.com/webappsgo/casanon/src/config"
)

func MaybeDaemonize(cfg config.ServerConfig, _ []string) (bool, error) {
	if cfg.Daemon {
		_, _ = fmt.Fprintln(os.Stderr, "Warning: --daemon is not supported on Windows")
		_, _ = fmt.Fprintln(os.Stderr, "Use --service --install for Windows Service (it also enables and starts it)")
	}
	return false, nil
}
