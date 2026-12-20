//go:build !windows

package config

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}
