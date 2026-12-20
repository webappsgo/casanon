//go:build !windows

package app

import "os"

func processStartedElevated() bool { return os.Geteuid() == 0 }
