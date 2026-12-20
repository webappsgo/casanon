//go:build !windows

package main

import (
	"fmt"
	"os"
)

func checkCredentialFilePermissions(_ string, mode os.FileMode) error {
	if mode.Perm()&0077 != 0 {
		return fmt.Errorf("%w; run chmod 0600 and retry", errUnsafeCredentialPermissions)
	}
	return nil
}
