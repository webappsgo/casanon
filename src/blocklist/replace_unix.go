//go:build !windows

package blocklist

import "os"

func replaceFile(source, destination string) error {
	return os.Rename(source, destination)
}
