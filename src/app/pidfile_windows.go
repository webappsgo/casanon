//go:build windows

package app

func acquirePIDFile(string, bool, bool) (func() error, error) {
	return func() error { return nil }, nil
}
