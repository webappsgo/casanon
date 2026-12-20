//go:build !windows

package service

import (
	"context"
	"errors"
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestRunServerRetriesAfterRequestedRestart(t *testing.T) {
	starts := 0
	err := RunServer(config.ServerConfig{}, func(_ context.Context) error {
		starts++
		if starts == 1 {
			return ErrRestartRequested
		}
		return errors.New("stop after restart")
	})
	if starts != 2 || err == nil || err.Error() != "stop after restart" {
		t.Fatalf("RunServer starts=%d error=%v; want two starts and final error", starts, err)
	}
}
