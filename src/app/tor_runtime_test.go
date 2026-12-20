package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casanon/src/tor"
)

func TestTorRuntimeExposesUnavailableStateAndStopsRetryLoop(t *testing.T) {
	root := t.TempDir()
	runtime := newTorRuntime(tor.Config{
		Binary: filepath.Join(root, "missing-tor"), ConfigDir: filepath.Join(root, "config"),
		DataDir: filepath.Join(root, "data"), BackendPort: 64231, VirtualPort: 80,
	})
	if state := runtime.Snapshot(); !state.Running {
		t.Fatalf("initial Tor state = %+v", state)
	}
	if runtime.SocksAddress() != "" || runtime.DNSAddress() != "" {
		t.Fatal("Tor addresses were exposed before a manager started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runtime.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(time.Second)
	for runtime.Snapshot().LastError == "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if state := runtime.Snapshot(); state.LastError == "" {
		t.Fatal("missing Tor executable did not update runtime status")
	}
	runtime.Stop(context.Background())
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Tor retry loop did not stop after cancellation")
	}
}
