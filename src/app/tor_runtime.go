package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/webappsgo/casanon/src/tor"
)

type torRuntime struct {
	mu      sync.RWMutex
	config  tor.Config
	manager *tor.Manager
	state   tor.State
	cancel  context.CancelFunc
}

func newTorRuntime(config tor.Config) *torRuntime {
	return &torRuntime{config: config, state: tor.State{Running: true}}
}

func (r *torRuntime) Snapshot() tor.State {
	r.mu.RLock()
	manager := r.manager
	state := r.state
	r.mu.RUnlock()
	if manager == nil {
		return state
	}
	return manager.Snapshot()
}

func (r *torRuntime) SocksAddress() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	manager := r.manager
	r.mu.RUnlock()
	if manager == nil {
		return ""
	}
	return manager.SocksAddress()
}

func (r *torRuntime) DNSAddress() string {
	if r == nil {
		return ""
	}
	r.mu.RLock()
	manager := r.manager
	r.mu.RUnlock()
	if manager == nil {
		return ""
	}
	return manager.DNSAddress()
}

func (r *torRuntime) OnionHostname() string {
	if r == nil { return "" }
	r.mu.RLock()
	manager := r.manager
	r.mu.RUnlock()
	if manager == nil { return "" }
	return manager.OnionHostname()
}

func (r *torRuntime) Run(ctx context.Context) {
	runContext, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.cancel = cancel
	r.mu.Unlock()
	defer cancel()
	delay := time.Second
	for runContext.Err() == nil {
		manager, err := tor.New(r.config)
		if err != nil {
			r.mu.Lock()
			r.state = tor.State{LastError: err.Error()}
			r.mu.Unlock()
			slog.Warn("Tor hidden service unavailable", "error", err)
		} else {
			r.mu.Lock()
			r.manager = manager
			r.mu.Unlock()
			startupComplete := make(chan struct{})
			go func(current *tor.Manager) {
				timer := time.NewTimer(30 * time.Second)
				defer timer.Stop()
				select {
				case <-timer.C:
					if runContext.Err() == nil && current.Snapshot().Running {
						slog.Info("Tor hidden service connecting")
					}
				case <-startupComplete:
				case <-runContext.Done():
				}
			}(manager)
			err = manager.Start(runContext)
			close(startupComplete)
			if err != nil && runContext.Err() == nil {
				slog.Warn("Tor hidden service unavailable", "error", err)
			} else if err == nil {
				slog.Info("Tor hidden service ready", "onion_address", manager.OnionHostname())
			}
			select {
			case <-runContext.Done():
				return
			case <-manager.Done():
				if runContext.Err() == nil {
					slog.Warn("Tor process exited; retrying")
				}
			}
		}
		if runContext.Err() != nil {
			return
		}
		select {
		case <-runContext.Done():
			return
		case <-time.After(delay):
		}
		if delay < time.Minute {
			delay *= 2
		}
	}
}

func (r *torRuntime) Stop(ctx context.Context) {
	r.mu.Lock()
	cancel, manager := r.cancel, r.manager
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if manager != nil {
		if err := manager.Stop(ctx); err != nil {
			slog.Warn("stop Tor process", "error", err)
		}
	}
}
