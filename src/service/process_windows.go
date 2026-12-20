//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/webappsgo/casanon/src/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func platformIsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
func platformUID() int         { return -1 }

func RunServer(cfg config.ServerConfig, run func(context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service context: %w", err)
	}
	if !isService {
		for {
			err := run(context.Background())
			if errors.Is(err, ErrRestartRequested) {
				continue
			}
			return err
		}
	}
	return svc.Run(serviceName, &serviceHandler{run: run})
}

type serviceHandler struct{ run func(context.Context) error }

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() { result <- h.run(ctx) }()
		restart := false
		stopping := false
		for !restart && !stopping {
			select {
			case request := <-requests:
				switch request.Cmd {
				case svc.Stop, svc.Shutdown:
					stopping = true
					statuses <- svc.Status{State: svc.StopPending}
					cancel()
					err := <-result
					if err != nil && !errors.Is(err, ErrRestartRequested) {
						return false, 1
					}
				case svc.Interrogate:
					statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				}
			case err := <-result:
				cancel()
				if errors.Is(err, ErrRestartRequested) {
					restart = true
				} else if err != nil {
					return false, 1
				} else {
					return false, 0
				}
			}
		}
		cancel()
		if stopping {
			return false, 0
		}
	}
}
