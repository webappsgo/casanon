package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/webappsgo/casanon/src/app"
	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/service"
)

func Run(args []string, info config.BuildInfo) int {
	if len(args) == 2 && args[0] == "--internal-update-helper" {
		return app.RunUpdateHelper(args[1])
	}
	cfg, err := config.Load(args, info)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cfg.BinaryName, err)
		if errors.Is(err, config.ErrUsage) {
			return 2
		}
		return 78
	}
	if cfg.CommandHelp == "service" {
		if err := service.PrintHelp(os.Stdout, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", cfg.BinaryName, err)
			return 1
		}
		return 0
	}
	if cfg.Service != "" {
		if err := service.Run(cfg, args, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", cfg.BinaryName, err)
			return service.ExitCode(err)
		}
		return 0
	}
	if cfg.Exit {
		cfg.OperatorToken = ""
		return cfg.ExitCode
	}
	if cfg.Maintenance == "restore" {
		return app.RestoreCommand(cfg, cfg.MaintenanceFile, cfg.Confirm, os.Stdin, os.Stdout, os.Stderr)
	}
	if cfg.Update != "" {
		return app.UpdateCommand(cfg, os.Stdout, os.Stderr)
	}
	if cfg.Status {
		cfg.OperatorToken = ""
		return app.Status(cfg, os.Stdout, os.Stderr)
	}
	daemonParent, err := app.MaybeDaemonize(cfg, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cfg.BinaryName, err)
		return 1
	}
	if daemonParent {
		return 0
	}
	if err := service.RunServer(cfg, func(ctx context.Context) error { return app.Run(ctx, &cfg) }); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cfg.BinaryName, err)
		if strings.Contains(err.Error(), "listen on") || strings.Contains(err.Error(), "select listen port") {
			return 69
		}
		return 1
	}
	return 0
}
