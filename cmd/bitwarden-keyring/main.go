package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/joe/bitwarden-keyring/internal/logging"
)

// run contains the main application logic and is testable.
// It takes command-line arguments and returns an error if execution fails.
func run(args []string) error {
	cfg, err := ConfigFromArgs(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // help already printed by FlagSet
		}
		return fmt.Errorf("configuration error: %w", err)
	}

	logging.Setup(cfg.Debug)

	app := NewApp(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := app.Start(ctx); err != nil {
		// Keep signals captured until cleanup finishes: releasing the D-Bus
		// name makes systemd send SIGTERM, which must not mask this error.
		logging.L.Error("startup failed, cleaning up", "error", err)
		if stopErr := app.Stop(); stopErr != nil {
			logging.L.Warn("warning during shutdown", "error", stopErr)
		}
		return fmt.Errorf("failed to start: %w", err)
	}

	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			stop()
			fmt.Println()
			logging.L.Info("shutting down")
			break loop
		case <-app.BackendExited():
			if err := app.RestartBackend(ctx); err != nil {
				runErr = fmt.Errorf("bitwarden backend failed: %w", err)
				logging.L.Error("bitwarden backend failed, shutting down")
				break loop
			}
		}
	}

	if err := app.Stop(); err != nil {
		logging.L.Warn("warning during shutdown", "error", err)
	}

	logging.L.Info("goodbye")
	return runErr
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		logging.L.Error("fatal error", "error", err)
		os.Exit(1)
	}
}
