package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ikaevus/routegate/backend/internal/app"
	"github.com/ikaevus/routegate/backend/internal/config"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) > 1 && (os.Args[1] == "held-coordinator" || os.Args[1] == "held-sign-dispatch") {
		var err error
		if os.Args[1] == "held-coordinator" {
			err = runHeldCoordinator(ctx, os.Args[2:], os.Stdin, os.Stdout)
		} else {
			err = runHeldSignDispatch(os.Args[2:], os.Stdin, os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	cfg := config.Load()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: cfg.LogLevel,
	}))

	application := app.New(cfg, logger)

	if err := application.Start(ctx); err != nil {
		logger.Error("routegate manager stopped with error", "error", err)
		os.Exit(1)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := application.Stop(shutdownCtx); err != nil {
		logger.Error("routegate manager shutdown error", "error", err)
		os.Exit(1)
	}
}
