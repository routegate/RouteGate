package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/routegate/routegate/backend/internal/app"
	"github.com/routegate/routegate/backend/internal/config"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var localCommand func() error
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "held-coordinator":
			localCommand = func() error { return runHeldCoordinator(ctx, os.Args[2:], os.Stdin, os.Stdout) }
		case "held-sign-dispatch":
			localCommand = func() error { return runHeldSignDispatch(os.Args[2:], os.Stdin, os.Stdout) }
		case "held-sign-traffic":
			localCommand = func() error { return runHeldSignTraffic(os.Args[2:], os.Stdin, os.Stdout) }
		}
	}
	if localCommand != nil {
		if err := localCommand(); err != nil {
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
