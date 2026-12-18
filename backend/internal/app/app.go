package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/routegate/routegate/backend/internal/agents"
	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/config"
	"github.com/routegate/routegate/backend/internal/configs"
	"github.com/routegate/routegate/backend/internal/db"
	"github.com/routegate/routegate/backend/internal/delivery"
	"github.com/routegate/routegate/backend/internal/geoip"
	routegatehttp "github.com/routegate/routegate/backend/internal/http"
	"github.com/routegate/routegate/backend/internal/maintenance"
	"github.com/routegate/routegate/backend/internal/observability"
	"github.com/routegate/routegate/backend/internal/revocations"
	"github.com/routegate/routegate/backend/internal/servers"
	"github.com/routegate/routegate/backend/internal/updates"
)

type App struct {
	cfg          config.Config
	logger       *slog.Logger
	pool         *pgxpool.Pool
	exchangePool *pgxpool.Pool
	server       *routegatehttp.Server
}

func New(cfg config.Config, logger *slog.Logger) *App {
	return &App{
		cfg:    cfg,
		logger: logger,
	}
}

func (a *App) Start(ctx context.Context) error {
	a.logger.Info("starting RouteGate Manager", "env", a.cfg.Env, "addr", a.cfg.HTTPAddr)

	migrationMode := strings.ToLower(strings.TrimSpace(a.cfg.DatabaseMigrationMode))
	if err := checkHeldExchangeConfiguration(a.cfg, migrationMode); err != nil {
		return err
	}
	if err := checkStartupLatch("/var/lib/routegate-credential-mode", migrationMode == "external"); err != nil {
		return err
	}

	pool, err := db.Connect(ctx, a.cfg.DatabaseURL, a.logger)
	if err != nil {
		return err
	}

	a.pool = pool

	if migrationMode != "external" {
		// Refuse startup DDL when the protected schema requires external migrations.
		if err := db.CheckHeldDispatchStartup(ctx, pool, false); err != nil {
			return err
		}
	}

	switch migrationMode {
	case "", "startup":
		if err := db.Migrate(ctx, pool, "migrations", a.logger); err != nil {
			return err
		}
		if err := db.CheckHeldDispatchRuntimeIsolation(ctx, pool); err != nil {
			return err
		}
	case "external":
		if err := db.CheckExternalMigrationRuntime(ctx, pool, "migrations"); err != nil {
			return err
		}
	default:
		return fmt.Errorf("invalid RouteGate database migration mode")
	}
	var heldExchange agents.RemovalTransport
	if a.cfg.HeldExchangeDatabaseURL != "" {
		exchangePool, err := db.Connect(ctx, a.cfg.HeldExchangeDatabaseURL, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			return fmt.Errorf("held Agent exchange database connection failed")
		}
		defer func() {
			if a.server == nil {
				exchangePool.Close()
			}
		}()
		if err := db.CheckHeldExchangeLogin(ctx, exchangePool); err != nil {
			return fmt.Errorf("held Agent exchange database role or protected schema is invalid")
		}
		a.exchangePool = exchangePool
		heldExchange = revocations.NewService(exchangePool)
	}
	a.backfillClientSettings(ctx, pool)
	if err := updates.RecoverInterruptedJobs(ctx, a.logger, pool); err != nil {
		return err
	}
	if err := maintenance.RecoverInterruptedPlans(ctx, a.logger, pool); err != nil {
		return err
	}
	if err := delivery.EnsureProviderSecretStore(ctx, pool, a.cfg, a.logger); err != nil {
		return err
	}

	authRepo := auth.NewRepository(pool)
	if err := authRepo.EnsureBuiltIns(ctx); err != nil {
		return err
	}
	hasSuperAdmin, err := authRepo.HasSuperAdmin(ctx)
	if err != nil {
		return err
	}
	if !hasSuperAdmin {
		if a.cfg.BootstrapAdminEmail == "" || a.cfg.BootstrapAdminPassword == "" {
			a.logger.Warn("no super_admin user exists; set ROUTEGATE_BOOTSTRAP_ADMIN_EMAIL and ROUTEGATE_BOOTSTRAP_ADMIN_PASSWORD to bootstrap the first SuperAdmin")
		} else if err := authRepo.CreateBootstrapSuperAdmin(ctx, a.cfg.BootstrapAdminEmail, a.cfg.BootstrapAdminUsername, a.cfg.BootstrapAdminPassword, a.cfg.BootstrapAdminDisplayName); err != nil {
			return err
		} else {
			a.logger.Info("bootstrapped first SuperAdmin", "email", a.cfg.BootstrapAdminEmail)
		}
	}

	a.server = routegatehttp.NewServer(a.cfg, a.logger, pool, heldExchange)
	deliveryWorker := delivery.NewConfiguredWorker(a.cfg, a.logger, pool)
	healthWorker := observability.NewHealthWorker(a.logger, pool)
	alertWorker := observability.NewAlertEngine(a.logger, pool)
	notificationWorker := observability.NewNotificationWorker(
		observability.NewNotificationRepository(pool),
		delivery.NewConfiguredSystemNotificationCreator(a.logger, pool),
		a.logger,
	)
	diagnosticWorker := observability.NewDiagnosticWorker(a.logger, pool)
	var geoIPWorker *geoip.Worker
	if a.cfg.GeoIP.Enabled {
		geoIPWorker = geoip.NewWorker(a.logger, servers.NewRepository(pool), geoip.NewIPWhoisResolver(nil))
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 7)
	go func() { errCh <- a.server.Start(runtimeCtx) }()
	go func() { errCh <- deliveryWorker.Run(runtimeCtx) }()
	go func() { errCh <- healthWorker.Run(runtimeCtx) }()
	go func() { errCh <- alertWorker.Run(runtimeCtx) }()
	go func() { errCh <- notificationWorker.Run(runtimeCtx) }()
	go func() { errCh <- diagnosticWorker.Run(runtimeCtx) }()
	if geoIPWorker != nil {
		go func() { errCh <- geoIPWorker.Run(runtimeCtx) }()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		cancel()
		return err
	}
}

func (a *App) Stop(ctx context.Context) error {
	a.logger.Info("stopping RouteGate Manager")

	if a.server != nil {
		if err := a.server.Stop(ctx); err != nil {
			return err
		}
	}

	if a.pool != nil {
		a.pool.Close()
	}
	if a.exchangePool != nil {
		a.exchangePool.Close()
	}

	return nil
}

func checkHeldExchangeConfiguration(cfg config.Config, migrationMode string) error {
	if cfg.HeldExchangeDatabaseURL == "" {
		return nil
	}
	if migrationMode != "external" {
		return fmt.Errorf("held Agent exchange requires external database migrations")
	}
	host, _, err := net.SplitHostPort(cfg.HTTPAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("held Agent exchange requires a loopback Manager listener")
	}
	publicURL, err := url.Parse(cfg.PublicURL)
	if err != nil || publicURL.Scheme != "https" || publicURL.Hostname() == "" || publicURL.User != nil {
		return fmt.Errorf("held Agent exchange requires an HTTPS public Manager URL")
	}
	if err := db.ValidateDedicatedMigrationURLs(cfg.DatabaseURL, cfg.HeldExchangeDatabaseURL); err != nil {
		return fmt.Errorf("held Agent exchange requires an independent login on the Manager database")
	}
	return nil
}

// backfillClientSettings gives config versions rendered before client
// snapshots existed a snapshot derived from their own rendered config, so
// subscriptions for those nodes follow what was actually applied. It only
// fills empty snapshots and never blocks startup: a version that cannot be
// derived keeps serving its node's saved settings, as before this change.
func (a *App) backfillClientSettings(ctx context.Context, pool *pgxpool.Pool) {
	filled, failures, err := configs.NewRepository(pool).BackfillClientSettings(ctx)
	if err != nil {
		a.logger.Error("backfill applied client settings failed", "filled", filled, "error", err)
		return
	}
	if filled > 0 {
		a.logger.Info("backfilled applied client settings", "config_versions", filled)
	}
	for _, failure := range failures {
		level := slog.LevelWarn
		if failure.Active {
			level = slog.LevelError
		}
		a.logger.Log(ctx, level, "config version has no derivable client settings; its node keeps serving saved settings to clients",
			"server_id", failure.ServerID, "config_version_id", failure.VersionID, "version", failure.Version,
			"active", failure.Active, "reason", failure.Reason)
	}
}
