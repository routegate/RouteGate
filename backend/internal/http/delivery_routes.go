package http

import (
	"log/slog"
	stdhttp "net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/routegate/routegate/backend/internal/agents"
	"github.com/routegate/routegate/backend/internal/analytics"
	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/config"
	"github.com/routegate/routegate/backend/internal/delivery"
	"github.com/routegate/routegate/backend/internal/observability"
	"github.com/routegate/routegate/backend/internal/servers"
	"github.com/routegate/routegate/backend/internal/updates"
)

func NewRootHandler(cfg config.Config, logger *slog.Logger, pool *pgxpool.Pool, exchange agents.RemovalTransport) stdhttp.Handler {
	base := NewRouter(cfg, logger, pool, exchange)
	mux := stdhttp.NewServeMux()

	authRepo := auth.NewRepository(pool)
	authn := auth.Middleware(authRepo)
	deliveryHandler := delivery.NewHandler(logger, pool, cfg)
	diagnosticHandler := observability.NewDiagnosticHandler(logger, pool)
	analyticsHandler := analytics.NewHandler(logger, pool)
	serversHandler := servers.NewHandler(logger, pool, cfg.PublicURL)
	agentsHandler := agents.NewHandler(logger, pool)
	updatesHandler := updates.NewHandler(logger, pool)
	updateStageHandler := updates.NewStageHandler(logger, pool)
	updateApplyHandler := updates.NewApplyHandler(logger, pool)
	prometheusHandler := observability.NewPrometheusHandler(
		observability.NewPrometheusRepository(pool),
		cfg.Monitoring.Enabled,
		cfg.Monitoring.Token,
	)

	mux.Handle("GET /api/v1/delivery/providers", authn(auth.RequirePermission("deliveries:read")(stdhttp.HandlerFunc(deliveryHandler.ListProviders))))
	mux.Handle("GET /api/v1/delivery/providers/{provider}/settings", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.GetProviderSettings))))
	mux.Handle("PUT /api/v1/delivery/providers/{provider}/settings", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.PutProviderSettings))))
	mux.Handle("POST /api/v1/delivery/providers/{provider}/settings/test", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.TestProviderSettings))))
	mux.Handle("DELETE /api/v1/delivery/providers/{provider}/settings", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.DeleteProviderSettings))))

	mux.Handle("POST /api/v1/delivery/telegram/pairings", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.StartTelegramPairing))))
	mux.Handle("GET /api/v1/delivery/telegram/pairings/{pairing_id}", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.GetTelegramPairing))))
	mux.Handle("POST /api/v1/vpn-accounts/{id}/telegram-pairing", authn(auth.RequirePermission("deliveries:send")(stdhttp.HandlerFunc(deliveryHandler.StartTelegramPairingForVPNAccount))))
	mux.Handle("GET /api/v1/delivery/telegram/recipients", authn(auth.RequirePermission("deliveries:read")(stdhttp.HandlerFunc(deliveryHandler.ListTelegramRecipients))))
	mux.Handle("POST /api/v1/delivery/telegram/recipients/{recipient_id}/test", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.TestTelegramRecipient))))
	mux.Handle("DELETE /api/v1/delivery/telegram/recipients/{recipient_id}", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(deliveryHandler.DeleteTelegramRecipient))))

	mux.Handle("POST /api/v1/vpn-accounts/{id}/deliveries/preview", authn(auth.RequirePermission("deliveries:send")(stdhttp.HandlerFunc(deliveryHandler.PreviewForVPNAccount))))
	mux.Handle("POST /api/v1/vpn-accounts/{id}/deliveries", authn(auth.RequirePermission("deliveries:send")(stdhttp.HandlerFunc(deliveryHandler.CreateForVPNAccount))))
	mux.Handle("GET /api/v1/vpn-accounts/{id}/deliveries", authn(auth.RequirePermission("deliveries:read")(stdhttp.HandlerFunc(deliveryHandler.ListForVPNAccount))))
	mux.Handle("GET /api/v1/deliveries/{delivery_id}", authn(auth.RequirePermission("deliveries:read")(stdhttp.HandlerFunc(deliveryHandler.Get))))
	mux.Handle("POST /api/v1/deliveries/{delivery_id}/retry", authn(auth.RequirePermission("deliveries:send")(stdhttp.HandlerFunc(deliveryHandler.Retry))))

	mux.Handle("POST /api/v1/servers/{server_id}/diagnostics", authn(auth.RequirePermission("servers:update")(stdhttp.HandlerFunc(diagnosticHandler.Create))))
	mux.Handle("GET /api/v1/servers/{server_id}/diagnostics", authn(auth.RequirePermission("servers:read")(stdhttp.HandlerFunc(diagnosticHandler.List))))
	mux.Handle("GET /api/v1/servers/{server_id}/diagnostics/{run_id}", authn(auth.RequirePermission("servers:read")(stdhttp.HandlerFunc(diagnosticHandler.Get))))
	mux.Handle("PUT /api/v1/servers/{server_id}/geography", authn(auth.RequirePermission("servers:update")(stdhttp.HandlerFunc(serversHandler.UpdateGeography))))
	mux.Handle("POST /api/v1/servers/{server_id}/software-updates", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(agentsHandler.CreatePlatformUpdate))))
	mux.Handle("GET /api/v1/servers/{server_id}/software-updates/{job_id}", authn(auth.RequirePermission("servers:read")(stdhttp.HandlerFunc(agentsHandler.GetPlatformUpdate))))
	mux.Handle("GET /api/v1/analytics/overview", authn(auth.RequirePermission("servers:read")(stdhttp.HandlerFunc(analyticsHandler.Overview))))

	mux.Handle("POST /api/v1/system/update-jobs/preflight", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updatesHandler.CreatePreflight))))
	mux.Handle("POST /api/v1/system/update-jobs/discovery", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updatesHandler.CreateDiscovery))))
	mux.Handle("POST /api/v1/system/update-jobs/stage", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updateStageHandler.Create))))
	mux.Handle("POST /api/v1/system/update-jobs/apply", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updateApplyHandler.Create))))
	mux.Handle("GET /api/v1/system/update-jobs", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updatesHandler.List))))
	mux.Handle("GET /api/v1/system/update-jobs/{job_id}", authn(auth.RequirePermission("system:manage")(stdhttp.HandlerFunc(updatesHandler.Get))))

	mux.HandleFunc("GET /metrics", prometheusHandler.Manager)
	mux.HandleFunc("GET /metrics/fleet", prometheusHandler.Fleet)

	mux.Handle("/", base)
	return mux
}
