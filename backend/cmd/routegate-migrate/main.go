package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/routegate/routegate/backend/internal/db"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Explicit opt-in one-shot migrator, shipped with the matching Manager and SQL.
// Installation initializes the schema explicitly; external mode uses separate logins.
func main() {
	// Adapt #639's explicit role-provisioning command here, alongside the
	// existing privileged migrator, rather than adding another Manager DDL path.
	runtimeRole := flag.String("create-runtime-role", "", "create a new NOLOGIN runtime role on the fully migrated canonical schema, then exit")
	checkOnly := flag.Bool("check-runtime", false, "verify runtime isolation, migration history and required grants without changing the database")
	checkConversion := flag.Bool("check-conversion-target", false, "verify a pinned credential conversion target from stdin without changing the database")
	checkConnections := flag.Bool("check-connections", false, "verify both independent database identities and runtime grants without applying migrations")
	initialize := flag.Bool("initialize-schema", false, "apply canonical schema using only the explicit database owner connection, before runtime provisioning")
	installDispatch := flag.Bool("install-held-dispatch-schema", false, "install the protected revocation schema on an externally migrated database")
	exchangeRole := flag.String("create-held-exchange-role", "", "create a new held Agent exchange login and read its 64-character hex password from stdin")
	exchangeManager := flag.String("held-exchange-manager-role", "", "with --create-held-exchange-role only: name of the existing independent Manager PostgreSQL role")
	coordinatorRole := flag.String("create-held-coordinator-role", "", "create a new trusted Coordinator login and read its 64-character hex password from stdin")
	coordinatorManager := flag.String("held-coordinator-manager-role", "", "with --create-held-coordinator-role only: name of the existing independent Manager PostgreSQL role")
	passwordStdin := flag.Bool("runtime-password-stdin", false, "with --create-runtime-role only: read a preserved 64-character hex password from stdin and atomically enable LOGIN")
	flag.Parse()
	requested, exchangeRequested, coordinatorRequested := false, false, false
	exchangeManagerSpecified, coordinatorManagerSpecified := false, false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "create-runtime-role" {
			requested = true
		}
		if f.Name == "create-held-exchange-role" {
			exchangeRequested = true
		}
		if f.Name == "held-exchange-manager-role" {
			exchangeManagerSpecified = true
		}
		if f.Name == "create-held-coordinator-role" {
			coordinatorRequested = true
		}
		if f.Name == "held-coordinator-manager-role" {
			coordinatorManagerSpecified = true
		}
	})
	modes := 0
	for _, enabled := range []bool{requested, exchangeRequested, coordinatorRequested, *checkConversion, *initialize, *installDispatch, *checkOnly, *checkConnections} {
		if enabled {
			modes++
		}
	}
	if modes > 1 || (*passwordStdin && !requested) || flag.NArg() != 0 || (requested && *runtimeRole == "") || exchangeManagerSpecified != exchangeRequested || (exchangeRequested && (*exchangeRole == "" || *exchangeManager == "")) ||
		coordinatorManagerSpecified != coordinatorRequested || (coordinatorRequested && (*coordinatorRole == "" || *coordinatorManager == "")) {
		flag.Usage()
		os.Exit(2)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	if *initialize {
		err = initializeSchema(ctx, logger)
	} else if *installDispatch {
		err = runMode(ctx, logger, false, true)
	} else if exchangeRequested || coordinatorRequested {
		var password string
		password, err = readRolePassword(os.Stdin)
		if err == nil {
			if coordinatorRequested {
				err = createHeldRole(ctx, logger, *coordinatorManager, *coordinatorRole, password, db.ProvisionHeldCoordinatorLogin)
			} else {
				err = createHeldRole(ctx, logger, *exchangeManager, *exchangeRole, password, db.ProvisionHeldExchangeLogin)
			}
		}
	} else if *checkConversion {
		err = checkConversionTarget(ctx, os.Stdin)
	} else if *checkConnections {
		err = runMode(ctx, logger, false, false)
	} else if *checkOnly {
		err = checkRuntime(ctx)
	} else if requested {
		var password string
		if *passwordStdin {
			password, err = readRolePassword(os.Stdin)
		}
		if err == nil {
			err = createRuntimeRole(ctx, logger, *runtimeRole, password)
		}
	} else {
		err = run(ctx, logger)
	}
	if err != nil {
		logger.Error("dedicated migration stopped", "error", err)
		os.Exit(1)
	}
}

func readRolePassword(in io.Reader) (string, error) {
	input, err := io.ReadAll(io.LimitReader(in, 66))
	if err != nil {
		return "", err
	}
	password := strings.TrimSuffix(string(input), "\n")
	if len(password) != 64 {
		return "", errors.New("role password stdin requires exactly 64 hex characters")
	}
	return password, nil
}

func createHeldRole(ctx context.Context, logger *slog.Logger, runtimeRole, name, password string,
	provision func(context.Context, *pgxpool.Pool, string, string, string, string) error) error {
	adminURL := os.Getenv("ROUTEGATE_MIGRATOR_DATABASE_URL")
	if adminURL == "" {
		return errors.New("ROUTEGATE_MIGRATOR_DATABASE_URL is required for role provisioning")
	}
	admin, err := db.Connect(ctx, adminURL, logger)
	if err != nil {
		return err
	}
	defer admin.Close()
	if err := provision(ctx, admin, runtimeRole, "migrations", name, password); err != nil {
		return err
	}
	logger.Info("created protected revocation role", "role", name)
	return nil
}

func createRuntimeRole(ctx context.Context, logger *slog.Logger, name, password string) error {
	// No role adoption, credential rotation or ACL repair. This
	// owner connection is explicit and is never placed in the Manager service.
	migratorURL := os.Getenv("ROUTEGATE_MIGRATOR_DATABASE_URL")
	if migratorURL == "" {
		return errors.New("ROUTEGATE_MIGRATOR_DATABASE_URL is required for role provisioning")
	}
	owner, err := db.Connect(ctx, migratorURL, logger)
	if err != nil {
		return err
	}
	defer owner.Close()
	if err = db.RequireAppliedMigrations(ctx, owner, "migrations"); err != nil {
		return err
	}
	if password == "" {
		err = db.ProvisionRuntimeRole(ctx, owner, name)
	} else {
		err = db.ProvisionRuntimeLogin(ctx, owner, name, password)
	}
	if err != nil {
		return err
	}
	logger.Info("created runtime role", "login_enabled", password != "")
	return nil
}

func run(ctx context.Context, logger *slog.Logger) error {
	return runMode(ctx, logger, true, false)
}

func runMode(ctx context.Context, logger *slog.Logger, apply, installDispatch bool) error {
	migratorURL := os.Getenv("ROUTEGATE_MIGRATOR_DATABASE_URL")
	runtimeURL := os.Getenv("ROUTEGATE_DATABASE_URL")
	if err := db.ValidateDedicatedMigrationURLs(migratorURL, runtimeURL); err != nil {
		return err
	}
	// Never write to a remote DB before verifying both independent logins.
	runtime, err := db.Connect(ctx, runtimeURL, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	defer runtime.Close()
	owner, err := db.Connect(ctx, migratorURL, logger)
	if err != nil {
		return err
	}
	defer owner.Close()
	var runtimeUser, ownerUser string
	if err = runtime.QueryRow(ctx, `SELECT session_user`).Scan(&runtimeUser); err != nil {
		return err
	}
	if err = owner.QueryRow(ctx, `SELECT session_user`).Scan(&ownerUser); err != nil {
		return err
	}
	if runtimeUser == ownerUser {
		return db.ErrUnseparatedMigrationCredentials
	}
	var member bool
	if err = owner.QueryRow(ctx, `SELECT pg_has_role($1::name,$2::name,'MEMBER')`,
		runtimeUser, ownerUser).Scan(&member); err != nil {
		return err
	}
	if member {
		return db.ErrUnseparatedMigrationCredentials
	}
	// The private dispatch schema does not exist at the current schema head.
	// Reject pre-existing owner authority even before it is introduced.
	if err = db.CheckExternalMigrationRuntimeAuthority(ctx, runtime); err != nil {
		return err
	}
	if apply {
		if err = db.Migrate(ctx, owner, "migrations", logger); err != nil {
			return err
		}
	}
	if err = db.CheckExternalMigrationRuntime(ctx, runtime, "migrations"); err != nil {
		return err
	}
	if installDispatch {
		if err = db.InstallHeldDispatchSchema(ctx, owner, runtimeUser, "migrations"); err != nil {
			return err
		}
	}
	logger.Info("database verification complete", "migrations_applied", apply, "dispatch_schema_installed", installDispatch)
	return nil
}

// checkRuntime uses only the runtime login. It cannot apply DDL, create roles,
// repair grants or consume owner credentials during rollback validation.
func checkRuntime(ctx context.Context) error {
	runtimeURL := os.Getenv("ROUTEGATE_DATABASE_URL")
	if runtimeURL == "" {
		return errors.New("ROUTEGATE_DATABASE_URL is required for runtime verification")
	}
	runtime, err := db.Connect(ctx, runtimeURL, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	defer runtime.Close()
	return db.CheckExternalMigrationRuntime(ctx, runtime, "migrations")
}

// initializeSchema is an explicit administrative installation step. It never
// starts Manager, enables LOGIN, adopts a runtime role or changes its grants.
func initializeSchema(ctx context.Context, logger *slog.Logger) error {
	url := os.Getenv("ROUTEGATE_MIGRATOR_DATABASE_URL")
	if url == "" {
		return errors.New("ROUTEGATE_MIGRATOR_DATABASE_URL is required for schema initialization")
	}
	if os.Getenv("ROUTEGATE_DATABASE_URL") != "" {
		return errors.New("schema initialization requires an owner-only environment without ROUTEGATE_DATABASE_URL")
	}
	owner, err := db.Connect(ctx, url, logger)
	if err != nil {
		return err
	}
	defer owner.Close()
	var ownsDatabase bool
	if err = owner.QueryRow(ctx, `SELECT session_user=current_user AND pg_get_userbyid(datdba)=session_user FROM pg_database WHERE datname=current_database()`).Scan(&ownsDatabase); err != nil {
		return err
	}
	if !ownsDatabase {
		return errors.New("schema initialization requires the direct database owner login")
	}
	if err = db.Migrate(ctx, owner, "migrations", logger); err != nil {
		return err
	}
	return db.RequireAppliedMigrations(ctx, owner, "migrations")
}
