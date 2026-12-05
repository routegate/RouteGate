package db

import (
	"context"
	"embed"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep the tested SQL as the single source for the owner-only installation.
//
//go:embed testdata/held_dispatch/issuance.up.sql testdata/held_dispatch/exchange.up.sql testdata/held_dispatch/retirement.up.sql testdata/held_dispatch/terminal.up.sql testdata/held_dispatch/recovery.up.sql
var heldDispatchSQL embed.FS

// InstallHeldDispatchSchema installs the complete protected schema in one
// transaction, after verifying the owner-visible migration history. The
// caller must first verify the separate Manager runtime connection.
func InstallHeldDispatchSchema(ctx context.Context, owner *pgxpool.Pool, runtimeUser, migrationsDir string) error {
	tx, err := owner.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var separated bool
	if err := tx.QueryRow(ctx, `SELECT session_user=current_user
		AND pg_get_userbyid(datdba)=session_user
		AND NOT pg_has_role($1::name, session_user, 'MEMBER')
		FROM pg_database WHERE datname=current_database()`, runtimeUser).Scan(&separated); err != nil {
		return err
	}
	if !separated {
		return ErrUnseparatedMigrationCredentials
	}
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog, public, pg_temp"); err != nil {
		return err
	}
	if err := RequireAppliedMigrations(ctx, tx, migrationsDir); err != nil {
		return err
	}
	for _, step := range []string{"issuance", "exchange", "retirement", "terminal", "recovery"} {
		sql, err := heldDispatchSQL.ReadFile("testdata/held_dispatch/" + step + ".up.sql")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("install held dispatch %s: %w", step, err)
		}
	}
	var runtimeAccess bool
	if err := tx.QueryRow(ctx, heldDispatchNamespaceAccess, runtimeUser).Scan(&runtimeAccess); err != nil {
		return err
	}
	if runtimeAccess {
		return ErrUnsafeHeldDispatchRuntimeRole
	}
	return tx.Commit(ctx)
}
