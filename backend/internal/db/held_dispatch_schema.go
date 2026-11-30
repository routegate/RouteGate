package db

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep the tested SQL as the single source for the owner-only installation.
//go:embed testdata/held_dispatch/issuance.up.sql testdata/held_dispatch/exchange.up.sql testdata/held_dispatch/retirement.up.sql testdata/held_dispatch/terminal.up.sql
var heldDispatchSQL embed.FS

// InstallHeldDispatchSchema installs the complete protected schema in one
// transaction. The caller must first verify the canonical migration history
// and the separate Manager runtime connection.
func InstallHeldDispatchSchema(ctx context.Context, owner *pgxpool.Pool, runtimeUser string) error {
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
	for _, step := range []string{"issuance", "exchange", "retirement", "terminal"} {
		sql, err := heldDispatchSQL.ReadFile("testdata/held_dispatch/" + step + ".up.sql")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("install held dispatch %s: %w", step, err)
		}
	}
	var runtimeAccess bool
	if err := tx.QueryRow(ctx, `SELECT has_schema_privilege($1::name,'routegate_dispatch','USAGE,CREATE')`, runtimeUser).Scan(&runtimeAccess); err != nil {
		return err
	}
	if runtimeAccess {
		return errors.New("held dispatch installation would grant Manager access to the protected schema")
	}
	return tx.Commit(ctx)
}
