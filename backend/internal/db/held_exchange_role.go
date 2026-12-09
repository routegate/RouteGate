package db

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed testdata/held_dispatch/exchange-role.sql
var heldExchangeGrants string

// ProvisionHeldExchangeLogin creates a new login for the held Agent exchange.
// The administrative login is distinct from the ordinary database owner.
func ProvisionHeldExchangeLogin(ctx context.Context, admin *pgxpool.Pool, runtimeUser, migrationsDir, name, password string) error {
	if !runtimeRoleName.MatchString(name) || strings.HasPrefix(name, "pg_") {
		return fmt.Errorf("invalid held exchange role name")
	}
	if !provisionedRolePassword.MatchString(password) {
		return fmt.Errorf("held exchange password must be 32 random bytes encoded as lowercase hex")
	}
	if name == runtimeUser {
		return ErrUnseparatedMigrationCredentials
	}
	tx, err := admin.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog, public, pg_temp"); err != nil {
		return err
	}
	if err := RequireAppliedMigrations(ctx, tx, migrationsDir); err != nil {
		return err
	}
	var database string
	var authorized bool
	if err := tx.QueryRow(ctx, `SELECT d.datname, session_user=current_user
		AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper)
		AND EXISTS (SELECT 1 FROM pg_namespace n WHERE n.nspname='routegate_dispatch'
			AND n.nspowner=d.datdba)
		AND NOT pg_has_role($1::name, d.datdba, 'MEMBER')
		AND NOT pg_has_role($1::name, session_user, 'MEMBER')
		FROM pg_database d WHERE d.datname=current_database()`, runtimeUser).Scan(&database, &authorized); err != nil {
		return err
	}
	if !authorized {
		return fmt.Errorf("held exchange provisioning requires a PostgreSQL administrator, the owner-installed protected schema and a separate Manager login")
	}
	var runtimeAccess bool
	if err := tx.QueryRow(ctx, heldDispatchNamespaceAccess, runtimeUser).Scan(&runtimeAccess); err != nil {
		return err
	}
	if runtimeAccess {
		return ErrUnsafeHeldDispatchRuntimeRole
	}
	ident := pgx.Identifier{name}.Sanitize()
	if _, err := tx.Exec(ctx, "CREATE ROLE "+ident+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"); err != nil {
		return fmt.Errorf("create new held exchange role: %w", err)
	}
	// A fresh role has no memberships. Refuse inherited PUBLIC grants that
	// would already give it access before applying the column allowlist.
	var unsafe bool
	if err := tx.QueryRow(ctx, `SELECT has_database_privilege($1,current_database(),'CREATE')
		OR has_schema_privilege($1,'public','CREATE')
		OR has_schema_privilege($1,'routegate_dispatch','USAGE,CREATE')
		OR EXISTS (
			SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname IN ('public','routegate_dispatch') AND CASE
				WHEN c.relkind IN ('r','p','v','m','f') THEN
					has_table_privilege($1,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
					OR has_any_column_privilege($1,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
				WHEN c.relkind='S' THEN has_sequence_privilege($1,c.oid,'USAGE,SELECT,UPDATE')
				ELSE false END
		)
		OR has_function_privilege($1,'routegate_dispatch.issue_held_removal(uuid,uuid,integer,bytea,uuid,uuid,uuid,uuid,uuid,bytea,bytea)','EXECUTE')
		OR has_function_privilege($1,'routegate_dispatch.confirm_held_removal(uuid,jsonb,bytea,bytea)','EXECUTE')`, name).Scan(&unsafe); err != nil {
		return err
	}
	if unsafe {
		return fmt.Errorf("PUBLIC privileges exceed the held exchange role policy")
	}
	if _, err := tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+pgx.Identifier{database}.Sanitize()+" TO "+ident); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, strings.ReplaceAll(heldExchangeGrants, "{{role}}", ident)); err != nil {
		return fmt.Errorf("grant held exchange privileges: %w", err)
	}
	if _, err := tx.Exec(ctx, "ALTER ROLE "+ident+" SET search_path = pg_catalog, public, pg_temp"); err != nil {
		return err
	}
	if err := enableProvisionedRoleLogin(ctx, tx, ident, password); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
