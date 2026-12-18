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

//go:embed testdata/held_dispatch/coordinator-role.sql
var heldCoordinatorGrants string

// ProvisionHeldCoordinatorLogin grants the trusted signature-checking service
// its protected operations without ownership or direct runtime table writes.
func ProvisionHeldCoordinatorLogin(ctx context.Context, admin *pgxpool.Pool, runtimeUser, migrationsDir, name, password string) error {
	return provisionHeldLogin(ctx, admin, runtimeUser, migrationsDir, name, password, heldCoordinatorGrants)
}

// ProvisionHeldExchangeLogin creates a new login for the held Agent exchange.
// The administrative login is distinct from the ordinary database owner.
func ProvisionHeldExchangeLogin(ctx context.Context, admin *pgxpool.Pool, runtimeUser, migrationsDir, name, password string) error {
	return provisionHeldLogin(ctx, admin, runtimeUser, migrationsDir, name, password, heldExchangeGrants)
}

func provisionHeldLogin(ctx context.Context, admin *pgxpool.Pool, runtimeUser, migrationsDir, name, password, grants string) error {
	if !runtimeRoleName.MatchString(name) || strings.HasPrefix(name, "pg_") {
		return fmt.Errorf("invalid protected revocation role name")
	}
	if !provisionedRolePassword.MatchString(password) {
		return fmt.Errorf("protected revocation password must be 32 random bytes encoded as lowercase hex")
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
		return fmt.Errorf("protected revocation provisioning requires a PostgreSQL administrator, the owner-installed protected schema and a separate Manager login")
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
		return fmt.Errorf("create new protected revocation role: %w", err)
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
		OR EXISTS (
			SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
			WHERE n.nspname='routegate_dispatch' AND p.prosecdef AND has_function_privilege($1,p.oid,'EXECUTE')
		)`, name).Scan(&unsafe); err != nil {
		return err
	}
	if unsafe {
		return fmt.Errorf("PUBLIC privileges exceed the protected revocation role policy")
	}
	if _, err := tx.Exec(ctx, "GRANT CONNECT ON DATABASE "+pgx.Identifier{database}.Sanitize()+" TO "+ident); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, strings.ReplaceAll(grants, "{{role}}", ident)); err != nil {
		return fmt.Errorf("grant protected revocation privileges: %w", err)
	}
	if _, err := tx.Exec(ctx, "ALTER ROLE "+ident+" SET search_path = pg_catalog, public, pg_temp"); err != nil {
		return err
	}
	if err := enableProvisionedRoleLogin(ctx, tx, ident, password); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// CheckHeldCoordinatorLogin admits only the trusted Coordinator connection.
func CheckHeldCoordinatorLogin(ctx context.Context, pool runtimeAdmissionQuerier) error {
	if err := checkHeldServiceLogin(ctx, pool, []string{"removal_recovery_approvals"}); err != nil {
		return err
	}
	var allowed bool
	err := pool.QueryRow(ctx, `SELECT
		has_function_privilege(session_user,'routegate_dispatch.issue_held_removal(uuid,uuid,integer,bytea,uuid,uuid,uuid,uuid,uuid,bytea,bytea)','EXECUTE')
		AND has_function_privilege(session_user,'routegate_dispatch.confirm_held_removal(uuid,jsonb,bytea,bytea)','EXECUTE')
		AND has_column_privilege(session_user,'routegate_dispatch.removal_recovery_approvals','decision','INSERT')
		AND has_function_privilege(session_user,'routegate_dispatch.lock_held_server(uuid)','EXECUTE')
		AND has_function_privilege(session_user,'routegate_dispatch.lock_held_preparation(uuid,uuid,uuid)','EXECUTE')
		AND has_function_privilege(session_user,'routegate_dispatch.lock_held_subject(uuid,uuid)','EXECUTE')
		AND has_function_privilege(session_user,'routegate_dispatch.lock_held_retirement(uuid)','EXECUTE')
		AND NOT has_column_privilege(session_user,'public.agents','token_hash','SELECT')
		AND NOT has_column_privilege(session_user,'public.auth_sessions','token_hash','SELECT')
		AND NOT EXISTS (
			SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
			WHERE n.nspname='routegate_dispatch' AND p.prosecdef
			AND p.oid NOT IN ('routegate_dispatch.lock_held_server(uuid)'::regprocedure,
				'routegate_dispatch.lock_held_preparation(uuid,uuid,uuid)'::regprocedure,
				'routegate_dispatch.lock_held_subject(uuid,uuid)'::regprocedure,
				'routegate_dispatch.lock_held_retirement(uuid)'::regprocedure,
				'routegate_dispatch.issue_held_removal(uuid,uuid,integer,bytea,uuid,uuid,uuid,uuid,uuid,bytea,bytea)'::regprocedure,
				'routegate_dispatch.confirm_held_removal(uuid,jsonb,bytea,bytea)'::regprocedure)
			AND has_function_privilege(session_user,p.oid,'EXECUTE')
		)`).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("invalid held removal Coordinator privileges")
	}
	return nil
}

// CheckHeldExchangeLogin verifies that the Agent exchange can record evidence
// and cannot call the protected Coordinator writers.
func CheckHeldExchangeLogin(ctx context.Context, pool runtimeAdmissionQuerier) error {
	if err := checkHeldServiceLogin(ctx, pool, []string{"removal_claims", "removal_results", "removal_recovery_observations"}); err != nil {
		return err
	}
	var allowed bool
	err := pool.QueryRow(ctx, `SELECT
		has_function_privilege(session_user,'routegate_dispatch.lock_exchange_agent(text)','EXECUTE')
		AND has_function_privilege(session_user,'routegate_dispatch.lock_held_subject(uuid,uuid)','EXECUTE')
		AND has_column_privilege(session_user,'routegate_dispatch.removal_claims','delivery_expires_at','INSERT')
		AND has_column_privilege(session_user,'routegate_dispatch.removal_results','evidence','INSERT')
		AND has_column_privilege(session_user,'routegate_dispatch.removal_recovery_observations','observation','INSERT')
		AND has_column_privilege(session_user,'routegate_dispatch.confirmed_removals','operation_id','SELECT')
		AND NOT has_column_privilege(session_user,'public.agents','token_hash','SELECT')
		AND NOT has_column_privilege(session_user,'public.auth_sessions','token_hash','SELECT')
		AND NOT EXISTS (
			SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
			WHERE n.nspname='routegate_dispatch' AND p.prosecdef
			AND p.oid NOT IN ('routegate_dispatch.lock_exchange_agent(text)'::regprocedure,
				'routegate_dispatch.lock_held_subject(uuid,uuid)'::regprocedure)
			AND has_function_privilege(session_user,p.oid,'EXECUTE')
		)`).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("invalid held Agent exchange privileges")
	}
	return nil
}

func checkHeldServiceLogin(ctx context.Context, pool runtimeAdmissionQuerier, insertTables []string) error {
	if err := CheckExternalMigrationRuntimeRole(ctx, pool); err != nil {
		return err
	}
	var allowed bool
	err := pool.QueryRow(ctx, `SELECT
		has_schema_privilege(session_user,'routegate_dispatch','USAGE')
		AND NOT has_schema_privilege(session_user,'routegate_dispatch','CREATE')
		AND NOT EXISTS (SELECT 1 FROM pg_roles r
			WHERE r.rolname<>session_user AND pg_has_role(session_user,r.oid,'MEMBER'))
		AND NOT EXISTS (
			SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname IN ('public','routegate_dispatch') AND CASE
				WHEN c.relkind IN ('r','p','v','m','f') THEN
					has_table_privilege(session_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
					OR has_any_column_privilege(session_user,c.oid,'UPDATE,REFERENCES')
					OR ((n.nspname<>'routegate_dispatch' OR NOT c.relname=ANY($1::text[]))
						AND has_any_column_privilege(session_user,c.oid,'INSERT'))
				WHEN c.relkind='S' THEN has_sequence_privilege(session_user,c.oid,'USAGE,UPDATE')
				ELSE false END
		)`, insertTables).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return fmt.Errorf("invalid protected revocation service privileges")
	}
	return nil
}
