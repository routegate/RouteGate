package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExternalMigrationURLSeparation(t *testing.T) {
	const migrator="postgres://rg_migrator:test@127.0.0.1:5432/routegate_ci?sslmode=disable"
	const runtime="postgres://rg_runtime:test@127.0.0.1:5432/routegate_ci?sslmode=disable"
	if err:=ValidateDedicatedMigrationURLs(migrator,runtime);err!=nil {
		t.Fatal("distinct connections to same disposable database refused",err)
	}
	if err := ValidateDedicatedMigrationURLs(
		strings.Replace(migrator, "sslmode=disable", "sslmode=prefer", 1),
		runtime,
	); err != nil {
		t.Fatal("TLS fallback on the same endpoint refused", err)
	}
	for _,tc:=range []struct{name string;migrator,runtime string}{
		{"missing_migrator","",runtime},
		{"missing_runtime",migrator,""},
		{"same_role",migrator,migrator},
		{"other_database",migrator,"postgres://rg_runtime:test@127.0.0.1:5432/other_db?sslmode=disable"},
		{"other_port",migrator,"postgres://rg_runtime:test@127.0.0.1:5433/routegate_ci?sslmode=disable"},
		{"other_host",migrator,"postgres://rg_runtime:test@other.internal:5432/routegate_ci?sslmode=disable"},
		{"runtime_fallback_host",migrator,"postgres://rg_runtime:test@127.0.0.1:5432,other.internal:5432/routegate_ci?sslmode=disable"},
		{"migrator_fallback_port","postgres://rg_migrator:test@127.0.0.1:5432,127.0.0.1:5433/routegate_ci?sslmode=disable",runtime},
		{"malformed",migrator,"not a database URL"},
	} {
		t.Run(tc.name,func(t *testing.T){
			if err:=ValidateDedicatedMigrationURLs(tc.migrator,tc.runtime);!errors.Is(err,ErrUnseparatedMigrationCredentials){
				t.Fatal("unsafe external migration connection pair accepted",err)
			}
		})
	}
}

func TestExternalMigrationReadOnlySchemaPreflight(t *testing.T) {
	ctx,pool,done:=setupAppliedSettingsTest(t)
	defer done()
	// The ordinary migration test pool owns the disposable database: an
	// external-mode Manager must refuse it even when dispatch SQL is absent.
	if err:=CheckExternalMigrationRuntimeRole(ctx,pool);!errors.Is(err,ErrUnsafeExternalMigrationRuntimeRole) {
		t.Fatal("external role preflight accepted ordinary database owner",err)
	}
	if err:=RequireAppliedMigrations(ctx,pool,"../../migrations");err!=nil {
		t.Fatal("fully migrated schema failed read-only inspection",err)
	}
	dir:=t.TempDir()
	if err:=os.WriteFile(filepath.Join(dir,"000171_missing_held_dispatch.up.sql"),
		[]byte("SELECT 1;"),0600);err!=nil {t.Fatal(err)}
	if err:=RequireAppliedMigrations(ctx,pool,dir);!errors.Is(err,ErrExternalMigrationIncomplete) ||
		!strings.Contains(err.Error(),"unapplied 000171_missing_held_dispatch") {
		t.Fatal("pending migration did not block external-mode runtime",err)
	}
	if err:=RequireAppliedMigrations(ctx,pool,t.TempDir());!errors.Is(err,ErrExternalMigrationIncomplete){
		t.Fatal("empty migration directory unexpectedly permitted",err)
	}
}

// PostgreSQL resolves unqualified table names using search_path and may put
// pg_temp before public. An opt-in external runtime must inspect the real
// migration ledger even if a connection has a shadowing temporary table.
func TestExternalMigrationRejectsShadowedLedgerLookup(t *testing.T) {
	ctx,pool,done:=setupAppliedSettingsTest(t)
	defer done()
	cfg:=pool.Config()
	cfg.MinConns=0
	cfg.MaxConns=1
	cfg.AfterConnect=func(ctx context.Context,conn *pgx.Conn) error {
		if _,err:=conn.Exec(ctx,`CREATE TEMP TABLE schema_migrations (version text)`);err!=nil {
			return err
		}
		_,err:=conn.Exec(ctx,`INSERT INTO schema_migrations(version) VALUES ('forged_temporary_history')`)
		return err
	}
	shadow,err:=pgxpool.NewWithConfig(ctx,cfg)
	if err!=nil {t.Fatal(err)}
	defer shadow.Close()
	var forged string
	if err=shadow.QueryRow(ctx,`SELECT version FROM schema_migrations`).Scan(&forged);err!=nil || forged!="forged_temporary_history" {
		t.Fatal("temporary migration ledger did not shadow the search path",err)
	}
	if err=RequireAppliedMigrations(ctx,shadow,"../../migrations");err!=nil {
		t.Fatal("external readiness used shadowed rather than public migration history",err)
	}
	// SchemaVersionRepository must read the same public ledger, not the
	// attacker-controlled pg_temp table on this pooled connection.
	version,err:=NewSchemaVersionRepository(shadow).AppliedSchemaVersion(ctx)
	if err!=nil {t.Fatal(err)}
	if version=="" || version=="forged_temporary_history" {
		t.Fatalf("applied schema version came from shadowed or empty ledger: %q",version)
	}

	// The same pooled connection must not redirect migration ledger writes
	// or the already-applied lookup to the forged pg_temp table either.
	if err=Migrate(ctx,shadow,"../../migrations",slog.Default());err!=nil {
		t.Fatal("migrator used shadowed rather than public migration history",err)
	}
	if err=RequireAppliedMigrations(ctx,shadow,"../../migrations");err!=nil {
		t.Fatal("migration ledger changed after shadowed-session rehearsal",err)
	}
}

func TestExternalMigrationPublishedSchemaUpgrade(t *testing.T) {
	databaseURL := os.Getenv("ROUTEGATE_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	t.Setenv("RG_UPDATE_LOCK_FILE", filepath.Join(t.TempDir(), "host-update.lock"))
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := Connect(ctx, databaseURL, logger)
	if err != nil {
		t.Fatal("connect to disposable PostgreSQL", err)
	}
	defer pool.Close()
	var database string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&database); err != nil || database != "routegate_ci" {
		t.Fatal("published schema rehearsal requires routegate_ci", err)
	}
	resetPublicSchema(t, ctx, pool)

	const migrations = "../../migrations"
	versions := NewSchemaVersionRepository(pool)
	apply := func(dir, want string) {
		t.Helper()
		if err := Migrate(ctx, pool, dir, logger); err != nil {
			t.Fatalf("migrate to %s: %v", want, err)
		}
		if err := RequireAppliedMigrations(ctx, pool, dir); err != nil {
			t.Fatalf("inspect migration history at %s: %v", want, err)
		}
		if got, err := versions.AppliedSchemaVersion(ctx); err != nil || got != want {
			t.Fatalf("applied version = %q, want %q: %v", got, want, err)
		}
	}
	// v0.1.0 ended at 104 and v0.2.0-rc.2 ended at 155.
	apply(copyMigrationsBefore(t, migrations, "000105"), "000104_vpn_core_installation_jobs")
	const email = "release-upgrade@installer.invalid"
	const displayName = "Existing release account"
	var userID string
	if err := pool.QueryRow(ctx, `INSERT INTO public.users(email,password_hash,display_name)
VALUES ($1,'disposable-release-upgrade-placeholder',$2) RETURNING id::text`, email, displayName).Scan(&userID); err != nil {
		t.Fatal("seed existing release account", err)
	}
	const releaseVersion = "000155_config_apply_trigger_invariant_repair"
	releaseMigrations := copyMigrationsBefore(t, migrations, "000156")
	apply(releaseMigrations, releaseVersion)
	systemdRollback := os.Getenv("ROUTEGATE_TEST_SYSTEMD_ROLLBACK") == "1"
	var releaseAgentID string
	agentToken := "rg_agent_" + strings.Repeat("A", 43) // Only for the disposable routegate_ci database.
	if systemdRollback {
		digest := sha256.Sum256([]byte(agentToken))
		if err := pool.QueryRow(ctx, `
WITH node AS (
    INSERT INTO servers (name, status) VALUES ('Release rollback rehearsal', 'active') RETURNING id
)
INSERT INTO agents (server_id, agent_version, token_hash, status, last_seen_at)
SELECT id, 'pre-rollback', $1, 'registered', NULL FROM node
RETURNING id::text`, hex.EncodeToString(digest[:])).Scan(&releaseAgentID); err != nil {
			t.Fatal("seed disposable release Agent before snapshot", err)
		}
	}
	backupDir := t.TempDir()
	dump := exec.CommandContext(ctx, "pg_dump", "--format=custom",
		"--file", filepath.Join(backupDir, "routegate.pgdump"), "--dbname", databaseURL)
	if out, err := dump.CombinedOutput(); err != nil {
		t.Fatalf("dump published PostgreSQL schema: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "manager.env"),
		[]byte("ROUTEGATE_DATABASE_MIGRATION_MODE=startup\n"), 0600); err != nil {
		t.Fatal(err)
	}
	apply(migrations, "000170_credential_removal_dispatch_stages")

	var actualEmail, actualName string
	if err := pool.QueryRow(ctx, `SELECT email,display_name FROM public.users WHERE id=$1::uuid`, userID).
		Scan(&actualEmail, &actualName); err != nil || actualEmail != email || actualName != displayName {
		t.Fatal("existing release account changed during schema upgrade", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE public.users SET display_name='Changed after upgrade' WHERE id=$1::uuid`, userID); err != nil {
		t.Fatal(err)
	}

	const deployScript = "../../../scripts/deploy-production-like-bundle.sh"
	downgrade := func(dir string) ([]byte, error) {
		return exec.CommandContext(ctx, "bash", "-e", "-c",
			`source "$1"; rg_update_downgrade_schema "$2" "$3" "$4" bash "$5" --run-down-migration`,
			"routegate-test", "../../../scripts/routegate-update-core.sh",
			databaseURL, releaseVersion, dir, deployScript).CombinedOutput()
	}
	incomplete := t.TempDir()
	newest := "000170_credential_removal_dispatch_stages.down.sql"
	sql, err := os.ReadFile(filepath.Join(migrations, newest))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incomplete, newest), sql, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := downgrade(incomplete); err == nil || !strings.Contains(string(out), "missing safe down migration") {
		t.Fatalf("incomplete rollback range was not refused: %v\n%s", err, out)
	}
	if got, err := versions.AppliedSchemaVersion(ctx); err != nil || got != strings.TrimSuffix(newest, ".down.sql") {
		t.Fatalf("incomplete rollback changed the schema: %q: %v", got, err)
	}
	if out, err := downgrade(migrations); err != nil {
		t.Fatalf("downgrade published PostgreSQL schema: %v\n%s", err, out)
	}
	if got, err := versions.AppliedSchemaVersion(ctx); err != nil || got != releaseVersion {
		t.Fatalf("downgraded version = %q, want %q: %v", got, releaseVersion, err)
	}
	if testTableExists(t, ctx, pool, "vpn_credential_removal_dispatch_stages") {
		t.Fatal("schema 170 table survived the down migrations")
	}

	if systemdRollback {
		if os.Getenv("GITHUB_ACTIONS") != "true" {
			t.Fatal("systemd rollback rehearsal requires a disposable GitHub runner")
		}
		pgRestore, err := exec.LookPath("pg_restore")
		if err != nil {
			t.Fatal("locate matching PostgreSQL restore client", err)
		}
		releaseBundle := os.Getenv("ROUTEGATE_TEST_ROLLBACK_RELEASE")
		if releaseBundle == "" {
			t.Fatal("systemd rollback rehearsal requires the verified published release bundle")
		}
		candidate := os.Getenv("ROUTEGATE_TEST_ROLLBACK_CANDIDATE")
		proxy := os.Getenv("ROUTEGATE_TEST_ROLLBACK_PROXY")
		if candidate == "" || proxy == "" {
			t.Fatal("systemd rollback rehearsal requires candidate binaries and the verified sing-box fixture")
		}
		agentConfig := filepath.Join(backupDir, "release-agent.yaml")
		if err := os.WriteFile(agentConfig, []byte("agent_token: "+agentToken+"\n"), 0600); err != nil {
			t.Fatal("write disposable Agent token", err)
		}
		for _, role := range []string{"management", "hybrid", "release"} {
			if _, err := pool.Exec(ctx, `UPDATE public.users SET display_name='Changed before systemd rollback' WHERE id=$1::uuid`, userID); err != nil {
				t.Fatal("change account before systemd restore", err)
			}
			restore := exec.CommandContext(ctx, "sudo", "-n", "env", "GITHUB_ACTIONS=true", "bash",
				"../../../scripts/test-management-rollback-systemd.sh", filepath.Dir(pgRestore),
				filepath.Join(backupDir, "routegate.pgdump"), databaseURL, role, releaseBundle, agentConfig, candidate, proxy, releaseVersion,
				"000170_credential_removal_dispatch_stages")
			if out, err := restore.CombinedOutput(); err != nil {
				t.Fatalf("%s systemd rollback: %v\n%s", role, err, out)
			}
			if err := pool.QueryRow(ctx, `SELECT display_name FROM public.users WHERE id=$1::uuid`, userID).
				Scan(&actualName); err != nil || actualName != displayName {
				t.Fatalf("%s rollback did not restore original account data: %v", role, err)
			}
			if role == "release" {
				var accepted bool
				if err := pool.QueryRow(ctx, `SELECT status = 'online' AND last_seen_at IS NOT NULL
FROM agents WHERE id=$1::uuid`, releaseAgentID).Scan(&accepted); err != nil || !accepted {
					t.Fatalf("restored release Manager did not persist the Agent heartbeat: %v", err)
				}
			}
			t.Logf("%s systemd rollback passed", role)
			if role == "release" {
				t.Log("published-to-candidate Hybrid upgrade and TERM rollback passed while the sing-box stream stayed open")
			}
		}
	} else {
		restore := exec.CommandContext(ctx, "bash", "-e", "-c",
			`source "$1"; rg_update_restore_database "$2" "$3"`, "routegate-test",
			"../../../scripts/routegate-update-core.sh", backupDir, databaseURL)
		if out, err := restore.CombinedOutput(); err != nil {
			t.Fatalf("restore published PostgreSQL snapshot: %v\n%s", err, out)
		}
	}
	if testTableExists(t, ctx, pool, "vpn_credential_removal_dispatch_stages") {
		t.Fatal("candidate schema leaked past the systemd rollback")
	}
	if err := RequireAppliedMigrations(ctx, pool, releaseMigrations); err != nil {
		t.Fatal("restored migration history did not match the published release", err)
	}
	if err := pool.QueryRow(ctx, `SELECT display_name FROM public.users WHERE id=$1::uuid`, userID).
		Scan(&actualName); err != nil || actualName != displayName {
		t.Fatal("published snapshot did not restore the original account data", err)
	}
}
