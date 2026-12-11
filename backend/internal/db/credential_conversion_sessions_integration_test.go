package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Keep privileged fixture writes on the separately provisioned database.
func credentialConversionTestConnection(t *testing.T, ctx context.Context) (string, *pgx.Conn) {
	t.Helper()
	return credentialConversionTestConnectionAt(t, ctx, "ROUTEGATE_TEST_CREDENTIAL_CONVERSION_DATABASE_URL")
}

func credentialConversionTestConnectionAt(t *testing.T, ctx context.Context, env string) (string, *pgx.Conn) {
	t.Helper()
	url := os.Getenv(env)
	if url == "" {
		t.Skip("requires an isolated routegate_conversion_ci database")
	}
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var database string
	if err := admin.QueryRow(ctx, "SELECT current_database()").Scan(&database); err != nil || database != "routegate_conversion_ci" {
		t.Fatalf("credential conversion fixture is not routegate_conversion_ci: %v", err)
	}
	return url, admin
}

// This is a disposable SQL rehearsal, not an installed-host conversion helper.
// No existing application role, password, schema or service is changed.
func TestCredentialConversionSessionFence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	url, admin := credentialConversionTestConnection(t, ctx)
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(random[:])
	old, other := "rg140_old_"+suffix, "rg140_other_"+suffix
	password := suffix // Disposable credentials, never logged or persisted.
	exec := func(c *pgx.Conn, sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{old, other} {
		exec(admin, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" LOGIN PASSWORD '"+password+"'")
		defer func(name string) {
			cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			if _, err := admin.Exec(cleanup, "DROP ROLE "+pgx.Identifier{name}.Sanitize()); err != nil {
				t.Errorf("remove disposable role: %v", err)
			}
		}(name)
	}
	connect := func(name, database string) (*pgx.Conn, error) {
		cfg, err := pgx.ParseConfig(url)
		if err != nil {
			return nil, err
		}
		cfg.User, cfg.Password, cfg.Database = name, password, database
		return pgx.ConnectConfig(ctx, cfg)
	}
	mustConnect := func(name, database string) *pgx.Conn {
		t.Helper()
		c, err := connect(name, database)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const database = "routegate_conversion_ci"
	idle := mustConnect(old, "postgres")
	defer idle.Close(context.Background())
	transaction := mustConnect(old, database)
	defer transaction.Close(context.Background())
	control := mustConnect(other, database)
	defer control.Close(context.Background())
	oldIdent := pgx.Identifier{old}.Sanitize()
	var roleOID, databaseOID uint32
	if err := admin.QueryRow(ctx, `SELECT
 (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1),
 (SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())`, old).Scan(&roleOID, &databaseOID); err != nil {
		t.Fatal(err)
	}
	checkFence := func() error {
		return requireCredentialConversionFence(ctx, admin, roleOID, old, databaseOID, database)
	}
	assertFenceError := func(want string) {
		t.Helper()
		if err := checkFence(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected fence refusal containing %q, got %v", want, err)
		}
	}
	assertFenceError("still allows login")
	if err := requireCredentialConversionFence(ctx, control, roleOID, old, databaseOID, database); err == nil ||
		!strings.Contains(err.Error(), "cluster-wide session visibility") {
		t.Fatalf("ordinary login could certify cluster session visibility: %v", err)
	}
	if err := requireCredentialConversionFence(ctx, admin, roleOID, old, databaseOID, "postgres"); err == nil ||
		!strings.Contains(err.Error(), "not on the pinned database") {
		t.Fatalf("mismatched database accepted: %v", err)
	}
	if err := requireCredentialConversionFence(ctx, admin, roleOID, other, databaseOID, database); err == nil ||
		!strings.Contains(err.Error(), "identity missing or changed") {
		t.Fatalf("mismatched role accepted: %v", err)
	}

	// An uncommitted or rolled-back NOLOGIN is not an admission fence.
	exec(admin, "BEGIN")
	exec(admin, "ALTER ROLE "+oldIdent+" NOLOGIN")
	assertFenceError("requires an idle administrative connection")
	beforeCommit := mustConnect(old, database)
	beforeCommit.Close(ctx)
	exec(admin, "ROLLBACK")
	afterRollback := mustConnect(old, database)
	afterRollback.Close(ctx)

	// Hold actual transactional work: termination must roll it back. TEMP objects
	// require no persistent schema grants or application-table changes.
	exec(transaction, "CREATE TEMP TABLE conversion_probe (id integer)")
	exec(transaction, "BEGIN")
	exec(transaction, "INSERT INTO conversion_probe VALUES (1)")
	var lockKey int64 = int64(idle.PgConn().PID())
	exec(transaction, "SELECT pg_advisory_xact_lock($1)", lockKey)
	exec(admin, "ALTER ROLE "+oldIdent+" NOLOGIN") // Autocommit before session drain.

	denied := func() {
		t.Helper()
		c, err := connect(old, database)
		if c != nil {
			c.Close(ctx)
		}
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "28000" {
			t.Fatalf("expected committed NOLOGIN denial (28000), got %v", err)
		}
	}
	denied()
	// Existing sessions survive NOLOGIN and can still execute SQL.
	exec(idle, "SELECT 1")
	exec(transaction, "INSERT INTO conversion_probe VALUES (2)")
	t.Log("committed NOLOGIN rejects fresh login but existing sessions remain usable")

	// Losing the administrative connection must not implicitly restore LOGIN.
	admin.Close(ctx)
	reconnected, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	admin = reconnected
	t.Cleanup(func() { _ = reconnected.Close(context.Background()) })
	denied()
	assertFenceError("still has 2 sessions")
	var login bool
	if err := admin.QueryRow(ctx, "SELECT rolcanlogin FROM pg_roles WHERE rolname=$1", old).Scan(&login); err != nil || login {
		t.Fatalf("NOLOGIN did not persist: login=%v err=%v", login, err)
	}

	// Scope by role OID across the cluster, not database or process name. The
	// positive timeout waits for exit; a successful signal alone is insufficient.
	rows, err := admin.Query(ctx, `SELECT pid FROM pg_stat_activity
 WHERE usesysid=(SELECT oid FROM pg_roles WHERE rolname=$1)`, old)
	if err != nil {
		t.Fatal(err)
	}
	var pids []int32
	for rows.Next() {
		var pid int32
		if err := rows.Scan(&pid); err != nil {
			t.Fatal(err)
		}
		pids = append(pids, pid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(pids) != 2 {
		t.Fatalf("expected two old-role backends, got %d", len(pids))
	}
	for _, pid := range pids {
		var terminated bool
		if err := admin.QueryRow(ctx, "SELECT pg_terminate_backend($1, 5000)", pid).Scan(&terminated); err != nil || !terminated {
			t.Fatalf("backend termination unconfirmed: %v", err)
		}
	}
	var remaining int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
 WHERE usesysid=(SELECT oid FROM pg_roles WHERE rolname=$1)`, old).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("old sessions remain: count=%d err=%v", remaining, err)
	}
	for _, c := range []*pgx.Conn{idle, transaction} {
		if _, err := c.Exec(ctx, "SELECT 1"); err == nil {
			t.Fatal("terminated session still executes SQL")
		}
	}
	var released bool
	if err := control.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", lockKey).Scan(&released); err != nil || !released {
		t.Fatalf("terminated transaction retains its lock: released=%v err=%v", released, err)
	}
	denied()
	exec(control, "SELECT 1")
	freshControl := mustConnect(other, database)
	freshControl.Close(ctx)
	t.Log("old backends exited and released transaction lock; unrelated login and session survive")
	if err := checkFence(); err != nil {
		t.Fatalf("drained old login did not pass fence: %v", err)
	}

	// A prepared transaction owned by the control login still blocks recovery
	// if it belongs to the target database, even with no old sessions left.
	prepared := "'rg140_fence_" + suffix + "'"
	exec(control, "BEGIN")
	exec(control, "SELECT 1")
	exec(control, "PREPARE TRANSACTION "+prepared)
	preparedCleared := false
	defer func() {
		if preparedCleared {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if _, err := admin.Exec(cleanup, "ROLLBACK PREPARED "+prepared); err != nil {
			t.Errorf("remove disposable prepared transaction: %v", err)
		}
	}()
	if err := checkFence(); !errors.Is(err, ErrCredentialConversionPrepared) {
		t.Fatalf("alternate owner's prepared transaction accepted: %v", err)
	}
	exec(control, "ROLLBACK PREPARED "+prepared)
	preparedCleared = true

	// Boundary counterexample: NOLOGIN does not revoke membership/SET ROLE.
	// A usesysid scan alone cannot discover this alternate authenticated identity.
	exec(admin, "GRANT "+oldIdent+" TO "+pgx.Identifier{other}.Sanitize())
	if err := checkFence(); !errors.Is(err, ErrCredentialConversionMembers) {
		t.Fatalf("incoming membership accepted: %v", err)
	}
	exec(control, "SET ROLE "+oldIdent)
	var effective, session string
	if err := control.QueryRow(ctx, "SELECT current_user, session_user").Scan(&effective, &session); err != nil || effective != old || session != other {
		t.Fatalf("membership boundary counterexample failed: %v", err)
	}
	exec(control, "RESET ROLE")
	exec(admin, "REVOKE "+oldIdent+" FROM "+pgx.Identifier{other}.Sanitize())
	t.Log("NOLOGIN is not an authority fence: another login with membership can SET ROLE")
	if err := checkFence(); err != nil {
		t.Fatalf("clean fence did not pass after membership and prepared transaction cleared: %v", err)
	}
	t.Log("read-only fence verified committed NOLOGIN, pinned identities, session drain, memberships and prepared transactions")
}
