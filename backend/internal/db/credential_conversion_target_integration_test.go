package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestCredentialConversionDatabaseIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	primaryURL, admin := credentialConversionTestConnection(t, ctx)
	otherURL, otherAdmin := credentialConversionTestConnectionAt(t, ctx, "ROUTEGATE_TEST_CREDENTIAL_CONVERSION_OTHER_DATABASE_URL")
	var systemIdentifier, otherIdentifier string
	controlID := `SELECT system_identifier::text FROM pg_catalog.pg_control_system()`
	if err := admin.QueryRow(ctx, controlID).Scan(&systemIdentifier); err != nil {
		t.Fatal(err)
	}
	if err := otherAdmin.QueryRow(ctx, controlID).Scan(&otherIdentifier); err != nil {
		t.Fatal(err)
	}
	if systemIdentifier == otherIdentifier {
		t.Fatal("database target test requires two independently initialized clusters")
	}

	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(random[:])
	suffix := hex.EncodeToString(random[:8])
	const database, migrations = "routegate_conversion_ci", "../../migrations"
	old, runtimeName := "rg140_target_old_"+suffix, "rg140_target_runtime_"+suffix
	runSQL := func(conn *pgx.Conn, sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	connect := func(url, name, dbName string) *pgx.Conn {
		t.Helper()
		cfg, err := pgx.ParseConfig(url)
		if err != nil {
			t.Fatal(err)
		}
		cfg.User, cfg.Password, cfg.Database = name, password, dbName
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	oldIdent := pgx.Identifier{old}.Sanitize()
	runSQL(admin, "CREATE ROLE "+oldIdent+" LOGIN")
	runSQL(otherAdmin, "CREATE ROLE "+oldIdent+" LOGIN")
	runtimeIdent := pgx.Identifier{runtimeName}.Sanitize()
	// This stand-in can connect under the same database and role names, but
	// cannot hold a lock visible on the administrative cluster.
	runSQL(otherAdmin, "CREATE ROLE "+runtimeIdent+" LOGIN PASSWORD '"+password+"'")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	owner, err := Connect(ctx, primaryURL, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := Migrate(ctx, owner, migrations, logger); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionRuntimeLogin(ctx, owner, runtimeName, password); err != nil {
		t.Fatal(err)
	}
	runtime := connect(primaryURL, runtimeName, database)
	otherRuntime := connect(otherURL, runtimeName, database)
	wrongDatabase := connect(primaryURL, runtimeName, "postgres")

	target, err := readCredentialConversionTarget(ctx, admin, old, runtimeName)
	if err != nil {
		t.Fatal(err)
	}
	if target.SystemIdentifier != systemIdentifier || target.DatabaseName != database ||
		target.OldRoleName != old || target.RuntimeRoleName != runtimeName {
		t.Fatal("captured the wrong PostgreSQL target")
	}
	if err := VerifyCredentialConversionDatabase(ctx, admin, runtime, target, migrations); err == nil ||
		!strings.Contains(err.Error(), "still allows login") {
		t.Fatalf("captured a target but passed recovery before old login was fenced: %v", err)
	}
	runSQL(admin, "ALTER ROLE "+oldIdent+" NOLOGIN")

	assertNoProbeLocks := func(connection *pgx.Conn) {
		t.Helper()
		var count int
		if err := connection.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_locks
 WHERE locktype='advisory' AND pid=pg_catalog.pg_backend_pid()`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("runtime transaction or probe lock leaked: count=%d err=%v", count, err)
		}
	}
	if err := VerifyCredentialConversionDatabase(ctx, admin, runtime, target, migrations); err != nil {
		t.Fatal("matching primary and provisioned runtime login refused", err)
	}
	assertNoProbeLocks(runtime)

	for _, scenario := range []struct {
		name    string
		admin   *pgx.Conn
		runtime *pgx.Conn
		change  func(*CredentialConversionTarget)
		want    string
	}{
		{name: "other cluster with matching database and login names", admin: admin, runtime: otherRuntime,
			want: "runtime backend is not on the pinned primary database"},
		{name: "same primary, wrong database", admin: admin, runtime: wrongDatabase,
			want: "runtime backend is not on the pinned primary database"},
		{name: "administration on other primary", admin: otherAdmin, runtime: otherRuntime,
			want: "administrative connection is not on the pinned primary"},
		{name: "wrong runtime role OID", admin: admin, runtime: runtime,
			change: func(target *CredentialConversionTarget) { target.RuntimeRoleOID++ },
			want:   "pinned role identity changed"},
		{name: "wrong database OID", admin: admin, runtime: runtime,
			change: func(target *CredentialConversionTarget) { target.DatabaseOID++ },
			want:   "connection is not on the pinned database"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			want := target
			if scenario.change != nil {
				scenario.change(&want)
			}
			err := VerifyCredentialConversionDatabase(ctx, scenario.admin, scenario.runtime, want, migrations)
			if err == nil || !strings.Contains(err.Error(), scenario.want) {
				t.Fatalf("expected %q, got %v", scenario.want, err)
			}
			assertNoProbeLocks(scenario.runtime)
		})
	}

	if migrator := os.Getenv("ROUTEGATE_TEST_CREDENTIAL_RECOVERY_MIGRATOR"); migrator != "" {
		runtimeURL, err := url.Parse(primaryURL)
		if err != nil {
			t.Fatal("could not parse disposable runtime URL")
		}
		runtimeURL.User = url.UserPassword(runtimeName, password)
		payload, err := json.Marshal(map[string]any{
			"target": target, "migrator": migrator, "admin_url": primaryURL,
			"wrong_admin_url": otherURL, "runtime_url": runtimeURL.String(),
		})
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, "/usr/bin/python3", "-m", "scripts.exercise_credential_recovery")
		command.Dir = "../../.."
		command.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		command.Stdin = bytes.NewReader(payload)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("credential recovery rehearsal: %v: %s", err, output)
		} else {
			t.Log(string(output))
		}
	}

	runSQL(admin, "REVOKE SELECT ON public.schema_migrations FROM "+runtimeIdent)
	if err := VerifyCredentialConversionDatabase(ctx, admin, runtime, target, migrations); !errors.Is(err, ErrExternalMigrationIncomplete) {
		t.Fatalf("same target with unreadable migration journal accepted: %v", err)
	}
	assertNoProbeLocks(runtime)

	runSQL(admin, "DROP ROLE "+oldIdent)
	runSQL(admin, "CREATE ROLE "+oldIdent+" NOLOGIN")
	if err := VerifyCredentialConversionDatabase(ctx, admin, runtime, target, migrations); err == nil ||
		!strings.Contains(err.Error(), "pinned role identity changed") {
		t.Fatalf("same-name replacement of the original old role accepted: %v", err)
	}
	t.Log("pinned runtime accepted; other cluster, wrong database and recreated role rejected; runtime probe released")
}
