package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Each scenario owns a fresh database on the disposable PostgreSQL service.
// The administrative connection provisions logins and never serves requests.
func newHeldRealityDatabase(t *testing.T, migrator string) (*pgxpool.Pool, *pgxpool.Pool, string, string) {
	t.Helper()
	bootstrap, err := url.Parse(os.Getenv("ROUTEGATE_TEST_DATABASE_URL"))
	if err != nil || bootstrap.Path != "/routegate_ci" || bootstrap.User == nil {
		t.Fatal("requires the disposable routegate_ci PostgreSQL service")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	admin, err := Connect(ctx, bootstrap.String(), logger)
	if err != nil {
		t.Fatal("connect disposable PostgreSQL administrator", err)
	}
	t.Cleanup(admin.Close)
	var raw [40]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(raw[:8])
	password := hex.EncodeToString(raw[8:])
	role := "rg140_reality_owner_" + suffix
	database := "rg140_reality_db_" + suffix
	roleSQL := pgx.Identifier{role}.Sanitize()
	databaseSQL := pgx.Identifier{database}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+roleSQL+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
		t.Fatal("create disposable database owner", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP ROLE "+roleSQL); err != nil {
			t.Error(err)
		}
	})
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := enableProvisionedRoleLogin(ctx, tx, roleSQL, password); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+databaseSQL+" OWNER "+roleSQL); err != nil {
		t.Fatal("create disposable Reality database", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+databaseSQL); err != nil {
			t.Error(err)
		}
	})
	adminURL := *bootstrap
	adminURL.Path = "/" + database
	ownerURL := adminURL
	ownerURL.User = url.UserPassword(role, password)
	init := exec.CommandContext(ctx, migrator, "--initialize-schema")
	init.Dir = "../.."
	init.Env = []string{"ROUTEGATE_MIGRATOR_DATABASE_URL=" + ownerURL.String()}
	if err := init.Run(); err != nil {
		t.Fatal("dedicated migrator failed to initialize the isolated database", err)
	}
	ownerPool, err := Connect(ctx, ownerURL.String(), logger)
	if err != nil {
		t.Fatal("connect isolated database owner", err)
	}
	t.Cleanup(ownerPool.Close)
	adminPool, err := Connect(ctx, adminURL.String(), logger)
	if err != nil {
		t.Fatal("connect administrator to the isolated database", err)
	}
	t.Cleanup(adminPool.Close)
	var restricted bool
	if err := ownerPool.QueryRow(ctx, `SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname=session_user`).Scan(&restricted); err != nil || !restricted {
		t.Fatal("isolated database owner has elevated PostgreSQL privileges", err)
	}
	return ownerPool, adminPool, ownerURL.String(), adminURL.String()
}

func provisionRealityLogin(ctx context.Context, migrator, adminURL string, args ...string) func(string, string) error {
	return func(role, password string) error {
		options := append([]string{args[0], role}, args[1:]...)
		cmd := exec.CommandContext(ctx, migrator, options...)
		cmd.Dir = "../.."
		cmd.Env = []string{"ROUTEGATE_MIGRATOR_DATABASE_URL=" + adminURL}
		cmd.Stdin = strings.NewReader(password + "\n")
		return cmd.Run()
	}
}
