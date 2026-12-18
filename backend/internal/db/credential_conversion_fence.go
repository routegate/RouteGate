package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// requireCredentialConversionFence checks the old identity using a fresh,
// read-only transaction on a dedicated administrative connection to the
// independently identified target. The caller must serialize administrative
// changes to the target and control alternate privileged identities. A
// successful observation neither performs recovery nor permits service start.
func requireCredentialConversionFence(ctx context.Context, conn *pgx.Conn, roleOID uint32, roleName string, databaseOID uint32, databaseName string) error {
	if conn.PgConn().TxStatus() != 'I' {
		return errors.New("credential conversion requires an idle administrative connection")
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("start credential conversion fence check: %w", err)
	}
	defer tx.Rollback(ctx)

	if err := inspectCredentialConversionFence(ctx, tx, roleOID, roleName, databaseOID, databaseName); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func inspectCredentialConversionFence(ctx context.Context, tx pgx.Tx, roleOID uint32, roleName string, databaseOID uint32, databaseName string) error {
	if roleOID == 0 || roleName == "" || databaseOID == 0 || databaseName == "" {
		return errors.New("credential conversion requires pinned role and database identities")
	}

	var correctDatabase, canObserve, roleFound, canLogin bool
	var sessions int64
	err := tx.QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE oid=$3::oid AND datname=$4 AND datname=current_database()),
 pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE'),
 EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=$1::oid AND rolname=$2),
 EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE oid=$1::oid AND rolname=$2 AND rolcanlogin),
 (SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usesysid=$1::oid)`,
		roleOID, roleName, databaseOID, databaseName).Scan(&correctDatabase, &canObserve, &roleFound, &canLogin, &sessions)
	if err != nil {
		return fmt.Errorf("inspect credential conversion fence: %w", err)
	}
	switch {
	case !correctDatabase:
		return errors.New("credential conversion connection is not on the pinned database")
	case !canObserve:
		return errors.New("credential conversion requires cluster-wide session visibility")
	case !roleFound:
		return errors.New("credential conversion role identity missing or changed")
	case canLogin:
		return errors.New("credential conversion old role still allows login")
	case sessions != 0:
		return fmt.Errorf("credential conversion old role still has %d sessions", sessions)
	}
	if err := RequireNoCredentialConversionMembers(ctx, tx, roleOID, roleName); err != nil {
		return err
	}
	if err := RequireNoCredentialConversionPrepared(ctx, tx, roleOID, roleName, databaseOID, databaseName); err != nil {
		return err
	}
	return nil
}
