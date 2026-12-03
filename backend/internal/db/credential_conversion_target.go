package db

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type credentialConversionTarget struct {
	systemIdentifier string
	databaseName     string
	databaseOID      uint32
	oldRoleName      string
	oldRoleOID       uint32
	runtimeRoleName  string
	runtimeRoleOID   uint32
}

// verifyCredentialConversionDatabase checks a trusted target and the two
// dedicated connections used for recovery. It checks the old-role fence and
// runs ordinary runtime admission on the same connection whose identity was
// verified. The caller keeps the host lock and excludes concurrent changes
// to roles, schema, routing and local files throughout recovery.
func verifyCredentialConversionDatabase(ctx context.Context, admin, runtime *pgx.Conn, target credentialConversionTarget, migrationsDir string) error {
	if target.systemIdentifier == "" || target.databaseOID == 0 || target.databaseName == "" ||
		target.oldRoleOID == 0 || target.oldRoleName == "" || target.runtimeRoleOID == 0 ||
		target.runtimeRoleName == "" || target.oldRoleOID == target.runtimeRoleOID ||
		target.oldRoleName == target.runtimeRoleName {
		return errors.New("credential conversion requires pinned cluster, database and distinct role identities")
	}
	if admin == runtime || admin.PgConn().TxStatus() != 'I' || runtime.PgConn().TxStatus() != 'I' {
		return errors.New("credential conversion requires separate idle connections")
	}

	administrative, err := admin.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return fmt.Errorf("start credential conversion administrative check: %w", err)
	}
	defer administrative.Rollback(ctx)

	var correctPrimary, independentAdmin bool
	err = administrative.QueryRow(ctx, `SELECT
 (SELECT system_identifier::text FROM pg_catalog.pg_control_system())=$1
     AND NOT pg_catalog.pg_is_in_recovery(),
 session_user=current_user AND session_user NOT IN ($2, $3)`,
		target.systemIdentifier, target.oldRoleName, target.runtimeRoleName).Scan(&correctPrimary, &independentAdmin)
	if err != nil {
		return fmt.Errorf("inspect credential conversion primary: %w", err)
	}
	if !correctPrimary || !independentAdmin {
		return errors.New("credential conversion administrative connection is not on the pinned primary with an independent login")
	}
	if err := inspectCredentialConversionFence(ctx, administrative, target.oldRoleOID, target.oldRoleName, target.databaseOID, target.databaseName); err != nil {
		return err
	}

	application, err := runtime.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return fmt.Errorf("start credential conversion runtime check: %w", err)
	}
	defer application.Rollback(ctx)

	if err := requireCredentialConversionRuntimeBackend(ctx, administrative, application, target); err != nil {
		return err
	}
	if err := CheckExternalMigrationRuntime(ctx, application, migrationsDir); err != nil {
		return err
	}
	// End the probe transaction explicitly before reporting success. On error
	// deferred rollback also releases the transaction-scoped advisory lock.
	if err := application.Rollback(ctx); err != nil {
		return fmt.Errorf("release credential conversion runtime probe: %w", err)
	}
	return administrative.Commit(ctx)
}

func requireCredentialConversionRuntimeBackend(ctx context.Context, admin, runtime pgx.Tx, target credentialConversionTarget) error {
	// Database/role OIDs can repeat on another server. A random transaction
	// lock is visible in pg_locks only on the server holding that live backend.
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("generate credential conversion runtime probe: %w", err)
	}
	key := binary.BigEndian.Uint64(random[:])
	var pid int32
	var locked bool
	if err := runtime.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid(), pg_catalog.pg_try_advisory_xact_lock($1)`, int64(key)).Scan(&pid, &locked); err != nil {
		return fmt.Errorf("establish credential conversion runtime probe: %w", err)
	}
	if !locked {
		return errors.New("credential conversion runtime probe lock unavailable")
	}

	var observed bool
	err := admin.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_locks l
 JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid AND a.datid=l.database
 WHERE l.locktype='advisory' AND l.granted AND l.mode='ExclusiveLock'
   AND l.objsubid=1 AND l.classid=$1::oid AND l.objid=$2::oid
   AND l.pid=$3 AND l.database=$4::oid AND a.datname=$5
   AND a.usesysid=$6::oid AND a.usename=$7
)`, uint32(key>>32), uint32(key), pid, target.databaseOID, target.databaseName,
		target.runtimeRoleOID, target.runtimeRoleName).Scan(&observed)
	if err != nil {
		return fmt.Errorf("inspect credential conversion runtime probe: %w", err)
	}
	if !observed {
		return errors.New("credential conversion runtime backend is not on the pinned primary database under the pinned login")
	}
	return nil
}
