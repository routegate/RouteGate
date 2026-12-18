package db

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// CredentialConversionTarget identifies the primary, database and roles recorded in the protected pin.
type CredentialConversionTarget struct {
	SystemIdentifier string `json:"system_identifier"`
	DatabaseName     string `json:"database_name"`
	DatabaseOID      uint32 `json:"database_oid"`
	OldRoleName      string `json:"old_role_name"`
	OldRoleOID       uint32 `json:"old_role_oid"`
	RuntimeRoleName  string `json:"runtime_role_name"`
	RuntimeRoleOID   uint32 `json:"runtime_role_oid"`
}

// readCredentialConversionTarget captures the identities for publication
// through the independently trusted administrative connection. The caller
// checks the intended database name and saves the result before cutover.
func readCredentialConversionTarget(ctx context.Context, conn credentialConversionQuerier, oldName, runtimeName string) (CredentialConversionTarget, error) {
	if oldName == "" || runtimeName == "" || oldName == runtimeName {
		return CredentialConversionTarget{}, errors.New("credential conversion requires distinct named roles")
	}
	target := CredentialConversionTarget{OldRoleName: oldName, RuntimeRoleName: runtimeName}
	var primary, independentAdmin bool
	err := conn.QueryRow(ctx, `SELECT
 (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
 NOT pg_catalog.pg_is_in_recovery(),
 session_user=current_user AND session_user NOT IN (old_role.rolname, runtime_role.rolname),
 d.oid, d.datname, old_role.oid, runtime_role.oid
 FROM pg_catalog.pg_database d
 JOIN pg_catalog.pg_roles old_role ON old_role.rolname=$1
 JOIN pg_catalog.pg_roles runtime_role ON runtime_role.rolname=$2
 WHERE d.datname=current_database()`, oldName, runtimeName).
		Scan(&target.SystemIdentifier, &primary, &independentAdmin, &target.DatabaseOID,
			&target.DatabaseName, &target.OldRoleOID, &target.RuntimeRoleOID)
	if err != nil {
		return CredentialConversionTarget{}, fmt.Errorf("inspect credential conversion target: %w", err)
	}
	if !primary || !independentAdmin {
		return CredentialConversionTarget{}, errors.New("credential conversion requires a primary with an independent administrative login")
	}
	return target, nil
}

// VerifyCredentialConversionDatabase checks a trusted target and the two
// dedicated connections used for recovery. It checks the old-role fence and
// runs ordinary runtime admission on the same connection whose identity was
// verified. The caller keeps the host lock and excludes concurrent changes
// to roles, schema, routing and local files throughout recovery.
func VerifyCredentialConversionDatabase(ctx context.Context, admin, runtime *pgx.Conn, target CredentialConversionTarget, migrationsDir string) error {
	if target.SystemIdentifier == "" || target.DatabaseOID == 0 || target.DatabaseName == "" ||
		target.OldRoleOID == 0 || target.OldRoleName == "" || target.RuntimeRoleOID == 0 ||
		target.RuntimeRoleName == "" || target.OldRoleOID == target.RuntimeRoleOID ||
		target.OldRoleName == target.RuntimeRoleName {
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

	current, err := readCredentialConversionTarget(ctx, administrative, target.OldRoleName, target.RuntimeRoleName)
	if err != nil {
		return err
	}
	switch {
	case current.SystemIdentifier != target.SystemIdentifier:
		return errors.New("credential conversion administrative connection is not on the pinned primary")
	case current.DatabaseName != target.DatabaseName || current.DatabaseOID != target.DatabaseOID:
		return errors.New("credential conversion connection is not on the pinned database")
	case current.OldRoleOID != target.OldRoleOID || current.RuntimeRoleOID != target.RuntimeRoleOID:
		return errors.New("credential conversion pinned role identity changed")
	}
	if err := inspectCredentialConversionFence(ctx, administrative, target.OldRoleOID, target.OldRoleName, target.DatabaseOID, target.DatabaseName); err != nil {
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

func requireCredentialConversionRuntimeBackend(ctx context.Context, admin, runtime pgx.Tx, target CredentialConversionTarget) error {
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
)`, uint32(key>>32), uint32(key), pid, target.DatabaseOID, target.DatabaseName,
		target.RuntimeRoleOID, target.RuntimeRoleName).Scan(&observed)
	if err != nil {
		return fmt.Errorf("inspect credential conversion runtime probe: %w", err)
	}
	if !observed {
		return errors.New("credential conversion runtime backend is not on the pinned primary database under the pinned login")
	}
	return nil
}
