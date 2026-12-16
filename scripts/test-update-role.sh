#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/routegate-update-core.sh
source "$ROOT_DIR/scripts/routegate-update-core.sh"
# shellcheck source=scripts/routegate-update-role.sh
source "$ROOT_DIR/scripts/routegate-update-role.sh"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  printf 'test-update-role: %s\n' "$*" >&2
  exit 1
}

assert_eq() {
  local actual=$1
  local expected=$2
  local label=$3
  [[ "$actual" == "$expected" ]] || fail "$label: got '$actual', want '$expected'"
}

assert_file_content() {
  local path=$1
  local expected=$2
  local actual
  actual=$(cat "$path")
  assert_eq "$actual" "$expected" "$path"
}

install_stubs() {
  local stub_dir=$1
  mkdir -p "$stub_dir"

  cat >"$stub_dir/systemctl" <<'EOF_SYSTEMCTL'
#!/usr/bin/env bash
set -euo pipefail
action=${1:-}
if [[ -n ${RG_TEST_SYSTEMCTL_FAIL_ACTION:-} && "$action" == "$RG_TEST_SYSTEMCTL_FAIL_ACTION" ]]; then
  exit 73
fi
case "$action" in
  is-active) printf 'active\n'; exit 0 ;;
  *) exit 0 ;;
esac
EOF_SYSTEMCTL

  cat >"$stub_dir/chown" <<'EOF_CHOWN'
#!/usr/bin/env bash
exit 0
EOF_CHOWN

  cat >"$stub_dir/pg_dump" <<'EOF_PG_DUMP'
#!/usr/bin/env bash
set -euo pipefail
[[ ${RG_TEST_PG_DUMP_FAIL:-0} != 1 ]] || exit 74
for arg in "$@"; do
  case "$arg" in
    --file=*) printf 'db-backup\n' >"${arg#--file=}"; exit 0 ;;
  esac
done
exit 2
EOF_PG_DUMP

  cat >"$stub_dir/pg_restore" <<'EOF_PG_RESTORE'
#!/usr/bin/env bash
set -euo pipefail
[[ " $* " == *" --single-transaction "* ]] || { echo "non-atomic database restore" >&2; exit 76; }
[[ ${RG_TEST_PG_RESTORE_FAIL:-0} != 1 ]] || exit 75
exit 0
EOF_PG_RESTORE

  chmod 0755 "$stub_dir"/*
}

populate_management() {
  local root=$1
  mkdir -p \
    "$root/usr/local/bin" \
    "$root/opt/routegate-manager/migrations" \
    "$root/var/www/routegate" \
    "$root/etc/systemd/system" \
    "$root/etc/routegate"
  printf 'manager-old\n' >"$root/usr/local/bin/routegate-manager"
  printf 'migration-old\n' >"$root/opt/routegate-manager/migrations/000133_old.up.sql"
  printf 'frontend-old\n' >"$root/var/www/routegate/index.html"
  printf 'manager-unit-old\n' >"$root/etc/systemd/system/routegate-manager.service"
  printf 'ROUTEGATE_DATABASE_URL="postgres://routegate:test@127.0.0.1/routegate"\n' >"$root/etc/routegate/manager.env"
}

populate_vpn() {
  local root=$1
  mkdir -p "$root/usr/local/bin" "$root/etc/systemd/system" "$root/etc/routegate"
  printf 'agent-old\n' >"$root/usr/local/bin/routegate-agent"
  printf 'agent-unit-old\n' >"$root/etc/systemd/system/routegate-agent.service"
  printf 'manager_url: "https://manager.example"\nagent_token: "rg_agent_example"\n' >"$root/etc/routegate/agent.yaml"
}

make_work_dir() {
  local work=$1
  mkdir -p "$work/bin" "$work/manager/migrations" "$work/frontend" "$work/systemd"
  printf 'manager-new\n' >"$work/bin/routegate-manager"
  printf 'migrator-new\n' >"$work/bin/routegate-migrate"
  printf 'agent-new\n' >"$work/bin/routegate-agent"
  printf 'migration-new\n' >"$work/manager/migrations/000134_new.up.sql"
  printf 'frontend-new\n' >"$work/frontend/index.html"
  printf 'manager-unit-new\n' >"$work/systemd/routegate-manager.service"
  printf 'agent-unit-new\n' >"$work/systemd/routegate-agent.service"
}

test_role_inference() {
  local management="$TMP_DIR/infer-management"
  local vpn="$TMP_DIR/infer-vpn"
  local hybrid="$TMP_DIR/infer-hybrid"
  local partial="$TMP_DIR/infer-partial"

  populate_management "$management"
  RG_UPDATE_ROOT=$management
  assert_eq "$(rg_update_resolve_role auto)" management "Management role inference"

  populate_vpn "$vpn"
  RG_UPDATE_ROOT=$vpn
  assert_eq "$(rg_update_resolve_role auto)" vpn "VPN role inference"

  populate_management "$hybrid"
  populate_vpn "$hybrid"
  RG_UPDATE_ROOT=$hybrid
  assert_eq "$(rg_update_resolve_role auto)" hybrid "Hybrid role inference"

  mkdir -p "$partial/usr/local/bin"
  printf 'partial\n' >"$partial/usr/local/bin/routegate-manager"
  RG_UPDATE_ROOT=$partial
  if rg_update_resolve_role auto >/dev/null 2>&1; then
    fail "partial Management layout unexpectedly inferred a role"
  fi

  RG_UPDATE_ROOT=""
}

test_marker_policy() {
  local root="$TMP_DIR/marker"
  populate_management "$root"
  mkdir -p "$root/etc/routegate"
  printf 'management\n' >"$root/etc/routegate/node-role"
  RG_UPDATE_ROOT=$root

  assert_eq "$(rg_update_resolve_role auto)" management "marker auto role"
  if rg_update_resolve_role vpn >/dev/null 2>&1; then
    fail "explicit role mismatch unexpectedly passed"
  fi

  printf 'root\n' >"$root/etc/routegate/node-role"
  if rg_update_resolve_role auto >/dev/null 2>&1; then
    fail "invalid role marker unexpectedly passed"
  fi

  RG_UPDATE_ROOT=""
}

test_manager_env_is_data() {
  local root="$TMP_DIR/env-data"
  local marker="$TMP_DIR/env-executed"
  local value
  populate_management "$root"
  printf 'ROUTEGATE_DATABASE_URL="%s"\n' "\$(touch $marker)" >"$root/etc/routegate/manager.env"
  RG_UPDATE_ROOT=$root

  value=$(rg_update_read_manager_database_url)
  assert_eq "$value" "\$(touch $marker)" "database URL data parsing"
  [[ ! -e "$marker" ]] || fail "Manager environment was evaluated as shell code"

  RG_UPDATE_ROOT=""
}

test_database_restore_security_options() (
  local backup="$TMP_DIR/restore-options" expected=external
  mkdir -p "$backup"
  pg_restore() {
    local IFS=" "
    [[ " $* " == *" --single-transaction "* ]] || fail "non-atomic restore"
    if [[ "$expected" == external ]]; then
      [[ " $* " != *" --no-privileges "* && " $* " != *" --no-owner "* ]] || fail "external restore discarded owners or ACLs"
    else
      [[ " $* " == *" --no-privileges "* && " $* " == *" --no-owner "* ]] || fail "legacy restore contract changed"
    fi
  }
  printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=external\n' >"$backup/manager.env"
  rg_update_restore_database "$backup" postgres://owner/test || fail "external restore failed"
  expected=startup
  printf 'ROUTEGATE_DATABASE_URL=test\n' >"$backup/manager.env"
  rg_update_restore_database "$backup" postgres://owner/test || fail "legacy restore failed"
  printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=unknown\n' >"$backup/manager.env"
  pg_restore() { fail "unknown backup mode reached database"; }
  if rg_update_restore_database "$backup" postgres://owner/test >/dev/null 2>&1; then
    fail "unknown mode accepted"
  fi
)

# Each scenario sets its own ambient credentials in an isolated subshell.
# shellcheck disable=SC2030
test_runtime_verifier_invocation() {
  local root="$TMP_DIR/runtime-verifier" file binary
  mkdir -p "$root/etc/routegate" "$root/usr/local/bin" "$root/opt/routegate-manager"
  file="$root/etc/routegate/manager.env"
  binary="$root/usr/local/bin/routegate-migrate"
  cat >"$binary" <<'EOF_RUNTIME_CHECK'
#!/bin/bash
[[ $# == 1 && $1 == --check-runtime ]] || exit 2
[[ ${ROUTEGATE_DATABASE_URL:-} == postgres://runtime/test ]] || exit 3
[[ -z ${ROUTEGATE_MIGRATOR_DATABASE_URL:-} && -z ${PGPASSWORD:-} ]] || exit 4
[[ $PWD == */opt/routegate-manager ]] || exit 5
exit 23
EOF_RUNTIME_CHECK
  chmod 0755 "$binary"
  printf '  ROUTEGATE_DATABASE_MIGRATION_MODE=external\nROUTEGATE_DATABASE_URL="postgres://runtime/test"\n' >"$file"
  (
    export ROUTEGATE_MIGRATOR_DATABASE_URL=owner-secret PGPASSWORD=owner-secret
    RG_UPDATE_ROOT=$root
    if rg_update_read_administrative_database_url >/dev/null; then
      fail "external backup fell back to runtime credentials without owner file"
    fi
    local rc=0
    rg_update_verify_restored_runtime "$file" || rc=$?
    assert_eq "$rc" 23 "external verifier invoked with isolated environment"
    printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=startup\n' >>"$file"
    if rg_update_verify_restored_runtime "$file"; then
      fail "duplicate external/startup assignment bypassed verification"
    fi
    printf 'ROUTEGATE_DATABASE_URL=test\n' >"$file"
    rg_update_verify_restored_runtime "$file" || fail "legacy startup restore rejected"
    assert_eq "$(rg_update_read_administrative_database_url)" test "legacy administrative login preserved"
  )
}

# No credentials are inherited from the preceding test scenario.
# shellcheck disable=SC2031
test_external_migration_before_start() (
  local root="$TMP_DIR/external-start" file binary role
  mkdir -p "$root/etc/routegate" "$root/usr/local/bin" "$root/opt/routegate-manager"
  RG_UPDATE_ROOT=$root
  file="$root/etc/routegate/manager.env"
  binary="$root/usr/local/bin/routegate-migrate"
  printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=external\nROUTEGATE_DATABASE_URL=postgres://runtime/test\n' >"$file"
  printf 'ROUTEGATE_MIGRATOR_DATABASE_URL=postgres://owner/test\n' >"$root/etc/routegate/migrator.env"
  chmod 0600 "$root/etc/routegate/migrator.env"
  # Unit fixture may run without root; retain the actual mode check.
  stat() {
    [[ $1 == -c && $2 == '%u:%a' && $3 == "$root/etc/routegate/migrator.env" ]] || return 1
    printf '0:%s\n' "$(command stat -c '%a' "$3")"
  }
  cat >"$binary" <<'EOF_EXTERNAL_MIGRATE'
#!/bin/bash
[[ ${ROUTEGATE_DATABASE_URL:-} == postgres://runtime/test ]] || exit 3
[[ ${ROUTEGATE_MIGRATOR_DATABASE_URL:-} == postgres://owner/test ]] || exit 4
[[ -z ${PGPASSWORD:-} ]] || exit 5
[[ $PWD == */opt/routegate-manager ]] || exit 6
if [[ $# == 1 && $1 == --check-connections ]]; then
  echo check >>events
elif [[ $# == 0 ]]; then
  echo migrate >>events
else
  exit 7
fi
[[ ! -f fail-migration ]] || exit 23
EOF_EXTERNAL_MIGRATE
  chmod 0755 "$binary"
  export PGPASSWORD=ambient-secret ROUTEGATE_DATABASE_URL=wrong-runtime ROUTEGATE_MIGRATOR_DATABASE_URL=wrong-owner
  local events="$root/opt/routegate-manager/events"
  rg_update_wait_manager() { echo manager >>"$events"; }
  rg_update_validate_database_schema() { echo schema >>"$events"; }
  rg_update_wait_agent() { echo agent >>"$events"; }
  assert_eq "$(rg_update_read_administrative_database_url)" postgres://owner/test "backup uses verified owner"
  assert_file_content "$events" check
  for role in management hybrid; do
    : >"$events"
    rg_update_start_and_validate_role "$role" postgres://owner/test 170 || fail "$role external start failed"
    local expected=$'migrate\nmanager\nschema'
    [[ $role != hybrid ]] || expected+=$'\nagent'
    assert_file_content "$events" "$expected"
    : >"$events"
    touch "$root/opt/routegate-manager/fail-migration"
    if rg_update_start_and_validate_role "$role" postgres://owner/test 170; then
      fail "$role started after failed migration"
    fi
    assert_file_content "$events" migrate
    rm "$root/opt/routegate-manager/fail-migration"
  done
  : >"$events"
  chmod 0644 "$root/etc/routegate/migrator.env"
  if rg_update_start_and_validate_role management postgres://owner/test 170; then
    fail "unsafe owner credential file accepted"
  fi
  assert_file_content "$events" ""
  printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=unknown\nROUTEGATE_DATABASE_URL=test\n' >"$file"
  if rg_update_start_and_validate_role management postgres://owner/test 170; then
    fail "unknown mode started Manager"
  fi
  assert_file_content "$events" ""
  printf 'ROUTEGATE_DATABASE_URL=test\n' >"$file"
  rg_update_start_and_validate_role management test 170 || fail "legacy start failed"
  assert_file_content "$events" $'manager\nschema'
  : >"$events"
  rm "$file"
  rg_update_start_and_validate_role vpn || fail "VPN-only start required database"
  assert_file_content "$events" agent
)

test_management_round_trip() {
  local root="$TMP_DIR/management-root"
  local work="$TMP_DIR/management-work"
  local backup="$TMP_DIR/management-backups/one"
  local db_url
  populate_management "$root"
  make_work_dir "$work"
  RG_UPDATE_ROOT=$root

  db_url=$(rg_update_read_manager_database_url)
  rg_update_create_role_backup management "$backup" "$db_url"
  rg_update_apply_role_files management "$work"

  assert_file_content "$root/usr/local/bin/routegate-manager" manager-new
  assert_file_content "$root/usr/local/bin/routegate-migrate" migrator-new
  assert_file_content "$backup/migrator.state" absent
  assert_file_content "$root/var/www/routegate/index.html" frontend-new
  [[ ! -e "$root/usr/local/bin/routegate-agent" ]] || fail "Management update created an Agent binary"

  (
    local latch="$root/var/lib/routegate-credential-mode"
    mkdir -p "$latch"
    systemctl() { fail "credential conversion guard reached systemctl"; }
    pg_restore() { fail "credential conversion guard reached pg_restore"; }
    for state in partial pending pin-only symlink; do
      case "$state" in
        pending) ln -s missing "$latch/conversion.pending" ;;
        pin-only) rm "$latch/conversion.pending"; touch "$latch/restore.pin" ;;
        symlink) rm -r "$latch"; ln -s missing "$latch" ;;
      esac
      if rg_update_restore_role_backup management "$backup" "$db_url" 1 >/dev/null 2>&1; then
        fail "Management rollback accepted credential conversion state: $state"
      fi
      if rg_update_restore_database "$backup" "$db_url" >/dev/null 2>&1; then
        fail "database restore accepted credential conversion state: $state"
      fi
      assert_file_content "$root/usr/local/bin/routegate-manager" manager-new
    done
    rm "$latch"
  )

  export RG_TEST_SYSTEMCTL_FAIL_ACTION=stop
  if rg_update_restore_role_backup management "$backup" "$db_url" 1 >/dev/null 2>&1; then
    fail "Management restore continued after stop failure"
  fi
  unset RG_TEST_SYSTEMCTL_FAIL_ACTION
  assert_file_content "$root/usr/local/bin/routegate-manager" manager-new
  (
    rg_update_secure_manager_migrations() { return 1; }
    systemctl() {
      [[ ${1:-} != start ]] || fail "Management restarted with unprotected migrations"
      command systemctl "$@"
    }
    if rg_update_restore_role_backup management "$backup" "$db_url" 1 >/dev/null 2>&1; then
      fail "Management restore accepted unprotected migrations"
    fi
  )
  rg_update_restore_role_backup management "$backup" "$db_url" 1
  assert_file_content "$root/usr/local/bin/routegate-manager" manager-old
  assert_file_content "$root/opt/routegate-manager/migrations/000133_old.up.sql" migration-old
  assert_file_content "$root/var/www/routegate/index.html" frontend-old
  assert_file_content "$root/etc/systemd/system/routegate-manager.service" manager-unit-old
  assert_eq "$RG_UPDATE_DB_RESTORE_RC" 0 "Management database restore result"
  [[ ! -e "$root/usr/local/bin/routegate-migrate" ]] || fail "legacy rollback retained newer migrator"
  # A successful file rollback must not hide a failed database restoration.
  local start_log="$TMP_DIR/management-failed-restore-starts"
  systemctl() {
    if [[ "${1:-}" == start ]]; then
      printf '%s\n' "$*" >>"$start_log"
    fi
    command systemctl "$@"
  }
  export RG_TEST_PG_RESTORE_FAIL=1
  if rg_update_restore_role_backup management "$backup" "$db_url" 1 >/dev/null 2>&1; then
    fail "Management rollback reported success after pg_restore failure"
  fi
  unset RG_TEST_PG_RESTORE_FAIL
  assert_eq "$RG_UPDATE_DB_RESTORE_RC" 75 "Management pg_restore failure preserved"
  [[ ! -s "$start_log" ]] || fail "control-plane service started after failed database restore"
  unset -f systemctl
  assert_file_content "$root/usr/local/bin/routegate-manager" manager-old
  mv "$backup/routegate.pgdump" "$backup/saved.pgdump"
  if rg_update_restore_role_backup management "$backup" "$db_url" 1 >/dev/null 2>&1; then
    fail "Management rollback reported success without requested database backup"
  fi
  assert_eq "$RG_UPDATE_DB_RESTORE_RC" 1 "Management missing database backup"
  mv "$backup/saved.pgdump" "$backup/routegate.pgdump"
  (
    rg_update_verify_restored_runtime() { return 1; }
    systemctl() {
      [[ ${1:-} != start ]] || fail "Manager started after runtime verification failure"
      command systemctl "$@"
    }
    if rg_update_restore_role_backup management "$backup" "$db_url" 0 >/dev/null 2>&1; then
      fail "restore ignored runtime verification failure"
    fi
  )
  # Backups made by previous versions have neither state nor binary.
  rm "$backup/migrator.state"
  printf 'newer\n' >"$root/usr/local/bin/routegate-migrate"
  rg_update_restore_role_backup management "$backup" "$db_url" 0
  [[ ! -e "$root/usr/local/bin/routegate-migrate" ]] || fail "old-format rollback retained migrator"

  RG_UPDATE_ROOT=""
}

test_vpn_round_trip() {
  local root="$TMP_DIR/vpn-root"
  local work="$TMP_DIR/vpn-work"
  local backup="$TMP_DIR/vpn-backups/one"
  populate_vpn "$root"
  make_work_dir "$work"
  RG_UPDATE_ROOT=$root

  rg_update_create_role_backup vpn "$backup"
  rg_update_apply_role_files vpn "$work"
  assert_file_content "$root/usr/local/bin/routegate-agent" agent-new
  assert_file_content "$root/etc/systemd/system/routegate-agent.service" agent-unit-new
  [[ ! -e "$root/usr/local/bin/routegate-manager" ]] || fail "VPN update created a Manager binary"
  [[ ! -e "$root/usr/local/bin/routegate-migrate" ]] || fail "VPN update created a migrator"

  rg_update_restore_role_backup vpn "$backup"
  assert_file_content "$root/usr/local/bin/routegate-agent" agent-old
  assert_file_content "$root/etc/systemd/system/routegate-agent.service" agent-unit-old
  assert_file_content "$root/etc/routegate/agent.yaml" 'manager_url: "https://manager.example"
agent_token: "rg_agent_example"'

  RG_UPDATE_ROOT=""
}

test_backup_failure_propagates() {
  local root="$TMP_DIR/backup-failure-root"
  local backup="$TMP_DIR/backup-failure/one"
  local db_url
  populate_management "$root"
  RG_UPDATE_ROOT=$root
  db_url=$(rg_update_read_manager_database_url)

  export RG_TEST_PG_DUMP_FAIL=1
  if rg_update_create_role_backup management "$backup" "$db_url" >/dev/null 2>&1; then
    fail "failed pg_dump unexpectedly produced a successful Management backup"
  fi
  unset RG_TEST_PG_DUMP_FAIL

  RG_UPDATE_ROOT=""
}

test_vpn_rollback_requires_stop_and_reload() (
  local root="$TMP_DIR/rollback-failure-root"
  local work="$TMP_DIR/rollback-failure-work"
  local backup="$TMP_DIR/rollback-failure-backups/one"
  local service_log="$TMP_DIR/rollback-service.log"
  populate_vpn "$root"
  make_work_dir "$work"
  RG_UPDATE_ROOT=$root

  rg_update_create_role_backup vpn "$backup"
  rg_update_apply_role_files vpn "$work"

  systemctl() {
    printf '%s\n' "$1" >>"$service_log"
    command systemctl "$@"
  }

  export RG_TEST_SYSTEMCTL_FAIL_ACTION=stop
  if rg_update_restore_role_backup vpn "$backup" >/dev/null 2>&1; then
    fail "VPN rollback reported success after Agent stop failed"
  fi
  assert_file_content "$service_log" stop
  assert_file_content "$root/usr/local/bin/routegate-agent" agent-new
  assert_file_content "$root/etc/systemd/system/routegate-agent.service" agent-unit-new
  assert_file_content "$backup/routegate-agent" agent-old

  : >"$service_log"
  export RG_TEST_SYSTEMCTL_FAIL_ACTION=daemon-reload
  if rg_update_restore_role_backup vpn "$backup" >/dev/null 2>&1; then
    fail "VPN rollback reported success after daemon-reload failed"
  fi
  assert_file_content "$service_log" $'stop\ndaemon-reload'
  assert_file_content "$root/usr/local/bin/routegate-agent" agent-old
  assert_file_content "$root/etc/systemd/system/routegate-agent.service" agent-unit-old
)

test_credential_recovery_tool_round_trip() (
  local role prior root work backup tool candidate db_url
  # Called by rg_update_wait_manager during the Hybrid rollback.
  # shellcheck disable=SC2317
  curl() { return 0; }
  for role in management hybrid vpn; do
    for prior in absent present; do
      root="$TMP_DIR/recovery-tool-$role-$prior"
      work="$root/candidate"
      backup="$root/backups/snapshot"
      tool="$root/usr/local/sbin/routegate-credential-recovery"
      candidate="$work/tools/routegate-credential-recovery"
      [[ $role == vpn ]] || populate_management "$root"
      [[ $role == management ]] || populate_vpn "$root"
      make_work_dir "$work"
      mkdir -p "$(dirname "$candidate")" "$(dirname "$tool")"
      printf 'candidate recovery\n' >"$candidate"
      chmod 0755 "$candidate"
      if [[ $prior == present ]]; then
        printf 'original recovery\n' >"$tool"
        chmod 0755 "$tool"
      fi
      RG_UPDATE_ROOT=$root
      db_url=postgres://routegate:test@127.0.0.1/routegate
      rg_update_create_role_backup "$role" "$backup" "$db_url"
      rg_update_apply_role_files "$role" "$work"
      if [[ $role == vpn ]]; then
        [[ ! -e "$backup/credential-recovery.state" ]] || fail "VPN update captured a Manager tool"
      else
        assert_file_content "$backup/credential-recovery.state" "$prior"
        assert_file_content "$tool" 'candidate recovery'
        [[ -x "$tool" ]] || fail "updater installed a non-executable recovery tool"
      fi
      if [[ $role == hybrid && $prior == present ]]; then
        # A candidate from before the tool existed must only remove the
        # active entry. The transactional backup must still restore it.
        rm "$candidate"
        rg_update_apply_role_files "$role" "$work"
        [[ ! -e "$tool" ]] || fail "legacy candidate retained a newer recovery tool"
        mv "$backup/routegate-credential-recovery" "$backup/held-recovery"
        (
          # Called indirectly if backup validation admits a database restore.
          # shellcheck disable=SC2317
          pg_restore() { touch "$root/unexpected-db-restore"; return 1; }
          ! rg_update_restore_role_backup "$role" "$backup" "$db_url" 1
        ) || fail "corrupt recovery tool backup was accepted"
        [[ ! -e "$root/unexpected-db-restore" ]] || fail "DB changed before recovery backup validation"
        mv "$backup/held-recovery" "$backup/routegate-credential-recovery"
      fi
      rg_update_restore_role_backup "$role" "$backup" "$db_url"
      if [[ $prior == present ]]; then
        assert_file_content "$tool" 'original recovery'
      else
        [[ ! -e "$tool" ]] || fail "rollback did not restore previous absence of recovery command"
      fi
    done
  done
)

test_management_apply_preserves_bootstrap() {
  local root="$TMP_DIR/management-bootstrap"
  local work="$TMP_DIR/management-bootstrap-work"

  populate_management "$root"
  mkdir -p "$root/var/www/routegate/bootstrap/oldcommit" "$root/var/www/routegate/assets"
  printf 'installer\n' >"$root/var/www/routegate/bootstrap/oldcommit/install-agent.sh"
  printf 'asset-old\n' >"$root/var/www/routegate/assets/old.js"
  make_work_dir "$work"
  RG_UPDATE_ROOT=$root

  rg_update_apply_management_files "$work" >/dev/null
  assert_file_content "$root/var/www/routegate/index.html" frontend-new
  assert_file_content "$root/var/www/routegate/bootstrap/oldcommit/install-agent.sh" installer
  [[ ! -e "$root/var/www/routegate/assets/old.js" ]] || fail "stale frontend asset survived the Management apply"

  rm -rf "$root/var/www/routegate/bootstrap"
  ln -s "$TMP_DIR" "$root/var/www/routegate/bootstrap"
  if rg_update_apply_management_files "$work" >/dev/null 2>&1; then
    fail "Management apply accepted a symlinked bootstrap directory"
  fi
  RG_UPDATE_ROOT=""
}

STUB_DIR="$TMP_DIR/stubs"
install_stubs "$STUB_DIR"
PATH="$STUB_DIR:$PATH"

test_role_inference
test_marker_policy
test_manager_env_is_data
test_database_restore_security_options
test_runtime_verifier_invocation
test_external_migration_before_start
test_management_round_trip
test_management_apply_preserves_bootstrap
test_credential_recovery_tool_round_trip
test_vpn_round_trip
test_backup_failure_propagates
test_vpn_rollback_requires_stop_and_reload

printf 'RouteGate role-aware update tests passed.\n'
