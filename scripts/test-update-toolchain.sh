#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/routegate-update-core.sh
source "$ROOT_DIR/scripts/routegate-update-core.sh"

TMP_DIR=$(mktemp -d)
trap 'sudo rm -rf -- "$TMP_DIR"' EXIT

COMMIT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
VERSION=v0.2.0
MIGRATION=000134_distinct_tcp_listener_ports

fail() {
  printf 'test-update-toolchain: %s\n' "$*" >&2
  exit 1
}

assert_eq() {
  local actual=$1
  local expected=$2
  local label=$3
  [[ "$actual" == "$expected" ]] || fail "$label: got '$actual', want '$expected'"
}

assert_file_contains() {
  local path=$1
  local expected=$2
  grep -Fq -- "$expected" "$path" || fail "$path does not contain: $expected"
}

make_toolchain_candidate() {
  local work=$1
  local label=$2
  local verified_mode=${3:-valid}
  mkdir -p "$work/tools"

  cat >"$work/tools/release_manifest.py" <<EOF_PYTHON
#!/usr/bin/env python3
import argparse
parser = argparse.ArgumentParser(description="RouteGate ${label} verifier fixture")
parser.parse_args()
EOF_PYTHON

  cat >"$work/tools/routegate-update-core.sh" <<EOF_CORE
#!/usr/bin/env bash
ROUTEGATE_TOOLCHAIN_FIXTURE=${label@Q}
EOF_CORE

  cat >"$work/tools/routegate-update-role.sh" <<EOF_ROLE
#!/usr/bin/env bash
ROUTEGATE_ROLE_FIXTURE=${label@Q}
EOF_ROLE

  cat >"$work/tools/routegate-update-transaction.sh" <<EOF_TRANSACTION
#!/usr/bin/env bash
set -euo pipefail
if [[ \${1:-} == --help || \${1:-} == -h ]]; then
  printf 'transaction-${label}\\n'
  exit 0
fi
exit 1
EOF_TRANSACTION

  if [[ "$verified_mode" == "valid" ]]; then
    cat >"$work/tools/routegate-update-verified.sh" <<EOF_VERIFIED
#!/usr/bin/env bash
set -euo pipefail
if [[ \${1:-} == --help || \${1:-} == -h ]]; then
  printf 'verified-${label}\\n'
  exit 0
fi
exit 1
EOF_VERIFIED
  else
    cat >"$work/tools/routegate-update-verified.sh" <<'EOF_INVALID_VERIFIED'
#!/usr/bin/env bash
if [[
EOF_INVALID_VERIFIED
  fi

  cat >"$work/tools/routegate-update-dispatch.py" <<EOF_DISPATCH
#!/usr/bin/env python3
ROUTEGATE_DISPATCH_FIXTURE = ${label@Q}
EOF_DISPATCH
}

make_transaction_bundle() {
  local output=$1
  local label=$2
  local verified_mode=${3:-valid}
  local use_current_toolchain=${4:-0}
  local stage="$TMP_DIR/stage-${label}-${verified_mode}" file

  mkdir -p \
    "$stage/bin" \
    "$stage/frontend" \
    "$stage/manager/migrations" \
    "$stage/systemd" \
    "$stage/metadata"
  printf 'manager-%s\n' "$label" >"$stage/bin/routegate-manager"
  printf 'migrator-%s\n' "$label" >"$stage/bin/routegate-migrate"
  printf 'agent-%s\n' "$label" >"$stage/bin/routegate-agent"
  printf 'frontend-%s\n' "$label" >"$stage/frontend/index.html"
  printf 'SELECT 1;\n' >"$stage/manager/migrations/${MIGRATION}.up.sql"
  printf '[Unit]\nDescription=Manager %s\n' "$label" >"$stage/systemd/routegate-manager.service"
  printf '[Unit]\nDescription=Agent %s\n' "$label" >"$stage/systemd/routegate-agent.service"
  printf '[Unit]\nDescription=Dispatch socket %s\n' "$label" >"$stage/systemd/routegate-update-dispatch.socket"
  printf '[Unit]\nDescription=Dispatch service %s\n' "$label" >"$stage/systemd/routegate-update-dispatch@.service"
  printf '[Unit]\nDescription=Maintenance socket %s\n' "$label" >"$stage/systemd/routegate-maintenance-dispatch.socket"
  printf '[Unit]\nDescription=Maintenance service %s\n' "$label" >"$stage/systemd/routegate-maintenance-dispatch@.service"
  make_toolchain_candidate "$stage" "$label" "$verified_mode"
  if [[ "$use_current_toolchain" == 1 ]]; then
    while IFS= read -r file; do
      cp -- "$ROOT_DIR/scripts/$file" "$stage/tools/$file"
    done < <(rg_update_toolchain_files)
  fi
  cat >"$stage/tools/routegate-maintenance-dispatch.py" <<EOF_MAINTENANCE_DISPATCH
#!/usr/bin/env python3
ROUTEGATE_MAINTENANCE_DISPATCH_FIXTURE = ${label@Q}
EOF_MAINTENANCE_DISPATCH
  chmod 0755 "$stage/tools/routegate-maintenance-dispatch.py"
  printf 'credential-recovery-%s\n' "$label" >"$stage/tools/routegate-credential-recovery"
  chmod 0755 "$stage/tools/routegate-credential-recovery"

  cat >"$stage/metadata/manifest.env" <<EOF_MANIFEST
FORMAT_VERSION=1
VERSION=$VERSION
COMMIT=$COMMIT
BUILD_DATE=2026-08-23T12:00:00Z
OS=linux
ARCH=amd64
EOF_MANIFEST

  tar -C "$stage" -czf "$output" .
}

populate_vpn_host() {
  local root=$1
  mkdir -p "$root/usr/local/bin" "$root/etc/systemd/system" "$root/etc/routegate"
  printf 'agent-old\n' >"$root/usr/local/bin/routegate-agent"
  printf 'agent-unit-old\n' >"$root/etc/systemd/system/routegate-agent.service"
  printf 'manager_url: "https://manager.example"\nagent_token: "rg_agent_fixture"\n' >"$root/etc/routegate/agent.yaml"
}

populate_management_host() {
  local root=$1
  mkdir -p \
    "$root/usr/local/bin" \
    "$root/opt/routegate-manager/migrations" \
    "$root/var/www/routegate" \
    "$root/etc/systemd/system" \
    "$root/etc/routegate"
  printf 'manager-old\n' >"$root/usr/local/bin/routegate-manager"
  printf 'SELECT 1;\n' >"$root/opt/routegate-manager/migrations/${MIGRATION}.up.sql"
  printf 'frontend-old\n' >"$root/var/www/routegate/index.html"
  printf 'manager-unit-old\n' >"$root/etc/systemd/system/routegate-manager.service"
  printf 'ROUTEGATE_DATABASE_URL=postgres://routegate:test@127.0.0.1/routegate\n' >"$root/etc/routegate/manager.env"
}

make_systemctl_stub() {
  local stub_dir=$1
  mkdir -p "$stub_dir"
  cat >"$stub_dir/systemctl" <<'EOF_SYSTEMCTL'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  is-active)
    if [[ ${2:-} == --quiet ]]; then
      exit 0
    fi
    printf 'active\n'
    exit 0
    ;;
  is-enabled) exit 0 ;;
  *) exit 0 ;;
esac
EOF_SYSTEMCTL
  chmod 0755 "$stub_dir/systemctl"
}

make_management_stubs() {
  local stub_dir=$1
  make_systemctl_stub "$stub_dir"
  cat >"$stub_dir/pg_dump" <<'EOF_PG_DUMP'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  case "$arg" in
    --file=*) printf 'database-backup\n' >"${arg#--file=}" ;;
  esac
done
EOF_PG_DUMP
  cat >"$stub_dir/pg_restore" <<'EOF_PG_RESTORE'
#!/usr/bin/env bash
exit 0
EOF_PG_RESTORE
  cat >"$stub_dir/psql" <<EOF_PSQL
#!/usr/bin/env bash
printf '%s\\n' '$MIGRATION'
EOF_PSQL
  cat >"$stub_dir/curl" <<'EOF_CURL'
#!/usr/bin/env bash
exit 0
EOF_CURL
  chmod 0755 "$stub_dir/pg_dump" "$stub_dir/pg_restore" "$stub_dir/psql" "$stub_dir/curl"
}

test_absent_promotion_and_restore() {
  local root="$TMP_DIR/absent-root"
  local work="$TMP_DIR/absent-work"
  local backup="$TMP_DIR/absent-backup"
  mkdir -p "$root" "$backup"
  make_toolchain_candidate "$work" new
  RG_UPDATE_ROOT=$root

  assert_eq "$(rg_update_toolchain_state)" absent "initial updater state"
  rg_update_create_toolchain_backup "$backup"
  assert_file_contains "$backup/update-toolchain.meta" 'STATE=absent'

  rg_update_apply_toolchain "$work"
  rg_update_validate_toolchain
  assert_eq "$(rg_update_toolchain_state)" complete "promoted updater state"
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-core.sh" 'new'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" 'new'
  [[ -x "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" ]] || fail "promoted dispatcher is not executable"
  [[ -x "$root/usr/local/sbin/routegate-update" ]] || fail "promoted entrypoint is not executable"

  rg_update_restore_toolchain_backup "$backup"
  assert_eq "$(rg_update_toolchain_state)" absent "restored absent updater state"
  [[ ! -e "$root/usr/local/lib/routegate/update" ]] || fail "absent rollback left updater directory"
  [[ ! -e "$root/usr/local/sbin/routegate-update" ]] || fail "absent rollback left updater entrypoint"
  RG_UPDATE_ROOT=""
}

test_complete_round_trip() {
  local root="$TMP_DIR/complete-root"
  local old_work="$TMP_DIR/old-work"
  local new_work="$TMP_DIR/new-work"
  local backup="$TMP_DIR/complete-backup"
  mkdir -p "$root" "$backup"
  make_toolchain_candidate "$old_work" old
  make_toolchain_candidate "$new_work" new
  RG_UPDATE_ROOT=$root

  rg_update_apply_toolchain "$old_work"
  rg_update_validate_toolchain
  rg_update_create_toolchain_backup "$backup"
  assert_file_contains "$backup/update-toolchain.meta" 'STATE=complete'
  assert_file_contains "$backup/update-toolchain/routegate-update-dispatch.py" 'old'

  rg_update_apply_toolchain "$new_work"
  rg_update_validate_toolchain
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-core.sh" 'new'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" 'new'

  rg_update_restore_toolchain_backup "$backup"
  rg_update_validate_toolchain
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-core.sh" 'old'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-verified.sh" 'verified-old'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" 'old'
  RG_UPDATE_ROOT=""

  if [[ ${ROUTEGATE_TEST_HISTORICAL_RELEASES:-0} == 1 ]]; then
    # Exercise the actual published toolchain bytes in a disposable root.
    # This tests promotion and rollback, not the authenticity of a release.
    local commit file
    for commit in 6a96c6b1a96d0f6ec64dd663c3cc681fd33317c7 36a2b726574f2981b38e828119faa514182f9069; do
      root="$TMP_DIR/historical-root-$commit"
      old_work="$TMP_DIR/historical-old-$commit"
      new_work="$TMP_DIR/historical-new-$commit"
      backup="$TMP_DIR/historical-backup-$commit"
      mkdir -p "$root" "$old_work/tools" "$new_work/tools" "$backup"
      while IFS= read -r file; do
        git -C "$ROOT_DIR" show "$commit:scripts/$file" >"$old_work/tools/$file"
        cp "$ROOT_DIR/scripts/$file" "$new_work/tools/$file"
      done < <(rg_update_toolchain_files)
      RG_UPDATE_ROOT=$root
      rg_update_apply_toolchain "$old_work"
      rg_update_validate_toolchain
      rg_update_create_toolchain_backup "$backup"
      rg_update_apply_toolchain "$new_work"
      rg_update_validate_toolchain
      assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-verified.sh" 'TRUST_REPOSITORY="routegate/RouteGate"'
      rg_update_restore_toolchain_backup "$backup"
      rg_update_validate_toolchain
      while IFS= read -r file; do
        cmp "$old_work/tools/$file" "$root/usr/local/lib/routegate/update/$file" || fail "historical rollback changed $file"
      done < <(rg_update_toolchain_files)
      printf 'Historical updater %s: promotion and exact rollback passed\n' "$commit"
      RG_UPDATE_ROOT=""
    done
  fi
}

test_partial_and_unexpected_state_fail_closed() {
  local partial="$TMP_DIR/partial-root"
  local unexpected="$TMP_DIR/unexpected-root"

  mkdir -p "$partial/usr/local/lib/routegate/update"
  printf 'partial\n' >"$partial/usr/local/lib/routegate/update/release_manifest.py"
  RG_UPDATE_ROOT=$partial
  if rg_update_toolchain_state >/dev/null 2>&1; then
    fail "partial updater state unexpectedly passed"
  fi

  RG_UPDATE_ROOT=$unexpected
  mkdir -p "$unexpected"
  local work="$TMP_DIR/unexpected-work"
  make_toolchain_candidate "$work" clean
  rg_update_apply_toolchain "$work"
  printf 'unexpected\n' >"$unexpected/usr/local/lib/routegate/update/extra"
  if rg_update_toolchain_state >/dev/null 2>&1; then
    fail "updater state with unexpected file unexpectedly passed"
  fi
  RG_UPDATE_ROOT=""
}

test_missing_candidate_component_fails() {
  local root="$TMP_DIR/missing-root"
  local work="$TMP_DIR/missing-work"
  mkdir -p "$root"
  make_toolchain_candidate "$work" missing
  rm "$work/tools/routegate-update-dispatch.py"
  RG_UPDATE_ROOT=$root
  if rg_update_apply_toolchain "$work" >/dev/null 2>&1; then
    fail "incomplete candidate updater unexpectedly promoted"
  fi
  RG_UPDATE_ROOT=""
}

run_vpn_transaction() {
  local root=$1
  local bundle=$2
  local backup_root=$3
  local stub_dir=$4
  local sha
  sha=$(sha256sum "$bundle" | awk '{print $1}')

  sudo env \
    PATH="$stub_dir:$PATH" \
    RG_UPDATE_ROOT="$root" \
    RG_UPDATE_LOCK_FILE="$TMP_DIR/transaction.lock" \
    RG_UPDATE_BACKUP_ROOT="$backup_root" \
    bash "$ROOT_DIR/scripts/routegate-update-transaction.sh" apply \
      --bundle "$bundle" \
      --sha256 "$sha" \
      --commit "$COMMIT" \
      --role vpn
}

run_control_plane_transaction() {
  local root=$1
  local bundle=$2
  local backup_root=$3
  local stub_dir=$4
  local transaction=${5:-"$ROOT_DIR/scripts/routegate-update-transaction.sh"}
  local role=${6:-management}
  local sha
  sha=$(sha256sum "$bundle" | awk '{print $1}')

  sudo env \
    PATH="$stub_dir:$PATH" \
    RG_UPDATE_ROOT="$root" \
    RG_UPDATE_MANAGER_OWNER=root:root \
    RG_UPDATE_LOCK_FILE="$TMP_DIR/management-transaction.lock" \
    RG_UPDATE_BACKUP_ROOT="$backup_root" \
    bash "$transaction" apply \
      --bundle "$bundle" \
      --sha256 "$sha" \
      --commit "$COMMIT" \
      --role "$role"
}

test_transaction_promotes_toolchain_after_vpn_health() {
  local root="$TMP_DIR/transaction-success-root"
  local bundle="$TMP_DIR/transaction-success.tar.gz"
  local backups="$TMP_DIR/transaction-success-backups"
  local stubs="$TMP_DIR/transaction-success-stubs"
  populate_vpn_host "$root"
  make_systemctl_stub "$stubs"
  make_transaction_bundle "$bundle" success valid

  run_vpn_transaction "$root" "$bundle" "$backups" "$stubs" >/dev/null

  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-success'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-verified.sh" 'verified-success'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" 'success'
  [[ -x "$root/usr/local/sbin/routegate-update" ]] || fail "successful transaction did not install updater entrypoint"
  [[ ! -e "$root/usr/local/sbin/routegate-credential-recovery" ]] || fail "VPN-only transaction installed a Manager recovery command"
  [[ ! -e "$root/etc/systemd/system/routegate-update-dispatch.socket" ]] || fail "VPN-only transaction installed Manager-facing dispatch socket"
  [[ ! -e "$root/etc/systemd/system/routegate-update-dispatch@.service" ]] || fail "VPN-only transaction installed Manager-facing dispatch service"
  [[ ! -e "$root/etc/systemd/system/routegate-maintenance-dispatch.socket" ]] || fail "VPN-only transaction installed Manager-facing maintenance socket"
}

test_management_transaction_promotes_dispatch_units() {
  local root="$TMP_DIR/management-success-root"
  local bundle="$TMP_DIR/management-success.tar.gz"
  local backups="$TMP_DIR/management-success-backups"
  local stubs="$TMP_DIR/management-success-stubs"
  populate_management_host "$root"
  make_management_stubs "$stubs"
  make_transaction_bundle "$bundle" management-new valid

  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" >/dev/null

  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-management-new'
  assert_file_contains "$root/usr/local/sbin/routegate-credential-recovery" 'credential-recovery-management-new'
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch.socket" 'management-new'
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch@.service" 'management-new'
  assert_file_contains "$root/etc/systemd/system/routegate-maintenance-dispatch.socket" 'management-new'
  assert_file_contains "$root/etc/systemd/system/routegate-maintenance-dispatch@.service" 'management-new'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-maintenance-dispatch.py" 'management-new'
}

test_management_reapplies_bundle_after_updater_upgrade() {
  local root="$TMP_DIR/bridge-root"
  local legacy="$TMP_DIR/bridge-legacy"
  local bundle="$TMP_DIR/bridge.tar.gz"
  local backups="$TMP_DIR/bridge-backups"
  local stubs="$TMP_DIR/bridge-stubs"
  local tool_dir="$root/usr/local/lib/routegate/update"
  local recovery="$root/usr/local/sbin/routegate-credential-recovery"
  local snapshot="$backups/update-management-$COMMIT-20261203T120000Z"
  local file
  local legacy_commit=69e6796c655bd8ec468357e0689c689a8b098ed2

  populate_management_host "$root"
  make_management_stubs "$stubs"
  make_transaction_bundle "$bundle" bridge valid 1
  mkdir -p "$legacy/tools"
  while IFS= read -r file; do
    git -C "$ROOT_DIR" show "$legacy_commit:scripts/$file" >"$legacy/tools/$file"
  done < <(rg_update_toolchain_files)
  sudo env RG_UPDATE_ROOT="$root" bash -c '
    source "$1"
    rg_update_apply_toolchain "$2"
    rg_update_validate_toolchain
  ' _ "$ROOT_DIR/scripts/routegate-update-core.sh" "$legacy" >/dev/null
  cmp -s "$legacy/tools/routegate-update-core.sh" "$tool_dir/routegate-update-core.sh"

  # Force both applies into the same logical second to test backup isolation.
  cat >"$stubs/date" <<'EOF_DATE'
#!/usr/bin/env bash
if [[ $# == 2 && $1 == -u && $2 == '+%Y%m%dT%H%M%SZ' ]]; then
  printf '20261203T120000Z\n'
else
  exec /usr/bin/date "$@"
fi
EOF_DATE
  chmod 0755 "$stubs/date"

  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "$tool_dir/routegate-update-transaction.sh" >/dev/null
  [[ ! -e "$recovery" && ! -L "$recovery" ]] || fail "pre-feature updater unexpectedly delivered the recovery command"
  cmp -s "$ROOT_DIR/scripts/routegate-update-core.sh" "$tool_dir/routegate-update-core.sh"
  sudo grep -Fxq -- 'manager-old' "$snapshot/routegate-manager" || fail "first snapshot lost the original Manager"

  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "$tool_dir/routegate-update-transaction.sh" >/dev/null
  [[ -x "$recovery" ]] || fail "promoted updater did not deliver the recovery command"
  assert_file_contains "$recovery" 'credential-recovery-bridge'
  sudo grep -Fxq -- 'manager-old' "$snapshot/routegate-manager" || fail "first snapshot lost the original Manager"
  sudo grep -Fxq -- 'manager-bridge' "$snapshot.1/routegate-manager" || fail "reapply did not back up the upgraded Manager"
  sudo grep -Fxq -- absent "$snapshot.1/credential-recovery.state" || fail "reapply did not record the previous absence of the recovery command"
}

test_management_transaction_restores_dispatch_units_on_toolchain_validation_failure() {
  local root="$TMP_DIR/management-rollback-root"
  local trusted_bundle="$TMP_DIR/management-trusted.tar.gz"
  local broken_bundle="$TMP_DIR/management-broken.tar.gz"
  local stubs="$TMP_DIR/management-rollback-stubs"
  populate_management_host "$root"
  make_management_stubs "$stubs"
  make_transaction_bundle "$trusted_bundle" trusted valid
  make_transaction_bundle "$broken_bundle" broken invalid

  run_control_plane_transaction "$root" "$trusted_bundle" "$TMP_DIR/management-trusted-backups" "$stubs" >/dev/null
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch.socket" 'trusted'
  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-trusted'
  assert_file_contains "$root/usr/local/sbin/routegate-credential-recovery" 'credential-recovery-trusted'

  if run_control_plane_transaction "$root" "$broken_bundle" "$TMP_DIR/management-broken-backups" "$stubs" >/dev/null 2>&1; then
    fail "Management transaction with invalid promoted toolchain unexpectedly succeeded"
  fi

  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-trusted'
  assert_file_contains "$root/usr/local/sbin/routegate-credential-recovery" 'credential-recovery-trusted'
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch.socket" 'trusted'
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch@.service" 'trusted'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-update-dispatch.py" 'trusted'
  assert_file_contains "$root/etc/systemd/system/routegate-maintenance-dispatch.socket" 'trusted'
  assert_file_contains "$root/etc/systemd/system/routegate-maintenance-dispatch@.service" 'trusted'
  assert_file_contains "$root/usr/local/lib/routegate/update/routegate-maintenance-dispatch.py" 'trusted'
}

test_management_transaction_restores_legacy_update_only_boundary() {
  local root="$TMP_DIR/management-legacy-root"
  local trusted_bundle="$TMP_DIR/management-legacy-trusted.tar.gz"
  local broken_bundle="$TMP_DIR/management-legacy-broken.tar.gz"
  local stubs="$TMP_DIR/management-legacy-stubs"
  populate_management_host "$root"
  make_management_stubs "$stubs"
  make_transaction_bundle "$trusted_bundle" legacy-trusted valid
  make_transaction_bundle "$broken_bundle" legacy-broken invalid

  run_control_plane_transaction "$root" "$trusted_bundle" "$TMP_DIR/management-legacy-trusted-backups" "$stubs" >/dev/null
  sudo rm -f \
    "$root/etc/systemd/system/routegate-maintenance-dispatch.socket" \
    "$root/etc/systemd/system/routegate-maintenance-dispatch@.service" \
    "$root/usr/local/lib/routegate/update/routegate-maintenance-dispatch.py" \
    "$root/usr/local/sbin/routegate-credential-recovery"

  if run_control_plane_transaction "$root" "$broken_bundle" "$TMP_DIR/management-legacy-broken-backups" "$stubs" >/dev/null 2>&1; then
    fail "Management transaction with legacy update-only boundary unexpectedly succeeded"
  fi

  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch.socket" 'legacy-trusted'
  assert_file_contains "$root/etc/systemd/system/routegate-update-dispatch@.service" 'legacy-trusted'
  [[ ! -e "$root/etc/systemd/system/routegate-maintenance-dispatch.socket" ]] \
    || fail "legacy update-only rollback retained the new maintenance socket"
  [[ ! -e "$root/usr/local/lib/routegate/update/routegate-maintenance-dispatch.py" ]] \
    || fail "legacy update-only rollback retained the new maintenance dispatcher"
  [[ ! -e "$root/usr/local/sbin/routegate-credential-recovery" ]] \
    || fail "legacy rollback retained the new recovery command"
}

test_hybrid_transaction_rolls_back_on_term_during_health_check() {
  local root="$TMP_DIR/hybrid-term-root"
  local bundle="$TMP_DIR/hybrid-term.tar.gz"
  local backups="$TMP_DIR/hybrid-term-backups"
  local stubs="$TMP_DIR/hybrid-term-stubs"
  local log="$TMP_DIR/hybrid-term.log"
  local rc=0

  populate_management_host "$root"
  populate_vpn_host "$root"
  make_management_stubs "$stubs"
  make_transaction_bundle "$bundle" hybrid-term valid
  # Both HTTP and TLS server blocks must converge while all unrelated
  # directives remain untouched. Use pinned historical bytes in CI.
  local site="$root/etc/nginx/sites-available/routegate"
  local original="$TMP_DIR/nginx-historical.conf"
  local expected="$TMP_DIR/nginx-expected.conf"
  mkdir -p "$root/etc/nginx/sites-available" "$root/etc/nginx/sites-enabled"
  if [[ ${ROUTEGATE_TEST_HISTORICAL_RELEASES:-0} == 1 ]]; then
    git -C "$ROOT_DIR" show v0.2.0-rc.2:deploy/nginx/routegate.conf.example >"$original"
  else
    cat >"$original" <<'EOF_NGINX'
server {
    listen 80;
    root /var/www/routegate;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    location /sub/ {
        access_log off;
        proxy_pass http://127.0.0.1:8080;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:8080;
    }
}
EOF_NGINX
  fi
  # Mirror the TLS virtual host without changing the historical HTTP block.
  python3 - "$original" "$expected" <<'PY_NGINX_FIXTURE'
from pathlib import Path
import sys
original, expected = map(Path, sys.argv[1:])
http, marker, remainder = original.read_text().partition("\n# Hybrid Hysteria2")
tls = http.replace("listen 80;", "listen 443 ssl;").replace("listen [::]:80;", "listen [::]:443 ssl;")
tls = tls.replace("root /var/www/routegate;", "ssl_certificate /custom/fullchain.pem;\n    root /var/www/routegate;")
text = http + "\n" + tls + marker + remainder
original.write_text(text)
expected.write_text(text.replace('add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                                 'add_header Referrer-Policy "no-referrer" always;')
                    .replace("        proxy_pass http://127.0.0.1:8080;",
                             "        proxy_hide_header Referrer-Policy;\n        proxy_pass http://127.0.0.1:8080;"))
PY_NGINX_FIXTURE
  cp "$original" "$site"
  ln -s ../sites-available/routegate "$root/etc/nginx/sites-enabled/routegate"
  sudo chown root:root "$root/etc" "$root/etc/nginx" "$root/etc/nginx/sites-available" "$root/etc/nginx/sites-enabled" "$site"
  cat >"$stubs/nginx" <<'EOF_NGINX_TEST'
#!/usr/bin/env bash
[[ "$*" == -t ]]
EOF_NGINX_TEST
  chmod 0755 "$stubs/nginx"
  # A modified subscription route is not a recognized historical layout.
  local unsupported="$TMP_DIR/nginx-unsupported.conf"
  sed '0,/access_log off;/s//access_log on;/' "$original" >"$unsupported"
  sudo cp "$unsupported" "$site"
  if run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "" hybrid >"$log" 2>&1; then
    fail "unsupported historical nginx layout unexpectedly passed"
  fi
  cmp "$unsupported" "$site" || fail "nginx preflight modified unsupported site"
  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-old'
  sudo cp "$original" "$site"
  cat >"$stubs/curl" <<'EOF_CURL'
#!/usr/bin/env bash
set -euo pipefail
root=$RG_UPDATE_ROOT
marker="${0%/*}/term-sent"
if [[ ! -e "$marker" ]] &&
  grep -Fxq 'manager-hybrid-term' "$root/usr/local/bin/routegate-manager" &&
  grep -Fxq 'agent-hybrid-term' "$root/usr/local/bin/routegate-agent"; then
  touch "$marker"
  kill -TERM "$PPID"
fi
EOF_CURL
  cat >"$stubs/pg_restore" <<'EOF_PG_RESTORE'
#!/usr/bin/env bash
touch "${0%/*}/database-restored"
EOF_PG_RESTORE

  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "" hybrid >"$log" 2>&1 || rc=$?
  if [[ "$rc" != 143 ]]; then
    cat "$log" >&2
    fail "interrupted Hybrid transaction exited $rc instead of 143"
  fi
  [[ -f "$stubs/term-sent" ]] || fail "health check did not interrupt the updater after both binaries were installed"
  [[ -f "$stubs/database-restored" ]] || fail "interrupted Hybrid rollback skipped database restore"
  cmp "$original" "$site" || fail "interrupted Hybrid rollback changed the historical nginx site"
  assert_file_contains "$log" "historical nginx site restored byte-for-byte"
  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-old'
  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-old'
  assert_file_contains "$root/var/www/routegate/index.html" 'frontend-old'
  [[ ! -e "$root/usr/local/sbin/routegate-credential-recovery" ]] || fail "interrupted Hybrid rollback left the new recovery command"

  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "" hybrid >/dev/null
  assert_file_contains "$root/usr/local/bin/routegate-manager" 'manager-hybrid-term'
  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-hybrid-term'
  cmp "$expected" "$site" || fail "nginx policy migration changed unrelated settings or missed a proxy"
  run_control_plane_transaction "$root" "$bundle" "$backups" "$stubs" "" hybrid >/dev/null
  cmp "$expected" "$site" || fail "nginx policy migration is not idempotent"
  [[ -L "$root/etc/nginx/sites-enabled/routegate" ]] || fail "nginx migration replaced the enabled symlink"
}

test_transaction_rolls_back_platform_and_absent_toolchain_on_validation_failure() {
  local root="$TMP_DIR/transaction-failure-root"
  local bundle="$TMP_DIR/transaction-failure.tar.gz"
  local backups="$TMP_DIR/transaction-failure-backups"
  local stubs="$TMP_DIR/transaction-failure-stubs"
  populate_vpn_host "$root"
  make_systemctl_stub "$stubs"
  make_transaction_bundle "$bundle" broken invalid

  if run_vpn_transaction "$root" "$bundle" "$backups" "$stubs" >/dev/null 2>&1; then
    fail "transaction with invalid candidate updater unexpectedly succeeded"
  fi

  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-old'
  assert_file_contains "$root/etc/systemd/system/routegate-agent.service" 'agent-unit-old'
  [[ ! -e "$root/usr/local/lib/routegate/update" ]] || fail "failed transaction left promoted updater directory"
  [[ ! -e "$root/usr/local/sbin/routegate-update" ]] || fail "failed transaction left promoted updater entrypoint"
}

test_transaction_rejects_writable_trusted_verifier_before_mutation() {
  local root="$TMP_DIR/transaction-insecure-root"
  local first_bundle="$TMP_DIR/transaction-insecure-first.tar.gz"
  local second_bundle="$TMP_DIR/transaction-insecure-second.tar.gz"
  local backups="$TMP_DIR/transaction-insecure-backups"
  local stubs="$TMP_DIR/transaction-insecure-stubs"
  local verifier

  populate_vpn_host "$root"
  make_systemctl_stub "$stubs"
  make_transaction_bundle "$first_bundle" trusted valid
  make_transaction_bundle "$second_bundle" rejected valid

  run_vpn_transaction "$root" "$first_bundle" "$backups" "$stubs" >/dev/null
  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-trusted'

  verifier="$root/usr/local/lib/routegate/update/routegate-update-verified.sh"
  sudo chmod g+w "$verifier"

  if run_vpn_transaction "$root" "$second_bundle" "$backups" "$stubs" >/dev/null 2>&1; then
    fail "transaction accepted a group-writable trusted verifier"
  fi

  assert_file_contains "$root/usr/local/bin/routegate-agent" 'agent-trusted'
  if grep -Fq -- 'agent-rejected' "$root/usr/local/bin/routegate-agent"; then
    fail "insecure trusted updater preflight mutated the Agent"
  fi
}

test_absent_promotion_and_restore
test_complete_round_trip
test_partial_and_unexpected_state_fail_closed
test_missing_candidate_component_fails
test_transaction_promotes_toolchain_after_vpn_health
test_management_transaction_promotes_dispatch_units
test_management_reapplies_bundle_after_updater_upgrade
test_management_transaction_restores_dispatch_units_on_toolchain_validation_failure
test_management_transaction_restores_legacy_update_only_boundary
test_hybrid_transaction_rolls_back_on_term_during_health_check
test_transaction_rolls_back_platform_and_absent_toolchain_on_validation_failure
test_transaction_rejects_writable_trusted_verifier_before_mutation

printf 'RouteGate trusted updater promotion tests passed.\n'
