#!/usr/bin/env bash
# Invoked by the published-schema rehearsal on a disposable GitHub runner.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $# == 10 && $EUID == 0 ]] || exit 2
export PATH="$1:/usr/sbin:/usr/bin:/sbin:/bin"
archive=$2
database_url=$3
role=$4
case "$role" in
  management|hybrid|release) ;;
  *) exit 2 ;;
esac
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
fixture=$(mktemp -d /tmp/routegate-rollback-systemd.XXXXXXXX)
export RG_UPDATE_ROOT="$fixture/root"
export RG_UPDATE_MANAGER_SERVICE="routegate-rollback-${fixture##*.}.service"
export RG_UPDATE_AGENT_SERVICE="routegate-rollback-agent-${fixture##*.}.service"
# Use the fresh process marker as readiness for the fixture executable.
export RG_UPDATE_HEALTH_URL="file://$fixture/version"
unit="/run/systemd/system/$RG_UPDATE_MANAGER_SERVICE"
agent_unit="/run/systemd/system/$RG_UPDATE_AGENT_SERVICE"
probe_pid=""
cleanup() {
  if [[ -n "$probe_pid" ]]; then
    kill "$probe_pid" 2>/dev/null || true
    wait "$probe_pid" 2>/dev/null || true
  fi
  systemctl stop "$RG_UPDATE_MANAGER_SERVICE" >/dev/null 2>&1 || true
  if [[ "$role" != management ]]; then
    systemctl stop "$RG_UPDATE_AGENT_SERVICE" >/dev/null 2>&1 || true
  fi
  rm -f -- "$unit" "$agent_unit"
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -rf -- "$fixture"
}
trap cleanup EXIT
# shellcheck source=scripts/routegate-update-core.sh
source "$script_dir/routegate-update-core.sh"
# shellcheck source=scripts/routegate-update-role.sh
source "$script_dir/routegate-update-role.sh"
export RG_UPDATE_LOCK_FILE="$fixture/host-update.lock"
rg_update_acquire_production_like_lock direct

root=$RG_UPDATE_ROOT
backup="$fixture/backup"
mkdir -p "$backup" "$root"/{usr/local/bin,etc/routegate,etc/systemd/system,opt/routegate-manager/migrations,var/www/routegate}
binary="$root/usr/local/bin/routegate-manager"
marker="$fixture/version"
write_binary() {
  printf '#!/bin/bash\nprintf "%%s\\n" "%s" > "%s"\nexec /usr/bin/sleep infinity\n' "$1" "$3" > "$2"
  chmod 0755 "$2"
}
write_binary baseline "$backup/routegate-manager" "$marker"
write_binary candidate "$binary" "$marker"
printf 'ROLE=management\n' > "$backup/role.meta"
printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=startup\n' > "$backup/manager.env"
cp "$backup/manager.env" "$root/etc/routegate/manager.env"
printf '[Service]\nExecStart=%s\n' "$binary" > "$unit"
cp "$unit" "$backup/routegate-manager.service"
tar -czf "$backup/manager-migrations.tar.gz" -C "$root/opt/routegate-manager" migrations
tar -czf "$backup/frontend.tar.gz" -C "$root/var/www" routegate

if [[ "$role" == release ]]; then
  release_dir="$fixture/release"
  mkdir "$release_dir"
  tar -xzf "$5" -C "$release_dir" ./bin/routegate-manager ./bin/routegate-agent ./manager/migrations
  install -m 0755 "$release_dir/bin/routegate-manager" "$backup/routegate-manager"
  tar -czf "$backup/manager-migrations.tar.gz" -C "$release_dir/manager" migrations
  manager_addr=127.0.0.1:18741
  if curl --silent --max-time 1 "http://$manager_addr/" >/dev/null; then
    printf 'Release Manager fixture endpoint is already in use.\n' >&2
    exit 1
  fi
  export RG_UPDATE_HEALTH_URL="http://$manager_addr/api/admin/health"
  {
    printf 'ROUTEGATE_DATABASE_URL=%s\n' "$database_url"
    printf 'ROUTEGATE_HTTP_ADDR=%s\n' "$manager_addr"
    printf 'ROUTEGATE_MASTER_KEY_FILE=%s/master.key\n' "$fixture"
  } >> "$backup/manager.env"
  {
    printf 'WorkingDirectory=%s/opt/routegate-manager\n' "$root"
    printf 'EnvironmentFile=%s/etc/routegate/manager.env\n' "$root"
  } >> "$unit"
  cp "$unit" "$backup/routegate-manager.service"
fi

if [[ "$role" != management ]]; then
  agent_binary="$root/usr/local/bin/routegate-agent"
  agent_marker="$fixture/agent-version"
  write_binary baseline "$backup/routegate-agent" "$agent_marker"
  write_binary candidate "$agent_binary" "$agent_marker"
  if [[ "$role" == release ]]; then
    install -m 0755 "$release_dir/bin/routegate-agent" "$backup/routegate-agent"
    agent_config="$fixture/agent.yaml"
    install -m 0600 "$6" "$agent_config"
    {
      printf 'manager_url: "http://%s"\n' "$manager_addr"
      printf 'service_control_enabled: false\nclient_presence_enabled: false\ntraffic_collection_enabled: false\n'
    } >> "$agent_config"
    printf '[Service]\nExecStart=%s --config %s\n' "$agent_binary" "$agent_config" > "$agent_unit"
  else
    printf '[Service]\nExecStart=%s\n' "$agent_binary" > "$agent_unit"
  fi
  cp "$agent_unit" "$backup/routegate-agent.service"
fi

restore_backup() {
  if [[ "$role" != management ]]; then
    rg_update_restore_backup "$backup" "$database_url" 1
  else
    rg_update_restore_management_backup "$backup" "$database_url" 1
  fi
}

wait_version() {
  local expected=$1 unit_name=$2 marker_path=$3
  for _ in {1..50}; do
    if [[ -f "$marker_path" && $(cat "$marker_path") == "$expected" ]] &&
      systemctl is-active --quiet "$unit_name"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

systemctl daemon-reload
systemctl start "$RG_UPDATE_MANAGER_SERVICE"
wait_version candidate "$RG_UPDATE_MANAGER_SERVICE" "$marker"
if [[ "$role" != management ]]; then
  systemctl start "$RG_UPDATE_AGENT_SERVICE"
  wait_version candidate "$RG_UPDATE_AGENT_SERVICE" "$agent_marker"
fi
printf 'invalid PostgreSQL archive\n' > "$backup/routegate.pgdump"
if restore_backup; then
  printf 'Rollback unexpectedly accepted an invalid PostgreSQL archive.\n' >&2
  exit 1
fi
(( RG_UPDATE_DB_RESTORE_RC != 0 ))
[[ $(systemctl show -p ActiveState --value "$RG_UPDATE_MANAGER_SERVICE") == inactive ]]
[[ $(cat "$marker") == candidate ]]
rm -f -- "$marker"
if [[ "$role" != management ]]; then
  [[ $(systemctl show -p ActiveState --value "$RG_UPDATE_AGENT_SERVICE") == inactive ]]
  [[ $(cat "$agent_marker") == candidate ]]
  rm -f -- "$agent_marker"
fi

cp "$archive" "$backup/routegate.pgdump"
restore_backup
verify_live_pair() {
  local expected_dir=$1 ready=0 accepted=0 pid agent_pid invocation
  for _ in {1..20}; do
    if curl -fsS --max-time 1 "$RG_UPDATE_HEALTH_URL" >/dev/null; then
      ready=1
      break
    fi
    systemctl is-active --quiet "$RG_UPDATE_MANAGER_SERVICE" || break
    sleep 0.5
  done
  (( ready == 1 )) || { printf 'Expected Manager did not become healthy.\n' >&2; exit 1; }
  pid=$(systemctl show -p MainPID --value "$RG_UPDATE_MANAGER_SERVICE")
  [[ "$pid" =~ ^[1-9][0-9]*$ ]]
  cmp -s "$expected_dir/routegate-manager" "/proc/$pid/exe"
  agent_pid=$(systemctl show -p MainPID --value "$RG_UPDATE_AGENT_SERVICE")
  [[ "$agent_pid" =~ ^[1-9][0-9]*$ ]]
  cmp -s "$expected_dir/routegate-agent" "/proc/$agent_pid/exe"
  invocation=$(systemctl show -p InvocationID --value "$RG_UPDATE_AGENT_SERVICE")
  [[ "$invocation" =~ ^[0-9a-f]{32}$ ]]
  accepted=0
  for _ in {1..20}; do
    if journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$invocation" | grep -F 'heartbeat accepted' >/dev/null; then
      accepted=1
      break
    fi
    systemctl is-active --quiet "$RG_UPDATE_AGENT_SERVICE" || break
    sleep 0.5
  done
  (( accepted == 1 )) || { printf 'Expected Agent did not complete a heartbeat.\n' >&2; exit 1; }
}

if [[ "$role" == release ]]; then
  verify_live_pair "$backup"
  published_schema=$9
  candidate_schema=${10}
  candidate_dir="$fixture/candidate"
  mkdir -p "$candidate_dir"/{manager,frontend,systemd,tools}
  cp -a "$7/bin" "$candidate_dir/bin"
  cp -a "$script_dir/../backend/migrations" "$candidate_dir/manager/migrations"
  cp "$unit" "$candidate_dir/systemd/routegate-manager.service"
  cp "$agent_unit" "$candidate_dir/systemd/routegate-agent.service"
  candidate_recovery="$candidate_dir/tools/routegate-credential-recovery"
  installed_recovery="$root/usr/local/sbin/routegate-credential-recovery"
  printf '#!/bin/sh\nprintf "credential recovery fixture\\n"\n' >"$candidate_recovery"
  chmod 0755 "$candidate_recovery"
  upgrade_backup="$fixture/upgrade-backup"
  [[ $(rg_update_read_database_schema "$database_url") == "$published_schema" ]]
  rg_update_create_role_backup hybrid "$upgrade_backup" "$database_url"

  python3 "$script_dir/test-rollback-proxy-continuity.py" "$8" "$fixture" &
  probe_pid=$!
  for _ in {1..50}; do
    [[ ! -f "$fixture/proxy-ready" ]] || break
    kill -0 "$probe_pid"
    sleep 0.1
  done
  [[ -f "$fixture/proxy-ready" ]]

  rollback_after_term() {
    trap - TERM
    rg_update_restore_role_backup hybrid "$upgrade_backup" "$database_url" 1 "$published_schema" || exit 1
    exit 143
  }
  set +e
  (
    set -e
    trap rollback_after_term TERM
    rg_update_apply_role_files hybrid "$candidate_dir"
    cmp -s "$candidate_recovery" "$installed_recovery"
    [[ $("$installed_recovery") == 'credential recovery fixture' ]]
    rg_update_start_and_validate_role hybrid "$database_url" "$candidate_schema"
    verify_live_pair "$candidate_dir/bin"
    kill -TERM "$BASHPID"
    exit 1
  )
  interrupted_rc=$?
  set -e
  [[ "$interrupted_rc" == 143 ]]
  [[ ! -e "$installed_recovery" && ! -L "$installed_recovery" ]]
  if flock -n "$RG_UPDATE_LOCK_FILE" true; then
    printf 'Hybrid rollback released its parent host lock prematurely.\n' >&2
    exit 1
  fi
  verify_live_pair "$upgrade_backup"
  [[ $(rg_update_read_database_schema "$database_url") == "$published_schema" ]]
  touch "$fixture/proxy-finished"
  wait "$probe_pid"
  probe_pid=""
else
  wait_version baseline "$RG_UPDATE_MANAGER_SERVICE" "$marker"
fi
if [[ "$role" == hybrid ]]; then
  wait_version baseline "$RG_UPDATE_AGENT_SERVICE" "$agent_marker"
fi
printf 'Published snapshot restored and baseline %s fixture services restarted by systemd.\n' "$role"
