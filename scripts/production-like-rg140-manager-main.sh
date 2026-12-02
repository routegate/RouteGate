#!/usr/bin/env bash
# Pinned Manager-only main publication on existing schema159.
# Reuses management backup/apply/restore. Refuses unfinished transfers.
# No migrations to an older schema, node changes or bootstrap publication.
set -Eeuo pipefail
umask 077

readonly PREFLIGHT_SQL_SHA256=07154cd4256c5a8fce98e9a9aaa44780738a2d69eff305c1e3f076c174aa6ee8
readonly POSTFLIGHT_SQL_SHA256=a5bf8f348b15bef6610e5d48008cc820d027318386234f78781d23e8b25a9fcd
readonly SCHEMA_TARGET=000159_staged_account_transfers
readonly RO_OPTIONS='-c default_transaction_read_only=on -c statement_timeout=120s -c lock_timeout=5s -c idle_in_transaction_session_timeout=60s -c application_name=routegate-manager-update'

[[ $# -eq 8 ]] || { printf 'usage: %s <commit> <bundle> <bundle-sha256> <core> <role> <down-runner> <preflight-sql> <postflight-sql>\n' "$0" >&2; exit 2; }
EXPECTED_COMMIT=$1 BUNDLE=$2 BUNDLE_SHA=$3 CORE=$4 ROLE_LIB=$5 DOWN_RUNNER=$6 PREFLIGHT_SQL=$7 POSTFLIGHT_SQL=$8
# Only these previously-reviewed, exact schema159 Manager-only release candidates
# are accepted. No arbitrary branch/tag or operator-provided SHA is trusted.
case "$EXPECTED_COMMIT" in
  c4137cc43a2385ac38fe71e059f33405535b6618|567a1e154254eebb7f8ee95e46a97c5d0b3c8e4a|3e8d6c72984fa848551b59004029bc6cfcbd0b30|ff377ec1eea5889f37e409d027fb40a2b6562951|6054bf960da868ff0034492759573cafb0a4d4a7|f3089e1d684a2ae227ee18e559130620048cd59d) ;;
  *) printf 'invalid or unapproved Manager-only release commit\n' >&2; exit 2 ;;
esac
for file in "$BUNDLE" "$CORE" "$ROLE_LIB" "$DOWN_RUNNER" "$PREFLIGHT_SQL" "$POSTFLIGHT_SQL"; do
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || { printf 'missing or unsafe input file: %s\n' "$(basename "$file")" >&2; exit 2; }
done

RG_UPDATE_LOG_PREFIX='[routegate-manager-update]'
# shellcheck source=scripts/routegate-update-core.sh
source "$CORE"
# shellcheck source=scripts/routegate-update-role.sh
source "$ROLE_LIB"

PUBLIC_URL=${ROUTEGATE_PUBLIC_URL_OVERRIDE:-https://us.routegate.org}
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/routegate-manager-update.XXXXXX")
STAGE=initializing
DB_URL=""
CURRENT_SCHEMA=""
BACKUP_DIR=""
MANAGER_STOPPED=0
MUTATED=0
DB_MAY_BE_MUTATED=0

log() { rg_update_log "$*"; }
refuse() { printf '%s REFUSED: %s\n' "$RG_UPDATE_LOG_PREFIX" "$*" >&2; exit 3; }

ro_psql() { # extra psql arguments...
  PGOPTIONS="$RO_OPTIONS" PGCONNECT_TIMEOUT=10 psql "$DB_URL" -X -q -v ON_ERROR_STOP=1 -P pager=off "$@"
}

# The statement of a committed check file that follows `\echo '== <id>.`.
check_block() { # file id
  awk -v id="$2" '
    index($0, "\\echo '"'"'== ") == 1 { if (inside) exit; inside = (index($0, "\\echo '"'"'== " id ".") == 1); next }
    inside && substr($0, 1, 1) != "\\" && $0 !~ /^ROLLBACK;/ { print }
  ' "$1"
}

query_check() { # file id -> rows "a|b|c"
  local sql
  sql=$(check_block "$1" "$2")
  [[ -n "$sql" ]] || { rg_update_die "check $2 not found"; return 1; }
  ro_psql -At -F '|' -c "$sql"
}

run_check_file() { # label file
  log "---- $1 full output begins ----"
  ro_psql -f "$2"
  log "---- $1 full output ends ----"
}

served_account_sql() { # pinned check file, withheld check id
  local withheld_sql
  withheld_sql=$(check_block "$1" "$2")
  [[ -n "$withheld_sql" ]] || return 1
  # One read-only statement/snapshot. Reuse the pinned deployment model rather
  # than treating every active account (including new drafts) as already served.
  printf 'WITH withheld AS (%s)\nSELECT a.server_id::text, a.id::text\nFROM vpn_accounts a JOIN servers s ON s.id = a.server_id\nWHERE a.status = '\''active'\'' AND NOT EXISTS (SELECT 1 FROM withheld w WHERE w.account_id = a.id)\nORDER BY a.server_id::text, a.id::text;\n' "${withheld_sql%;}"
}

served_account_ids() {
  local sql
  sql=$(served_account_sql "$1" "$2")
  ro_psql -At -F '|' -c "$sql"
}

# Unit state and file checksums of everything this update must not touch.
# Only the comparison result is ever printed, never the contents.
readonly WATCHED_UNITS=(routegate-agent sing-box wg-quick@routegate-wg0 hysteria-server routegate-mtproto nginx routegate-maintenance-dispatch.socket)
readonly WATCHED_FILES=(
  /usr/local/bin/routegate-agent /etc/systemd/system/routegate-agent.service /etc/routegate/agent.yaml
  /etc/sing-box/config.json /etc/wireguard/routegate-wg0.conf /etc/hysteria/config.json
  /etc/systemd/system/hysteria-server.service /etc/routegate-mtproto/config.toml /etc/systemd/system/routegate-mtproto.service
  /etc/nginx/sites-available/routegate /usr/local/lib/routegate/update/routegate-maintenance-dispatch.py
  /etc/systemd/system/routegate-maintenance-dispatch.socket /etc/systemd/system/routegate-maintenance-dispatch@.service
)
fingerprint() {
  local unit path resolved bootstrap
  for unit in "${WATCHED_UNITS[@]}"; do
    printf 'unit:%s %s\n' "$unit" \
      "$(systemctl show --property=LoadState,ActiveState,SubState,MainPID,ExecMainStartTimestampMonotonic,NRestarts --value "$unit" 2>/dev/null | tr '\n' ' ')"
  done
  for path in "${WATCHED_FILES[@]}"; do
    resolved=$(rg_update_path "$path")
    if [[ -f "$resolved" ]]; then
      printf 'file:%s %s\n' "$path" "$(sha256sum <"$resolved" | awk '{print $1}')"
    else
      printf 'file:%s absent\n' "$path"
    fi
  done
  bootstrap=$(rg_update_path /var/www/routegate/bootstrap)
  if [[ -d "$bootstrap" ]]; then
    printf 'bootstrap:%s\n' "$(cd "$bootstrap" && find . -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | awk '{print $1}')"
  else
    printf 'bootstrap:absent\n'
  fi
}

# Compare identities privately; usage timestamps are deliberately excluded.
continuity_identity() {
 ro_psql -At -c "SELECT md5(jsonb_build_object(
  'transfers',(SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM vpn_account_transfers t),
  'reservations',(SELECT jsonb_agg(to_jsonb(n) ORDER BY server_id) FROM vpn_account_transfer_nodes n),
  'accounts',(SELECT jsonb_agg(jsonb_build_array(id,server_id,status,vless_uuid) ORDER BY id) FROM vpn_accounts),
  'tokens',(SELECT jsonb_agg(to_jsonb(t)-ARRAY['last_used_at','updated_at'] ORDER BY id) FROM vpn_subscription_tokens t),
  'devices',(SELECT jsonb_agg(to_jsonb(d)-ARRAY['last_seen_at','last_used_at','updated_at'] ORDER BY id) FROM vpn_account_devices d)
 )::text)"
}

wait_for_active_agent_jobs() { # same drain as deploy-production-like-bundle.sh
  local deadline=$((SECONDS + 360)) active quiet=0
  while :; do
    active=$(ro_psql -At -c "
      SELECT (SELECT count(*) FROM config_apply_jobs WHERE status IN ('pending', 'in_progress')) +
             (SELECT count(*) FROM agent_operation_jobs WHERE status IN ('pending', 'in_progress')) +
             (SELECT count(*) FROM agent_platform_update_jobs WHERE status IN ('pending','in_progress','mutation_dispatched','outcome_unknown')) +
             (SELECT count(*) FROM update_jobs WHERE operation='apply' AND status IN ('pending','running'))") || return 1
    [[ "$active" =~ ^[0-9]+$ ]] || { rg_update_die "invalid active Agent job count"; return 1; }
    if ((active == 0)); then
      quiet=$((quiet + 1))
      ((quiet < 2)) || { log "active Agent job drain complete"; return 0; }
    else
      quiet=0
      log "waiting for ${active} active Agent job(s) before stopping Manager"
    fi
    ((SECONDS < deadline)) || { rg_update_die "timed out waiting for active Agent jobs"; return 1; }
    sleep "${ROUTEGATE_UPDATE_DRAIN_POLL_SECONDS:-2}"
  done
}

# Restore order of deploy-production-like-bundle.sh (rollback_database_to_backup):
# undo newer migrations with their atomic down files, then pg_restore --clean.
rollback_database() {
  local migrations_dir version down_file current target_seen=0
  migrations_dir=$(rg_update_path /opt/routegate-manager/migrations) || return 1
  current=$(psql "$DB_URL" -X -v ON_ERROR_STOP=1 -qAtc "SELECT version FROM schema_migrations ORDER BY applied_at DESC, version DESC LIMIT 1") || return 1
  if [[ "$current" != "$CURRENT_SCHEMA" ]]; then
    while IFS= read -r version; do
      [[ -n "$version" ]] || continue
      if [[ "$version" == "$CURRENT_SCHEMA" ]]; then target_seen=1; break; fi
      [[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { rg_update_die "unsafe migration identifier during rollback"; return 1; }
      down_file="$migrations_dir/${version}.down.sql"
      [[ -f "$down_file" && ! -L "$down_file" ]] || { rg_update_die "missing down migration for $version"; return 1; }
      log "database rollback migration=${version}"
      bash "$DOWN_RUNNER" --run-down-migration "$DB_URL" "$down_file" "$version" || { rg_update_die "down migration failed for $version"; return 1; }
    done < <(psql "$DB_URL" -X -v ON_ERROR_STOP=1 -qAtc "SELECT version FROM schema_migrations ORDER BY applied_at DESC, version DESC")
    ((target_seen == 1)) || { rg_update_die "backup schema is not in the migration history"; return 1; }
  fi
  rg_update_restore_database "$BACKUP_DIR" "$DB_URL" >/dev/null || { rg_update_die "pg_restore of the backup failed"; return 1; }
  log "database rollback restored backup schema=${CURRENT_SCHEMA}"
}

manager_healthy() { # attempts
  local i
  for ((i = 0; i < $1; i++)); do
    curl -fsS "$RG_UPDATE_HEALTH_URL" >/dev/null 2>&1 && return 0
    sleep "${ROUTEGATE_UPDATE_HEALTH_POLL_SECONDS:-1}"
  done
  return 1
}

on_error() {
  local rc=$? restore_rc=0 db_restore_rc=0 schema newer migrations_dir
  trap - ERR
  set +e
  log "FAILED at stage=${STAGE} status=${rc}"
  if ((MUTATED == 1)); then
    log "restoring the previous Manager from ${BACKUP_DIR}"
    if ! systemctl stop "$RG_UPDATE_MANAGER_SERVICE" >/dev/null 2>&1; then
      db_restore_rc=1
    elif ! rg_update_check_manager_restore_mode "$BACKUP_DIR"; then
      db_restore_rc=1
    elif ((DB_MAY_BE_MUTATED == 1)); then
      rollback_database || db_restore_rc=$?
    fi
    # Restores binary, the previous migrations directory (so the old build can
    # reapply newer migrations), frontend, unit and env, then starts Manager.
    rg_update_restore_management_backup "$BACKUP_DIR" "$DB_URL" 0 "$db_restore_rc" || restore_rc=1
    if ((restore_rc == 0)) && manager_healthy 45; then log "rollback manager health=ok"; else log "rollback manager health=FAILED"; restore_rc=1; fi
    schema=$(psql "$DB_URL" -X -qAtc "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1" 2>/dev/null)
    newer=$(psql "$DB_URL" -X -qAtc "SELECT count(*) FROM schema_migrations WHERE version > '${CURRENT_SCHEMA}'" 2>/dev/null)
    migrations_dir=$(rg_update_path /opt/routegate-manager/migrations)
    log "rollback schema=${schema:-unknown} newer_migrations=${newer:-unknown} expected=${CURRENT_SCHEMA}"
    [[ "$schema" == "$CURRENT_SCHEMA" && "$newer" == 0 ]] || restore_rc=1
    if find "$migrations_dir" -maxdepth 1 -name '*.up.sql' -newer /dev/null 2>/dev/null \
        | sed 's#.*/##; s#\.up\.sql$##' | awk -v cur="$CURRENT_SCHEMA" '$0 > cur {found=1} END {exit !found}'; then
      log "rollback migrations directory still contains migrations newer than ${CURRENT_SCHEMA}"
      restore_rc=1
    fi
    if ((restore_rc == 0)); then
      log "ROLLBACK COMPLETE: previous Manager and schema restored; backup retained at ${BACKUP_DIR}"
    else
      log "ROLLBACK INCOMPLETE: manual recovery needed; backup retained at ${BACKUP_DIR}"
    fi
  elif ((MANAGER_STOPPED == 1)); then
    systemctl start "$RG_UPDATE_MANAGER_SERVICE" >/dev/null 2>&1
    if manager_healthy 45; then log "Manager restarted unchanged; nothing was modified"; else log "Manager did not come back after the aborted update"; fi
  fi
  log "RESULT=failed stage=${STAGE}"
  exit 1
}
cleanup() { rm -rf -- "$WORK_DIR"; }
on_signal() { false; }
trap on_signal HUP INT TERM
trap on_error ERR
trap cleanup EXIT

STAGE=preconditions
rg_update_require_root
rg_update_require_commands awk curl find pg_dump pg_restore psql python3 sha256sum systemctl tar
[[ "$(sha256sum "$PREFLIGHT_SQL" | awk '{print $1}')" == "$PREFLIGHT_SQL_SHA256" ]] || { printf 'preflight SQL does not match the pinned file\n' >&2; exit 2; }
[[ "$(sha256sum "$POSTFLIGHT_SQL" | awk '{print $1}')" == "$POSTFLIGHT_SQL_SHA256" ]] || { printf 'postflight SQL does not match the pinned file\n' >&2; exit 2; }

STAGE=bundle_verification
rg_update_verify_and_extract_bundle "$BUNDLE" "$BUNDLE_SHA" "$EXPECTED_COMMIT" linux amd64 "$WORK_DIR/bundle"
[[ "$RG_UPDATE_EXPECTED_SCHEMA" == "$SCHEMA_TARGET" ]] \
  || refuse "bundle schema ${RG_UPDATE_EXPECTED_SCHEMA} is not ${SCHEMA_TARGET}; this operation covers the pinned main schema159 publication only"
BUNDLE_MANAGER_SHA=$(sha256sum "$WORK_DIR/bundle/bin/routegate-manager" | awk '{print $1}')

STAGE=preflight
rg_update_role_preflight management
DB_URL=$(rg_update_read_manager_database_url)
CURRENT_SCHEMA=$(ro_psql -At -c "SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 1")
case "$CURRENT_SCHEMA" in
  "$SCHEMA_TARGET") ;;
  *) refuse "current schema ${CURRENT_SCHEMA:-missing} is not ${SCHEMA_TARGET}" ;;
esac
[[ "$(query_check "$POSTFLIGHT_SQL" Q7)" == '0|0' ]] || refuse "finish active transfers before updating Manager"
log "target commit=${EXPECTED_COMMIT} schema current=${CURRENT_SCHEMA} target=${SCHEMA_TARGET}"
# Unknown active snapshots cannot provide a trustworthy access baseline.
active_without_snapshot=$(query_check "$POSTFLIGHT_SQL" Q3 | awk -F'|' '$4 == "t"' | wc -l)
((active_without_snapshot == 0)) || refuse "an active version has no snapshot; cannot establish served-account baseline"
BASELINE=$(served_account_ids "$POSTFLIGHT_SQL" Q5)
log "baseline served account identities captured: $(awk 'NF' <<<"$BASELINE" | wc -l)"
fingerprint >"$WORK_DIR/fingerprint.before"
if [[ ! -d "$(rg_update_path "/var/www/routegate/bootstrap/${EXPECTED_COMMIT}")" ]]; then
  log "WARNING: Agent bootstrap artifacts for this commit are not published; new-node connect commands of this Manager will not work until publish-bootstrap publishes them"
fi

STAGE=drain_agent_jobs
wait_for_active_agent_jobs

# Stop Manager before the final database copy so the backup is a consistent
# restore point. The Agent and VPN runtimes keep running.
STAGE=stop_manager
MANAGER_STOPPED=1
systemctl stop "$RG_UPDATE_MANAGER_SERVICE"

# Recheck after stopping the only Manager writer; a task may have raced drain.
active=$(ro_psql -At -c "SELECT (SELECT count(*) FROM config_apply_jobs WHERE status IN ('pending','in_progress')) + (SELECT count(*) FROM agent_operation_jobs WHERE status IN ('pending','in_progress')) + (SELECT count(*) FROM agent_platform_update_jobs WHERE status IN ('pending','in_progress','mutation_dispatched','outcome_unknown')) + (SELECT count(*) FROM update_jobs WHERE operation='apply' AND status IN ('pending','running'))")
[[ "$active" == 0 ]] || { rg_update_die "a task raced the final drain"; false; }

[[ "$(query_check "$POSTFLIGHT_SQL" Q7)" == '0|0' ]] || { rg_update_die "a transfer raced the final drain"; false; }
IDENTITY_BEFORE=$(continuity_identity)
ENV_BEFORE=$(sha256sum "$(rg_update_path /etc/routegate/manager.env)" | awk '{print $1}')

STAGE=backup
BACKUP_DIR="$(rg_update_path /root/routegate-backups)/update-management-${EXPECTED_COMMIT}-$(date -u +%Y%m%dT%H%M%SZ)"
rg_update_create_management_backup "$BACKUP_DIR" "$DB_URL"
cat >"$BACKUP_DIR/manager-update.meta" <<EOF_META
FORMAT_VERSION=1
DATABASE_SCHEMA=${CURRENT_SCHEMA}
TARGET_COMMIT=${EXPECTED_COMMIT}
PREVIOUS_MANAGER_SHA256=$(sha256sum "$BACKUP_DIR/routegate-manager" | awk '{print $1}')
CREATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF_META
chmod 0600 "$BACKUP_DIR/manager-update.meta"

STAGE=apply_manager_files
old_assets=$(rg_update_path /var/www/routegate/assets)
if [[ -d "$old_assets" ]]; then cp -a "$old_assets" "$WORK_DIR/previous-assets"; fi
MUTATED=1
rg_update_apply_management_files "$WORK_DIR/bundle"
if [[ -d "$WORK_DIR/previous-assets" ]]; then
  cp -an "$WORK_DIR/previous-assets/." "$(rg_update_path /var/www/routegate/assets)/"
fi
installed_sha=$(sha256sum "$(rg_update_path /usr/local/bin/routegate-manager)" | awk '{print $1}')
[[ "$installed_sha" == "$BUNDLE_MANAGER_SHA" ]] || { rg_update_die "installed Manager binary differs from the verified bundle"; false; }
log "installed Manager binary matches bundle commit=${EXPECTED_COMMIT}"

STAGE=manager_start
DB_MAY_BE_MUTATED=1
rg_update_wait_manager 60

STAGE=schema_validation
rg_update_validate_database_schema "$DB_URL" "$SCHEMA_TARGET"

STAGE=postflight
run_check_file "postflight Q0-Q6" "$POSTFLIGHT_SQL"
q0=$(query_check "$POSTFLIGHT_SQL" Q0)
[[ "$q0" == "${SCHEMA_TARGET}|1" ]] || { rg_update_die "postflight Q0: expected ${SCHEMA_TARGET} with one new migration"; false; }
active_without_snapshot=$(query_check "$POSTFLIGHT_SQL" Q3 | awk -F'|' '$4 == "t"' | wc -l)
inactive_without_snapshot=$(query_check "$POSTFLIGHT_SQL" Q3 | awk -F'|' 'NF && $4 != "t"' | wc -l)
withheld=$(query_check "$POSTFLIGHT_SQL" Q5 | awk 'NF' | wc -l)
states=$(query_check "$POSTFLIGHT_SQL" Q4)
not_ready=$(awk -F'|' 'NF && $2 != "ready"' <<<"$states" | wc -l)
served=$(served_account_ids "$POSTFLIGHT_SQL" Q5)
lost=$(comm -23 <(awk 'NF' <<<"$BASELINE" | LC_ALL=C sort) <(awk 'NF' <<<"$served" | LC_ALL=C sort))
log "postflight gate active_versions_without_snapshot=${active_without_snapshot} inactive_versions_without_snapshot=${inactive_without_snapshot} withheld_accounts=${withheld} node_states_not_ready=${not_ready}"
log "served account identities after update: $(awk 'NF' <<<"$served" | wc -l); lost previously served identities: $(awk 'NF' <<<"$lost" | wc -l)"
((active_without_snapshot == 0)) || { rg_update_die "postflight: an active version has no snapshot"; false; }
[[ -z "$lost" ]] || { rg_update_die "postflight: previously served account identities lost access after the update"; false; }

[[ "$(query_check "$POSTFLIGHT_SQL" Q7)" == '0|0' ]] || { rg_update_die "deployment unexpectedly started a transfer"; false; }

[[ "$(continuity_identity)" == "$IDENTITY_BEFORE" ]] || { rg_update_die "account/token/device identities changed during installation"; false; }
[[ "$(sha256sum "$(rg_update_path /etc/routegate/manager.env)" | awk '{print $1}')" == "$ENV_BEFORE" ]] || { rg_update_die "Manager environment changed during installation"; false; }
log "account placement, credentials, subscription/device identities and Manager environment: unchanged"

STAGE=public_health
public_index="$WORK_DIR/public-index.html"
curl -fsS --max-time 15 "$PUBLIC_URL/" >"$public_index"
cmp -s "$public_index" "$WORK_DIR/bundle/frontend/index.html" || { rg_update_die "public frontend differs from pinned bundle"; false; }
public_status=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$PUBLIC_URL/" || true)
[[ "$public_status" == 200 ]] || { rg_update_die "public frontend returned HTTP ${public_status:-000}"; false; }
log "public frontend=http_200 manager=active"

STAGE=agent_vpn_invariance
fingerprint >"$WORK_DIR/fingerprint.after"
changed=$(diff <(cat "$WORK_DIR/fingerprint.before") <(cat "$WORK_DIR/fingerprint.after") | awk '/^[<>]/ {print $2}' | cut -d' ' -f1 | LC_ALL=C sort -u | tr '\n' ' ' || true)

STAGE=complete
trap - ERR
log "backup retained at ${BACKUP_DIR}"
if [[ -n "$changed" ]]; then
  log "Agent/VPN/unrelated state changed during the update: ${changed}"
  log "RESULT=updated-but-agent-vpn-state-changed commit=${EXPECTED_COMMIT}"
  exit 6
fi
log "Agent, VPN runtimes, nginx, maintenance dispatch and bootstrap artifacts: unchanged"
log "RESULT=updated commit=${EXPECTED_COMMIT} schema=${SCHEMA_TARGET}"
