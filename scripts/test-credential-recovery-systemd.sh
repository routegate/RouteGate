#!/usr/bin/env bash
# Exercise release artifacts and the canonical unit on a disposable CI runner.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $EUID == 0 && $# == 3 ]] || exit 2
bundle=$1
container=$2
database_port=$3
[[ $container =~ ^[0-9a-f]{64}$ && $database_port =~ ^[0-9]{1,5}$ ]] || exit 2
[[ $(docker port "$container" 5432/tcp) == "127.0.0.1:$database_port" ]] || exit 2
[[ $(docker exec "$container" printenv ROUTEGATE_DISPOSABLE_INSTALLER_TEST) == 1 ]] || exit 2
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"

unit=routegate-manager.service
manager=/usr/local/bin/routegate-manager
migrator=/usr/local/bin/routegate-migrate
recovery_command=/usr/local/sbin/routegate-credential-recovery
fragment=/etc/systemd/system/$unit
state=/var/lib/routegate-credential-mode
lock=/run/lock/routegate-update.lock
managed_paths=("$manager" "$migrator" "$recovery_command" "$fragment" "$state" /etc/routegate /opt/routegate-manager /var/lib/routegate-manager)
for path in "${managed_paths[@]}"; do
  if [[ -e "$path" || -L "$path" ]]; then
    printf 'Credential recovery fixture requires a clean host path: %s\n' "$path" >&2
    exit 2
  fi
done
[[ $(systemctl show "$unit" -p LoadState --value) == not-found ]] || exit 2
# Docker's PostgreSQL account can share the default host system-account UID.
# Use the isolated fixture UID already used by the Manager publication test.
fixture_uid=62042
if getent passwd routegate >/dev/null || getent group routegate >/dev/null ||
    getent passwd "$fixture_uid" >/dev/null ||
    [[ $(docker exec "$container" id -u postgres) == "$fixture_uid" ]]; then
  printf 'Credential recovery fixture requires an unused routegate system account.\n' >&2
  exit 2
fi

http_port=$(python3 - <<'PY'
import socket
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    print(listener.getsockname()[1])
PY
)
health_url="http://127.0.0.1:$http_port/api/admin/health"
work=$(mktemp -d)
account_created=0
declare -A original_owner original_mode
cleanup() {
  systemctl stop "$unit" >/dev/null 2>&1 || true
  systemctl reset-failed "$unit" >/dev/null 2>&1 || true
  rm -rf -- "${managed_paths[@]}" "$work"
  systemctl daemon-reload >/dev/null 2>&1 || true
  if (( account_created )); then userdel routegate; fi
  for path in "${!original_owner[@]}"; do
    chown "${original_owner[$path]}" "$path"
    chmod "${original_mode[$path]}" "$path"
  done
}
trap cleanup EXIT

# Keep the host lock through publication, completion and HTTP readiness.
source "$repo/scripts/routegate-update-core.sh"
RG_UPDATE_LOCK_FILE="$lock" rg_update_acquire_production_like_lock direct

# Hosted runners can grant write access to their preinstalled tool paths.
# Preserve their metadata and apply the normal recovery ownership boundary
# for the duration of the test instead of relaxing the verifier.
for path in /usr/local /usr/local/bin /opt; do
  [[ -d "$path" && ! -L "$path" ]] || exit 2
  read -r owner mode < <(stat -c '%u:%g %a' "$path")
  if [[ $owner != 0:* ]] || (( 8#$mode & 8#022 )); then
    original_owner["$path"]=$owner
    original_mode["$path"]=$mode
    chown "0:${owner#*:}" "$path"
    chmod go-w "$path"
    printf 'Protected runner ancestor for recovery fixture: %s\n' "$path"
  fi
done
useradd --system --uid "$fixture_uid" --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin routegate
account_created=1
install -D -m 0755 "$bundle/bin/routegate-manager" "$manager"
install -D -m 0755 "$bundle/bin/routegate-migrate" "$migrator"
(
  # shellcheck source=install.sh
  source "$repo/install.sh"
  install_credential_recovery "$bundle"
)
[[ $(stat -c '%u:%a' "$recovery_command") == 0:755 ]]
install -D -m 0644 "$bundle/systemd/$unit" "$fragment"
install -d -m 0755 /opt/routegate-manager/migrations /etc/routegate
install -m 0644 "$bundle"/manager/migrations/*.sql /opt/routegate-manager/migrations/
install -m 0600 /dev/null /etc/routegate/manager.env
# Retain the installer-generated configuration and remap the loopback ports.
docker exec "$container" cat /etc/routegate/manager.env |
  sed -e "s@127\.0\.0\.1:5432/routegate?@127.0.0.1:$database_port/routegate?@" \
      -e "s@^ROUTEGATE_HTTP_ADDR=\"127\.0\.0\.1:8080\"\$@ROUTEGATE_HTTP_ADDR=\"127.0.0.1:$http_port\"@" \
      > /etc/routegate/manager.env
systemctl daemon-reload

pg() {
  docker exec -i -u postgres "$container" psql -X -qAt -v ON_ERROR_STOP=1 -d routegate "$@"
}
pg >"$work/target.json" <<'SQL'
SELECT json_build_object(
 'system_identifier', (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
 'database_oid', (SELECT oid FROM pg_database WHERE datname=current_database()),
 'database_name', current_database(),
 'old_role_oid', (SELECT oid FROM pg_roles WHERE rolname='routegate' AND rolcanlogin),
 'old_role_name', 'routegate',
 'runtime_role_oid', (SELECT oid FROM pg_roles WHERE rolname='routegate_runtime' AND rolcanlogin),
 'runtime_role_name', 'routegate_runtime'
);
SQL

PYTHONDONTWRITEBYTECODE=1 python3 - "$work/target.json" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import sys

from scripts import rg140_pin_writer as pins

target = pins.PostgreSQLTarget(**json.loads(Path(sys.argv[1]).read_text()))
digests = [hashlib.sha256(Path(path).read_bytes()).hexdigest().encode()
           for path in (pins.MANAGER_ENV, pins.MANAGER_UNIT, pins.MANAGER_BINARY)]
parent = os.open('/var/lib', os.O_RDONLY | os.O_DIRECTORY)
try:
    pins.publish_first_pin(parent, pins.RestorePin(*digests, target).encode())
finally:
    os.close(parent)
PY

# Require positive evidence that systemd reached Manager and the latch refused it.
systemctl start "$unit" || true
found_latch_failure=0
for _ in {1..40}; do
  if journalctl --quiet --no-pager --unit="$unit" --output=cat |
      grep -F 'inspect credential conversion marker' >/dev/null; then
    found_latch_failure=1
    break
  fi
  sleep 0.25
done
systemctl stop "$unit"
systemctl reset-failed "$unit" >/dev/null 2>&1 || true
[[ $found_latch_failure == 1 ]] || { printf 'Pending Manager startup did not report its latch refusal.\n' >&2; exit 1; }
printf 'systemd Manager startup reached the pending conversion latch and was refused.\n'

complete_conversion() (
  # Run outside the checkout to exercise the installed, isolated archive.
  cd "$work"
  printf 'postgres://postgres:disposable-ci-only@127.0.0.1:%s/routegate?sslmode=disable\n' "$database_port" |
    "$recovery_command"
)

if complete_conversion >"$work/response" 2>&1; then
  printf 'Installed command ignored the held RouteGate host lock.\n' >&2
  exit 1
fi
grep -Fq 'holds the update lock' "$work/response"
exec 8>&-

if complete_conversion >"$work/response" 2>&1; then
  printf 'Installed command admitted Manager while its former role could log in.\n' >&2
  exit 1
fi
grep -Fq 'credential conversion database verification failed' "$work/response"
[[ -d $state/conversion.pending && $(stat -c %a "$state") == 700 ]]
pg -c 'ALTER ROLE routegate NOLOGIN'
complete_conversion
[[ ! -e $state/conversion.pending && $(stat -c %a "$state") == 711 ]]
[[ $(stat -c '%u:%a' "$state/restore.pin") == 0:600 ]]

wait_manager_ready() {
  local attempt
  for attempt in {1..60}; do
    if curl --noproxy '*' -fsS --max-time 1 "$health_url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  printf 'Recovered Manager did not reach HTTP readiness.\n' >&2
  return 1
}

assert_runtime_identity() {
  local pid
  pid=$(systemctl show "$unit" -p MainPID --value)
  [[ $pid =~ ^[1-9][0-9]*$ && $(readlink "/proc/$pid/exe") == "$manager" ]]
  [[ $(awk '/^Uid:/ { print $2 }' "/proc/$pid/status") == "$(id -u routegate)" ]]
  [[ $(pg -c "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='routegate'") == t ]]
  [[ $(pg -c "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname='routegate' AND usename='routegate_runtime')") == t ]]
}

systemctl start "$unit"
wait_manager_ready
assert_runtime_identity
invocation=$(systemctl show "$unit" -p InvocationID --value)
systemctl restart "$unit"
wait_manager_ready
assert_runtime_identity
[[ -n $invocation && $(systemctl show "$unit" -p InvocationID --value) != "$invocation" ]]
printf 'Credential recovery: pending startup refused, live role fenced, real Manager healthy after start and restart.\n'
