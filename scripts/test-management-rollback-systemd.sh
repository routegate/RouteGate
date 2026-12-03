#!/usr/bin/env bash
# Invoked by the published-schema rehearsal on a disposable GitHub runner.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && $# == 3 && $EUID == 0 ]] || exit 2
export PATH="$1:/usr/sbin:/usr/bin:/sbin:/bin"
archive=$2
database_url=$3
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
fixture=$(mktemp -d /tmp/routegate-rollback-systemd.XXXXXXXX)
export RG_UPDATE_ROOT="$fixture/root"
export RG_UPDATE_MANAGER_SERVICE="routegate-rollback-${fixture##*.}.service"
unit="/run/systemd/system/$RG_UPDATE_MANAGER_SERVICE"
cleanup() {
  systemctl stop "$RG_UPDATE_MANAGER_SERVICE" >/dev/null 2>&1 || true
  rm -f -- "$unit"
  systemctl daemon-reload >/dev/null 2>&1 || true
  rm -rf -- "$fixture"
}
trap cleanup EXIT
# shellcheck source=scripts/routegate-update-core.sh
source "$script_dir/routegate-update-core.sh"
# shellcheck source=scripts/routegate-update-role.sh
source "$script_dir/routegate-update-role.sh"

root=$RG_UPDATE_ROOT
backup="$fixture/backup"
mkdir -p "$backup" "$root"/{usr/local/bin,etc/routegate,etc/systemd/system,opt/routegate-manager/migrations,var/www/routegate}
binary="$root/usr/local/bin/routegate-manager"
marker="$fixture/version"
write_binary() {
  printf '#!/bin/bash\nprintf "%%s\\n" "%s" > "%s"\nexec /usr/bin/sleep infinity\n' "$1" "$marker" > "$2"
  chmod 0755 "$2"
}
write_binary baseline "$backup/routegate-manager"
write_binary candidate "$binary"
printf 'ROLE=management\n' > "$backup/role.meta"
printf 'ROUTEGATE_DATABASE_MIGRATION_MODE=startup\n' > "$backup/manager.env"
cp "$backup/manager.env" "$root/etc/routegate/manager.env"
printf '[Service]\nExecStart=%s\n' "$binary" > "$unit"
cp "$unit" "$backup/routegate-manager.service"
tar -czf "$backup/manager-migrations.tar.gz" -C "$root/opt/routegate-manager" migrations
tar -czf "$backup/frontend.tar.gz" -C "$root/var/www" routegate

wait_version() {
  local expected=$1
  for _ in {1..50}; do
    if [[ -f "$marker" && $(cat "$marker") == "$expected" ]] &&
      systemctl is-active --quiet "$RG_UPDATE_MANAGER_SERVICE"; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

systemctl daemon-reload
systemctl start "$RG_UPDATE_MANAGER_SERVICE"
wait_version candidate
printf 'invalid PostgreSQL archive\n' > "$backup/routegate.pgdump"
if rg_update_restore_management_backup "$backup" "$database_url" 1; then
  printf 'Rollback unexpectedly accepted an invalid PostgreSQL archive.\n' >&2
  exit 1
fi
(( RG_UPDATE_DB_RESTORE_RC != 0 ))
[[ $(systemctl show -p ActiveState --value "$RG_UPDATE_MANAGER_SERVICE") == inactive ]]
[[ $(cat "$marker") == candidate ]]

cp "$archive" "$backup/routegate.pgdump"
rg_update_restore_management_backup "$backup" "$database_url" 1
wait_version baseline
printf 'Published snapshot restored and the baseline fixture executable restarted by systemd.\n'
