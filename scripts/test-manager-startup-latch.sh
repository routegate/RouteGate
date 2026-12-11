#!/usr/bin/env bash
# Run a statically linked Manager as an unprivileged service identity in a
# disposable chroot. Invalid DB configuration identifies the pre-connect boundary.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 0755 "$work"
install -m 0755 "$1" "$work/manager"
mkdir -p "$work/var/lib"
latch="$work/var/lib/routegate-credential-mode"
run_case() {
  local expected=$1 mode=${2:-startup} output rc=0
  output=$(ROUTEGATE_DATABASE_MIGRATION_MODE="$mode" ROUTEGATE_DATABASE_URL='postgres://%' chroot --userspec=65534:65534 "$work" /manager 2>&1) || rc=$?
  if [[ $rc != 1 || $output != *"$expected"* ]]; then
    printf 'expected %s, rc=%d, got: %s\n' "$expected" "$rc" "$output" >&2
    return 1
  fi
  if [[ "$expected" != 'cannot parse' && "$output" == *'cannot parse'* ]]; then
    echo 'unexpected database configuration access' >&2
    return 1
  fi
}
run_case 'cannot parse'
mkdir -m 0700 "$latch"
mkdir "$latch/conversion.pending"
run_case 'permission denied'
run_case 'permission denied' external
chmod 0711 "$latch"
run_case 'credential conversion pending'
rmdir "$latch/conversion.pending"
ln -s missing "$latch/conversion.pending"
run_case 'credential conversion pending'
rm "$latch/conversion.pending"
touch "$latch/conversion.pending"
run_case 'credential conversion pending'
rm "$latch/conversion.pending"
run_case 'inspect legacy credential restore pin'
ln -s missing "$latch/restore.pin"
run_case 'invalid credential restore pin'
rm "$latch/restore.pin"
printf 'FORMAT_VERSION=1\nMODE=external\nENV_SHA256=%064d\nUNIT_SHA256=%064d\nBINARY_SHA256=%064d\n' 0 0 0 >"$latch/restore.pin"
chmod 0600 "$latch/restore.pin"
run_case 'credential restore pin requires external database migrations'
run_case 'cannot parse' external
chmod 0700 "$latch"
run_case 'permission denied'
chmod 0711 "$latch"
mkdir "$latch/conversion.pending"
run_case 'credential conversion pending'
rm -r "$latch"
ln -s missing "$latch"
run_case 'invalid credential conversion directory'
rm "$latch"
PYTHONDONTWRITEBYTECODE=1 python3 "$(dirname "$0")/exercise-manager-publication-race.py" "$work"
run_case 'permission denied' external

# Rehearse the on-disk transition using the actual publisher's output. Each
# invocation runs a fresh Manager; no production code clears the marker.
python3 - "$latch" <<'PYTHON'
import os
import sys

directory = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
os.fchmod(directory, 0o711)
os.fsync(directory)
os._exit(0)
PYTHON
run_case 'credential conversion pending' external
python3 - "$latch/restore.pin" <<'PYTHON'
import os
import sys

pin = sys.argv[1]
assert os.path.isfile(pin)
os.setgroups([])
os.setgid(65534)
os.setuid(65534)
assert os.path.isfile(pin)
try:
    with open(pin, 'rb'):
        raise AssertionError('unprivileged service can read restore pin')
except PermissionError:
    pass
PYTHON
python3 - "$latch" <<'PYTHON'
import os
import sys

directory = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
os.rmdir('conversion.pending', dir_fd=directory)
os.fsync(directory)
os._exit(0)
PYTHON
run_case 'credential restore pin requires external database migrations'
run_case 'cannot parse' external
echo 'Manager startup latch checks passed'
