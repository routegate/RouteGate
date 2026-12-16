#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

mode=${1:-verify}
archive=${2:-./routegate-v0.2.0-bundles.zip}
case "$mode" in verify|apply) ;; *) printf 'Use verify or apply.\n' >&2; exit 2 ;; esac
if [[ $EUID != 0 || $(uname -m) != x86_64 ]]; then
  printf 'Run as root on the US RouteGate host (x86_64).\n' >&2
  exit 2
fi

check_us_health() {
  curl --noproxy '*' --fail --silent --show-error --max-time 10 \
    --resolve us.routegate.org:443:127.0.0.1 \
    https://us.routegate.org/api/admin/health >/dev/null
}

check_us_health
for service in routegate-manager postgresql nginx; do
  systemctl is-active --quiet "$service" || {
    printf 'US service inactive: %s\n' "$service" >&2
    exit 1
  }
done
schema=$(runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d routegate \
  -c 'SELECT max(version) FROM public.schema_migrations')
if [[ "$schema" != 000155_config_apply_trigger_invariant_repair ]]; then
  printf 'Unexpected US baseline schema: %s\n' "$schema" >&2
  exit 1
fi

work=$(mktemp -d /var/tmp/routegate-us-update.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp -- "$archive" "$work/candidate.zip"
printf '%s  %s\n' a4af6931630016e8541346fa5506e3ba5769f9f706506504abf0fce8cdb91042 \
  "$work/candidate.zip" | sha256sum --check -
python3 -m zipfile -e "$work/candidate.zip" "$work"

bundle="$work/routegate-v0.2.0-linux-amd64.tar.gz"
mkdir "$work/tools"
for file in routegate-update-verified.sh routegate-update-transaction.sh routegate-update-core.sh routegate-update-role.sh release_manifest.py; do
  tar -xOzf "$bundle" "./tools/$file" >"$work/tools/$file"
  chmod 0700 "$work/tools/$file"
done

args=(--manifest "$work/release-manifest.json"
      --manifest-attestation "$work/release-manifest.attestation.json"
      --checksums "$work/SHA256SUMS"
      --bundle "$bundle"
      --bundle-attestation "$work/release-bundles.attestation.json")
updater="$work/tools/routegate-update-verified.sh"
if [[ "$mode" == verify ]]; then
  env -i PATH="$PATH" "$updater" verify "${args[@]}"
  exit
fi

env -i PATH="$PATH" "$updater" install-verifier
env -i PATH="$PATH" "$updater" apply "${args[@]}" --role auto
check_us_health
for service in routegate-manager postgresql nginx; do
  systemctl is-active "$service"
done
schema=$(runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d routegate \
  -c 'SELECT max(version) FROM public.schema_migrations')
if [[ "$schema" != 000171_server_client_hostname ]]; then
  printf 'Unexpected US schema after update: %s\n' "$schema" >&2
  exit 1
fi
printf 'US check passed: Manager HTTPS is healthy, schema=%s\n' "$schema"
