#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mode=${1:-verify}
case "$mode" in verify|apply) ;; *) echo "Use verify or apply" >&2; exit 2 ;; esac
[[ $EUID == 0 && $(hostname -s) == nl-routegate && $(uname -m) == x86_64 ]] || { echo "Requires root on nl-routegate amd64" >&2; exit 1; }
grep -Fxq 'VERSION=v0.2.0-rc.3' /etc/routegate/install-state.env || { echo "Expected NL rc.3 baseline" >&2; exit 1; }
work=$(mktemp -d /var/tmp/rg-nl.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp -- ./routegate-v0.2.0-rc.4-bundles.zip "$work/candidate.zip"
cd "$work"
echo 'a0b5bc46b6c6f29dfa2e80874f6778f9eb49602c75ce61278fa14d0f3d11e4f3  candidate.zip' | sha256sum -c -
python3 -I -m zipfile -e candidate.zip .
jq -e '.version=="v0.2.0-rc.4" and .commit=="496c400b88c4547ad34a417df7b33a432989be91"' release-manifest.json >/dev/null
args=(--manifest "$work/release-manifest.json"
 --manifest-attestation "$work/release-manifest.attestation.json"
 --checksums "$work/SHA256SUMS"
 --bundle "$work/routegate-v0.2.0-rc.4-linux-amd64.tar.gz"
 --bundle-attestation "$work/release-bundles.attestation.json")
if [[ $mode == apply ]]; then
 for service in routegate-manager routegate-agent postgresql nginx; do
   systemctl is-active --quiet "$service" || { echo "$service inactive" >&2; exit 1; }
 done
 schema=$(runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d routegate -c 'SELECT max(version) FROM public.schema_migrations')
 [[ $schema == 000171_server_client_hostname ]] || { echo "Unexpected NL schema" >&2; exit 1; }
 args+=(--role hybrid)
fi
env -i PATH="$PATH" /usr/local/lib/routegate/update/routegate-update-verified.sh "$mode" "${args[@]}"
echo "NL rc.4 $mode OK"
