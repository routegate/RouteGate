#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && $(hostname -s) == nl-routegate && $(uname -m) == x86_64 ]] || { echo "Requires root on nl-routegate amd64" >&2; exit 1; }
# install-state.env records the initial installation. Check the running binary instead.
pid=$(systemctl show -p MainPID --value routegate-manager)
[[ $pid =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef /usr/local/bin/routegate-manager ]] || { echo "Manager binary mismatch"; exit 1; }
for marker in v0.2.0-rc.4 496c400b88c4547ad34a417df7b33a432989be91; do
 LC_ALL=C grep -aFq -- "$marker" "/proc/$pid/exe" || { echo "Expected NL rc.4 baseline" >&2; exit 1; }
done
work=$(mktemp -d /var/tmp/rg-nl.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
echo 'Downloading RouteGate v0.2.0-rc.5...'
curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 12 --max-time 180 --retry 2 --max-filesize 50000000 \
  https://raw.githubusercontent.com/routegate/RouteGate/nl5-package/routegate-v0.2.0-rc.5-bundles.zip -o "$work/candidate.zip"
cd "$work"
echo 'f01defeb94128389f253af58edb7e128952c33700b708737bd35fbf8e16c1b41  candidate.zip' | sha256sum -c -
python3 -I -m zipfile -e candidate.zip .
jq -e '.version=="v0.2.0-rc.5" and .commit=="d510daaaf42d2533ee0a719a72438e867bcdfb4c"' release-manifest.json >/dev/null
args=(--manifest "$work/release-manifest.json"
 --manifest-attestation "$work/release-manifest.attestation.json"
 --checksums "$work/SHA256SUMS"
 --bundle "$work/routegate-v0.2.0-rc.5-linux-amd64.tar.gz"
 --bundle-attestation "$work/release-bundles.attestation.json")
updater=/usr/local/lib/routegate/update/routegate-update-verified.sh
env -i PATH="$PATH" "$updater" verify "${args[@]}"
echo 'NL rc.5 verify OK'
(
 for service in routegate-manager routegate-agent postgresql nginx; do
   systemctl is-active --quiet "$service" || { echo "$service inactive" >&2; exit 1; }
 done
 schema=$(runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d routegate -c 'SELECT max(version) FROM public.schema_migrations')
 [[ $schema == 000171_server_client_hostname ]] || { echo "Unexpected NL schema" >&2; exit 1; }
)
echo 'NL only: install v0.2.0-rc.5? Manager will restart. Type YES to install, Enter to cancel.'
IFS= read -r answer </dev/tty
[[ $answer == YES ]] || { echo 'Cancelled'; exit 0; }
[[ $(systemctl show -p MainPID --value routegate-manager) == "$pid" ]] || { echo "Manager changed; restart verification"; exit 1; }
env -i PATH="$PATH" "$updater" apply "${args[@]}" --role hybrid
echo 'NL rc.5 apply OK'
