#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

if [[ $EUID != 0 || $(hostname) != nl-routegate.org || $(uname -m) != x86_64 ]]; then
  printf 'Run with sudo on the NL host named nl-routegate.org (x86_64).\n' >&2
  exit 2
fi
if systemctl is-active --quiet x-ui.service || pgrep -x xray-linux-amd6 >/dev/null; then
  printf '3x-ui or its Xray process is still active.\n' >&2
  exit 1
fi

archive=${1:-./routegate-v0.2.0-rc.3-bundles.zip}
if [[ ! -f "$archive" ]]; then
  printf 'Archive not found: %s\n' "$archive" >&2
  exit 1
fi
work=$(mktemp -d /var/tmp/routegate-nl-install.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
cp -- "$archive" "$work/candidate.zip"
printf '%s  %s\n' 430ee2f8b0187c26de46da35ada780f5c81711ed9145e568d516ba7bbe262d3e \
  "$work/candidate.zip" | sha256sum --check -
python3 -m zipfile -e "$work/candidate.zip" "$work"

cd "$work"
sha256sum -c INSTALLER_SHA256SUMS
bash install.sh --domain nl.routegate.org --version v0.2.0-rc.3 \
  --bundle-file "$work/routegate-v0.2.0-rc.3-linux-amd64.tar.gz" \
  --checksum-file "$work/SHA256SUMS" --without-prometheus
