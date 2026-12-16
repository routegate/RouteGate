#!/usr/bin/env bash
set -Eeuo pipefail
[[ $GITHUB_ACTIONS == true && $RUNNER_ENVIRONMENT == github-hosted && $EUID == 0 ]]
dist=$1
site=/var/www/routegate-rehearsal
install -d "$site/repos/routegate/RouteGate/releases" "$site/routegate/RouteGate/releases/download/v0.2.0"
assets="$site/routegate/RouteGate/releases/download/v0.2.0"
for file in release-manifest.json release-manifest.attestation.json release-bundles.attestation.json SHA256SUMS routegate-v0.2.0-linux-amd64.tar.gz; do
  install -m 0644 "$dist/$file" "$assets/$file"
done
python3 - "$site" "$assets" <<'PY'
import json, sys
from pathlib import Path
release = dict(tag_name="v0.2.0", draft=False, prerelease=False, published_at="2026-12-16T00:00:00Z",
               assets=[dict(name=p.name, size=p.stat().st_size) for p in Path(sys.argv[2]).iterdir()])
(Path(sys.argv[1]) / "repos/routegate/RouteGate/releases/latest").write_text(json.dumps(release))
PY
# Scope the fixture to the disposable Manager only.
dir=/run/routegate-panel-test
install -d "$dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Disposable release fixture' \
  -addext 'subjectAltName=DNS:api.github.com,DNS:github.com' -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
cp /etc/hosts "$dir/hosts"
echo '127.0.0.2 api.github.com github.com' >> "$dir/hosts"
cat > /etc/nginx/conf.d/panel-test.conf <<EOF
server {
  listen 127.0.0.2:443 ssl;
  server_name api.github.com github.com;
  ssl_certificate $dir/cert;
  ssl_certificate_key $dir/key;
  allow 127.0.0.0/8;
  deny all;
  root $site;
}
EOF
nginx -t
systemctl reload nginx
install -d /run/systemd/system/routegate-manager.service.d
cat > /run/systemd/system/routegate-manager.service.d/test.conf <<EOF
[Service]
BindReadOnlyPaths=$dir/hosts:/etc/hosts
Environment=SSL_CERT_FILE=$dir/cert
EOF
systemctl daemon-reload
systemctl restart routegate-manager
curl --retry 15 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:8080/api/admin/health

install -d /run/systemd/system/routegate-update-dispatch@.service.d
cat > /run/systemd/system/routegate-update-dispatch@.service.d/test.conf <<'EOF'
[Service]
StateDirectory=routegate-update-backups
StateDirectoryMode=0700
ReadWritePaths=/run/lock
EOF
sed -i 's|env={"PATH":|env={"RG_UPDATE_BACKUP_ROOT": "/var/lib/routegate-update-backups", "PATH":|;s/stderr=subprocess.DEVNULL/stderr=None/' /usr/local/lib/routegate/update/routegate-update-dispatch.py
systemctl daemon-reload
