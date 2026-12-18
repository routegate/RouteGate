#!/usr/bin/env bash
# Exercise the packaged installer on its own disposable GitHub-hosted runner.
# The local test CA replaces the ACME call; the installed nginx and TLS are real.
set -Eeuo pipefail
umask 077

log() { printf '[hybrid-install] %s\n' "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${RUNNER_TEMP:-} == /home/runner/work/_temp && $EUID != 0 &&
   $(lsb_release -rs) == 24.04 && $(dpkg --print-architecture) == amd64 ]] ||
  die "A dedicated Ubuntu 24.04 amd64 GitHub-hosted runner is required."
[[ $# == 1 || ( $# == 2 && ${2:-} == --signed-upgrade ) ||
   ( $# == 3 && ${2:-} == --signed-upgrade && ( ${3:-} == --legacy-rc2 || ${3:-} == --panel-upgrade ) ) ]] ||
  die "Usage: ${0##*/} DIST [--signed-upgrade [--legacy-rc2|--panel-upgrade]]"
upgrade_options=("${@:2}")

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
dist=$(cd -- "$1" && pwd)
work=$(mktemp -d "$RUNNER_TEMP/routegate-hybrid.XXXXXX")
trap 'sudo -n rm -rf -- "$work"' EXIT
domain=routegate-hybrid-ci.invalid
email=routegate-ci@example.invalid
version=ci-test
legacy_commit=36a2b726574f2981b38e828119faa514182f9069
if [[ ${3:-} == --legacy-rc2 ]]; then version=v0.2.0-rc.2; fi
if [[ ${3:-} == --panel-upgrade ]]; then version=v0.2.0-rc.999; fi
bundle_name="routegate-${version}-linux-amd64.tar.gz"
state=/etc/routegate/install-state.env
secrets=/var/lib/routegate-installer/secrets.env
credentials=/root/routegate-first-login.txt
agent_config=/etc/routegate/agent.yaml
services=(postgresql nginx routegate-manager routegate-agent certbot.timer)

log "Verifying the candidate from this workflow run."
if [[ "$version" == v0.2.0-rc.2 ]]; then
  test "$(git -C "$root" rev-parse 'v0.2.0-rc.2^{commit}')" = "$legacy_commit"
  git -C "$root" show "$legacy_commit:install.sh" | cmp - "$dist/install.sh"
  (cd "$dist" && printf '%s  %s\n' aaa97261e26d26a8bef8fd666774504e565395f4a5c0deaf2f2573203c23d176 "$bundle_name" | sha256sum -c -)
  git -C "$root" show "$legacy_commit:scripts/release_manifest.py" >"$work/historical-manifest.py"
  python3 "$work/historical-manifest.py" verify-target \
    --manifest "$dist/release-manifest.json" --artifacts-dir "$dist" --os linux --arch amd64 >/dev/null
  jq -e --arg commit "$legacy_commit" --arg version "$version" \
    '.commit == $commit and .version == $version and .database.expectedMigration == "000155_config_apply_trigger_invariant_repair"' \
    "$dist/release-manifest.json" >/dev/null
else
  python3 "$root/scripts/release_manifest.py" verify \
    --manifest "$dist/release-manifest.json" --artifacts-dir "$dist"
  jq -e --arg commit "$(git -C "$root" rev-parse HEAD)" --arg version "$version" \
    '.commit == $commit and .version == $version' "$dist/release-manifest.json" >/dev/null
  (cd "$dist" && sha256sum --status -c SHA256SUMS && sha256sum --status -c INSTALLER_SHA256SUMS)
fi
bundle_sha=$(sha256sum "$dist/$bundle_name" | awk '{print $1}')
upgrade_dist="$dist/update-rehearsal"
upgrade_version=v0.2.0
python3 "$root/scripts/release_manifest.py" verify \
  --manifest "$upgrade_dist/release-manifest.json" --artifacts-dir "$upgrade_dist"
jq -e --arg commit "$(git -C "$root" rev-parse HEAD)" --arg version "$upgrade_version" \
  '.commit == $commit and .version == $version' "$upgrade_dist/release-manifest.json" >/dev/null
(cd "$upgrade_dist" && sha256sum --status -c SHA256SUMS)

for path in /etc/routegate /var/lib/routegate-installer /usr/local/bin/routegate-manager \
  /usr/local/bin/routegate-agent /etc/nginx/sites-available/routegate; do
  if sudo -n test -e "$path" || sudo -n test -L "$path"; then
    die "Runner already contains $path"
  fi
done
for service in "${services[@]}" apache2; do
  if systemctl is-active --quiet "$service"; then
    die "Runner already has an active $service"
  fi
done
if ss -ltnH | awk '$4 ~ /:(80|443|5432|8080)$/ {found=1} END {exit !found}'; then
  die "Runner already has a listener on a RouteGate port."
fi

# Replace runner-image package sources only within this dedicated job.
log "Preparing clean-host package and filesystem defaults."
sudo -n rm -f /etc/apt/sources.list
sudo -n find /etc/apt/sources.list.d -maxdepth 1 -type f -delete
sudo -n tee /etc/apt/sources.list.d/ubuntu.sources >/dev/null <<'APT'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble noble-updates noble-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
APT
# The recovery and updater checks expect privileged ancestors to be immutable
# to the runner account, as on a normal clean Ubuntu host.
for path in /usr/local /usr/local/bin /usr/local/lib /usr/local/sbin /opt; do
  [[ -d "$path" && ! -L "$path" ]] || die "Unexpected runner directory: $path"
  sudo -n chown root "$path"
  sudo -n chmod go-w "$path"
done

host_ip=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<NF;i++) if($i=="src") {print $(i+1); exit}}')
[[ "$host_ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "No runner IPv4 address."
printf '%s %s\n' "$host_ip" "$domain" | sudo -n tee -a /etc/hosts >/dev/null
export NO_PROXY="$domain,localhost,127.0.0.1" no_proxy="$domain,localhost,127.0.0.1"

mkdir -m 0700 "$work/bin"
cat >"$work/bin/certbot" <<'CERTBOT'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
domain=routegate-hybrid-ci.invalid
work=${ROUTEGATE_HYBRID_FIXTURE:-}
[[ $EUID == 0 && $work == /home/runner/work/_temp/routegate-hybrid.* ]] || exit 70
[[ " $* " == *" --nginx "* && " $* " == *" --redirect "* &&
   " $* " == *" -d $domain "* ]] || exit 71
if [[ -f "$work/fail-acme-once" ]]; then
  rm -- "$work/fail-acme-once"
  exit 75
fi

tls="$work/tls"
mkdir -m 0700 "$tls"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
  -subj '/CN=RouteGate disposable CI CA' -keyout "$tls/ca.key" -out "$tls/ca.crt"
openssl req -newkey rsa:2048 -nodes -sha256 -subj "/CN=$domain" \
  -keyout "$tls/server.key" -out "$tls/server.csr"
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$domain" >"$tls/server.ext"
openssl x509 -req -sha256 -days 1 -in "$tls/server.csr" -CA "$tls/ca.crt" \
  -CAkey "$tls/ca.key" -CAcreateserial -extfile "$tls/server.ext" -out "$tls/server.crt"
install -m 0644 "$tls/ca.crt" /usr/local/share/ca-certificates/routegate-hybrid-ci.crt
update-ca-certificates
install -d -m 0700 "/etc/letsencrypt/live/$domain"
install -m 0644 "$tls/server.crt" "/etc/letsencrypt/live/$domain/fullchain.pem"
install -m 0600 "$tls/server.key" "/etc/letsencrypt/live/$domain/privkey.pem"

# Adapt the installed RouteGate virtual host the same way as the previous
# clean-host rehearsal. Keep the packaged Hysteria2 HTTP challenge block.
python3 - "$domain" "${ROUTEGATE_HYBRID_BASELINE:-}" <<'PY'
from pathlib import Path
import sys

domain = sys.argv[1]
config = Path('/etc/nginx/sites-available/routegate')
source = config.read_text()
marker = '\n# Hybrid Hysteria2'
http, separator, remainder = source.partition(marker)
assert separator or sys.argv[2] == "v0.2.0-rc.2"
server_name = f'server_name {domain};'
assert http.count('server {') == 1 and http.count(server_name) == 1
assert http.count('listen 80;') == http.count('listen [::]:80;') == 1
tls = http.replace('listen 80;', 'listen 443 ssl;').replace('listen [::]:80;', 'listen [::]:443 ssl;')
tls = tls.replace(
    server_name,
    f'{server_name}\n    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;'
    f'\n    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;',
)
config.write_text(http + '\n' + tls + separator + remainder)
PY
nginx -t
systemctl reload nginx
CERTBOT
chmod 0700 "$work/bin/certbot"

run_installer() (
  local bundle=$1 checksum=$2 output=$3
  exec >"$output" 2>&1 || exit 1
  sudo -n env "PATH=$work/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    "ROUTEGATE_HYBRID_FIXTURE=$work" "ROUTEGATE_HYBRID_BASELINE=$version" "NO_PROXY=$NO_PROXY" "no_proxy=$no_proxy" \
    bash "$dist/install.sh" --domain "$domain" --email "$email" --admin-email "$email" \
    --server-name "$domain" --version "$version" --bundle-file "$bundle" \
    --checksum-file "$checksum" --without-prometheus --yes
)

show_failed_stage() {
  # Print only the stage label. Installer output can contain activation secrets.
  sed -nE 's/.*(Installation stopped at stage |ERROR at stage )([a-z_]+)[,:].*/[hybrid-install] Installer failed at stage \2/p' "$1"
}

if [[ "$version" != v0.2.0-rc.2 ]]; then
  log "Checking rejection of a bad checksum before APT or service changes."
  package_sha=$(sha256sum /var/lib/dpkg/status)
  printf '%064d  %s\n' 0 "$bundle_name" >"$work/wrong-checksum"
  if run_installer "$dist/$bundle_name" "$work/wrong-checksum" "$work/rejected-checksum"; then
    die "Installer accepted an invalid checksum."
  fi
  grep -Fq 'ERROR at stage bundle: Release bundle checksum verification failed.' "$work/rejected-checksum" ||
    { show_failed_stage "$work/rejected-checksum"; die "Checksum preflight failed at an unexpected stage."; }
  [[ $(sha256sum /var/lib/dpkg/status) == "$package_sha" ]] || die "Packages changed before archive validation."
  if sudo -n test -e "$state" || sudo -n test -e "$secrets"; then
    die "Invalid archive created installation state."
  fi
  for service in "${services[@]}"; do
    if systemctl is-active --quiet "$service"; then
      die "$service became active before archive validation."
    fi
  done
else
  log "Historical installer did not guarantee rejection before APT; the archive was independently pinned and verified above."
fi

log "Injecting a one-time certificate failure after Manager starts."
touch "$work/fail-acme-once"
if run_installer "$dist/$bundle_name" "$dist/SHA256SUMS" "$work/rejected-acme"; then
  die "Installer ignored the certificate failure."
fi
grep -Fq 'Installation stopped at stage nginx_tls' "$work/rejected-acme" ||
  { show_failed_stage "$work/rejected-acme"; die "Interrupted install failed at an unexpected stage."; }
[[ ! -e "$work/fail-acme-once" ]] || die "Test certificate provider did not run."
sudo -n grep -Fxq 'STATUS=installing' "$state"
sudo -n grep -Fxq "VERSION=$version" "$state"
if [[ "$version" != v0.2.0-rc.2 ]]; then sudo -n grep -Fxq "BUNDLE_SHA256=$bundle_sha" "$state"; fi
[[ $(sudo -n stat -c '%u:%a' "$secrets") == 0:600 ]] || die "Installer secrets are not root-only."
for service in postgresql routegate-manager nginx; do
  systemctl is-active --quiet "$service" || die "$service did not start before certificate issuance."
done
bootstrap_sha=$(sudo -n sed -n 's/^ADMIN_PASSWORD=//p' "$secrets" | sha256sum)

log "Retrying the verified archive to finish installation."
if ! run_installer "$dist/$bundle_name" "$dist/SHA256SUMS" "$work/install"; then
  show_failed_stage "$work/install"
  die "Resume failed."
fi
sudo -n grep -Fxq 'STATUS=complete' "$state"
if [[ "$version" != v0.2.0-rc.2 ]]; then sudo -n grep -Fxq "BUNDLE_SHA256=$bundle_sha" "$state"; fi
sudo -n test -x /usr/local/sbin/routegate-update
[[ $(sudo -n stat -c '%u:%a' "$credentials") == 0:600 ]] || die "First-access recovery file is not root-only."
[[ $(sudo -n sed -n 's/^Bootstrap password: //p' "$credentials" | sha256sum) == "$bootstrap_sha" ]] ||
  die "Resume changed the bootstrap password."
if sudo -n test -e "$secrets" || sudo -n grep -q '^ROUTEGATE_BOOTSTRAP_ADMIN_' /etc/routegate/manager.env; then
  die "Completed installation retained transient bootstrap secrets."
fi
for service in "${services[@]}" routegate-update-dispatch.socket routegate-maintenance-dispatch.socket; do
  systemctl is-active --quiet "$service" || die "$service is inactive after installation."
done

https() { curl -fsS --max-time 10 "https://$domain$1"; }
api_post() {
  local endpoint=$1
  shift
  curl -sS --max-time 15 -H 'Content-Type: application/json' --data-binary @- "$@" "https://$domain/api/v1/$endpoint"
}

log "Completing administrator setup through the installed HTTPS site."
https /api/admin/health >/dev/null
https /setup >"$work/setup.html"
if [[ "$version" != v0.2.0-rc.2 ]]; then
  grep -Fq 'data-theme="dark"' "$work/setup.html" || die "Installed workspace is missing its dark theme."
else
  grep -Fq '<div id="root"></div>' "$work/setup.html" || die "Historical setup page is missing its application root."
fi
setup_url=$(sudo -n sed -n 's/^Setup URL: //p' "$credentials")
[[ "$setup_url" == "https://$domain/setup#token="* ]] || die "Invalid setup URL in the recovery file."
setup_token=${setup_url#*#token=}
inspect_payload=$(printf '%s' "$setup_token" | jq -Rs '{token:.}')
api_post auth/initial-setup/inspect --fail <<<"$inspect_payload" |
  jq -e --arg email "$email" '.email == $email' >/dev/null ||
  die "Setup token is not bound to the expected administrator."
new_password="RouteGate-CI-$(openssl rand -hex 14)!"
activation=$(printf '%s\n%s\n' "$setup_token" "$new_password" |
  jq -Rn '[inputs] | {token:.[0],new_password:.[1]}' |
  api_post auth/initial-setup/complete --fail)
jq -e '.token | length > 0' <<<"$activation" >/dev/null || die "Setup activation did not start an administrator session."
status=$(api_post auth/initial-setup/inspect -o /dev/null -w '%{http_code}' <<<"$inspect_payload")
[[ "$status" == 410 ]] || die "Consumed setup link remained valid."
unset setup_url setup_token inspect_payload activation

log "Restarting PostgreSQL, Manager, Agent and nginx, then checking the same Agent heartbeat."
agent_id=$(sudo -n sed -n 's/^agent_id: *"\([^"]*\)".*$/\1/p' "$agent_config")
[[ "$agent_id" =~ ^[a-f0-9-]{36}$ ]] || die "Installed Agent did not persist a valid ID."
sudo -n systemctl stop routegate-agent
boundary=$(sudo -n -u postgres psql -XqAt -d routegate -c 'SELECT clock_timestamp()')
sudo -n systemctl restart postgresql
sudo -n systemctl restart routegate-manager nginx
sudo -n systemctl start routegate-agent
fresh_heartbeat() {
  local verified
  verified=$(sudo -n -u postgres psql -XqAt -v ON_ERROR_STOP=1 -d routegate \
    -v agent_id="$agent_id" -v boundary="$boundary" <<'SQL'
SELECT EXISTS (
  SELECT 1 FROM agents
  WHERE id = :'agent_id'::uuid AND status = 'online'
    AND last_authenticated_heartbeat_at > :'boundary'::timestamptz
    AND last_authenticated_heartbeat_generation = credential_generation
);
SQL
) || return 1
  [[ "$verified" == t ]]
}
for _ in {1..30}; do
  if fresh_heartbeat; then break; fi
  sleep 2
done
fresh_heartbeat || die "PostgreSQL did not record a fresh authenticated heartbeat for the installed Agent."
https /api/admin/health >/dev/null
printf '%s' "$new_password" | jq -Rs --arg email "$email" '{login:$email,password:.}' |
  api_post auth/login --fail | jq -er '.token | strings | select(length > 0)' >"$work/admin.token" ||
  die "Administrator login failed after restarting the stack."
unset new_password

log "Confirming completed installation is idempotent."
state_before=$(sudo -n sha256sum "$state" "$agent_config" "$credentials")
if ! run_installer "$dist/$bundle_name" "$dist/SHA256SUMS" "$work/idempotent"; then
  show_failed_stage "$work/idempotent"
  die "Re-running the completed installer failed."
fi
grep -Fq 'RouteGate is already installed and healthy.' "$work/idempotent"
[[ $(sudo -n sha256sum "$state" "$agent_config" "$credentials") == "$state_before" ]] ||
  die "Re-running the completed installer changed state or credentials."
log "PASS: clean Hybrid installation, resume, HTTPS setup, service restart and persistent Agent heartbeat."

if [[ "$version" == v0.2.0-rc.2 ]]; then
  # The independent administrator context comes from the exact trusted workflow
  # checkout, not from the unverified candidate archive or installed old tools.
  trusted=/usr/local/lib/routegate/ci-admin-toolchain
  sudo -n test ! -e "$trusted"
  sudo -n install -d -o root -g root -m 0755 "$trusted"
  (
    # shellcheck source=scripts/routegate-update-core.sh
    source "$root/scripts/routegate-update-core.sh"
    while IFS= read -r file; do
      git -C "$root" show "$legacy_commit:scripts/$file" | sudo -n cmp - "/usr/local/lib/routegate/update/$file"
      sudo -n install -o root -g root -m 0755 "$root/scripts/$file" "$trusted/$file"
    done < <(rg_update_toolchain_files)
  )
fi

panel_env=()
if [[ ${3:-} == --panel-upgrade ]]; then
  panel_env=("ROUTEGATE_PANEL_NODE=$(command -v node)" "PLAYWRIGHT_BROWSERS_PATH=$RUNNER_TEMP/routegate-panel-browsers")
fi
log "Checking subscriptions and real VLESS traffic on the installed Hybrid."
server_id=$(sudo -n sed -n 's/^server_id: *"\([^"]*\)".*$/\1/p' "$agent_config")
[[ "$server_id" =~ ^[a-f0-9-]{36}$ ]] || die "Installed Agent did not persist a server ID."
printf '%s\n' "$server_id" >"$work/server.id"
sudo -n env GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted ROUTEGATE_E2E_ISOLATED=1 \
  "${panel_env[@]}" PYTHONDONTWRITEBYTECODE=1 python3 "$root/scripts/remote-node-vpn-e2e.py" \
  --work-dir "$work" --manager http://127.0.0.1:8080 --hybrid \
  --upgrade-dir "$upgrade_dist" "${upgrade_options[@]}"
