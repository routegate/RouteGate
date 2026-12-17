#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=install-agent.sh
source "$ROOT_DIR/install-agent.sh"

TESTS_RUN=0
TESTS_FAILED=0
TEST_TMP=$(mktemp -d /tmp/routegate-agent-installer-tests.XXXXXX)
trap 'rm -rf "$TEST_TMP"' EXIT

pass() { TESTS_RUN=$((TESTS_RUN + 1)); printf 'ok %d - %s\n' "$TESTS_RUN" "$1"; }
fail() { TESTS_RUN=$((TESTS_RUN + 1)); TESTS_FAILED=$((TESTS_FAILED + 1)); printf 'not ok %d - %s\n' "$TESTS_RUN" "$1" >&2; }
assert_true() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
assert_false() { local name=$1; shift; if "$@"; then fail "$name"; else pass "$name"; fi; }
assert_equal() { local name=$1 expected=$2 actual=$3; if [[ "$expected" == "$actual" ]]; then pass "$name"; else fail "$name (expected: $expected, actual: $actual)"; fi; }


test_apt_repository_trust_preflight() {
  local root="$TEST_TMP/apt-trust-agent"
  mkdir -p "$root/etc/apt/sources.list.d"

  cat >"$root/etc/apt/sources.list" <<'EOF_LIST'
deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://archive.ubuntu.com/ubuntu noble main
deb http://security.ubuntu.com/ubuntu noble-security main
EOF_LIST

  assert_true     "Agent installer accepts official Ubuntu repositories"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install-agent.sh" "$root"

  cat >"$root/etc/apt/sources.list.d/yandex-approved.list" <<'EOF_YANDEX'
deb http://mirror.yandex.ru/ubuntu noble main
deb https://mirror.yandex.ru/mirrors/download.docker.com/linux/ubuntu noble stable
EOF_YANDEX
  assert_true     "Agent installer accepts project-approved Yandex mirror paths"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install-agent.sh" "$root"
  rm -f "$root/etc/apt/sources.list.d/yandex-approved.list"

  cat >"$root/etc/apt/sources.list.d/untrusted.list" <<'EOF_UNTRUSTED'
deb https://example.invalid/ubuntu noble main
EOF_UNTRUSTED

  assert_false     "Agent installer rejects third-party APT repositories by default"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install-agent.sh" "$root"
}

valid_token="rg_reg_$(printf 'a%.0s' {1..43})"

test_apt_repository_trust_preflight

assert_true "accepts a public HTTPS Manager origin" validate_manager_url "https://manager.routegate.org"
assert_true "accepts a non-default HTTPS port" validate_manager_url "https://manager.routegate.org:8443"
assert_false "rejects HTTP Manager URL" validate_manager_url "http://manager.routegate.org"
assert_false "rejects Manager URL path" validate_manager_url "https://manager.routegate.org/api"
assert_false "rejects Manager URL query" validate_manager_url "https://manager.routegate.org/?token=value"
assert_true "accepts HTTPS Agent bundle base URL" validate_bundle_base_url "https://manager.routegate.org/bootstrap/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
assert_false "rejects HTTP Agent bundle base URL" validate_bundle_base_url "http://manager.routegate.org/bootstrap/commit"
assert_false "rejects Agent bundle base URL credentials" validate_bundle_base_url "https://user:pass@manager.routegate.org/bootstrap/commit"
assert_false "rejects Agent bundle base URL query" validate_bundle_base_url "https://manager.routegate.org/bootstrap/commit?token=value"
assert_true "accepts HTTPS Agent artifact URL" validate_artifact_url "https://manager.routegate.org/bootstrap/commit/bundle.tar.gz"
assert_true "accepts signed HTTPS Agent artifact URL query" validate_artifact_url "https://downloads.example.org/bundle.tar.gz?signature=value"
assert_false "rejects HTTP Agent artifact URL" validate_artifact_url "http://downloads.example.org/bundle.tar.gz"
assert_false "rejects Agent artifact URL credentials" validate_artifact_url "https://user:pass@downloads.example.org/bundle.tar.gz"
assert_false "rejects Agent artifact URL fragment" validate_artifact_url "https://downloads.example.org/bundle.tar.gz#fragment"
assert_true "accepts a generated registration token shape" validate_registration_token "$valid_token"
assert_false "rejects an Agent bearer token" validate_registration_token "rg_agent_$(printf 'a%.0s' {1..43})"
assert_equal "maps x86_64 to amd64" amd64 "$(platform_architecture x86_64)"
assert_equal "maps aarch64 to arm64" arm64 "$(platform_architecture aarch64)"
assert_true "supports Ubuntu 24.04 amd64" platform_tuple_supported ubuntu 24.04 amd64 1
assert_true "supports Ubuntu 24.04 arm64" platform_tuple_supported ubuntu 24.04 arm64 1
assert_false "rejects Ubuntu 22.04" platform_tuple_supported ubuntu 22.04 amd64 1

assert_equal "defaults to the canonical Agent release repository" "routegate/RouteGate" "$ROUTEGATE_REPOSITORY"
artifact_url_output=$(artifact_urls v1.2.3 arm64 | paste -sd '|')
assert_equal "constructs versioned Agent bundle URLs" \
  "https://github.com/routegate/RouteGate/releases/download/v1.2.3/routegate-v1.2.3-linux-arm64.tar.gz|https://github.com/routegate/RouteGate/releases/download/v1.2.3/SHA256SUMS" \
  "$artifact_url_output"

ROUTEGATE_MANAGER_URL=https://manager.routegate.org
ROUTEGATE_REGISTRATION_TOKEN=$valid_token
config_path="$TEST_TMP/agent.yaml"
write_agent_config "$config_path"
assert_true "writes Agent config with mode 0600" test "$(stat -c '%a' "$config_path")" = 600
assert_equal "writes the Manager URL" "https://manager.routegate.org" "$(config_value "$config_path" manager_url)"
assert_equal "writes the one-time registration token" "$valid_token" "$(config_value "$config_path" registration_token)"

state_dir="$TEST_TMP/installer-state"
mkdir -p "$state_dir"
ROUTEGATE_INSTALLER_STATE_DIR="$state_dir"
ROUTEGATE_INSTALLER_STATE_FILE="$state_dir/state.env"
ROUTEGATE_INSTALLER_LOG_FILE="$state_dir/installer.log"
ROUTEGATE_INSTALLER_STARTED_AT="2026-09-28T00:00:00Z"
ROUTEGATE_INSTALLER_STATE_READY=1
ROUTEGATE_INSTALLER_STAGE="bundle"
touch "$ROUTEGATE_INSTALLER_LOG_FILE"
write_installer_state running bundle
assert_true "persists remote installer state with mode 0600" \
  test "$(stat -c '%a' "$ROUTEGATE_INSTALLER_STATE_FILE")" = 600
assert_true "persists the current remote installer stage" \
  grep -Fxq 'STAGE=bundle' "$ROUTEGATE_INSTALLER_STATE_FILE"
assert_false "remote installer state never persists the registration token" \
  grep -Fq "$valid_token" "$ROUTEGATE_INSTALLER_STATE_FILE"
ROUTEGATE_INSTALLER_STATE_READY=0

assert_true "VPN installer explicitly installs Python for updater verification" \
  grep -Fq 'ca-certificates curl iproute2 jq python3 tar' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not install WireGuard tooling" \
  grep -Fq 'wireguard-tools' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not install iptables" \
  grep -Eq 'apt-get install .*iptables' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not install Hysteria directly" \
  grep -Fq 'github.com/apernet/hysteria/releases' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not install MTProto directly" \
  grep -Fq 'github.com/9seconds/mtg/releases' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not enable protocol runtime services" \
  grep -Eq 'systemctl enable (hysteria-server|routegate-mtproto)' "$ROOT_DIR/install-agent.sh"
assert_false "VPN bootstrap does not mutate WireGuard forwarding state" \
  grep -Fq '99-routegate-wireguard.conf' "$ROOT_DIR/install-agent.sh"
assert_true "VPN installer rejects non-file/non-directory release bundle entries" \
  grep -Fq "\$1 !~ /^[-d]/" "$ROOT_DIR/install-agent.sh"
assert_true "VPN installer requires updater bootstrap helper in the release bundle" \
  grep -Fq 'routegate-update-bootstrap.sh' "$ROOT_DIR/install-agent.sh"
assert_true "VPN installer clears RG_UPDATE_ROOT before privileged bootstrap" \
  grep -Fq 'env -u RG_UPDATE_ROOT bash "$helper"' "$ROOT_DIR/install-agent.sh"

main_body=$(sed -n '/^main() {/,/^}/p' "$ROOT_DIR/install-agent.sh")
assert_false "VPN bootstrap main path has no protocol runtime install step" \
  grep -Eq 'install_(hysteria2|mtproto|wireguard|sing_box)' <<<"$main_body"
registration_line=$(grep -n 'wait_for_registration' <<<"$main_body" | tail -n1 | cut -d: -f1)
bootstrap_line=$(grep -n 'bootstrap_trusted_updater' <<<"$main_body" | tail -n1 | cut -d: -f1)
assert_true "VPN updater bootstrap runs after Agent registration" \
  test "$registration_line" -lt "$bootstrap_line"
assert_true "VPN bootstrap persists a durable completion state" \
  grep -Fq 'write_installer_state complete complete' <<<"$main_body"
assert_true "VPN bootstrap exposes safe retry guidance" \
  grep -Fq 'Safe retry: return to Connect server' "$ROOT_DIR/install-agent.sh"
assert_true "VPN bootstrap records named stages" \
  grep -Fq 'set_installer_stage registration' <<<"$main_body"

printf '1..%d\n' "$TESTS_RUN"
((TESTS_FAILED == 0))
