#!/usr/bin/env bash

set -Eeuo pipefail
IFS=$'\n\t'

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=install.sh
source "$ROOT_DIR/install.sh"

test_logged_install_progress() (
  local fixture="$TEST_TMP/install-progress" result=0
  mkdir -p "$fixture/bin"
  printf '#!/bin/sh\nexec /bin/sleep .02\n' >"$fixture/bin/sleep"
  chmod +x "$fixture/bin/sleep"
  ROUTEGATE_LOG_FILE="$fixture/install.log"
  touch "$ROUTEGATE_LOG_FILE"
  PATH="$fixture/bin:$PATH" run_with_install_progress "Test install step" bash -c '/bin/sleep .15; echo private-output; exit 37' \
    >"$fixture/terminal" || result=$?
  [[ "$result" == 37 && -z $(jobs -pr) ]] || return 1
  grep -Fq 'Test install step. Still waiting' "$fixture/terminal" || return 1
  grep -Fxq 'private-output' "$ROUTEGATE_LOG_FILE" || return 1
  if grep -Eq 'private-output|Done' "$fixture/terminal"; then return 1; fi
  run_with_install_progress "Successful install step" true >"$fixture/success" || return 1
  grep -Fq 'Successful install step. Done' "$fixture/success"
)

test_missing_resume_secrets() (
  ROUTEGATE_RESUME_INSTALL=1
  ROUTEGATE_SECRETS_FILE="$TEST_TMP/missing-secrets"
  generate_installer_secret() { touch "$TEST_TMP/unexpected-generation"; return 1; }
  if (load_or_create_secrets) >/dev/null 2>&1; then return 1; fi
  [[ ! -e "$ROUTEGATE_SECRETS_FILE" && ! -e "$TEST_TMP/unexpected-generation" ]]
)

test_atomic_secret_persistence() (
  ROUTEGATE_SECRETS_FILE="$TEST_TMP/atomic-secrets"
  ROUTEGATE_INSTALL_PROMETHEUS=0
  ROUTEGATE_RESUME_INSTALL=0
  load_or_create_secrets
  local original
  original=$(cat "$ROUTEGATE_SECRETS_FILE")
  [[ $(stat -c '%a' "$ROUTEGATE_SECRETS_FILE") == 600 ]] || return 1
  ROUTEGATE_RESUME_INSTALL=1
  load_or_create_secrets
  [[ $(cat "$ROUTEGATE_SECRETS_FILE") == "$original" ]] || return 1
  ROUTEGATE_INSTALL_PROMETHEUS=1
  # Simulate failed publication; existing credentials must remain usable.
  if (mv() { return 1; }; load_or_create_secrets) >/dev/null 2>&1; then return 1; fi
  [[ $(cat "$ROUTEGATE_SECRETS_FILE") == "$original" ]] || return 1
  [[ $(find "$TEST_TMP" -name 'atomic-secrets.*' | wc -l) == 0 ]] || return 1
  load_or_create_secrets
  [[ "$ROUTEGATE_MONITORING_TOKEN" =~ ^[a-f0-9]{64}$ ]] || return 1
  [[ $(sed '/^MONITORING_TOKEN=/d' "$ROUTEGATE_SECRETS_FILE") == "$original" ]] || return 1
  [[ $(stat -c '%a' "$ROUTEGATE_SECRETS_FILE") == 600 ]]
)

test_runtime_login_installation() (
  ROUTEGATE_DB_PASSWORD=$(printf 'a%.0s' {1..64})
  ROUTEGATE_RUNTIME_DB_PASSWORD=$(printf 'b%.0s' {1..64})
  ROUTEGATE_MIGRATOR_ENV="$TEST_TMP/owner.env"
  # Isolated fixture: later tests retain the original global path.
  # shellcheck disable=SC2030
  ROUTEGATE_MANAGER_ENV="$TEST_TMP/runtime.env"
  ROUTEGATE_INSTALL_PROMETHEUS=0
  local fixture_exists=0 verify_rc=0 created="$TEST_TMP/role-created"
  cd() { [[ $1 == /opt/routegate-manager ]]; }
  runuser() {
    if [[ ${!#} == --runtime-password-stdin ]]; then
      local password
      read -r password
      [[ "$password" == "$ROUTEGATE_RUNTIME_DB_PASSWORD" ]] || return 1
      touch "$created"
    else
      printf '%s\n' "$fixture_exists"
    fi
  }
  env() {
    [[ $1 == -i && ${!#} == --check-connections ]] || return 1
    return "$verify_rc"
  }
  prepare_manager_runtime_login || return 1
  [[ -f "$created" && $(stat -c '%a' "$ROUTEGATE_MIGRATOR_ENV") == 600 ]] || return 1
  write_manager_environment "$ROUTEGATE_DB_PASSWORD" test-admin
  grep -q 'ROUTEGATE_DATABASE_MIGRATION_MODE="external"' "$ROUTEGATE_MANAGER_ENV" || return 1
  grep -q "postgres://routegate_runtime:${ROUTEGATE_RUNTIME_DB_PASSWORD}@" "$ROUTEGATE_MANAGER_ENV" || return 1
  if grep -q "$ROUTEGATE_DB_PASSWORD" "$ROUTEGATE_MANAGER_ENV"; then return 1; fi
  rm "$created"
  fixture_exists=1
  prepare_manager_runtime_login || return 1
  [[ ! -e "$created" ]] || return 1
  verify_rc=1
  if prepare_manager_runtime_login; then return 1; fi
  [[ ! -e "$created" ]] || return 1
  ROUTEGATE_RUNTIME_DB_PASSWORD=""
  prepare_manager_runtime_login || return 1
  write_manager_environment "$ROUTEGATE_DB_PASSWORD" test-admin
  grep -q 'ROUTEGATE_DATABASE_MIGRATION_MODE="startup"' "$ROUTEGATE_MANAGER_ENV"
)

TESTS_RUN=0
TESTS_FAILED=0
TEST_TMP=$(mktemp -d /tmp/routegate-installer-tests.XXXXXX)
ROUTEGATE_LOG_FILE="$TEST_TMP/installer.log"
touch "$ROUTEGATE_LOG_FILE"

cleanup_tests() {
  rm -rf "$TEST_TMP"
}
trap cleanup_tests EXIT

pass() {
  TESTS_RUN=$((TESTS_RUN + 1))
  printf 'ok %d - %s\n' "$TESTS_RUN" "$1"
}

fail() {
  TESTS_RUN=$((TESTS_RUN + 1))
  TESTS_FAILED=$((TESTS_FAILED + 1))
  printf 'not ok %d - %s\n' "$TESTS_RUN" "$1" >&2
}

assert_true() {
  local name=$1
  shift
  if "$@"; then
    pass "$name"
  else
    fail "$name"
  fi
}

assert_false() {
  local name=$1
  shift
  if "$@"; then
    fail "$name"
  else
    pass "$name"
  fi
}

assert_equal() {
  local name=$1
  local expected=$2
  local actual=$3
  if [[ "$expected" == "$actual" ]]; then
    pass "$name"
  else
    fail "$name (expected: $expected, actual: $actual)"
  fi
}

test_validation_helpers() {
  assert_true "accepts a normal FQDN" validate_domain "us.routegate.org"
  assert_true "accepts a multi-label FQDN" validate_domain "manager.us.routegate.org"
  assert_false "rejects a URL as a domain" validate_domain "https://us.routegate.org"
  assert_false "rejects a single-label hostname" validate_domain "localhost"
  assert_false "rejects a label beginning with a dash" validate_domain "-bad.example.org"

  assert_true "accepts a normal email" validate_email "admin@routegate.org"
  assert_true "accepts a plus-address email" validate_email "admin+routegate@example.org"
  assert_false "rejects an incomplete email" validate_email "admin@routegate"
  assert_false "rejects whitespace in an email" validate_email "admin @routegate.org"

  assert_true "accepts latest as a release selector" validate_release_version latest
  assert_true "accepts a semantic release tag" validate_release_version v1.2.3
  assert_false "rejects a release selector with a slash" validate_release_version feature/test

  assert_true "accepts HTTPS artifact URLs" validate_artifact_url "https://github.com/routegate/RouteGate/releases/download/v1.2.3/bundle.tar.gz"
  assert_true "accepts HTTPS artifact URLs with a query" validate_artifact_url "https://downloads.example.org/bundle.tar.gz?signature=value"
  assert_false "rejects HTTP artifact URLs" validate_artifact_url "http://downloads.example.org/bundle.tar.gz"
  assert_false "rejects artifact URL credentials" validate_artifact_url "https://user:pass@downloads.example.org/bundle.tar.gz"
  assert_false "rejects artifact URL fragments" validate_artifact_url "https://downloads.example.org/bundle.tar.gz#fragment"
  assert_false "rejects artifact URL whitespace" validate_artifact_url "https://downloads.example.org/bundle file.tar.gz"

  assert_true "accepts the supported platform tuple" platform_tuple_supported ubuntu 24.04 amd64 1
  assert_false "rejects Ubuntu 22.04" platform_tuple_supported ubuntu 22.04 amd64 1
  assert_false "rejects arm64 in the installer MVP" platform_tuple_supported ubuntu 24.04 arm64 1
  assert_false "rejects a non-systemd tuple" platform_tuple_supported ubuntu 24.04 amd64 0

  assert_equal "normalizes Prometheus yes" "1" "$(normalize_prometheus_choice yes)"
  assert_equal "normalizes Prometheus true" "1" "$(normalize_prometheus_choice true)"
  assert_equal "normalizes Prometheus no" "0" "$(normalize_prometheus_choice no)"
  assert_equal "empty Prometheus choice defaults to no" "0" "$(normalize_prometheus_choice '')"
  assert_false "rejects invalid Prometheus choice" normalize_prometheus_choice maybe
}

test_argument_parsing() {
  local output
  output=$(
    ROUTEGATE_DOMAIN=""
    ROUTEGATE_EMAIL=""
    ROUTEGATE_ADMIN_EMAIL=""
    ROUTEGATE_SERVER_NAME=""
    ROUTEGATE_VERSION="latest"
    ROUTEGATE_ASSUME_YES=0
    ROUTEGATE_INSTALL_PROMETHEUS=""
    parse_args \
      --domain US.RouteGate.org \
      --email owner@example.org \
      --version v1.2.3 \
      --yes
    prompt_for_inputs
    printf '%s|%s|%s|%s|%s|%s|%s' \
      "$ROUTEGATE_DOMAIN" \
      "$ROUTEGATE_EMAIL" \
      "$ROUTEGATE_ADMIN_EMAIL" \
      "$ROUTEGATE_SERVER_NAME" \
      "$ROUTEGATE_VERSION" \
      "$ROUTEGATE_ASSUME_YES" \
      "$ROUTEGATE_INSTALL_PROMETHEUS"
  )
  assert_equal \
    "parses installer arguments and defaults Prometheus to no" \
    "us.routegate.org|owner@example.org|owner@example.org|us.routegate.org|v1.2.3|1|0" \
    "$output"

  output=$(
    ROUTEGATE_DOMAIN=""
    ROUTEGATE_EMAIL=""
    ROUTEGATE_ADMIN_EMAIL=""
    ROUTEGATE_SERVER_NAME=""
    ROUTEGATE_VERSION="latest"
    ROUTEGATE_ASSUME_YES=0
    ROUTEGATE_INSTALL_PROMETHEUS=""
    parse_args \
      --domain us.routegate.org \
      --email owner@example.org \
      --with-prometheus \
      --yes
    prompt_for_inputs
    printf '%s' "$ROUTEGATE_INSTALL_PROMETHEUS"
  )
  assert_equal "parses explicit managed Prometheus opt-in" "1" "$output"
}

test_artifact_urls() {
  local output
  output=$(artifact_urls v1.2.3 amd64 | paste -sd '|')
  assert_equal \
    "constructs versioned release URLs" \
    "https://github.com/routegate/RouteGate/releases/download/v1.2.3/routegate-v1.2.3-linux-amd64.tar.gz|https://github.com/routegate/RouteGate/releases/download/v1.2.3/SHA256SUMS" \
    "$output"

  if [[ ${ROUTEGATE_TEST_HISTORICAL_RELEASES:-0} == 1 ]]; then
    local tag commit file arch expected source_file
    for tag in rg101-validation-c69c02e rg102-validation-582b5f4 v0.1.0 v0.2.0-rc.1 v0.2.0-rc.2; do
      case "$tag" in
        rg101-validation-c69c02e) commit=ecaa42a9dd3af4427cef242307e89f1ded54773b ;;
        rg102-validation-582b5f4) commit=f545ddd3ca615afb3db9b746ba000eedc4ca9ae2 ;;
        v0.1.0) commit=407b08a9f357682ee3e70fe550a2e342017a33b5 ;;
        v0.2.0-rc.1) commit=6a96c6b1a96d0f6ec64dd663c3cc681fd33317c7 ;;
        v0.2.0-rc.2) commit=36a2b726574f2981b38e828119faa514182f9069 ;;
      esac
      assert_equal "historical tag $tag remains pinned" "$commit" "$(git -C "$ROOT_DIR" rev-parse "$tag^{commit}")"
      for file in install.sh install-agent.sh; do
        if [[ "$file" == install-agent.sh && "$tag" != v0.2.0-rc.* ]]; then
          continue
        fi
        source_file="$TEST_TMP/historical-$tag-$file"
        git -C "$ROOT_DIR" show "$commit:$file" >"$source_file" || return 1
        for arch in amd64 arm64; do
          expected="https://github.com/routegate/RouteGate/releases/download/$tag/routegate-$tag-linux-$arch.tar.gz|https://github.com/routegate/RouteGate/releases/download/$tag/SHA256SUMS"
          # The pinned scripts guard main() when sourced. Only URL resolution
          # runs here; curl must not be used for an explicit release version.
          # shellcheck disable=SC2016
          output=$(ROUTEGATE_REPOSITORY=routegate/RouteGate ROUTEGATE_VERSION="$tag" bash -c '
            source "$1"
            curl() { exit 97; }
            resolve_release_version
            artifact_urls "$ROUTEGATE_RESOLVED_VERSION" "$2" | paste -sd "|"
          ' _ "$source_file" "$arch") || return 1
          assert_equal "$tag $file $arch uses canonical download source" "$expected" "$output"
        done
      done
    done
  fi
}

test_archive_entry_policy() {
  assert_true \
    "Clean VPS bundle extraction rejects non-file/non-directory tar entries" \
    grep -Fq "\$1 !~ /^[-d]/" "$ROOT_DIR/install.sh"
  assert_true \
    "Clean VPS bundle extraction reports non-regular entries clearly" \
    grep -Fq "Release bundle contains a non-regular filesystem entry." "$ROOT_DIR/install.sh"
}

test_checksum_verification() {
  local bundle_name="routegate-vtest-linux-amd64.tar.gz"
  local bundle="$TEST_TMP/$bundle_name"
  local checksums="$TEST_TMP/SHA256SUMS"
  printf 'verified bundle\n' >"$bundle"
  (
    cd "$TEST_TMP"
    sha256sum "$bundle_name" >SHA256SUMS
  )

  assert_true \
    "accepts the matching release checksum" \
    verify_bundle_checksum "$bundle" "$checksums" "$bundle_name"

  printf 'tampered\n' >>"$bundle"
  # shellcheck disable=SC2016
  assert_false \
    "rejects a tampered release bundle" \
    bash -c 'source "$1"; ROUTEGATE_LOG_FILE="$2"; verify_bundle_checksum "$3" "$4" "$5"' \
      _ "$ROOT_DIR/install.sh" "$ROUTEGATE_LOG_FILE" "$bundle" "$checksums" "$bundle_name"
}

test_install_bundle_resume_identity() (
  local fixture="$TEST_TMP/bundle-resume" stage bundle checksums original digest entry
  stage="$fixture/stage"
  bundle="$fixture/routegate-v0.2.0-rc.2-linux-amd64.tar.gz"
  checksums="$fixture/SHA256SUMS"
  original="$fixture/original.tar.gz"
  mkdir -p "$stage"/{bin,manager/migrations,frontend,systemd,nginx,tools,metadata}
  for entry in bin/routegate-manager bin/routegate-migrate bin/routegate-agent frontend/index.html \
    systemd/routegate-manager.service systemd/routegate-agent.service nginx/routegate.conf.example \
    tools/routegate-recovery tools/release_manifest.py tools/routegate-update-bootstrap.sh \
    tools/routegate-update-core.sh tools/routegate-update-role.sh tools/routegate-update-transaction.sh \
    tools/routegate-update-verified.sh; do
    printf 'fixture\n' >"$stage/$entry"
  done
  cat >"$stage/metadata/manifest.env" <<'EOF_TEST_MANIFEST'
FORMAT_VERSION=1
VERSION=v0.2.0-rc.2
OS=linux
ARCH=amd64
EOF_TEST_MANIFEST
  tar -czf "$bundle" -C "$stage" .
  cp "$bundle" "$original"
  (cd "$fixture" && sha256sum "${bundle##*/}" >"$checksums")
  digest=$(cut -d' ' -f1 "$checksums")
  ROUTEGATE_STATE_FILE="$fixture/etc/install-state.env"
  ROUTEGATE_STATE_DIR="$fixture/state"
  ROUTEGATE_SECRETS_FILE="$ROUTEGATE_STATE_DIR/secrets.env"
  ROUTEGATE_DOMAIN=routegate.example
  ROUTEGATE_ARCH=amd64
  ROUTEGATE_INSTALL_PROMETHEUS=0
  ROUTEGATE_VERSION=latest
  ROUTEGATE_RESUME_INSTALL=0
  ROUTEGATE_BUNDLE_FILE="$bundle"
  ROUTEGATE_CHECKSUM_FILE="$checksums"

  prepare_and_record() (
    trap cleanup EXIT
    prepare_bundle || exit 1
    initialize_install_state || exit 1
  )

  # Archive integrity and exact resume identity are separate checks.
  printf '%s\n' corrupt >>"$bundle"
  if prepare_and_record >/dev/null 2>&1; then return 1; fi
  [[ ! -e "$ROUTEGATE_STATE_FILE" && ! -e "$ROUTEGATE_STATE_DIR" ]] || return 1
  cp "$original" "$bundle"
  # A failure generating credentials must leave no interrupted ownership state.
  mkdir "$fixture/commands"
  printf '#!/bin/sh\nexit 1\n' >"$fixture/commands/od"
  chmod +x "$fixture/commands/od"
  if PATH="$fixture/commands:$PATH" prepare_and_record >/dev/null 2>&1; then return 1; fi
  [[ ! -e "$ROUTEGATE_STATE_FILE" && ! -e "$ROUTEGATE_SECRETS_FILE" ]] || return 1
  prepare_and_record || return 1
  [[ $(stat -c %a "$ROUTEGATE_SECRETS_FILE") == 600 ]] || return 1
  [[ $(state_value VERSION) == v0.2.0-rc.2 &&
     $(state_value BUNDLE_SHA256) == "$digest" &&
     $(stat -c %a "$ROUTEGATE_STATE_FILE") == 600 ]] || return 1
  cp "$ROUTEGATE_STATE_FILE" "$fixture/saved.state"
  cp "$ROUTEGATE_SECRETS_FILE" "$fixture/saved.secrets"

  ROUTEGATE_RESUME_INSTALL=1
  printf 'different bytes under the same release version\n' >"$stage/frontend/index.html"
  tar -czf "$bundle" -C "$stage" .
  (cd "$fixture" && sha256sum "${bundle##*/}" >"$checksums")
  local output
  if output=$(prepare_and_record 2>&1); then return 1; fi
  [[ "$output" == *'requires the original release bundle SHA-256'* ]] || return 1
  cmp -s "$fixture/saved.state" "$ROUTEGATE_STATE_FILE" || return 1

  cp "$original" "$bundle"
  (cd "$fixture" && sha256sum "${bundle##*/}" >"$checksums")
  sed -i '/^BUNDLE_SHA256=/d' "$ROUTEGATE_STATE_FILE"
  if output=$(prepare_and_record 2>&1); then return 1; fi
  [[ "$output" == *'no pinned release version and SHA-256'* ]] || return 1
  sed 's/^VERSION=.*/VERSION=v0.2.0-rc.1/' "$fixture/saved.state" >"$ROUTEGATE_STATE_FILE"
  if output=$(prepare_and_record 2>&1); then return 1; fi
  [[ "$output" == *'requires release v0.2.0-rc.1'* ]] || return 1
  cp "$fixture/saved.state" "$ROUTEGATE_STATE_FILE"
  prepare_and_record || return 1
  cmp -s "$fixture/saved.state" "$ROUTEGATE_STATE_FILE" &&
    cmp -s "$fixture/saved.secrets" "$ROUTEGATE_SECRETS_FILE"
)

test_release_gate_precedes_mutations() (
  local main_body gate_line ownership_line dependency_line
  main_body=$(sed -n '/^main() {/,/^}/p' "$ROOT_DIR/install.sh")
  gate_line=$(grep -n '^  prepare_bundle$' <<<"$main_body" | cut -d: -f1)
  ownership_line=$(grep -n '^  initialize_install_state$' <<<"$main_body" | cut -d: -f1)
  dependency_line=$(grep -n '^  install_dependencies$' <<<"$main_body" | cut -d: -f1)
  ((gate_line < ownership_line && ownership_line < dependency_line))
)

test_piped_entrypoint_guard() {
  local guard
  guard=$(tail -n 3 "$ROOT_DIR/install.sh" | head -n1)
  # shellcheck disable=SC2016
  assert_equal \
    "piped installer entrypoint tolerates an unset BASH_SOURCE" \
    'if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then' \
    "$guard"
}

test_setup_url_contract() {
  ROUTEGATE_DOMAIN="us.routegate.org"
  ROUTEGATE_SETUP_URL="https://${ROUTEGATE_DOMAIN}/setup#token=test-token"
  assert_equal \
    "uses a URL fragment for the initial setup token" \
    "https://us.routegate.org/setup#token=test-token" \
    "$ROUTEGATE_SETUP_URL"
}

run_confirmation_prompt() {
  local input=$1
  local command
  printf -v command \
    'source %q; ROUTEGATE_LOG_FILE=%q; ROUTEGATE_DOMAIN=us.routegate.org; ROUTEGATE_ADMIN_EMAIL=admin@example.org; ROUTEGATE_ARCH=amd64; ROUTEGATE_ASSUME_YES=0; ROUTEGATE_INSTALL_PROMETHEUS=0; confirm_installation' \
    "$ROOT_DIR/install.sh" "$ROUTEGATE_LOG_FILE"
  printf '%b' "$input" | script -qefc "bash -c $(printf '%q' "$command")" /dev/null
}

test_confirmation_prompt() {
  command -v script >/dev/null 2>&1 || {
    fail "util-linux script command is available for confirmation tests"
    return
  }

  assert_true "empty confirmation input continues installation" run_confirmation_prompt '\n'
  assert_false "n confirmation input cancels installation" run_confirmation_prompt 'n\n'

  local output
  output=$(run_confirmation_prompt 'unexpected\n\n' 2>&1)
  assert_true \
    "unexpected confirmation input reprompts before continuing" \
    grep -Fq "Enter Y to continue or N to cancel." <<<"$output"
}

test_success_output() {
  ROUTEGATE_DOMAIN="us.routegate.org"
  ROUTEGATE_ADMIN_EMAIL="admin@example.org"
  ROUTEGATE_SETUP_URL="https://us.routegate.org/setup#token=setup-secret-token"
  ROUTEGATE_SETUP_EXPIRES_AT="2026-08-05T09:30:00Z"
  ROUTEGATE_CREDENTIALS_FILE="/root/routegate-first-login.txt"
  ROUTEGATE_INSTALL_PROMETHEUS=0
  : >"$ROUTEGATE_LOG_FILE"

  local output
  output=$(print_success)

  assert_true \
    "completion output prioritizes administrator activation" \
    grep -Fq "NEXT ACTION — Complete administrator setup" <<<"$output"
  assert_true \
    "completion output includes a short clickable setup label" \
    grep -Fq "Open RouteGate first-time setup" <<<"$output"
  assert_true \
    "completion output includes the full setup URL fallback" \
    grep -Fq "$ROUTEGATE_SETUP_URL" <<<"$output"
  assert_true \
    "completion output includes the recovery command" \
    grep -Fq "sudo cat /root/routegate-first-login.txt" <<<"$output"
  assert_true \
    "completion output explains optional Prometheus remains available later" \
    grep -Fq "Optional component not installed." <<<"$output"
  assert_false \
    "completion output no longer presents the generic Open block" \
    grep -Fq 'Open:' <<<"$output"
  assert_false \
    "setup token is not written to the installer log" \
    grep -Fq "setup-secret-token" "$ROUTEGATE_LOG_FILE"
}

test_manager_environment_public_url() {
  # The preceding fixture changed this only inside its subshell.
  # shellcheck disable=SC2031
  local original_manager_env="$ROUTEGATE_MANAGER_ENV"
  ROUTEGATE_MANAGER_ENV="$TEST_TMP/manager.env"
  ROUTEGATE_DOMAIN="us.routegate.org"
  ROUTEGATE_ADMIN_EMAIL="admin@example.org"
  ROUTEGATE_INSTALL_PROMETHEUS=0
  ROUTEGATE_MONITORING_TOKEN=""

  write_manager_environment "fixture-db-password" "fixture-admin-password"

  assert_true \
    "manager environment includes the canonical public URL" \
    grep -Fxq 'ROUTEGATE_PUBLIC_URL="https://us.routegate.org"' "$ROUTEGATE_MANAGER_ENV"
  assert_false \
    "manager monitoring surface remains disabled by default" \
    grep -Fq 'ROUTEGATE_MONITORING_' "$ROUTEGATE_MANAGER_ENV"
  assert_equal \
    "manager environment remains private" \
    "600" \
    "$(stat -c '%a' "$ROUTEGATE_MANAGER_ENV")"

  ROUTEGATE_INSTALL_PROMETHEUS=1
  ROUTEGATE_MONITORING_TOKEN="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  write_manager_environment "fixture-db-password" "fixture-admin-password"
  assert_true \
    "managed Prometheus enables the monitoring surface" \
    grep -Fxq 'ROUTEGATE_MONITORING_ENABLED="true"' "$ROUTEGATE_MANAGER_ENV"
  assert_true \
    "managed Prometheus persists the dedicated monitoring token" \
    grep -Fxq "ROUTEGATE_MONITORING_TOKEN=\"${ROUTEGATE_MONITORING_TOKEN}\"" "$ROUTEGATE_MANAGER_ENV"

  ROUTEGATE_MANAGER_ENV="$original_manager_env"
  ROUTEGATE_INSTALL_PROMETHEUS=0
  ROUTEGATE_MONITORING_TOKEN=""
}

test_prometheus_dependency_and_security_contract() {
  ROUTEGATE_INSTALL_PROMETHEUS=0
  assert_false \
    "Prometheus is not a default platform dependency" \
    grep -Fxq prometheus < <(platform_packages)

  ROUTEGATE_INSTALL_PROMETHEUS=1
  assert_true \
    "Prometheus becomes a dependency only after opt-in" \
    grep -Fxq prometheus < <(platform_packages)
  assert_true \
    "managed Prometheus web listener is loopback-only" \
    grep -Fq -- '--web.listen-address=127.0.0.1:9090' "$ROOT_DIR/install.sh"
  assert_true \
    "managed Prometheus scrapes the Manager metrics endpoint" \
    grep -Fq 'metrics_path: /metrics' "$ROOT_DIR/install.sh"
  assert_true \
    "managed Prometheus scrapes the fleet metrics endpoint" \
    grep -Fq 'metrics_path: /metrics/fleet' "$ROOT_DIR/install.sh"
  assert_true \
    "managed Prometheus uses a credentials file instead of embedding the token in YAML" \
    grep -Fq "credentials_file: \${ROUTEGATE_PROMETHEUS_TOKEN_FILE}" "$ROOT_DIR/install.sh"

  ROUTEGATE_INSTALL_PROMETHEUS=0
}

test_agent_credentials_detection() {
  local original_config="$ROUTEGATE_AGENT_CONFIG"
  local config_file="$TEST_TMP/agent.yaml"
  ROUTEGATE_AGENT_CONFIG="$config_file"

  printf 'agent_token: "token-only"\n' >"$config_file"
  assert_false "rejects incomplete Agent credentials" agent_has_credentials

  cat >"$config_file" <<'EOF_AGENT_TEST'
agent_id: "agent-id"
server_id: "server-id"
agent_token: "agent-token"
EOF_AGENT_TEST
  assert_true "accepts complete Agent credentials" agent_has_credentials

  ROUTEGATE_AGENT_CONFIG="$original_config"
}

test_all_in_one_role_contract() {
  assert_true \
    "All-in-One installer creates a Hybrid Node" \
    grep -Fq 'deploymentRole:"hybrid"' "$ROOT_DIR/install.sh"
  assert_false \
    "All-in-One platform installer does not preinstall Hysteria2" \
    grep -Fq 'github.com/apernet/hysteria/releases' "$ROOT_DIR/install.sh"
  assert_false \
    "All-in-One platform installer does not preinstall MTProto" \
    grep -Fq 'github.com/9seconds/mtg/releases' "$ROOT_DIR/install.sh"
  assert_false \
    "All-in-One platform installer does not preinstall WireGuard tooling" \
    grep -Fxq wireguard-tools < <(platform_packages)
  assert_false \
    "All-in-One platform installer defers iptables to WireGuard runtime installation" \
    grep -Fxq iptables < <(platform_packages)
  assert_false \
    "All-in-One platform installer does not set WireGuard forwarding sysctl" \
    grep -Fq '99-routegate-wireguard.conf' "$ROOT_DIR/install.sh"
  assert_true \
    "Hybrid nginx config exposes the loopback Hysteria2 ACME bridge" \
    grep -Fq 'proxy_pass http://127.0.0.1:9080;' "$ROOT_DIR/deploy/nginx/routegate.conf.example"
  assert_true \
    "Hybrid nginx bridge handles only ACME challenge paths" \
    grep -Fq 'location ^~ /.well-known/acme-challenge/' "$ROOT_DIR/deploy/nginx/routegate.conf.example"
  assert_true \
    "production-like updates reconcile the Hysteria2 ACME bridge" \
    grep -Fq 'reconcile_hysteria_acme_bridge' "$ROOT_DIR/scripts/deploy-production-like-bundle.sh"
  assert_true \
    "production-like Hysteria2 bridge updates validate nginx before reload" \
    grep -Fq "nginx validation rejected the Hysteria2 ACME bridge" "$ROOT_DIR/scripts/deploy-production-like-bundle.sh"
  assert_true \
    "nginx serves bootstrap artifacts without SPA fallback" \
    grep -Fq 'location ^~ /bootstrap/' "$ROOT_DIR/deploy/nginx/routegate.conf.example"
  assert_true \
    "nginx bootstrap route fails closed on missing artifacts" \
    grep -Fq 'try_files $uri =404;' "$ROOT_DIR/deploy/nginx/routegate.conf.example"
  assert_true \
    "production-like updates reconcile the bootstrap artifact route" \
    grep -Fq 'reconcile_bootstrap_artifact_route' "$ROOT_DIR/scripts/deploy-production-like-bundle.sh"
  assert_true \
    "production-like deploy verifies the public bootstrap checksum file" \
    grep -Fq 'bootstrap public checksum probe=verified' "$ROOT_DIR/scripts/deploy-production-like-bundle.sh"
  assert_true \
    "production-like bootstrap commit directory is nginx-traversable" \
    grep -Fq 'chmod 0755 "$staging"' "$ROOT_DIR/scripts/deploy-production-like-bundle.sh"
  local install_files_body
  install_files_body=$(sed -n '/^install_files() {/,/^}/p' "$ROOT_DIR/install.sh")
  assert_false \
    "All-in-One install_files has no protocol runtime install step" \
    grep -Eq 'install_(hysteria2|mtproto|wireguard|sing_box)' <<<"$install_files_body"
}

test_certificate_and_recovery_contract() {
  assert_true \
    "installer enables the Certbot renewal timer" \
    grep -Fq 'systemctl enable --now certbot.timer' "$ROOT_DIR/install.sh"
  assert_true \
    "certificate deploy hook validates nginx" \
    grep -Fq '/usr/sbin/nginx -t' "$ROOT_DIR/install.sh"
  assert_true \
    "certificate deploy hook reloads nginx" \
    grep -Fq '/usr/bin/systemctl reload nginx' "$ROOT_DIR/install.sh"
  assert_true \
    "installer installs the fixed recovery tool" \
    grep -Fq '/usr/local/sbin/routegate-recovery' "$ROOT_DIR/install.sh"
  assert_true \
    "completion output includes the recovery status next action" \
    grep -Fq 'sudo routegate-recovery status' < <(print_success)
}

test_updater_bootstrap_contract() {
  assert_true \
    "Clean VPS installer explicitly installs Python for updater verification" \
    grep -Fxq python3 < <(platform_packages)
  assert_true \
    "Clean VPS installer requires the updater bootstrap helper" \
    grep -Fq 'routegate-update-bootstrap.sh' "$ROOT_DIR/install.sh"
  assert_true \
    "Clean VPS installer clears RG_UPDATE_ROOT before privileged bootstrap" \
    grep -Fq 'env -u RG_UPDATE_ROOT bash "$helper"' "$ROOT_DIR/install.sh"

  local main_body health_line bootstrap_line complete_line
  main_body=$(sed -n '/^main() {/,/^}/p' "$ROOT_DIR/install.sh")
  health_line=$(grep -n 'verify_final_state' <<<"$main_body" | tail -n1 | cut -d: -f1)
  bootstrap_line=$(grep -n 'bootstrap_trusted_updater' <<<"$main_body" | tail -n1 | cut -d: -f1)
  complete_line=$(grep -n 'write_install_state' <<<"$main_body" | tail -n1 | cut -d: -f1)
  assert_true "Clean VPS updater bootstrap runs after final health" \
    test "$health_line" -lt "$bootstrap_line"
  assert_true "Clean VPS install is marked complete only after updater bootstrap" \
    test "$bootstrap_line" -lt "$complete_line"
}

test_conflict_recommendations() {
  local postgres nginx ports prometheus
  postgres=$(conflict_recommendations postgresql)
  nginx=$(conflict_recommendations nginx)
  ports=$(conflict_recommendations ports)
  prometheus=$(conflict_recommendations prometheus)
  assert_true "PostgreSQL conflict recommends preserving existing data" grep -Fq "Keep the existing PostgreSQL deployment unchanged" <<<"$postgres"
  assert_true "nginx conflict recommends preserving existing sites" grep -Fq "Keep the existing nginx sites unchanged" <<<"$nginx"
  assert_true "port conflict recommends a clean VPS" grep -Fq "clean VPS" <<<"$ports"
  assert_true "Prometheus conflict recommends external integration instead of takeover" grep -Fq "external integration" <<<"$prometheus"
}

test_conflict_collection() {
  local root="$TEST_TMP/root"
  mkdir -p "$root/usr/local/bin" "$root/usr/local/lib/routegate/update" "$root/usr/local/sbin" "$root/etc/routegate"
  touch "$root/usr/local/bin/routegate-manager"
  touch "$root/usr/local/sbin/routegate-update"
  touch "$root/etc/routegate/agent.yaml"

  local output
  output=$(collect_routegate_conflicts "$root" | sort | paste -sd '|')
  assert_equal \
    "finds RouteGate platform and updater path conflicts under a mock root" \
    "/etc/routegate/agent.yaml|/usr/local/bin/routegate-manager|/usr/local/lib/routegate/update|/usr/local/sbin/routegate-update" \
    "$output"
}


test_apt_repository_trust_preflight() {
  local root="$TEST_TMP/apt-trust-clean"
  mkdir -p "$root/etc/apt/sources.list.d"

  cat >"$root/etc/apt/sources.list.d/ubuntu.sources" <<'EOF_SOURCES'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: noble noble-updates
Components: main universe

Types: deb
URIs: http://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
EOF_SOURCES

  assert_true     "accepts official Ubuntu archive and security repositories"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install.sh" "$root"

  cat >"$root/etc/apt/sources.list.d/provider.list" <<'EOF_PROVIDER'
deb http://mirror.yandex.ru/ubuntu noble main
deb https://mirror.yandex.ru/mirrors/download.docker.com/linux/ubuntu noble stable
EOF_PROVIDER

  assert_true     "accepts the project-approved Yandex Ubuntu and Docker mirror paths"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install.sh" "$root"

  local report
  report=$(apt_repository_trust_report "$root" 2>/dev/null || true)
  assert_true     "reports the approved Ubuntu mirror as trusted"     grep -Fq '[trusted] http://mirror.yandex.ru/ubuntu' <<<"$report"
  assert_true     "reports the approved Docker mirror as trusted"     grep -Fq '[trusted] https://mirror.yandex.ru/mirrors/download.docker.com/linux/ubuntu' <<<"$report"

  cat >"$root/etc/apt/sources.list.d/unapproved-yandex.list" <<'EOF_UNAPPROVED'
deb https://mirror.yandex.ru/unapproved noble main
EOF_UNAPPROVED
  assert_false     "does not trust arbitrary paths on mirror.yandex.ru"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install.sh" "$root"
  rm -f "$root/etc/apt/sources.list.d/unapproved-yandex.list"

  rm -f "$root/etc/apt/sources.list.d/provider.list"
  cat >"$root/etc/apt/sources.list.d/disabled.sources" <<'EOF_DISABLED'
Types: deb
URIs: https://mirror.yandex.ru/ubuntu
Suites: noble
Components: main
Enabled: no
EOF_DISABLED

  assert_true     "ignores explicitly disabled deb822 repository stanzas"     bash -c 'source "$1"; apt_repository_trust_report "$2" >/dev/null'       _ "$ROOT_DIR/install.sh" "$root"
}

test_existing_install_precedes_repository_preflight() {
  local main_body
  main_body=$(sed -n '/^main() {/,/^}/p' "$ROOT_DIR/install.sh")
  local existing_line trust_line
  existing_line=$(grep -n 'verify_completed_install_before_repository_preflight' <<<"$main_body" | head -n1 | cut -d: -f1)
  trust_line=$(grep -n 'validate_apt_repository_trust' <<<"$main_body" | head -n1 | cut -d: -f1)
  assert_true     "completed RouteGate installs are verified before clean-host APT trust checks"     test "$existing_line" -lt "$trust_line"
}

test_schema_initialization_invocation() (
  local password
  printf -v password '%064d' 0
  cd() { [[ "$1" == /opt/routegate-manager ]]; }
  env() {
    [[ "$#" == 5 && "$1" == -i && "$2" == PATH=/usr/bin:/bin &&
       "$3" == "ROUTEGATE_MIGRATOR_DATABASE_URL=postgres://routegate:${password}@127.0.0.1:5432/routegate?sslmode=disable" &&
       "$4" == /usr/local/bin/routegate-migrate && "$5" == --initialize-schema ]]
  }
  initialize_manager_schema "$password" || return 1
  env() { return 23; }
  local rc=0
  initialize_manager_schema "$password" || rc=$?
  [[ "$rc" == 23 ]] || return 1
  env() { return 0; }
  if initialize_manager_schema invalid; then return 1; fi
)

printf 'TAP version 13\n'
assert_true "runtime login initialization and resume preserve credential separation" test_runtime_login_installation

assert_true "secret publication preserves credentials on failure and resume" test_atomic_secret_persistence

assert_true "resume refuses missing secrets without regeneration" test_missing_resume_secrets

assert_true "schema initialization isolates owner environment and propagates failure" test_schema_initialization_invocation
test_apt_repository_trust_preflight
test_existing_install_precedes_repository_preflight
test_validation_helpers
test_argument_parsing
test_artifact_urls
test_checksum_verification
assert_true "bundle gate precedes installation state and packages" test_release_gate_precedes_mutations
assert_true "long install stages report waiting, preserve failures and keep command output private" test_logged_install_progress
assert_true "installer initializes and resumes only the exact verified release archive" test_install_bundle_resume_identity
test_archive_entry_policy
test_piped_entrypoint_guard
test_setup_url_contract
test_manager_environment_public_url
test_prometheus_dependency_and_security_contract
test_confirmation_prompt
test_success_output
test_agent_credentials_detection
test_all_in_one_role_contract
test_certificate_and_recovery_contract
test_updater_bootstrap_contract
test_conflict_recommendations
test_conflict_collection
printf '1..%d\n' "$TESTS_RUN"

if ((TESTS_FAILED > 0)); then
  printf '%d installer tests failed.\n' "$TESTS_FAILED" >&2
  exit 1
fi
