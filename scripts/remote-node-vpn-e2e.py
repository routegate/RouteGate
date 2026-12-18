"""Real data-plane continuation of bootstrap E2E, ONLY on a disposable runner.

Do not print API responses, links, keys, configs, or subprocess diagnostics:
they contain test credentials. The runner destroys private logs afterwards.
"""
import argparse
import base64
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from pathlib import Path
import socket
import shutil
import subprocess
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

TARGET = "reality-target.routegate.test"
BAD_TARGET = "nx.routegate.invalid"
HYBRID_DOMAIN = "routegate-hybrid-ci.invalid"
VPN_ENDPOINT = "routegate-vpn-ci.invalid"
MARKER = b"routegate-real-reality-data-plane\n"
STREAM_CHUNK = b"routegate-reality-stream\n"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def isolated(manager):
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("ROUTEGATE_E2E_ISOLATED") == "1",
            "This test requires an explicitly isolated GitHub-hosted runner")
    address = urlsplit(manager)
    require(address.scheme == "http" and address.hostname == "127.0.0.1"
            and address.port and not address.username and not address.password
            and not address.query and not address.fragment and not address.path,
            "Manager must be the runner-local HTTP service")


def client_config(link, endpoint="127.0.0.1"):
    """Use the actual served link, without overriding its endpoint or keys."""
    uri = urlsplit(link)
    query = parse_qs(uri.query)
    require(uri.scheme == "vless" and uri.hostname == endpoint
            and uri.port and uri.username, "Expected a runner-local VLESS link")
    def field(name):
        value = query.get(name, [])
        require(len(value) == 1 and value[0], "Missing or ambiguous client parameter")
        return value[0]
    require(field("type") == "tcp" and field("security") == "reality",
            "Expected TCP Reality client material")
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 10808}],
        "outbounds": [{"type": "vless", "tag": "vpn", "server": uri.hostname,
                       "server_port": uri.port, "uuid": uri.username,
                       "flow": field("flow"),
                       "tls": {"enabled": True, "server_name": field("sni"),
                               "utls": {"enabled": True, "fingerprint": field("fp")},
                               "reality": {"enabled": True, "public_key": field("pbk"),
                                           "short_id": field("sid")}}}],
        "route": {"final": "vpn"},
    }


def verify_client_binding(client, active):
    """Compare private material locally; errors contain only field names."""
    outbound = client["outbounds"][0]
    matches = [i for i in active.get("inbounds", [])
               if i.get("type") == "vless" and i.get("listen_port") == outbound["server_port"]]
    require(len(matches) == 1, "Applied client binding mismatch: listener")
    inbound = matches[0]
    users = [u for u in inbound.get("users", []) if u.get("uuid") == outbound["uuid"]]
    require(len(users) == 1, "Applied client binding mismatch: UUID")
    require(users[0].get("flow", "") == outbound.get("flow", ""),
            "Applied client binding mismatch: flow")
    tls, peer = inbound.get("tls", {}), outbound["tls"]
    require(tls.get("enabled") is True and tls.get("server_name") == peer["server_name"],
            "Applied client binding mismatch: SNI")
    reality = tls.get("reality", {})
    require(reality.get("enabled") is True and peer["reality"]["short_id"] in reality.get("short_id", []),
            "Applied client binding mismatch: short ID")
    try:
        private = base64.urlsafe_b64decode(reality["private_key"] + "===")
        public = base64.urlsafe_b64decode(peer["reality"]["public_key"] + "===")
        require(len(private) == 32 and len(public) == 32, "Invalid Reality key length")
        derived = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                 input=bytes.fromhex("302e020100300506032b656e04220420") + private,
                                 capture_output=True, timeout=5, check=False)
        expected = bytes.fromhex("302a300506032b656e032100") + public
        require(derived.returncode == 0 and derived.stdout == expected,
                "Applied client binding mismatch: Reality key pair")
    except (KeyError, ValueError, OSError, subprocess.TimeoutExpired):
        raise RuntimeError("Cannot verify applied Reality key pair") from None


INSTALL_STAGES = frozenset({
    "detect_platform", "check_existing_installation", "configure_repository",
    "refresh_package_index", "install_package", "verify_binary", "verify_service",
})
INSTALL_FAILURE_CODES = frozenset({
    "installation_failed", "unsupported_installation_task", "unsupported_installation_operation",
    "unsupported_platform", "unsupported_distribution", "unsupported_architecture",
    "platform_detection_failed", "config_inspection_failed", "repository_configuration_failed",
    "signing_key_download_failed", "signing_key_download_timeout", "signing_key_conflict",
    "repository_source_conflict", "package_index_refresh_failed", "package_installation_failed",
    "pinned_package_unavailable", "package_fetch_failed", "package_dpkg_failed",
    "service_start_guard_failed", "service_start_guard_cleanup_failed",
    "package_default_config_cleanup_failed", "service_stop_disable_failed", "service_handoff_failed",
    "service_not_inactive", "service_not_disabled", "service_handoff_verification_failed",
    "installed_binary_not_found", "binary_verification_failed", "binary_version_unavailable",
    "installed_binary_version_mismatch", "service_verification_failed",
})


def installation_failure_diagnostic(job):
    payload = job.get("resultPayload")
    stages = payload.get("stages") if isinstance(payload, dict) else None
    if isinstance(stages, list):
        for stage in stages[:12]:
            if not isinstance(stage, dict) or stage.get("status") != "failed":
                continue
            name, code = stage.get("stage"), stage.get("code")
            if isinstance(name, str) and name in INSTALL_STAGES and isinstance(code, str) and code in INSTALL_FAILURE_CODES:
                return f" (install_stage={name}, install_code={code})"
    code = job.get("errorMessage")
    if isinstance(code, str) and code in INSTALL_FAILURE_CODES:
        return f" (install_code={code})"
    return " (install_code=unclassified)"


class API:
    def __init__(self, manager, token):
        self.manager, self.token = manager, token
        self.opener = build_opener(ProxyHandler({}))

    def call(self, method, path, body=None, expected=200, *, decode_json=True):
        request = Request(self.manager + path,
                          data=None if body is None else json.dumps(body).encode(),
                          method=method, headers={"Authorization": "Bearer " + self.token,
                                                  "Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=15) as response:
                status, raw = response.status, response.read()
        except HTTPError as error:
            status, raw = error.code, error.read()
        except (URLError, TimeoutError):
            raise RuntimeError("Runner-local Manager request failed") from None
        require(status == expected, f"API {method} returned HTTP {status}; expected {expected}")
        return json.loads(raw) if raw and decode_json else {}

    def wait_job(self, path, expected="succeeded", timeout=240, phase="unspecified"):
        deadline = time.monotonic() + timeout
        last_status = "not_observed"
        while time.monotonic() < deadline:
            job = self.call("GET", path)
            status = job.get("status")
            # Print only a fixed, non-sensitive status label on timeout.
            # Never include the job payload, response, IDs or credentials.
            last_status = status if status in ("pending", "queued", "in_progress", "running",
                                                "succeeded", "failed") else "unrecognized"
            if status in ("succeeded", "failed"):
                if status != expected:
                    diagnostic = installation_failure_diagnostic(job) if phase == "install" else ""
                    raise RuntimeError(f"Job ended {status}; expected {expected}{diagnostic}")
                return job
            time.sleep(1)
        # Only allowlisted phase names are emitted; never print journal content.
        phases = ("witness_before", "witness_unavailable", "witness_ready",
                  "selected", "validated", "applied", "restart", "healthcheck",
                  "persistence", "listener", "report")
        last_phase = "not_observed"
        try:
            journal = subprocess.run(
                ["journalctl", "-u", "routegate-agent.service", "--no-pager",
                 "--output=cat", "--since=-15min"],
                capture_output=True, text=True, timeout=8, check=False)
            if journal.returncode == 0:
                for line in journal.stdout.splitlines():
                    if "config apply phase" in line or "runtime mutation preflight" in line:
                        for phase_name in phases:
                            if f"phase={phase_name}" in line:
                                last_phase = phase_name
        except (OSError, subprocess.TimeoutExpired):
            pass
        marker = Path("/var/lib/routegate-agent/runtime-mutations/mutation-inflight.json")
        admission = "intent_present" if marker.exists() else "no_intent_file"
        # /proc/<pid>/comm contains only a short executable name, never
        # command-line arguments, environment, URLs, credentials or logs.
        # Inspect process names only on the disposable CI runner.
        process_names = set()
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                process_names.add((entry / "comm").read_text().strip())
            except (OSError, UnicodeError):
                continue
        package_manager = "running" if process_names.intersection(
            {"apt-get", "apt", "dpkg", "dpkg-deb", "gpgv"}) else "not_observed"
        agent = subprocess.run(
            ["systemctl", "is-active", "--quiet", "routegate-agent.service"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
            check=False)
        agent_service = "active" if agent.returncode == 0 else "not_active"
        binary = "present" if Path("/usr/bin/sing-box").is_file() else "absent"
        source = "present" if Path("/etc/apt/sources.list.d/sagernet.sources").is_file() else "absent"
        raise RuntimeError(
            f"Agent job exceeded its time budget (phase={phase}, last_agent_phase={last_phase}, status={last_status}, "
            f"admission={admission}, package_manager={package_manager}, "
            f"agent_service={agent_service}, sing_box_binary={binary}, "
            f"repository_source={source})")


def run(*args, timeout=30):
    # Fixed labels only: argv, stdout and stderr can contain credentials.
    phase = {("openssl", "req"): "tls_fixture",
             ("systemctl", "show"): "runtime_state",
             ("sing-box", "check"): "client_config_check",
             ("curl", "--fail"): "reality_traffic"}.get(tuple(args[:2]), "local_command")
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Local command timed out (phase={phase}, budget={timeout}s)") from None
    require(result.returncode == 0,
            f"Local command failed (phase={phase}, exit_code={result.returncode}; private diagnostics suppressed)")
    return result.stdout



def private_error_flags(data):
    """Return only fixed categories; never copy text from private logs."""
    text = data.decode("utf-8", errors="replace").lower()
    patterns = {"verification": "verif", "certificate": "certificate",
                "handshake": "handshake", "refused": "connection refused",
                "reset": "connection reset", "timeout": "timeout",
                "eof": "eof", "permission": "permission denied",
                "unreachable": "unreachable", "unsupported": "unsupported",
                "invalid": "invalid", "missing": "not found",
                "invalid_reality": "processed invalid connection",
                "target_dial": "failed to dial dest", "tls_record": "first record",
                "key_share": "key share", "cipher": "shared cipher",
                "user": "unknown user", "flow": "flow", "blocked": "reject"}
    return ",".join(label for label, needle in patterns.items() if needle in text) or "unclassified"


def traffic_diagnostics(work, client):
    try:
        version = subprocess.run(["sing-box", "version"], capture_output=True, timeout=5, check=False)
        match = re.search(rb"sing-box version ([0-9]+\.[0-9]+\.[0-9]+)", version.stdout)
        runtime_version = match.group(1).decode("ascii") if match else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        runtime_version = "unknown"
    flags = {}
    for name, path in {"vpn-client": work / "vpn-client.log",
                       "reality-target": work / "reality-target.log",
                       "server": Path("/var/lib/sing-box/routegate-presence.log")}.items():
        try:
            with path.open("rb") as log:
                log.seek(0, 2)
                log.seek(max(0, log.tell() - 65536))
                flags[name] = private_error_flags(log.read(65536))
        except OSError:
            flags[name] = "unavailable"
    alive = "yes" if client.poll() is None else "no"
    return (f"sing_box={runtime_version}, client_alive={alive}, "
            f"client_flags={flags['vpn-client']}, target_flags={flags['reality-target']}, "
            f"server_flags={flags['server']}")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_listener(port, process):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        require(process.poll() is None, "Local test process exited before becoming ready")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("Local test listener did not become ready")


def start_client(stack, work, config, name):
    client_path = work / f"{name}.json"
    client_path.write_text(json.dumps(config))
    run("sing-box", "check", "-c", str(client_path))
    client_log = stack.enter_context((work / f"{name}.log").open("wb"))
    client = subprocess.Popen(["sing-box", "run", "-c", str(client_path)],
                              stdout=client_log, stderr=client_log)
    stack.callback(stop, client)
    wait_listener(10808, client)
    return client


def service_state():
    return run("systemctl", "show", "sing-box.service", "--property=MainPID",
               "--property=ActiveEnterTimestampMonotonic", "--property=NRestarts")


def active_hash():
    return hashlib.sha256(Path("/etc/sing-box/config.json").read_bytes()).digest()


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/through-reality-stream":
            self.send_response(200)
            self.end_headers()
            try:
                while True:
                    self.wfile.write(STREAM_CHUNK)
                    time.sleep(0.2)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(MARKER)))
        self.end_headers()
        self.wfile.write(MARKER)

    def log_message(self, *_args):
        pass


def traffic(port, proxy_port=10808):
    body = run("curl", "--fail", "--silent", "--show-error", "--max-time", "15",
               "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{proxy_port}",
               f"http://127.0.0.1:{port}/through-reality")
    require(body == MARKER, "VPN traffic did not reach the isolated origin")


def start_reality_stream(stack, work, port):
    output = work / "reality-update-stream"
    sink = stack.enter_context(output.open("xb"))
    # One HTTP transfer, one VLESS connection, and no retries. The caller keeps
    # this process and its origin socket alive across both update attempts.
    stream = subprocess.Popen(
        ["curl", "-q", "--fail", "--silent", "--no-buffer", "--max-time", "720",
         "--connect-timeout", "10", "--noproxy", "", "--socks5-hostname", "127.0.0.1:10808",
         f"http://127.0.0.1:{port}/through-reality-stream"],
        stdout=sink, stderr=subprocess.DEVNULL,
    )
    stack.callback(stop, stream)
    return stream, output


def require_stream_progress(stream, output):
    previous = output.read_bytes().count(STREAM_CHUNK)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        require(stream.poll() is None, "Open VLESS connection disconnected during the Hybrid rehearsal")
        if output.read_bytes().count(STREAM_CHUNK) > previous:
            return
        time.sleep(0.1)
    raise RuntimeError("Open VLESS connection stopped delivering traffic during the Hybrid rehearsal")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_subscription(url, user_agent, link=None, legacy_proxy=False):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc == HYBRID_DOMAIN
            and re.fullmatch(r"/sub/[A-Za-z0-9_-]+", parsed.path)
            and not parsed.query and not parsed.fragment,
            "Device subscription is outside the isolated HTTPS origin")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(url, headers={"User-Agent": user_agent})
    try:
        try:
            response = opener.open(request, timeout=15)
        except HTTPError as error:
            response = error
        with response:
            status = response.code
            headers = response.headers
            body = response.read(16385)
    except (URLError, OSError):
        raise RuntimeError("Local HTTPS subscription request failed") from None
    require(len(body) <= 16384, "Device subscription response exceeds test budget")
    expected = 503 if link is None else 200
    require(status == expected, f"Device subscription HTTP {status}; expected {expected}")
    policies = headers.get_all("Referrer-Policy") or []
    if legacy_proxy and sorted(policies) == ["no-referrer", "strict-origin-when-cross-origin"]:
        # The pinned RC.2 nginx template adds a second, less restrictive
        # header. Observe that exact historical defect without silently
        # accepting it in the canonical post-update acceptance gate.
        print("[hybrid-vpn-e2e] Observed historical duplicate referrer policy; strict post-update gate remains.", flush=True)
    else:
        require(policies == ["no-referrer"],
                "Device subscription referrer policy is missing or duplicated")
    if link is None:
        require(b"vless://" not in body.lower(), "Unapplied subscription contains a VLESS profile")
        return
    require(headers.get("Cache-Control") == "no-store, max-age=0"
            and headers.get("X-RouteGate-Delivery-Format") == "base64"
            and headers.get("X-RouteGate-Protocols") == "vless",
            "Applied subscription headers do not match the portable VLESS contract")
    try:
        profile = base64.b64decode(body, validate=True).decode("utf-8").strip()
    except ValueError:
        raise RuntimeError("Device subscription is not valid UTF-8 Base64") from None
    require(profile == link, "Device subscription differs from the last applied profile")


def rehearse_endpoint_change(api, base, account_base, link, subscriptions, work, origin_port):
    old_ip, new_ip = "127.0.0.1", "127.0.0.2"
    before_runtime, before_config = service_state(), active_hash()
    api.call("PATCH", base, {"clientHostname": VPN_ENDPOINT})
    domain_link = api.call("GET", account_base + "/client-connection")["vlessLink"]
    require(domain_link == link.replace(f"@{old_ip}:", f"@{VPN_ENDPOINT}:", 1),
            "Configuring the client hostname changed more than the connection address")
    config = client_config(domain_link, VPN_ENDPOINT)
    hosts = work / "vpn-endpoint.hosts"
    config["dns"] = {"servers": [{"type": "hosts", "tag": "fixture", "path": str(hosts)}]}
    endpoint = config["outbounds"][0]
    endpoint["domain_resolver"] = "fixture"

    for address in (old_ip, new_ip):
        if address == new_ip:
            api.call("PATCH", base, {"publicIp": new_ip})
            server = api.call("GET", base)
            require(server["publicIp"] == new_ip and server["clientHostname"] == VPN_ENDPOINT,
                    "Changing the public IP did not preserve the configured client hostname")
            require(api.call("GET", account_base + "/client-connection")["vlessLink"] == domain_link,
                    "Changing the public IP changed the hostname-based client link")
        for client_name, url in subscriptions.items():
            check_subscription(url, client_name, domain_link)

        # Change only the isolated resolver's answer. The client profile is
        # reused, and the live TCP peer proves the client selected this address.
        hosts.write_text(f"{address} {VPN_ENDPOINT}\n")
        reconnect_work = work / f"reconnect-{address}"
        reconnect_work.mkdir()
        with ExitStack() as reconnect_stack:
            start_client(reconnect_stack, reconnect_work, config, "vpn-client")
            stream = start_reality_stream(reconnect_stack, reconnect_work, origin_port)
            require_stream_progress(*stream)
            require(run("ss", "-Htn", "state", "established", "dst",
                        f"{address}:{endpoint['server_port']}").strip(),
                    "VLESS did not connect to the address returned by the fixture resolver")

    require(service_state() == before_runtime and active_hash() == before_config,
            "Changing the node address restarted sing-box or changed the applied configuration")
    print("[hybrid-vpn-e2e] Both original subscriptions survived the address change, and VLESS reconnected to the new IP.",
          flush=True)


def setup_target(stack, work, hybrid):
    # Hosts entry exists only on the disposable runner, never on a node.
    with open("/etc/hosts", "a", encoding="utf-8") as hosts:
        hosts.write(f"\n127.0.0.1 {TARGET}\n")
    cert, key = work / "reality.crt", work / "reality.key"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={TARGET}", "-addext", f"subjectAltName=DNS:{TARGET}",
        "-keyout", str(key), "-out", str(cert))
    if hybrid:
        # Hybrid already has a real nginx admin listener on TCP 443.
        site = Path("/etc/nginx/sites-enabled/routegate-reality-ci")
        with site.open("x", encoding="utf-8") as config:
            config.write(
                f"server {{\n"
                f"    listen 443 ssl;\n"
                f"    server_name {TARGET};\n"
                f"    ssl_certificate {cert};\n"
                f"    ssl_certificate_key {key};\n"
                f"    location / {{ return 204; }}\n"
                f"}}\n"
            )
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
        run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
            "--retry", "5", "--retry-delay", "1", "--retry-max-time", "8",
            "--retry-all-errors", "--noproxy", "*", "--resolve", f"{TARGET}:443:127.0.0.1",
            "--cacert", str(cert), f"https://{TARGET}/")
        return
    tls_log = stack.enter_context(open(work / "reality-target.log", "wb"))
    tls = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:443",
                            "-cert", str(cert), "-key", str(key), "-tls1_3", "-www"],
                           stdout=tls_log, stderr=tls_log)
    stack.callback(stop, tls)
    wait_listener(443, tls)


def rehearse_hybrid_rollback(updater, timeout, work):
    agent = Path("/usr/local/bin/routegate-agent")
    platform = (agent, Path("/usr/local/bin/routegate-manager"), Path("/var/www/routegate/index.html"),
                Path("/etc/nginx/sites-available/routegate"))
    original_hashes = run("sha256sum", *(str(path) for path in platform))
    baseline = work / "rollback-agent.sha256"
    baseline.write_bytes(original_hashes.splitlines(keepends=True)[0])
    psql = ("runuser", "-u", "postgres", "--", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", "routegate", "-c")
    run(*psql, "CREATE TABLE public.rg140_rollback_probe (state text NOT NULL); "
        "ALTER TABLE public.rg140_rollback_probe OWNER TO routegate; "
        "INSERT INTO public.rg140_rollback_probe VALUES ('baseline')")

    # Fail before the new Agent can start, after the transaction has reached
    # health checks. The restored binary can start with the same drop-in.
    fault = work / "fail-upgraded-agent.sh"
    reached = work / "rollback-fault-reached"
    fault.write_text(
        "set -eu\n"
        f"if sha256sum --status --check '{baseline}'; then exit 0; fi\n"
        "runuser -u postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d routegate -c "
        "\"UPDATE public.rg140_rollback_probe SET state = 'candidate'\"\n"
        f"touch '{reached}'\n"
        "exit 1\n"
    )
    dropin = Path("/run/systemd/system/routegate-agent.service.d/90-rg140-rollback.conf")
    dropin.parent.mkdir(parents=True, exist_ok=True)
    with dropin.open("x", encoding="utf-8") as config:
        config.write(f"[Service]\nExecStartPre=/bin/bash {fault}\n")
    try:
        run("systemctl", "daemon-reload")
        print("[hybrid-vpn-e2e] Triggering rollback after candidate files and a database change.", flush=True)
        result = subprocess.run(updater, capture_output=True, timeout=timeout, check=False)
        require(reached.is_file(), "Candidate Agent did not reach the simulated health failure")
        require(result.returncode == 1
                and b"failure stage=health; starting role-aware rollback" in result.stdout
                and b"rollback readiness control-plane=healthy" in result.stdout,
                "Updater did not report a complete health-stage rollback")
    finally:
        dropin.unlink()
        run("systemctl", "daemon-reload")

    require(run(*psql, "SELECT state FROM public.rg140_rollback_probe").strip() == b"baseline",
            "Rollback did not restore the database snapshot")
    require(run("sha256sum", *(str(path) for path in platform)) == original_hashes,
            "Rollback did not restore the original platform files")
    require(run("systemctl", "is-active", "routegate-manager", "routegate-agent").splitlines()
            == [b"active", b"active"], "Rollback did not restore both RouteGate services")
    run(*psql, "DROP TABLE public.rg140_rollback_probe")


def check_hybrid_continuity(before_runtime, before_config, origin_port, subscriptions, link, legacy_proxy=False):
    require(service_state() == before_runtime and active_hash() == before_config,
            "Host update changed sing-box process state or active configuration")
    for client_name, url in subscriptions.items():
        check_subscription(url, client_name, link, legacy_proxy=legacy_proxy)
    traffic(origin_port)


PANEL_ASSETS = ("release-manifest.json", "release-manifest.attestation.json", "SHA256SUMS",
                "release-bundles.attestation.json", "routegate-v0.2.0-linux-amd64.tar.gz")


def panel_release_handler(upgrade_dir, observed):
    """Only serve the exact signed workflow artifacts, never a caller path."""
    prefix = "/routegate/RouteGate/releases/download/v0.2.0/"
    assets = {prefix + name: upgrade_dir / name for name in PANEL_ASSETS}
    metadata = json.dumps({
        "tag_name": "v0.2.0", "draft": False, "prerelease": False,
        "published_at": "2026-01-01T00:00:00Z",
        "assets": [{"name": name, "size": (upgrade_dir / name).stat().st_size} for name in PANEL_ASSETS],
    }).encode()

    class ReleaseFixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.headers.get("Host") == "api.github.com" and self.path == "/repos/routegate/RouteGate/releases/latest":
                observed.append("discovery")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(metadata)))
                self.end_headers()
                self.wfile.write(metadata)
            elif self.headers.get("Host") == "github.com" and self.path in assets:
                asset = assets[self.path]
                observed.append(asset.name)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(asset.stat().st_size))
                self.end_headers()
                with asset.open("rb") as source:
                    shutil.copyfileobj(source, self.wfile)
            else:
                self.send_error(404)

    return ReleaseFixture


def rehearse_panel_apply(api, upgrade_dir, manifest, work):
    base = "/api/v1/system/update-jobs"
    require(api.call("GET", base)["items"] == [], "Panel baseline already has update jobs")
    observed = []
    # The unsigned synthetic RC alone contains the test transport. The real
    # candidate and both real attestation verifiers have no fixture transport.
    with ExitStack() as stack:
        fixture = ThreadingHTTPServer(("127.0.0.1", 17890), panel_release_handler(upgrade_dir, observed))
        stack.callback(fixture.server_close)
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        stack.callback(fixture.shutdown)
        node = os.environ.get("ROUTEGATE_PANEL_NODE", "")
        require(node.startswith("/") and Path(node).is_file(), "Missing disposable browser Node runtime")
        browser = Path(__file__).resolve().parents[1] / "frontend/scripts/hybrid-update.browser.mjs"
        try:
            run(node, str(browser), str(work), timeout=600)
        except RuntimeError:
            phase_file = work / "panel-phase"
            phase = phase_file.read_text() if phase_file.exists() else ""
            if phase not in {"browser_launch", "settings", "discovery", "stage", "confirmation", "apply", "reconnected"}:
                phase = "unclassified"
            raise RuntimeError(f"Real Settings browser failed (phase={phase}; private diagnostics suppressed)") from None
        print("[panel-rehearsal] Settings discovered, staged and confirmed exactly one update.", flush=True)
        require(sorted(observed) == sorted(("discovery", *PANEL_ASSETS)),
                "Manager did not discover and download the exact signed asset set once")

    # Wait until the root dispatcher has finished; Manager may be running
    # before the privileged transaction releases its lock and its stage pin.
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        jobs = api.call("GET", base)["items"]
        require(len(jobs) == 4 and {job["operation"] for job in jobs} == {"preflight", "discovery", "stage", "apply"},
                "Panel did not persist exactly one job per update step")
        by_op = {job["operation"]: job for job in jobs}
        stage, apply = by_op["stage"], by_op["apply"]
        require(all(by_op[op]["status"] == "succeeded" for op in ("preflight", "discovery", "stage")),
                "Panel did not persist successful preflight, discovery and staging")
        result = stage["resultPayload"]
        require(result["verifiedCommit"] == manifest["commit"] and result["verifiedVersion"] == manifest["version"]
                and result["expectedMigration"] == manifest["database"]["expectedMigration"]
                and result["provenanceStatus"] == "verified",
                "The stage job did not retain the verified release descriptor")
        require(apply["requestPayload"]["stageJobId"] == stage["id"]
                and stage["requestPayload"]["discoveryJobId"] == by_op["discovery"]["id"],
                "Persisted update jobs are not linked to the verified discovery and stage")
        require(result["artifact"]["sha256"] == next(
            artifact["sha256"] for artifact in manifest["artifacts"] if artifact["name"] == PANEL_ASSETS[-1]),
            "Persisted staged digest does not match the signed manifest")
        pin = Path("/var/lib/routegate-manager/update-staging/.apply-pins") / stage["id"]
        unlocked = subprocess.run(["flock", "-n", "/run/lock/routegate-update.lock", "true"],
                                  capture_output=True, check=False).returncode == 0
        if not pin.exists() and unlocked and apply["status"] in ("succeeded", "failed"):
            require(apply["status"] == "succeeded" or apply.get("errorCode") == "apply_outcome_unknown",
                    "Panel apply persisted a definite failure")
            if apply["status"] == "succeeded":
                require(apply["resultPayload"]["verifiedCommit"] == manifest["commit"]
                        and apply["resultPayload"]["stageJobId"] == stage["id"],
                        "Successful apply record does not match the verified stage")
            print("[panel-rehearsal] Verified stage and one terminal apply record survived Manager restart; "
                  + ("transaction success acknowledged." if apply["status"] == "succeeded"
                     else "lost response recorded as outcome unknown, not replayed."), flush=True)
            return
        time.sleep(2)
    raise RuntimeError("Panel apply did not finish with a released host lock and stage pin")


def rehearse_hybrid_update(api, upgrade_dir, origin_port, subscriptions, link, signed_upgrade, work, stream,
                            legacy_rc2=False, panel_upgrade=False):
    original = api.call("GET", "/api/v1/system/version")
    baseline = "v0.2.0-rc.2" if legacy_rc2 else ("v0.2.0-rc.999" if panel_upgrade else "ci-test")
    require(original["manager"]["version"] == baseline, "Hybrid upgrade started from an unexpected version")
    if legacy_rc2:
        require(original["manager"]["gitCommit"] == "36a2b726574f2981b38e828119faa514182f9069"
                and original["database"]["appliedSchemaVersion"] == "000155_config_apply_trigger_invariant_repair",
                "Legacy baseline did not report the pinned commit and schema")
    manifest = json.loads((upgrade_dir / "release-manifest.json").read_text())
    require(manifest["version"] == "v0.2.0"
            and (legacy_rc2 or manifest["commit"] == original["manager"]["gitCommit"]),
            "Hybrid upgrade target differs from the workflow build")
    bundle = upgrade_dir / "routegate-v0.2.0-linux-amd64.tar.gz"
    before_runtime, before_config = service_state(), active_hash()
    if signed_upgrade:
        target = "the signed candidate"
        timeout = 300
        release_args = ("--manifest", str(upgrade_dir / "release-manifest.json"),
                   "--manifest-attestation", str(upgrade_dir / "release-manifest.attestation.json"),
                   "--checksums", str(upgrade_dir / "SHA256SUMS"),
                   "--bundle", str(bundle),
                   "--bundle-attestation", str(upgrade_dir / "release-bundles.attestation.json"))
        entrypoint = "/usr/local/sbin/routegate-update"
        if legacy_rc2:
            trusted = Path("/usr/local/lib/routegate/ci-admin-toolchain")
            installed_tools = Path("/usr/local/lib/routegate/update")
            old_tools = sorted(installed_tools / file.name for file in trusted.iterdir())
            old_hashes = run("sha256sum", entrypoint, *(str(file) for file in old_tools))
            admin = str(trusted / "routegate-update-verified.sh")
            # Verify with independently trusted sources before asking the old policy.
            # This distinguishes a signer-policy rejection from invalid candidate data.
            run(admin, "verify", *release_args, timeout=timeout)
            rejected = subprocess.run((entrypoint, "verify", *release_args), capture_output=True,
                                      timeout=timeout, check=False)
            require(rejected.returncode != 0 and
                    b"release manifest provenance verification failed" in rejected.stderr,
                    "Legacy verifier did not reject the canonical manifest at provenance verification")
            require(run("sha256sum", entrypoint, *(str(file) for file in old_tools)) == old_hashes,
                    "Legacy verification changed the installed updater")
            print("[hybrid-vpn-e2e] Old signer refused the valid canonical candidate.", flush=True)
            entrypoint = admin
        updater = (entrypoint, "apply", *release_args, "--role", "hybrid")
    else:
        # The installer harness verifies the runner's unsigned fixture.
        target = "the versioned fixture"
        timeout = 180
        with bundle.open("rb") as archive:
            digest = hashlib.file_digest(archive, "sha256").hexdigest()
        updater = ("/usr/local/lib/routegate/update/routegate-update-transaction.sh", "apply",
                   "--bundle", str(bundle), "--sha256", digest, "--commit", manifest["commit"],
                   "--role", "hybrid")

    require_stream_progress(*stream)
    rehearse_hybrid_rollback(updater, timeout, work)
    require_stream_progress(*stream)
    restored = api.call("GET", "/api/v1/system/version")
    require(restored["manager"] == original["manager"]
            and restored["database"]["appliedSchemaVersion"] == original["database"]["appliedSchemaVersion"],
            "Rollback did not restore the original Manager version and database schema")
    if legacy_rc2:
        require(run("sha256sum", "/usr/local/sbin/routegate-update", *(str(file) for file in old_tools)) == old_hashes,
                "Rollback did not restore the historical updater byte-for-byte")
    check_hybrid_continuity(before_runtime, before_config, origin_port, subscriptions, link, legacy_proxy=legacy_rc2)
    print("[hybrid-vpn-e2e] Rollback restored the database, platform files, services, subscriptions and VPN traffic.",
          flush=True)

    if panel_upgrade:
        print("[hybrid-vpn-e2e] Applying the signed candidate via the real Settings UI after rollback.", flush=True)
        rehearse_panel_apply(api, upgrade_dir, manifest, work)
    else:
        print(f"[hybrid-vpn-e2e] Applying {target} with the installed updater after rollback.", flush=True)
        run(*updater, timeout=timeout)
    require_stream_progress(*stream)
    installed = api.call("GET", "/api/v1/system/version")
    require(installed["manager"]["version"] == manifest["version"]
            and installed["manager"]["gitCommit"] == manifest["commit"]
            and installed["database"]["appliedSchemaVersion"] == manifest["database"]["expectedMigration"],
            "Hybrid upgrade did not install the expected build and schema")
    if legacy_rc2:
        for file in old_tools:
            require(file.read_bytes() == (trusted / file.name).read_bytes(),
                    "Installed updater does not match the independently trusted canonical toolchain")
        run("/usr/local/sbin/routegate-update", "verify", *release_args, timeout=timeout)
        print("[hybrid-vpn-e2e] Promoted installed verifier accepts the canonical signature.", flush=True)
    check_hybrid_continuity(before_runtime, before_config, origin_port, subscriptions, link)
    print(f"[hybrid-vpn-e2e] {baseline} upgraded to {target} with existing subscriptions and VPN traffic.",
          flush=True)
    print("[hybrid-vpn-e2e] The same VLESS connection carried traffic before and after rollback and update.",
          flush=True)


def check_default_revocation_boundary(api, account_id, server_id):
    """Verify ordinary installed Hybrid does not expose protected removal."""
    # The operator is authenticated and the account exists. Use the existing
    # loopback API rather than assuming a proxy 404 means the route is absent.
    api.call("GET", "/api/v1/credential-revocations/accounts/" + account_id + "/status",
             expected=404, decode_json=False)
    # An empty claim with the operator bearer cannot authorize an Agent job.
    # A mounted exchange must not be mistaken for an absent route.
    api.call("POST", "/api/v1/agent/credential-removals/claim", {},
             expected=404, decode_json=False)
    def installed_agent():
        agents = api.call("GET", "/api/v1/agents").get("items", [])
        matches = [agent for agent in agents if agent.get("serverId") == server_id]
        require(len(matches) == 1 and matches[0].get("lastSeenAt"),
                "Cannot establish installed Agent capability boundary")
        return matches[0]

    previous = installed_agent()["lastSeenAt"]
    deadline = time.monotonic() + 60
    while True:
        agent = installed_agent()
        if agent["lastSeenAt"] != previous:
            break
        require(time.monotonic() < deadline, "No fresh installed Agent heartbeat for removal boundary")
        time.sleep(1)
    require(agent.get("status") == "online", "Installed Agent is not online")
    capabilities = agent.get("capabilities")
    require(isinstance(capabilities, dict) and capabilities.get("credentialRemovalV1", False) is False,
            "Ordinary installed Agent advertises protected credential removal")
    # Runtime mutation fencing alone may legitimately preserve an unresolved
    # normal update lease; it is not the independent removal capability.
    print("[hybrid-vpn-e2e] Default installation keeps protected removal routes and Agent capability disabled.",
          flush=True)


def exercise(work, manager, hybrid=False, upgrade_dir=None, signed_upgrade=False, legacy_rc2=False, panel_upgrade=False):
    isolated(manager)
    require(os.geteuid() == 0, "The isolated continuation requires root")
    require(upgrade_dir is None or hybrid, "The upgrade rehearsal requires the isolated Hybrid")
    require(not signed_upgrade or upgrade_dir is not None, "The signed upgrade requires a candidate directory")
    require(not legacy_rc2 or (signed_upgrade and hybrid), "Legacy RC.2 requires the signed Hybrid rehearsal")
    require(not panel_upgrade or (signed_upgrade and hybrid and not legacy_rc2),
            "Panel acceptance requires the signed synthetic Hybrid rehearsal")
    os.umask(0o077)
    if hybrid:
        require(work.parent == Path("/home/runner/work/_temp")
                and re.fullmatch(r"routegate-hybrid\.[A-Za-z0-9]+", work.name)
                and not work.is_symlink(),
                "Hybrid acceptance requires the disposable installer workspace")
    api = API(manager, (work / "admin.token").read_text().strip())
    server = (work / "server.id").read_text().strip()
    base = "/api/v1/servers/" + server
    if hybrid:
        require(api.call("GET", base).get("deploymentRole") == "hybrid",
                "Installed server is not Hybrid")
        require(not Path("/etc/sing-box/config.json").exists(),
                "Hybrid runner already has a VPN runtime configuration")
        api.call("PATCH", base, {"publicIp": "127.0.0.1"})
    with ExitStack() as stack:
        setup_target(stack, work, hybrid)
        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        stack.callback(origin.server_close)
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        stack.callback(origin.shutdown)

        # Capture only a systemd monotonic timestamp; no logs or unit metadata.
        # A changed timestamp proves the Agent service restarted during install.
        def agent_activation():
            result = subprocess.run(
                ["systemctl", "show", "--value", "--property=ActiveEnterTimestampMonotonic",
                 "routegate-agent.service"],
                capture_output=True, text=True, timeout=5, check=False)
            value = result.stdout.strip()
            return value if result.returncode == 0 and value.isdecimal() else None

        agent_started_before = agent_activation()
        print("[remote-vpn-e2e] Installing sing-box through the registered Agent.", flush=True)
        install = api.call("POST", base + "/vpn-core/installations",
                           {"operation": "install_sing_box"}, expected=202)
        try:
            api.wait_job(base + "/vpn-core/installations/" + install["job"]["id"], timeout=660, phase="install")
        except RuntimeError as error:
            agent_started_after = agent_activation()
            if agent_started_before is None or agent_started_after is None:
                restart = "unknown"
            elif agent_started_before != agent_started_after:
                restart = "yes"
            else:
                restart = "no"
            raise RuntimeError(f"{error} (agent_restarted={restart})") from None
        # Manager reports success before the Agent receives the response
        # and releases its local lease. Wait for that separate boundary.
        install_intent = Path("/var/lib/routegate-agent/runtime-mutations/mutation-inflight.json")
        release_deadline = time.monotonic() + 10
        while os.path.lexists(install_intent) and time.monotonic() < release_deadline:
            time.sleep(0.1)
        require(not os.path.lexists(install_intent),
                "Successful VPN Core installation retained runtime mutation intent")
        print("[remote-vpn-e2e] sing-box installation completed; admission released.", flush=True)
        recommended = api.call("POST", base + "/protocol-settings/recommended", {"serverName": TARGET})
        if hybrid:
            require(recommended.get("vless", {}).get("port") == 8443,
                    "Hybrid recommended VLESS port conflicts with nginx HTTPS")
        account = api.call("POST", "/api/v1/vpn-accounts",
                           {"displayName": "Reality E2E", "serverId": server}, expected=201)
        account_base = "/api/v1/vpn-accounts/" + account["id"]
        api.call("POST", account_base + "/activate", {})
        if hybrid and not legacy_rc2:
            check_default_revocation_boundary(api, account["id"], server)
        if legacy_rc2:
            preview = api.call("GET", account_base + "/client-connection", expected=200)
            require(isinstance(preview.get("vlessLink"), str) and preview["vlessLink"].startswith("vless://"),
                    "Historical client preview did not match the RC.2 contract")
            print("[remote-vpn-e2e] Historical RC.2 exposes an unapplied client preview (known defect).", flush=True)
            del preview
        else:
            api.call("GET", account_base + "/client-connection", expected=409)
        subscriptions = {}
        if hybrid:
            for client, platform in (("Hiddify", "ios"), ("v2rayNG", "android")):
                device = api.call("POST", account_base + "/devices", {
                    "name": f"CI {client}", "clientType": client.lower(), "deviceType": platform,
                }, expected=201)
                subscriptions[client] = device["subscriptionUrl"]
                if not legacy_rc2:
                    check_subscription(subscriptions[client], client)
            require(len(set(subscriptions.values())) == len(subscriptions),
                    "Hybrid devices received the same subscription bearer")

        def render_apply(expected):
            rendered = api.call("POST", base + "/config/render", {}, expected=201)
            version = rendered["configVersion"]["id"]
            checked = api.call("POST", base + "/config/versions/" + version + "/validate", {})
            require(checked["validationResult"]["valid"], "Manager validation rejected test config")
            submitted = api.call("POST", base + "/config/versions/" + version + "/apply", {}, expected=202)
            print("[remote-vpn-e2e] Awaiting config apply result.", flush=True)
            job = api.wait_job(base + "/config/apply-jobs/" + submitted["job"]["id"], expected, phase="config_apply")
            return job

        render_apply("succeeded")
        link = api.call("GET", account_base + "/client-connection")["vlessLink"]
        config = client_config(link)
        require(config["outbounds"][0]["tls"]["server_name"] == TARGET,
                "Served Reality name differs from the applied fixture")
        active_config = json.loads(Path("/etc/sing-box/config.json").read_text())
        verify_client_binding(config, active_config)
        for client_name, url in subscriptions.items():
            check_subscription(url, client_name, link, legacy_proxy=legacy_rc2)
        print("[remote-vpn-e2e] Served client matches applied UUID, flow, SNI, short ID, port and derived Reality public key.", flush=True)
        client = start_client(stack, work, config, "vpn-client")
        try:
            traffic(origin.server_port)
        except RuntimeError as error:
            diagnostic = traffic_diagnostics(work, client)
            raise RuntimeError(f"{error} ({diagnostic})") from None
        before_hash, before_state = active_hash(), service_state()
        print("[remote-vpn-e2e] Real SOCKS -> VLESS/Reality -> origin traffic passed.", flush=True)

        def check_unapplied_settings():
            api.call("PATCH", base + "/protocol-settings", {"realityServerName": BAD_TARGET})
            require(api.call("GET", account_base + "/client-connection")["vlessLink"] == link,
                    "Saving unapplied settings changed client material")
            failure = render_apply("failed")
            require(failure["resultPayload"].get("failedStage") == "validate",
                    "Bad Reality target did not fail before config replacement")
            require("DNS" in failure.get("errorMessage", "") or "no such host" in failure.get("errorMessage", ""),
                    "Bad Reality target did not report DNS failure")
            require(active_hash() == before_hash and service_state() == before_state,
                    "Rejected config changed the active config or restarted sing-box")
            require(api.call("GET", account_base + "/client-connection")["vlessLink"] == link,
                    "Failed apply changed the served client material")
            traffic(origin.server_port)
            api.call("PATCH", base + "/protocol-settings", {"realityServerName": TARGET})
            print("[remote-vpn-e2e] NXDOMAIN rejected at validate; config, process, client link and traffic preserved.", flush=True)

        if not legacy_rc2:
            check_unapplied_settings()
        if hybrid:
            if upgrade_dir is not None:
                with ExitStack() as update_stack:
                    stream = start_reality_stream(update_stack, work, origin.server_port)
                    rehearse_hybrid_update(api, upgrade_dir, origin.server_port, subscriptions, link, signed_upgrade,
                                           work, stream, legacy_rc2, panel_upgrade)
                check_default_revocation_boundary(api, account["id"], server)
            if legacy_rc2:
                # The canonical build must now refuse an active but unapplied
                # account. Never fetch its subscription or print credentials.
                probe = api.call("POST", "/api/v1/vpn-accounts",
                                 {"displayName": "Unapplied upgrade probe", "serverId": server}, expected=201)
                probe_base = "/api/v1/vpn-accounts/" + probe["id"]
                api.call("POST", probe_base + "/activate", {})
                api.call("GET", probe_base + "/client-connection", expected=409)
                print("[hybrid-vpn-e2e] Canonical Manager rejects unapplied client material.", flush=True)
                # Suspend the disposable probe before checking the existing
                # connection/configuration again.
                api.call("POST", probe_base + "/suspend", {})
                check_unapplied_settings()
            for client_name, url in subscriptions.items():
                check_subscription(url, client_name, link)
            run("systemctl", "restart", "sing-box")
            run("systemctl", "is-active", "sing-box")
            run("curl", "--fail", "--silent", "--show-error", "--max-time", "10",
                "--noproxy", "*", f"https://{HYBRID_DOMAIN}/api/admin/health")
            # Type=simple can report active before sing-box accepts a new
            # client connection, so wait for the actual tunnel to carry data.
            deadline = time.monotonic() + 30
            while True:
                try:
                    traffic(origin.server_port)
                    break
                except RuntimeError as error:
                    if time.monotonic() >= deadline:
                        diagnostic = traffic_diagnostics(work, client)
                        raise RuntimeError(f"VPN did not recover after restart: {error} ({diagnostic})") from None
                    time.sleep(1)
            require(active_hash() == before_hash, "Runtime restart altered the applied configuration")
            for client_name, url in subscriptions.items():
                check_subscription(url, client_name, link)
            print("[hybrid-vpn-e2e] Admin HTTPS, both device subscriptions and VPN traffic passed after sing-box restart.", flush=True)
            stop(client)
            rehearse_endpoint_change(api, base, account_base, link, subscriptions, work, origin.server_port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--manager", required=True)
    parser.add_argument("--hybrid", action="store_true")
    parser.add_argument("--upgrade-dir", type=Path)
    parser.add_argument("--signed-upgrade", action="store_true")
    parser.add_argument("--legacy-rc2", action="store_true")
    parser.add_argument("--panel-upgrade", action="store_true")
    args = parser.parse_args()
    try:
        exercise(args.work_dir, args.manager, args.hybrid, args.upgrade_dir, args.signed_upgrade, args.legacy_rc2, args.panel_upgrade)
    except Exception as error:
        # Never interpolate arbitrary API/subprocess errors that may hold keys.
        print("[remote-vpn-e2e] FAILED: " + (str(error) if isinstance(error, RuntimeError)
                                             else type(error).__name__), flush=True)
        raise SystemExit(1)
