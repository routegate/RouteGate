import base64
import copy
from email.message import Message
import importlib.util
import http.client
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("vpn_e2e", REPO / "scripts/remote-node-vpn-e2e.py")
e2e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e2e)
LINK = ("vless://12345678-1234-1234-1234-123456789abc@127.0.0.1:8443"
        "?security=reality&type=tcp&flow=xtls-rprx-vision&sni=reality-target.routegate.test"
        "&fp=chrome&pbk=test-public-key&sid=aabbccdd#test")
ENV = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
       "ROUTEGATE_E2E_ISOLATED": "1"}


class VPNContinuationTests(unittest.TestCase):
    def test_binding_uses_derived_public_key_and_rejects_each_stale_field(self):
        # RFC 7748 X25519 test vector, never a deployment credential.
        private = base64.urlsafe_b64encode(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode().rstrip("=")
        public = base64.urlsafe_b64encode(bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")).decode().rstrip("=")
        client = e2e.client_config(LINK.replace("test-public-key", public))
        peer = client["outbounds"][0]
        active = {"inbounds": [{"type": "vless", "listen_port": peer["server_port"],
                  "users": [{"uuid": peer["uuid"], "flow": peer["flow"]}],
                  "tls": {"enabled": True, "server_name": e2e.TARGET,
                          "reality": {"enabled": True, "short_id": ["aabbccdd"], "private_key": private}}}]}
        e2e.verify_client_binding(client, active)
        for field in ("server_port", "uuid", "flow", "server_name", "short_id", "public_key"):
            changed = copy.deepcopy(client)
            out = changed["outbounds"][0]
            if field in out: out[field] = 1 if field == "server_port" else "wrong"
            elif field == "server_name": out["tls"][field] = "wrong"
            else: out["tls"]["reality"][field] = "wrong"
            with self.subTest(field=field), self.assertRaises(RuntimeError) as caught:
                e2e.verify_client_binding(changed, active)
            self.assertNotIn(private, str(caught.exception))
            self.assertNotIn(public, str(caught.exception))

    def test_served_link_is_used_without_overrides(self):
        outbound = e2e.client_config(LINK)["outbounds"][0]
        self.assertEqual((outbound["server"], outbound["server_port"]), ("127.0.0.1", 8443))
        self.assertEqual(outbound["tls"]["server_name"], e2e.TARGET)
        self.assertEqual(outbound["tls"]["reality"]["public_key"], "test-public-key")
        self.assertEqual(outbound["tls"]["reality"]["short_id"], "aabbccdd")
        self.assertNotIn("insecure", outbound["tls"])

    def test_external_endpoint_and_invalid_client_material_are_rejected(self):
        for link in (LINK.replace("127.0.0.1", "77.91.93.150"),
                     LINK.replace("type=tcp", "type=ws"),
                     LINK.replace("security=reality", "security=none"),
                     LINK.replace("&pbk=test-public-key", ""), LINK.replace("#test", "&sid=duplicate#test")):
            with self.subTest(link=link), self.assertRaises(RuntimeError):
                e2e.client_config(link)

    def test_isolation_requires_all_three_markers(self):
        with patch.dict(os.environ, ENV, clear=True):
            e2e.isolated("http://127.0.0.1:18080")
        for key in ENV:
            with self.subTest(key=key), patch.dict(os.environ, {**ENV, key: ""}, clear=True):
                with self.assertRaises(RuntimeError):
                    e2e.isolated("http://127.0.0.1:18080")

    def test_legacy_rehearsal_requires_signed_hybrid(self):
        with patch.dict(os.environ, ENV, clear=True), patch.object(e2e.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "Legacy RC.2 requires the signed Hybrid rehearsal"):
                e2e.exercise(Path("/unused"), "http://127.0.0.1:8080", hybrid=True, legacy_rc2=True)

    def test_legacy_verifier_acceptance_stops_before_transaction(self):
        manifest = b'{"version":"v0.2.0","commit":"candidate"}'
        original = {"manager": {"version": "v0.2.0-rc.2",
                                "gitCommit": "36a2b726574f2981b38e828119faa514182f9069"},
                    "database": {"appliedSchemaVersion": "000155_config_apply_trigger_invariant_repair"}}
        api = unittest.mock.Mock()
        api.call.return_value = original
        with patch.object(Path, "read_text", return_value=manifest.decode()), \
                patch.object(Path, "iterdir", return_value=iter([Path("routegate-update-verified.sh")])), \
                patch.object(e2e, "service_state"), patch.object(e2e, "active_hash"), \
                patch.object(e2e, "run", return_value=b"fixture"), \
                patch.object(e2e.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")), \
                patch.object(e2e, "rehearse_hybrid_rollback") as rollback:
            with self.assertRaisesRegex(RuntimeError, "Legacy verifier did not reject"):
                e2e.rehearse_hybrid_update(api, Path("/unused"), 1, {}, "", True, Path("/unused"), (), True)
            rollback.assert_not_called()

    def test_panel_fixture_serves_only_exact_release_metadata_and_assets(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for name in e2e.PANEL_ASSETS:
                (folder / name).write_bytes(name.encode())
            observed = []
            fixture = e2e.ThreadingHTTPServer(("127.0.0.1", 0), e2e.panel_release_handler(folder, observed))
            worker = threading.Thread(target=fixture.serve_forever, daemon=True)
            worker.start()
            try:
                def get(host, path):
                    conn = http.client.HTTPConnection("127.0.0.1", fixture.server_port, timeout=5)
                    try:
                        conn.request("GET", path, headers={"Host": host})
                        response = conn.getresponse()
                        return response.status, response.read()
                    finally:
                        conn.close()

                latest = "/repos/routegate/RouteGate/releases/latest"
                status, data = get("api.github.com", latest)
                self.assertEqual(status, 200)
                release = json.loads(data)
                self.assertEqual(release["tag_name"], "v0.2.0")
                self.assertFalse(release["draft"] or release["prerelease"])
                self.assertEqual({a["name"]: a["size"] for a in release["assets"]},
                                 {name: len(name) for name in e2e.PANEL_ASSETS})
                prefix = "/routegate/RouteGate/releases/download/v0.2.0/"
                for name in e2e.PANEL_ASSETS:
                    self.assertEqual(get("github.com", prefix + name), (200, name.encode()))
                for host, path in (("github.com", latest), ("api.github.com", prefix + "SHA256SUMS"),
                                   ("github.com", prefix + "../secret"), ("github.com", prefix + "test"),
                                   ("other.example", prefix + "SHA256SUMS")):
                    self.assertEqual(get(host, path)[0], 404)
                self.assertEqual(observed, ["discovery", *e2e.PANEL_ASSETS])
            finally:
                fixture.shutdown()
                fixture.server_close()
                worker.join(timeout=5)

    def test_panel_rehearsal_requires_signed_synthetic_hybrid(self):
        with patch.dict(os.environ, ENV, clear=True), patch.object(e2e.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "Panel acceptance requires"):
                e2e.exercise(Path("/unused"), "http://127.0.0.1:8080", hybrid=True, panel_upgrade=True)

    def test_external_or_ambiguous_manager_is_rejected(self):
        with patch.dict(os.environ, ENV, clear=True):
            for url in ("https://routegate.org", "http://192.0.2.1:18080",
                        "http://secret@127.0.0.1:18080", "http://127.0.0.1:18080/path",
                        "http://127.0.0.1:18080?destination=live"):
                with self.subTest(url=url), self.assertRaises(RuntimeError):
                    e2e.isolated(url)

    def test_shell_refuses_local_execution_before_cleanup_or_changes(self):
        result = subprocess.run(["bash", str(REPO / "scripts/remote-node-bootstrap-e2e.sh")],
                                env={**os.environ, "GITHUB_ACTIONS": "false"},
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("explicitly isolated GitHub-hosted runner", result.stderr)
        self.assertNotIn("sudo", result.stderr)

    def test_default_revocation_boundary_requires_absent_routes_and_disabled_capability(self):
        api = unittest.mock.Mock()
        ordinary_agent = {"serverId": "server", "status": "online", "lastSeenAt": "after",
                          "capabilities": {"runtimeMutationFencingV1": True}}
        earlier_agents = {"items": [{**ordinary_agent, "lastSeenAt": "before"}]}
        api.call.side_effect = [{}, {}, earlier_agents, {"items": [ordinary_agent]}]
        e2e.check_default_revocation_boundary(api, "account", "server")
        self.assertEqual(api.call.call_args_list, [
            unittest.mock.call("GET", "/api/v1/credential-revocations/accounts/account/status",
                               expected=404, decode_json=False),
            unittest.mock.call("POST", "/api/v1/agent/credential-removals/claim", {},
                               expected=404, decode_json=False),
            unittest.mock.call("GET", "/api/v1/agents"),
            unittest.mock.call("GET", "/api/v1/agents"),
        ])
        for agents in ([], [ordinary_agent, ordinary_agent],
                       [{**ordinary_agent, "status": "offline"}],
                       [{**ordinary_agent, "capabilities": {"credentialRemovalV1": True}}],
                       [{**ordinary_agent, "capabilities": None}]):
            with self.subTest(agents=agents):
                api.call.side_effect = [{}, {}, earlier_agents, {"items": agents}]
                with self.assertRaises(RuntimeError):
                    e2e.check_default_revocation_boundary(api, "account", "server")
        api.call.side_effect = RuntimeError("API returned HTTP 403")
        with self.assertRaises(RuntimeError):
            e2e.check_default_revocation_boundary(api, "account", "server")

    def test_api_status_only_accepts_plain_text_404_but_not_other_errors(self):
        api = e2e.API("http://127.0.0.1:18080", "fixture")
        for status in (404, 403):
            error = e2e.HTTPError("http://127.0.0.1:18080/test", status, "fixture", {}, None)
            with patch.object(error, "read", return_value=b"404 page not found"), \
                    patch.object(api.opener, "open", side_effect=error):
                if status == 404:
                    self.assertEqual(api.call("GET", "/test", expected=404, decode_json=False), {})
                else:
                    with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                        api.call("GET", "/test", expected=404, decode_json=False)

    def test_job_failure_is_bounded_and_does_not_print_payload(self):
        api = e2e.API("http://127.0.0.1:18080", "private-token")
        with patch.object(api, "call", return_value={"status": "failed", "secret": "private-key"}):
            with self.assertRaisesRegex(RuntimeError, "Job ended failed") as caught:
                api.wait_job("/test")
        self.assertNotIn("private", str(caught.exception))
        with patch.object(api, "call", return_value={"status": "failed"}):
            self.assertEqual(api.wait_job("/test", expected="failed")["status"], "failed")

    def test_install_failure_logs_only_known_stage_and_code(self):
        api = e2e.API("http://127.0.0.1:18080", "private-token")
        job = {"status": "failed", "errorMessage": "private-command", "resultPayload": {"stages": [
            {"stage": {"private": True}, "status": "failed", "code": ["private"]},
            {"stage": "install_package", "status": "failed", "code": "package_installation_failed",
             "stderr": "private-package-output"},
        ]}}
        with patch.object(api, "call", return_value=job):
            with self.assertRaisesRegex(RuntimeError, "install_stage=install_package, install_code=package_installation_failed") as caught:
                api.wait_job("/test", phase="install")
        self.assertNotIn("private", str(caught.exception))
        job["resultPayload"]["stages"].pop()
        self.assertEqual(e2e.installation_failure_diagnostic(job), " (install_code=unclassified)")

    def test_command_failure_exposes_only_fixed_phase_and_exit_code(self):
        private = "private-token-and-key"
        failure = subprocess.CompletedProcess([], 97, private.encode(), private.encode())
        with patch.object(e2e.subprocess, "run", return_value=failure):
            with self.assertRaisesRegex(RuntimeError, "phase=reality_traffic, exit_code=97") as caught:
                e2e.run("curl", "--fail", private)
        self.assertNotIn(private, str(caught.exception))
        timeout = subprocess.TimeoutExpired([private], 30, output=private, stderr=private)
        with patch.object(e2e.subprocess, "run", side_effect=timeout):
            with self.assertRaisesRegex(RuntimeError, "phase=local_command, budget=30s") as caught:
                e2e.run(private)
        self.assertNotIn(private, str(caught.exception))

    def test_private_log_classification_never_copies_values(self):
        self.assertEqual(e2e.private_error_flags(b"private-key verification failed: connection refused"),
                         "verification,refused")
        self.assertEqual(e2e.private_error_flags(b"private-token-and-address"), "unclassified")

    def test_traffic_cannot_bypass_the_socks_proxy(self):
        with patch.object(e2e, "run", return_value=e2e.MARKER) as command:
            e2e.traffic(12345)
        args = command.call_args.args
        self.assertEqual(args[args.index("--socks5-hostname") + 1], "127.0.0.1:10808")
        self.assertEqual(args[args.index("--noproxy") + 1], "")
        self.assertEqual(args[-1], "http://127.0.0.1:12345/through-reality")
        with patch.object(e2e, "run", return_value=b"wrong origin"):
            with self.assertRaises(RuntimeError):
                e2e.traffic(12345)

    def test_historical_proxy_exception_never_weakens_canonical_header_gate(self):
        url = f"https://{e2e.HYBRID_DOMAIN}/sub/fixture"
        for policies in (["no-referrer"], ["no-referrer", "strict-origin-when-cross-origin"],
                         ["strict-origin-when-cross-origin"], ["no-referrer", "unsafe-url"]):
            headers = Message()
            for policy in policies:
                headers["Referrer-Policy"] = policy
            headers["Cache-Control"] = "no-store, max-age=0"
            headers["X-RouteGate-Delivery-Format"] = "base64"
            headers["X-RouteGate-Protocols"] = "vless"
            response = unittest.mock.MagicMock()
            response.code, response.headers = 200, headers
            response.read.return_value = base64.b64encode(LINK.encode())
            response.__enter__.return_value = response
            with patch.object(e2e, "build_opener") as opener:
                opener.return_value.open.return_value = response
                for legacy in (False, True):
                    with self.subTest(policies=policies, legacy=legacy):
                        allowed = policies == ["no-referrer"] or (legacy and policies ==
                            ["no-referrer", "strict-origin-when-cross-origin"])
                        if allowed:
                            e2e.check_subscription(url, "Hiddify", LINK, legacy_proxy=legacy)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "referrer policy"):
                                e2e.check_subscription(url, "Hiddify", LINK, legacy_proxy=legacy)

    def test_device_subscription_cannot_leave_the_fixture_origin(self):
        for url in ("https://example.test/sub/private-token",
                    f"https://test@{e2e.HYBRID_DOMAIN}/sub/private-token",
                    f"https://{e2e.HYBRID_DOMAIN}/sub/private-token?destination=example.test"):
            with patch.object(e2e, "build_opener") as opener:
                with self.assertRaisesRegex(RuntimeError, "isolated HTTPS origin") as caught:
                    e2e.check_subscription(url, "Hiddify")
                opener.assert_not_called()
                self.assertNotIn("private-token", str(caught.exception))
        self.assertIsNone(e2e.NoRedirect().redirect_request(
            None, None, 302, "Found", {}, "https://example.test/sub/private-token"))


if __name__ == "__main__":
    unittest.main()
