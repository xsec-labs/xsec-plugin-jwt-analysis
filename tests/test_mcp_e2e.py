from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from jwt_analysis_mcp import server as mcp_server
from jwt_analysis_mcp.store import Store

CONTEXT_KEY = "com.xsec.desktop/contextHandle"
PROJECT_A_HANDLE = "sandbox-handle-project-a"
PROJECT_B_HANDLE = "sandbox-handle-project-b"
PROJECT_A_ID = "sandbox-proj-a"
PROJECT_B_ID = "sandbox-proj-b"
SYNTHETIC_SECRET = b"test-secret"
EXPECTED_TOOLS = {
    "jwt_analysis_diagnostics", "jwt_analysis_create", "jwt_analysis_list",
    "jwt_analysis_get", "jwt_analysis_events", "jwt_analysis_cancel",
    "jwt_analysis_retry", "jwt_analysis_evidence_get", "jwt_analysis_report",
    "jwt_analysis_delete",
}
JWT_SETTING_KEYS = {
    "wordlists", "rockyou_enabled", "custom_wordlists", "max_concurrent_jobs",
    "max_requests_per_job", "rate_limit", "request_timeout_seconds",
    "redirect_policy", "tls_verify", "evidence_redaction", "retention",
    "jwks_allowlist", "listener_enabled", "public_key",
}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _hs256_jwt(payload: dict[str, Any], secret: bytes) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{header}.{body}".encode("ascii"), hashlib.sha256).digest()
    return f"{header}.{body}.{_b64url(sig)}"


def _stop_server(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


def _start_host_rpc(analysis_settings: dict[str, Any]) -> tuple[ThreadingHTTPServer, str]:
    handles = {PROJECT_A_HANDLE: PROJECT_A_ID, PROJECT_B_HANDLE: PROJECT_B_ID}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            return

        def _reply(self, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path != "/plugin-host-rpc":
                self.send_response(404)
                self.end_headers()
                return
            project_id = handles.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
            if not project_id:
                self._reply({"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "unauthorized"}})
                return
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            method = req.get("method")
            if method == "xsec.jwt-analysis.context":
                res: dict[str, Any] = {"projectId": project_id, "assignmentId": "assign-1", "leaseGeneration": 1, "role": "parent"}
            elif method == "xsec.jwt-analysis.settings_get":
                res = {"settings": {k: v for k, v in analysis_settings.items() if k in JWT_SETTING_KEYS}}
            else:
                self._reply({"jsonrpc": "2.0", "id": req.get("id", 1), "error": {"code": -32601, "message": "unknown"}})
                return
            self._reply({"jsonrpc": "2.0", "id": req.get("id", 1), "result": res})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}/plugin-host-rpc"


def _start_inert_target(expected_token: str) -> tuple[ThreadingHTTPServer, int]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            return

        def do_GET(self) -> None:
            accepted = self.headers.get("Authorization") == f"Bearer {expected_token}"
            body = b'{"sub":"sandbox-user","canary":"SANDBOX_OK"}' if accepted else b'{"error":"denied"}'
            self.send_response(200 if accepted else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_port


class _MCPClient:
    def __init__(self, env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "jwt_analysis_mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env, cwd=str(ROOT),
        )
        self._id = 0

    def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            req["params"] = params
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("MCP EOF: " + (self.proc.stderr.read() if self.proc.stderr else ""))
        return json.loads(line)

    def call_tool(self, name: str, args: dict[str, Any], handle: str | None = PROJECT_A_HANDLE) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": args}
        if handle is not None:
            params["_meta"] = {CONTEXT_KEY: handle}
        return self.send("tools/call", params)["result"]

    def close(self) -> int:
        assert self.proc.stdin and self.proc.stdout and self.proc.stderr
        self.proc.stdin.close()
        rc = self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self.proc.stderr.close()
        return rc


def _wait_terminal(client: _MCPClient, job_id: str, timeout_s: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = client.call_tool("jwt_analysis_get", {"job_id": job_id})
        if res["isError"]:
            raise AssertionError(res)
        job = res["structuredContent"]
        if job["status"] in ("completed", "error", "cancelled"):
            return job
        time.sleep(0.05)
    raise TimeoutError(f"job {job_id} did not finish")


class TestJwtAnalysisMcpE2E(unittest.TestCase):
    def test_stdio_all_tools_without_plugin_root_env(self) -> None:
        token = _hs256_jwt({"sub": "sandbox-user", "role": "user"}, SYNTHETIC_SECRET)
        manifest_ver = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]
        with tempfile.TemporaryDirectory(prefix="xsec-jwt-e2e-") as td:
            temp = Path(td)
            wordlist = temp / "words.txt"
            wordlist.write_text("miss\ntest-secret\n", encoding="utf-8")
            settings = {
                "wordlists": ["jwt-common", "custom"], "custom_wordlists": [str(wordlist)],
                "rate_limit": 60, "request_timeout_seconds": 5, "max_concurrent_jobs": 2,
                "max_requests_per_job": 6, "redirect_policy": "disabled", "tls_verify": True,
                "evidence_redaction": "standard", "retention": "permanent",
                "listener_enabled": False, "public_key": "",
            }
            host_srv, host_url = _start_host_rpc(settings)
            target_srv, target_port = _start_inert_target(token)
            env = {
                **os.environ, "PYTHONPATH": str(ROOT / "src"),
                "PLUGIN_DATA": str(temp / "data"), "XSEC_PLUGIN_HOST_RPC_ENDPOINT": host_url,
            }
            env.pop("PLUGIN_ROOT", None)
            client = _MCPClient(env)
            try:
                init = client.send("initialize", {"protocolVersion": "2025-03-26"})["result"]
                self.assertEqual(init["serverInfo"]["version"], manifest_ver)
                tools = {t["name"] for t in client.send("tools/list")["result"]["tools"]}
                self.assertEqual(tools, EXPECTED_TOOLS)
                diag = client.call_tool("jwt_analysis_diagnostics", {}, handle=None)
                self.assertFalse(diag["isError"])
                self.assertEqual(diag["structuredContent"]["sidecar"], "ready")
                self._verify_passive_and_active_flow(client, token, str(wordlist), target_port)
            finally:
                self.assertEqual(client.close(), 0)
                _stop_server(host_srv)
                _stop_server(target_srv)

    def _verify_passive_and_active_flow(
        self, client: _MCPClient, token: str, wordlist: str, target_port: int
    ) -> None:
        created = client.call_tool("jwt_analysis_create", {
            "source": {"kind": "token", "token": token}, "profile": "passive",
            "wordlists": ["jwt-common", "custom"], "custom_wordlists": [wordlist],
        })
        self.assertFalse(created["isError"])
        job_id = created["structuredContent"]["job_id"]
        job = _wait_terminal(client, job_id)
        self.assertEqual(job["status"], "completed")
        weak = next(t for t in job["tests"] if t["test_id"] == "weak-secret")
        self.assertEqual(weak["status"], "vulnerable")
        self.assertIn("matched wordlist", weak["details"]["reason"])
        listed = client.call_tool("jwt_analysis_list", {"limit": 10})["structuredContent"]["items"]
        self.assertIn(job_id, {j["job_id"] for j in listed})
        events = client.call_tool("jwt_analysis_events", {"job_id": job_id, "cursor": 0})["structuredContent"]
        self.assertGreaterEqual(len(events["items"]), 3)
        self.assertFalse(client.call_tool("jwt_analysis_events", {"job_id": job_id, "cursor": 250})["isError"])
        ev_red = client.call_tool("jwt_analysis_evidence_get", {"evidence_id": weak["evidence_id"], "include_sensitive": False})
        ev_rev = client.call_tool("jwt_analysis_evidence_get", {"evidence_id": weak["evidence_id"], "include_sensitive": True})
        self.assertEqual(ev_red["structuredContent"]["evidence"]["secret"], "[REDACTED]")
        self.assertEqual(ev_rev["structuredContent"]["evidence"]["secret"], "test-secret")
        rep = client.call_tool("jwt_analysis_report", {"job_id": job_id, "format": "markdown"})
        self.assertFalse(rep["isError"])
        self.assertIn("weak-secret", rep["structuredContent"]["report"])
        raw_req = f"GET /api HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        active = client.call_tool("jwt_analysis_create", {
            "source": {"kind": "token", "token": token}, "profile": "full",
            "wordlists": ["custom"], "custom_wordlists": [wordlist],
            "request": raw_req, "scheme": "http", "canary": "SANDBOX_OK", "rate_limit": 60,
        })
        active_id = active["structuredContent"]["job_id"]
        active_job = _wait_terminal(client, active_id)
        self.assertEqual(active_job["status"], "completed")
        self.assertEqual(next(t for t in active_job["tests"] if t["test_id"] == "baseline")["details"]["status"], 200)
        self.assertTrue(client.call_tool("jwt_analysis_delete", {"job_id": job_id})["structuredContent"]["deleted"])
        self.assertTrue(client.call_tool("jwt_analysis_delete", {"job_id": active_id})["structuredContent"]["deleted"])

    def test_retry_and_events_cursor_over_200(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xsec-jwt-cursor-") as td:
            data_dir = Path(td) / "data"
            store = Store(str(data_dir))
            bad_id = store.create_job(PROJECT_A_ID, "passive", {"items": [{"token": "bad", "source": "token"}], "profile": "passive"})
            for idx in range(205):
                store.event(bad_id, "progress", "running", f"step {idx}")
            store.status(bad_id, "error", "error")
            host_srv, host_url = _start_host_rpc({"wordlists": []})
            env = {
                **os.environ, "PYTHONPATH": str(ROOT / "src"), "PLUGIN_ROOT": str(ROOT),
                "PLUGIN_DATA": str(data_dir), "XSEC_PLUGIN_HOST_RPC_ENDPOINT": host_url,
            }
            client = _MCPClient(env)
            try:
                page1 = client.call_tool("jwt_analysis_events", {"job_id": bad_id, "cursor": 0})["structuredContent"]
                self.assertEqual(len(page1["items"]), 200)
                page2 = client.call_tool("jwt_analysis_events", {"job_id": bad_id, "cursor": page1["next_cursor"]})
                self.assertFalse(page2["isError"])
                self.assertGreaterEqual(len(page2["structuredContent"]["items"]), 6)
                retried = client.call_tool("jwt_analysis_retry", {"job_id": bad_id})
                self.assertFalse(retried["isError"])
                self.assertEqual(_wait_terminal(client, retried["structuredContent"]["job_id"])["status"], "error")
            finally:
                self.assertEqual(client.close(), 0)
                _stop_server(host_srv)

    def test_cross_project_cancel_does_not_drop_pending_job(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xsec-jwt-cancel-") as td:
            data_dir = Path(td) / "data"
            store = Store(str(data_dir))
            job_id = store.create_job(PROJECT_A_ID, "passive", {"items": [], "profile": "passive"})
            host_srv, host_url = _start_host_rpc({})
            old_data, old_rpc = os.environ.get("PLUGIN_DATA"), os.environ.get("XSEC_PLUGIN_HOST_RPC_ENDPOINT")
            os.environ["PLUGIN_DATA"], os.environ["XSEC_PLUGIN_HOST_RPC_ENDPOINT"] = str(data_dir), host_url
            try:
                mcp_server.RUNNER.pending.append((job_id, lambda: None))
                with self.assertRaises(ValueError):
                    mcp_server.call_tool("jwt_analysis_cancel", {"job_id": job_id}, {CONTEXT_KEY: PROJECT_B_HANDLE})
                self.assertTrue(any(entry[0] == job_id for entry in mcp_server.RUNNER.pending))
                cancelled = mcp_server.call_tool("jwt_analysis_cancel", {"job_id": job_id}, {CONTEXT_KEY: PROJECT_A_HANDLE})
                self.assertEqual(cancelled["status"], "cancellation_requested")
                self.assertFalse(any(entry[0] == job_id for entry in mcp_server.RUNNER.pending))
                self.assertEqual(store.job(PROJECT_A_ID, job_id)["status"], "cancelled")
            finally:
                mcp_server.RUNNER.cancel_pending(job_id)
                for k, v in (("PLUGIN_DATA", old_data), ("XSEC_PLUGIN_HOST_RPC_ENDPOINT", old_rpc)):
                    os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
                _stop_server(host_srv)


if __name__ == "__main__":
    unittest.main()
