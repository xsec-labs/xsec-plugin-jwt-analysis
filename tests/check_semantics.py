from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from jwt_analysis_mcp import http_request, jwt, probe, reports, server
from jwt_analysis_mcp.engine import run_job
from jwt_analysis_mcp.store import Store
from jwt_analysis_mcp.tool_schemas import TOOLS


OMP_PREFIX = "mcp__com_xsec_jwt_analysis_jwt_analysis_"
MAX_TOOL_NAME_LEN = 64


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _hs_token(secret: bytes, payload: dict[str, Any] | None = None) -> str:
    claims = payload if payload is not None else {"sub": "alice", "exp": 4102444800}
    body = _b64(b'{"alg":"HS256","typ":"JWT"}') + "." + _b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(secret, body.encode(), hashlib.sha256).digest()
    return body + "." + _b64(sig)


def _rs_token() -> str:
    header = _b64(b'{"alg":"RS256","typ":"JWT"}')
    payload = _b64(b'{"sub":"bob","iat":1700000000}')
    return f"{header}.{payload}.c2lnbmF0dXJl"


class _HostRpc(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length))
        method = req["method"]
        if method == "host.context.resolve":
            result: dict[str, Any] = {"projectId": "proj-1"}
        elif method == "host.config.getMany":
            result = {"values": {"analysis": {"wordlists": ["jwt-common"]}}}
        else:
            result = {}
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


def _run_passive(store: Store, tok: str, settings: dict[str, Any]) -> dict[str, Any]:
    source = {"items": [{"token": tok, "source": "token"}], "profile": "passive"}
    job_id = store.create_job("proj-1", "passive", source)
    run_job(job_id, source, settings, store, lambda: store.cancelled(job_id))
    return store.job("proj-1", job_id)


def _by_id(job: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["test_id"]: item for item in job["tests"]}


def check_precondition_semantics(temp: Path) -> None:
    store = Store(str(temp / "semantics-data"))
    hit_job = _run_passive(store, _hs_token(b"secret"), {"wordlists": ["jwt-common"]})
    hit = _by_id(hit_job)
    assert hit["structure"]["status"] == "info" and hit["timestamps"]["status"] == "info"
    assert hit["weak-secret"]["status"] == "vulnerable"
    for name in ("blank-password", "blank-password-2", "claim-fuzz", "claim-error", "common-claims"):
        assert hit[name]["status"] == "not_run", (name, hit[name])
        assert hit[name]["details"]["reason_code"] == "missing_http_baseline", (name, hit[name])
    for name in ("rs-hs-confusion", "ecdsa-psychic-signature"):
        assert hit[name]["status"] == "not_applicable", (name, hit[name])
        assert hit[name]["details"]["reason_code"] == "algorithm_mismatch", (name, hit[name])
    assert hit["jwks-injection"]["details"]["reason_code"] == "jwks_listener_disabled"

    miss_job = _run_passive(store, _hs_token(b"not-in-any-list-9f8e7d6c", {"sub": "no-time"}), {"wordlists": ["jwt-common"]})
    miss = _by_id(miss_job)
    assert miss["timestamps"]["status"] == "not_applicable"
    assert miss["timestamps"]["details"]["reason_code"] == "missing_time_claims"
    for name in ("claim-fuzz", "claim-error", "common-claims"):
        assert miss[name]["status"] == "not_run" and miss[name]["details"]["reason_code"] == "key_not_verified"

    rs_job = _run_passive(store, _rs_token(), {"wordlists": ["jwt-common"]})
    rs = _by_id(rs_job)
    for name in ("weak-secret", "blank-password", "blank-password-2", "claim-fuzz",
                 "claim-error", "common-claims", "ecdsa-psychic-signature"):
        assert rs[name]["status"] == "not_applicable", (name, rs[name])
        assert rs[name]["details"]["reason_code"] == "algorithm_mismatch", (name, rs[name])
    assert rs["rs-hs-confusion"]["status"] == "not_run"
    assert rs["rs-hs-confusion"]["details"]["reason_code"] == "missing_public_key"

    no_base_id = store.create_job("proj-1", "full", {"items": []})
    parsed = jwt.parse(_hs_token(b"unlisted"))
    probe.run_active(no_base_id, {"token": _hs_token(b"unlisted")}, parsed, None, {}, {}, store, lambda: False)
    no_base = _by_id(store.job("proj-1", no_base_id))
    assert no_base["rs-hs-confusion"]["status"] == "not_applicable"
    assert no_base["rs-hs-confusion"]["details"]["reason_code"] == "algorithm_mismatch"
    assert no_base["baseline"]["details"]["reason_code"] == "missing_http_baseline"

    blocked_id = store.create_job("proj-1", "full", {"items": []})
    probe._add_blocked(blocked_id, parsed, store, "baseline returned an error status",
                       {"profile": "full", "secret_verified": False, "has_public_key": False,
                        "has_baseline": True})
    blocked = _by_id(store.job("proj-1", blocked_id))
    assert blocked["rs-hs-confusion"]["status"] == "not_applicable"
    assert blocked["rs-hs-confusion"]["details"]["reason_code"] == "algorithm_mismatch"
    assert blocked["jwks-injection"]["status"] == "not_run"
    assert blocked["jwks-injection"]["details"]["reason_code"] == "jwks_listener_disabled"
    assert blocked["claim-fuzz"]["status"] == "not_run"
    assert blocked["claim-fuzz"]["details"]["reason_code"] == "key_not_verified"
    assert blocked["alg-none"]["status"] == "blocked"
    assert blocked["alg-none"]["details"]["reason_code"] == "baseline_failed"


class _WeakKeyTarget(BaseHTTPRequestHandler):
    """Accepts every token signed with the weak key, whatever it claims, including an expired one."""

    on_request: Any = None

    def do_GET(self) -> None:
        self.on_request()
        signed = self.headers.get("Authorization", "").removeprefix("Bearer ")
        head, _, signature = signed.rpartition(".")
        expected = _b64(hmac.new(b"secret", head.encode(), hashlib.sha256).digest())
        accepted = bool(head) and hmac.compare_digest(signature, expected)
        body = b"canary=xsec-check" if accepted else b"unauthorized"
        self.send_response(200 if accepted else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


def check_active_job_states(temp: Path) -> None:
    store = Store(str(temp / "active-data"))
    token = _hs_token(b"secret")
    host = HTTPServer(("127.0.0.1", 0), _WeakKeyTarget)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    raw = (f"GET /me HTTP/1.1\r\nHost: 127.0.0.1:{host.server_port}\r\n"
           f"Authorization: Bearer {token}\r\n\r\n")
    source = {"items": [{"token": token}], "profile": "full", "request": raw, "scheme": "http",
              "canary": "canary=xsec-check"}
    settings = {"wordlists": ["jwt-common"], "rate_limit": 60}
    seen: list[dict[str, dict[str, Any]]] = []

    def run(cancel_after: int | None = None) -> dict[str, Any]:
        seen.clear()
        job_id = store.create_job("proj-1", "full", source)
        _WeakKeyTarget.on_request = lambda _self: seen.append(_by_id(store.job("proj-1", job_id)))
        cancelled = lambda: cancel_after is not None and len(seen) >= cancel_after
        run_job(job_id, source, settings, store, cancelled)
        return store.job("proj-1", job_id)

    try:
        # No pause between requests: the limiter's minimum rate would take over a minute.
        with mock.patch.object(http_request, "RATE_PERIOD_SECONDS", 0):
            done = run()
            while_running = seen[0]
            stopped = run(cancel_after=3)
    finally:
        host.shutdown()
        host.server_close()
        thread.join(timeout=3)

    for name in ("alg-none", "claim-fuzz", "header-kid", "header-jwk"):
        assert while_running[name]["status"] == "pending", (name, while_running[name])
    assert while_running["jwks-injection"]["status"] == "not_run"

    assert done["status"] == "completed" and "pending" not in done["summary"], done["summary"]
    tests = _by_id(done)
    claim_variants = [name for name in tests
                      if name in ("claim-fuzz", "claim-error", "common-claims") or name.startswith("common-claim:")]
    assert len(claim_variants) == 63
    for name in claim_variants:
        item = tests[name]
        assert (item["status"], item["severity"]) == ("info", "informational"), (name, item)
        assert item["details"]["reason_code"] == "covered_by_weak_secret", (name, item)
        assert item["details"]["related_test"] == "weak-secret" and item["evidence_id"], (name, item)
    # Accepting an expired or not-yet-valid token is a flaw besides the weak key.
    confirmed = {name for name, item in tests.items() if item["status"] == "vulnerable"}
    assert confirmed == {"weak-secret", "time-expired", "time-future-nbf"}, confirmed

    assert stopped["status"] == "cancelled" and "pending" not in stopped["summary"], stopped["summary"]
    assert _by_id(stopped)["header-kid"]["details"]["reason_code"] == "job_cancelled"

    interrupted = store.create_job("proj-1", "full", source)
    probe.result(store, interrupted, jwt.parse(token), "header-kid", "nday", None, "pending", {})
    store.recover_interrupted()
    left = _by_id(store.job("proj-1", interrupted))["header-kid"]
    assert (left["status"], left["details"]["reason_code"]) == ("not_run", "job_failed"), left


def check_summary_and_filtering(temp: Path) -> None:
    store = Store(str(temp / "summary-data"))
    job = _run_passive(store, _hs_token(b"secret"), {"wordlists": ["jwt-common"]})
    assert job["error"] is None
    assert job["summary"] == reports.report(job, "json")["report"]["summary"]
    assert job["summary"]["vulnerable"] == 1 and job["summary"]["info"] == 2
    filtered = store.job("proj-1", job["job_id"], statuses={"vulnerable"})
    assert len(filtered["tests"]) == 1 and filtered["tests"][0]["test_id"] == "weak-secret"
    assert filtered["summary"] == job["summary"]


def check_create_validation_and_tool_names(temp: Path) -> None:
    for tool in TOOLS:
        assert len(OMP_PREFIX + tool["name"]) <= MAX_TOOL_NAME_LEN, tool["name"]
    try:
        jwt.parse("not.a.jwt")
    except ValueError as error:
        assert "UTF-8 JSON" in str(error) and "codec" not in str(error)
    else:
        raise AssertionError("not.a.jwt was accepted")

    host = HTTPServer(("127.0.0.1", 0), _HostRpc)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    prev_data = os.environ.get("PLUGIN_DATA")
    prev_rpc = os.environ.get("XSEC_PLUGIN_HOST_RPC_ENDPOINT")
    meta = {server.CONTEXT_KEY: "test-handle"}
    try:
        os.environ["PLUGIN_DATA"] = str(temp / "create-data")
        os.environ["XSEC_PLUGIN_HOST_RPC_ENDPOINT"] = f"http://127.0.0.1:{host.server_port}/plugin-host-rpc"
        _expect_value_error(lambda: server.call_tool(
            "jwt_analysis_create", {"source": {"kind": "token", "token": "not.a.jwt"}, "profile": "passive"}, meta
        ), "UTF-8 JSON")
        _expect_value_error(lambda: server.call_tool(
            "jwt_analysis_create", {"source": {"kind": "token", "token": _hs_token(b"secret")}, "profile": "full"}, meta
        ), "explicit HTTP baseline")
        assert server.call_tool("jwt_analysis_list", {}, meta)["items"] == []

        created = server.call_tool("jwt_analysis_create", {"source": {"kind": "token", "token": _hs_token(b"secret")}}, meta)
        assert created["profile"] == "passive"
        raw_req = f"GET /me HTTP/1.1\r\nHost: 127.0.0.1:1\r\nAuthorization: Bearer {_hs_token(b'secret')}\r\n\r\n"
        full_created = server.call_tool("jwt_analysis_create", {
            "source": {"kind": "token", "token": _hs_token(b"secret")},
            "request": {"raw": raw_req, "scheme": "http"},
        }, meta)
        assert full_created["profile"] == "full"
        _wait_terminal(created["job_id"], meta)
        _wait_terminal(full_created["job_id"], meta)
        _expect_value_error(lambda: server.call_tool(
            "jwt_analysis_get", {"job_id": created["job_id"], "statuses": ["bogus"]}, meta
        ), "unsupported test status")
    finally:
        if prev_data is None:
            os.environ.pop("PLUGIN_DATA", None)
        else:
            os.environ["PLUGIN_DATA"] = prev_data
        if prev_rpc is None:
            os.environ.pop("XSEC_PLUGIN_HOST_RPC_ENDPOINT", None)
        else:
            os.environ["XSEC_PLUGIN_HOST_RPC_ENDPOINT"] = prev_rpc
        host.shutdown()
        host.server_close()
        thread.join(timeout=3)


def _wait_terminal(job_id: str, meta: dict[str, Any]) -> dict[str, Any]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        job = server.call_tool("jwt_analysis_get", {"job_id": job_id}, meta)
        if job["status"] in ("completed", "error", "cancelled"):
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not reach a terminal state")


def _expect_value_error(fn: Any, expected_substring: str) -> None:
    try:
        fn()
    except ValueError as error:
        assert expected_substring in str(error), str(error)
        return
    raise AssertionError(f"expected ValueError containing {expected_substring!r}")


def run_checks(temp: Path) -> None:
    check_precondition_semantics(temp)
    check_active_job_states(temp)
    check_summary_and_filtering(temp)
    check_create_validation_and_tool_names(temp)
