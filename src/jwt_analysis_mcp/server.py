from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import __version__ as SERVER_VERSION, engine, inputs, jwt
from .reports import report
from .runner import JobRunner, record_failure
from .settings import DEFAULTS, merge as merge_settings
from .store import Store
from .tool_schemas import MAX_LIST_LIMIT, TOOLS
from .jwt_tool_adapter import diagnostics as runtime_diagnostics, module as upstream_module


SERVER_NAME = "xsec-jwt-analysis"
PROTOCOL_VERSION = "2025-03-26"
CONTEXT_KEY = "com.xsec.desktop/contextHandle"
MAX_RPC_LINE_BYTES = 4 * 1024 * 1024
MAX_CANARY_BYTES = 2048
MIN_RATE_LIMIT = 1
MAX_RATE_LIMIT = 60
MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 8
def main() -> None:
    _store().recover_interrupted()
    upstream_module()
    for line in sys.stdin:
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > MAX_RPC_LINE_BYTES:
            raise ValueError("MCP request exceeds the 4 MiB input limit")
        request = json.loads(line)
        response = _handle(request)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
            sys.stdout.flush()


def _handle(request: dict[str, Any]) -> dict[str, Any] | None:
    method, request_id = request.get("method"), request.get("id")
    if method == "notifications/initialized" or method == "notifications/cancelled":
        return None
    if method == "initialize":
        version = request.get("params", {}).get("protocolVersion", PROTOCOL_VERSION)
        return _rpc_result(request_id, {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                                         "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})
    if method == "ping":
        return _rpc_result(request_id, {})
    if method == "tools/list":
        return _rpc_result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        params = request.get("params", {})
        try:
            result = call_tool(params.get("name", ""), params.get("arguments", {}), params.get("_meta", {}))
            return _rpc_result(request_id, {"content": [{"type": "text", "text": _json(result)}],
                                "structuredContent": result, "isError": False})
        except (ValueError, PermissionError, OSError, urllib.error.URLError) as error:
            message = str(error) if isinstance(error, (ValueError, PermissionError)) else type(error).__name__
            return _rpc_result(request_id, {"content": [{"type": "text", "text": message}], "isError": True})
    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "method not found"}}


def call_tool(name: str, args: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    tool = next((entry for entry in TOOLS if entry["name"] == name), None)
    if tool is None:
        raise ValueError("unknown JWT analysis tool")
    if name == "jwt_analysis_diagnostics":
        return runtime_diagnostics()
    identity = host_call("host.context.resolve", {"tool": name}, meta)
    project_id = identity.get("projectId")
    if not isinstance(project_id, str) or not project_id:
        raise PermissionError("JWT analysis requires a trusted project context")
    store = _store()
    if name == "jwt_analysis_create":
        return _create(args, meta, identity, store)
    if name == "jwt_analysis_list":
        return {"items": store.list_jobs(project_id, _limit(args.get("limit"), 50))}
    if name == "jwt_analysis_get":
        statuses = inputs.parse_statuses(args.get("statuses"))
        return store.job(project_id, _required_string(args, "job_id"), statuses)
    if name == "jwt_analysis_events":
        return store.events(project_id, _required_string(args, "job_id"), _cursor(args.get("cursor")), 200)
    if name == "jwt_analysis_cancel":
        job_id = _required_string(args, "job_id")
        if not store.cancel(project_id, job_id):
            raise ValueError("job is not queued or running in this project")
        RUNNER.cancel_pending(job_id)
        return {"job_id": job_id, "status": "cancellation_requested"}
    if name == "jwt_analysis_retry":
        return _retry(project_id, _required_string(args, "job_id"), meta, name, store)
    if name == "jwt_analysis_evidence":
        reveal = args.get("include_sensitive", False)
        if not isinstance(reveal, bool):
            raise ValueError("include_sensitive must be a boolean")
        settings = _settings(meta, name)
        return store.evidence_get(project_id, _required_string(args, "evidence_id"), reveal,
                                  settings.get("evidence_redaction", "standard"))
    if name == "jwt_analysis_report":
        job = store.job(project_id, _required_string(args, "job_id"))
        return report(job, args.get("format", "markdown"))
    if name == "jwt_analysis_delete":
        job_id = _required_string(args, "job_id")
        store.delete(project_id, job_id)
        return {"job_id": job_id, "deleted": True}
    raise ValueError("unsupported JWT analysis tool")


def _create(args: dict[str, Any], meta: dict[str, Any], identity: dict[str, Any], store: Store) -> dict[str, Any]:
    tool = "jwt_analysis_create"
    settings = _settings(meta, tool)
    source = inputs.normalize_source(args, meta, host_call)
    selected = args.get("wordlists", settings.get("wordlists", DEFAULTS["wordlists"]))
    if not isinstance(selected, list) or any(item not in ("jwt-common", "custom") for item in selected):
        raise ValueError("wordlists contains an unsupported dictionary id")
    custom = args.get("custom_wordlists", settings.get("custom_wordlists", []))
    if not isinstance(custom, list) or any(not isinstance(path, str) for path in custom):
        raise ValueError("custom_wordlists must be an array of configured paths")
    permitted = set(settings.get("custom_wordlists", []))
    if any(path not in permitted for path in custom):
        raise PermissionError("custom wordlists must first be configured in JWT Analysis settings")
    rate = _bounded(args.get("rate_limit", settings.get("rate_limit", 10)),
                    MIN_RATE_LIMIT, MAX_RATE_LIMIT, "rate_limit")
    settings = {**settings, "wordlists": selected, "custom_wordlists": custom, "rate_limit": rate}
    request, scheme = inputs.request_value(args.get("request"), args.get("scheme"))
    canary = args.get("canary", "")
    if not isinstance(canary, str) or len(canary) > MAX_CANARY_BYTES:
        raise ValueError("canary must be a string no longer than 2 KiB")
    if request:
        for item in source["items"]:
            item["request"] = jwt.replace_token(request, item["token"], item["token"])
            item["scheme"] = scheme
    has_baseline = bool(request) or any(bool(item.get("request")) for item in source["items"])
    profile = inputs.resolve_profile(args.get("profile"), has_baseline)
    inputs.validate_items(source["items"])
    source.update({"profile": profile, "canary": canary, "request": request, "scheme": scheme})
    job_id = store.create_job(identity["projectId"], profile, source)
    action = lambda: engine.run_job(job_id, source, settings, store, lambda: store.cancelled(job_id))
    limit = _bounded(settings.get("max_concurrent_jobs", 2), MIN_CONCURRENCY, MAX_CONCURRENCY, "max_concurrent_jobs")
    RUNNER.submit(job_id, action, limit)
    return {"job_id": job_id, "status": "queued", "project_id": identity["projectId"],
            "profile": profile, "token_fingerprints": [item["fingerprint"] for item in source["items"]],
            "workspace_tool_id": "jwt-analysis"}


def _retry(project_id: str, old_job_id: str, meta: dict[str, Any], tool: str, store: Store) -> dict[str, Any]:
    job = store.job(project_id, old_job_id)
    if job["status"] != "error":
        raise ValueError("only a failed job can be retried")
    profile, source = store.source(project_id, old_job_id)
    source["retry_of"] = old_job_id
    settings = _settings(meta, tool)
    new_id = store.create_job(project_id, profile, source)
    store.event(new_id, "retry", "queued", "Explicit retry of failed job " + old_job_id)
    action = lambda: engine.run_job(new_id, source, settings, store, lambda: store.cancelled(new_id))
    limit = _bounded(settings.get("max_concurrent_jobs", 2), MIN_CONCURRENCY, MAX_CONCURRENCY, "max_concurrent_jobs")
    RUNNER.submit(new_id, action, limit)
    return {"job_id": new_id, "retry_of": old_job_id, "status": "queued"}


def _settings(meta: dict[str, Any], tool: str) -> dict[str, Any]:
    result = host_call("host.config.getMany", {"keys": ["analysis"]}, meta)
    values = result.get("values") if isinstance(result.get("values"), dict) else {}
    return merge_settings(values.get("analysis") or result.get("settings") or {})


def host_call(method: str, params: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    endpoint = os.environ.get("XSEC_HOST_RPC_URL") or os.environ.get("XSEC_PLUGIN_HOST_RPC_ENDPOINT", "")
    handle = meta.get(CONTEXT_KEY)
    if not endpoint or not isinstance(handle, str) or not handle:
        raise PermissionError("trusted Desktop Host context is unavailable")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost") or parsed.path != "/plugin-host-rpc":
        raise PermissionError("Desktop Host RPC endpoint is invalid")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(endpoint, body, {"Authorization": "Bearer " + handle,
                                                       "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as response:
        value = json.loads(response.read(1024 * 1024))
    if "error" in value:
        raise PermissionError(value["error"].get("message", "Desktop Host rejected the request"))
    return value["result"]


def _required_string(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required")
    return value.strip()


def _bounded(value: Any, minimum: int, maximum: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"{label} must be an integer from {minimum} to {maximum}")
    return value


def _cursor(value: Any) -> int:
    if value is None:
        return 0
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError("cursor must be a non-negative integer")
    return value


def _limit(value: Any, default: int) -> int:
    return default if value is None else _bounded(value, 1, MAX_LIST_LIMIT, "limit")


def _rpc_result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _store() -> Store:
    data = os.environ.get("PLUGIN_DATA")
    if not data:
        raise RuntimeError("PLUGIN_DATA was not provided by XSEC Desktop")
    return Store(data)


RUNNER = JobRunner(record_failure)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
