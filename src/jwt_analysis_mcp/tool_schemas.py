from __future__ import annotations

from typing import Any


MAX_LIST_LIMIT = 200
TEST_STATUS_ENUM = [
    "vulnerable", "candidate", "not_vulnerable", "info",
    "not_applicable", "pending", "not_run", "blocked", "error",
]


def _tool(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS = [
    _tool("jwt_analysis_diagnostics", "Check the bundled Sidecar and jwt_tool runtime.", {}),
    _tool("jwt_analysis_create", "Create a persistent JWT analysis job.", {
        "source": {
            "type": "object",
            "properties": {
                "kind": {"enum": ["token", "traffic_ref", "request_file", "project_file", "batch"]},
                "token": {"type": "string"},
                "flow_id": {"type": "string"},
                "path": {"type": "string"},
                "items": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["kind"],
        },
        "profile": {
            "enum": ["full", "passive"],
            "description": "Defaults to 'full' when an HTTP baseline is supplied, else 'passive'. Explicit 'full' without a baseline is rejected.",
        },
        "wordlists": {
            "type": "array",
            "items": {"enum": ["jwt-common", "custom"]},
            "description": "Enabled secret dictionaries: 'jwt-common' (bundled) and/or 'custom' (requires preconfigured custom_wordlists).",
        },
        "custom_wordlists": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Subset of paths already saved in JWT Analysis settings (UTF-8 plain text or single-file .tar.gz).",
        },
        "request": {
            "oneOf": [
                {"type": "string", "description": "Raw HTTP/1.x request string using CRLF line endings, a Host header, and a blank-line terminator."},
                {
                    "type": "object",
                    "properties": {
                        "raw": {"type": "string", "description": "Raw HTTP/1.x request string using CRLF line endings."},
                        "scheme": {"enum": ["http", "https"]},
                    },
                    "required": ["raw"],
                    "additionalProperties": False,
                },
            ],
            "description": "Explicit authorized HTTP/1.x baseline request as a raw string or {raw, scheme}.",
        },
        "scheme": {"enum": ["http", "https"], "description": "Transport scheme for a raw HTTP/1.x baseline request when not in request.scheme."},
        "canary": {
            "type": "string",
            "description": "Response body substring expected in both the baseline response and an accepted variant response (not a JWT claim value).",
        },
        "rate_limit": {"type": "integer", "minimum": 1, "maximum": 60},
    }, ["source"]),
    _tool("jwt_analysis_list", "List JWT analysis jobs in the bound project.", {"limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIST_LIMIT}}),
    _tool("jwt_analysis_get", "Get parsed JWT claims, summary counts, and job test results.", {
        "job_id": {"type": "string"},
        "statuses": {
            "type": "array",
            "minItems": 1,
            "items": {"enum": TEST_STATUS_ENUM},
            "description": "Optional status filter for returned tests; top-level summary always reports full counts.",
        },
    }, ["job_id"]),
    _tool("jwt_analysis_events", "Read job progress events after a cursor.", {"job_id": {"type": "string"}, "cursor": {"type": "integer", "minimum": 0}}, ["job_id"]),
    _tool("jwt_analysis_cancel", "Explicitly cancel a queued or running job.", {"job_id": {"type": "string"}}, ["job_id"]),
    _tool("jwt_analysis_retry", "Explicitly rerun a failed job from its saved input.", {"job_id": {"type": "string"}}, ["job_id"]),
    _tool("jwt_analysis_evidence", "Read evidence; secrets are redacted unless explicitly requested.", {"evidence_id": {"type": "string"}, "include_sensitive": {"type": "boolean"}}, ["evidence_id"]),
    _tool("jwt_analysis_report", "Generate a Markdown or JSON report without raw tokens.", {"job_id": {"type": "string"}, "format": {"enum": ["markdown", "json"]}}, ["job_id"]),
    _tool("jwt_analysis_delete", "Permanently delete a completed or failed job and its evidence.", {"job_id": {"type": "string"}}, ["job_id"]),
]
