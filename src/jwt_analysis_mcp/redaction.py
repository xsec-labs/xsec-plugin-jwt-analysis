from __future__ import annotations

import re
from typing import Any


EXACT_SENSITIVE_KEYS = frozenset({
    "token", "variant_token", "secret", "authorization", "proxy-authorization",
    "cookie", "set-cookie", "password", "client_secret",
})
STRICT_SENSITIVE_KEYS = EXACT_SENSITIVE_KEYS | frozenset({"body", "request"})
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie"})
HEADER_RE = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie)\s*:[^\r\n]*")
QUERY_SECRET_RE = re.compile(r"(?i)(access_token|refresh_token|id_token|client_secret|password)=([^&\s;]+)")
JSON_SECRET_RE = re.compile(r'(?i)("(?:access_token|refresh_token|id_token|client_secret|password)"\s*:\s*")[^\"]*')
JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")


def redact(value: Any, mode: str) -> Any:
    if isinstance(value, dict):
        keys = STRICT_SENSITIVE_KEYS if mode == "strict" else EXACT_SENSITIVE_KEYS
        return {
            key: ("[REDACTED]" if _sensitive_key(key.lower(), keys) else redact(item, mode))
            for key, item in value.items()
        }
    if isinstance(value, list):
        if len(value) == 2 and isinstance(value[0], str) and value[0].lower() in SENSITIVE_HEADERS:
            return [value[0], "[REDACTED]"]
        return [redact(item, mode) for item in value]
    if isinstance(value, str):
        value = HEADER_RE.sub(r"\1: [REDACTED]", value)
        value = QUERY_SECRET_RE.sub(r"\1=[REDACTED]", value)
        value = JSON_SECRET_RE.sub(r"\1[REDACTED]", value)
        return JWT_RE.sub("[JWT REDACTED]", value)
    return value


def _sensitive_key(key: str, exact: frozenset[str]) -> bool:
    return key in exact or (key.endswith("_token") and "fingerprint" not in key)
