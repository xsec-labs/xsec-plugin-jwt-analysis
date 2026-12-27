from __future__ import annotations

from typing import Any, Callable

from . import jwt
from .results import VALID_TEST_STATUSES


MAX_BATCH_ITEMS = 100
VALID_SCHEMES = (None, "http", "https")
VALID_PROFILES = ("full", "passive")


def normalize_source(args: dict[str, Any], meta: dict[str, Any],
                     host_call: Callable[[str, dict[str, Any], dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
    source = args.get("source")
    if not isinstance(source, dict):
        raise ValueError("source must be an object")
    kind = source.get("kind")
    items: list[dict[str, Any]] = []
    if kind == "token":
        items.extend(_items_from_token(source.get("token", "")))
    elif kind == "batch":
        items.extend(_items_from_batch(source.get("items", [])))
    elif kind == "traffic_ref":
        flow = host_call("host.net.proxy.traffic.get", {"flowId": source.get("flow_id")}, meta)
        raw = flow["rawRequest"]
        items.extend({"token": tok, "request": raw, "scheme": flow["scheme"], "source": "traffic_ref"}
                     for tok in jwt.extract_tokens(raw))
    elif kind in ("project_file", "request_file"):
        items.extend(_items_from_file(kind, source.get("path"), args.get("scheme"), meta, host_call))
    else:
        raise ValueError("source.kind is unsupported")
    if not items:
        raise ValueError("no JWT was found in the supplied source")
    if len(items) > MAX_BATCH_ITEMS:
        raise ValueError("source contains more than 100 JWTs")
    return {"items": items}


def _items_from_token(token: Any) -> list[dict[str, Any]]:
    if not isinstance(token, str):
        raise ValueError("source.token must be a string")
    tokens = jwt.extract_tokens(token) or ([token.strip()] if token.strip() else [])
    return [{"token": item, "source": "token"} for item in tokens]


def _items_from_batch(values: Any) -> list[dict[str, Any]]:
    if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
        raise ValueError("source.items must be an array of strings")
    if len(values) > MAX_BATCH_ITEMS:
        raise ValueError("batch exceeds 100 tokens")
    items: list[dict[str, Any]] = []
    for value in values:
        tokens = jwt.extract_tokens(value) or ([value.strip()] if value.strip() else [])
        items.extend({"token": item, "source": "batch"} for item in tokens)
    return items


def _items_from_file(kind: str, path: Any, scheme_arg: Any, meta: dict[str, Any],
                     host_call: Callable[[str, dict[str, Any], dict[str, Any]], dict[str, Any]]) -> list[dict[str, Any]]:
    file = host_call("host.fs.read", {"path": path}, meta)
    content = file["content"]
    items = [{"token": tok, "source": kind} for tok in jwt.extract_tokens(content)]
    if kind == "request_file":
        request, scheme = request_value(content, scheme_arg)
        for item in items:
            item["request"] = jwt.replace_token(request, item["token"], item["token"])
            item["scheme"] = scheme
    return items


def request_value(value: Any, scheme_value: str | None) -> tuple[str | None, str | None]:
    if value is None:
        _check_scheme(scheme_value)
        return None, scheme_value
    if isinstance(value, str):
        _check_scheme(scheme_value)
        return value, scheme_value
    if isinstance(value, dict) and isinstance(value.get("raw"), str):
        selected = value.get("scheme", scheme_value)
        _check_scheme(selected)
        return value["raw"], selected
    raise ValueError("request must be a raw HTTP request string or {raw, scheme}")


def _check_scheme(value: Any) -> None:
    if value not in VALID_SCHEMES:
        raise ValueError("scheme must be http or https")


def resolve_profile(raw_profile: Any, has_baseline: bool) -> str:
    if raw_profile is None:
        return "full" if has_baseline else "passive"
    if raw_profile not in VALID_PROFILES:
        raise ValueError("profile must be full or passive")
    if raw_profile == "full" and not has_baseline:
        raise ValueError(
            "profile 'full' requires an explicit HTTP baseline (request, traffic_ref, or request_file); "
            "use profile 'passive' for offline analysis"
        )
    return raw_profile


def validate_items(items: list[dict[str, Any]]) -> None:
    unique = []
    seen = set()
    for index, item in enumerate(items):
        try:
            parsed = jwt.parse(item["token"])
        except ValueError as error:
            if item.get("source") == "batch":
                raise ValueError(f"batch item {index} is invalid: {error}") from error
            raise
        item["fingerprint"] = parsed["fingerprint"]
        key = (item["fingerprint"], item.get("request"))
        if key not in seen:
            seen.add(key)
            unique.append(item)
    items[:] = unique


def parse_statuses(value: Any) -> set[str] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not value:
        raise ValueError("statuses must be a non-empty array of valid test statuses")
    invalid = [item for item in value if not isinstance(item, str) or item not in VALID_TEST_STATUSES]
    if invalid:
        raise ValueError("statuses contains an unsupported test status")
    return set(value)
