from __future__ import annotations

from typing import Any

from .store import Store


UPSTREAM_VERSION = "2.3.0"
HMAC_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})
RSA_PREFIXES = ("RS", "PS")
VALID_TEST_STATUSES = frozenset({
    "vulnerable", "candidate", "not_vulnerable", "info",
    "not_applicable", "pending", "not_run", "blocked", "error",
})
KEY_DEPENDENT_TESTS = frozenset({"claim-fuzz", "claim-error", "common-claims"})


def nday_catalog(header: dict[str, Any]) -> list[tuple[str, str | None, bool, str]]:
    alg = str(header.get("alg", ""))
    hmac_algorithm = alg in HMAC_ALGORITHMS
    rsa_algorithm = alg.startswith(RSA_PREFIXES)
    ecdsa_algorithm = alg.startswith("ES")
    hmac_mismatch = "requires supported HMAC signing (HS256, HS384, or HS512)"
    return [
        ("alg-none", "CVE-2015-2951", True, ""),
        ("alg-none-titlecase", "CVE-2015-2951", True, ""),
        ("alg-none-uppercase", "CVE-2015-2951", True, ""),
        ("alg-none-mixedcase", "CVE-2015-2951", True, ""),
        ("rs-hs-confusion", "CVE-2016-10555", rsa_algorithm,
         "requires an RS* or PS* signing algorithm"),
        ("jwks-injection", "CVE-2018-0114", True, ""),
        ("blank-password", "CVE-2019-20933", hmac_algorithm, hmac_mismatch),
        ("blank-password-2", "CVE-2020-28637", hmac_algorithm, hmac_mismatch),
        ("null-signature", "CVE-2020-28042", True, ""),
        ("ecdsa-psychic-signature", "CVE-2022-21449", ecdsa_algorithm,
         "requires an ECDSA signing algorithm"),
        ("claim-fuzz", None, hmac_algorithm, hmac_mismatch),
        ("claim-error", None, hmac_algorithm, hmac_mismatch),
        ("common-claims", None, hmac_algorithm, hmac_mismatch),
        ("header-kid", None, True, ""),
        ("header-jwk", "CVE-2018-0114", True, ""),
    ]


def evaluate_precondition(entry: tuple[str, str | None, bool, str],
                          context: dict[str, Any]) -> tuple[str, str, str]:
    """Return (status, reason_code, reason) with fixed precedence.

    Precedence: algorithm_mismatch -> jwks_listener_disabled -> key_not_verified
    -> missing_public_key -> missing_http_baseline. A test with every prerequisite is
    pending: the active probe has not reached it yet.
    """
    test_id, _, applicable, mismatch_reason = entry
    if not applicable:
        return ("not_applicable", "algorithm_mismatch", mismatch_reason)
    if test_id == "jwks-injection":
        return ("not_run", "jwks_listener_disabled",
                "requires an enabled JWKS listener and target allowlist")
    if test_id in KEY_DEPENDENT_TESTS and not context["secret_verified"]:
        return ("not_run", "key_not_verified", "requires a verified HMAC signing key")
    if test_id == "rs-hs-confusion" and not context["has_public_key"]:
        return ("not_run", "missing_public_key", "requires a configured PEM public key")
    if context["profile"] == "passive":
        return ("not_run", "missing_http_baseline",
                "passive profile does not send active HTTP probes")
    if not context["has_baseline"]:
        return ("not_run", "missing_http_baseline", "no explicit HTTP baseline request was supplied")
    return ("pending", "awaiting_probe", "the active probe has not run this test yet")


def result(store: Store, job_id: str, parsed: dict[str, Any], test_id: str, category: str,
           cve: str | None, status: str, details: dict[str, Any], evidence_id: str | None = None) -> None:
    severity = "high" if status == "vulnerable" else "informational"
    confidence = "confirmed" if status == "vulnerable" else "low"
    store.result(job_id, parsed["fingerprint"], {
        "test_id": test_id, "category": category, "cve": cve, "status": status,
        "severity": severity, "confidence": confidence, "details": details,
        "evidence_id": evidence_id,
    })
