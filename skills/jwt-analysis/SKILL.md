---
name: jwt-analysis
description: Create and interpret project-scoped JWT security analysis jobs in XSEC Desktop.
---

# XSEC JWT Analysis

Use this skill when an authorized assessment discovers a JWT in a response, request, cookie, browser storage, local file, or user-provided input. The existing `xsec-jwt-security` skill remains the testing methodology; this skill handles XSEC job creation, evidence, and workspace presentation.

## Create a job

1. Confirm the token or traffic belongs to the active authorized project. Never infer a target from token claims or an untrusted `jku`, `jwk`, or `kid` value.
2. Call `jwt_analysis_create` with `source.kind` set to one of `token`, `traffic_ref`, `request_file`, `project_file`, or `batch`.
   - Malformed JWTs are rejected immediately at create time before creating a job.
   - `profile`: omit to default to `"full"` when a baseline is present or `"passive"` otherwise. Explicitly passing `profile: "full"` without an HTTP baseline (`request`, `traffic_ref`, or `request_file`) is rejected.
   - `request`: raw HTTP/1.x string (CRLF `\r\n`, `Host` header, and `\r\n\r\n` terminator) or `{ "raw": "<raw HTTP/1.x>", "scheme": "http" | "https" }`. When passing a raw string, set top-level `scheme` unless the request target is an absolute URL.
   - `canary`: a **response body substring** expected in both the baseline response and an accepted variant response (status `< 400`) to confirm acceptance — not a JWT claim value.
   - `wordlists` & `custom_wordlists`: `"jwt-common"` uses the bundled dictionary; `"custom"` uses local UTF-8 plain text files or single-file `.tar.gz` archives whose exact paths were **previously saved in JWT Analysis settings**.
3. For a `traffic_ref`, pass only the captured `flow_id`; Desktop checks its project, scope, and task binding. For a project file, pass a workspace-relative path; Desktop resolves it within the bound project.
4. Call core `xsec_workspace_reveal` with `plugin_id: "jwt-analysis"`, the active `project_id` as `entity_id`, and `dock: "side"` so the project dashboard opens.
5. Poll `jwt_analysis_get` (optionally with `statuses` to filter returned `tests` while keeping full top-level `summary` counts) and `jwt_analysis_events` until completion, cancellation, or an explicit error. Do not automatically retry; call `jwt_analysis_retry` only when asked to retry a failed job.

### Create examples

Passive analysis of a single token:

```json
{
  "source": { "kind": "token", "token": "<jwt>" },
  "profile": "passive",
  "wordlists": ["jwt-common"]
}
```

Active analysis with an explicit baseline request and response canary:

```json
{
  "source": { "kind": "token", "token": "<jwt>" },
  "profile": "full",
  "request": {
    "raw": "GET /api/me HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer <jwt>\r\n\r\n",
    "scheme": "https"
  },
  "canary": "\"email\":\"alice@example.test\""
}
```

## Interpret results

`jwt_analysis_get` returns top-level `summary` (counts by status across all tests) and `error` (non-null when `status` is `"error"`). Test statuses:

- `vulnerable`: the supplied `canary` substring appeared in both the baseline and a `< 400` variant response, or a signing key was verified against the JWT signature. Claim variants re-signed with that key are the exception, see `info`.
- `candidate`: an active variant response differed from the baseline (`< 400`) without a confirming `canary`.
- `not_vulnerable`: the tested dictionary did not match or the server rejected the tested variant.
- `info`: static parsing or claim metadata observation (for example `structure` and `timestamps`), not a vulnerability finding. An accepted claim variant signed with the cracked key (`claim-fuzz`, `claim-error`, `common-claims`, `common-claim:*`) is also `info` with `details.reason_code: "covered_by_weak_secret"`: report it as evidence of `weak-secret`, not as a separate finding. `details.response_changed` says whether the added claims changed the response body.
- `pending`: a `full` job has not run this test yet. No test stays `pending` after the job ends.
- `not_applicable`: the token algorithm or claim shape does not meet the test's applicability conditions (`details.reason_code: "algorithm_mismatch"` or `"missing_time_claims"`). Algorithm applicability always takes precedence over missing baselines.
- `not_run`: an applicable test's prerequisite is missing (`details.reason_code`: `jwks_listener_disabled`, `key_not_verified`, `missing_public_key`, `missing_http_baseline`, `request_limit_reached`, `job_cancelled`, or `job_failed`).
- `blocked`: a baseline failure prevented dependent active tests (`details.reason_code: "baseline_failed"`).
- `error`: a concrete parsing, dictionary, network, or Sidecar failure occurred.

Do not report a CVE solely because a test is `candidate`. Review the exact request/response evidence using `jwt_analysis_evidence`; evidence is redacted by default. Preserve the test variant, baseline comparison, and evidence ID in conclusions.

## Promote a finding

Keep findings as plugin candidates. After validating the evidence and confirming severity, call core `xsec_finding_upsert` with the project context and evidence references. Do not create a formal finding for a `candidate`, `info`, `not_run`, `blocked`, or `error` result without independent confirmation.

## Scope and secrets

The Sidecar never accepts caller-supplied project IDs. Traffic and project-file references are resolved by Desktop Host. Active requests are bounded to the supplied origin, do not follow redirects, validate TLS by default, use the configured request rate, and stop on explicit cancellation. External JWKS listeners are disabled by default. Do not expose full JWTs, cookies, or recovered secrets in chat; the dashboard masks secrets and evidence retrieval redacts them unless the user explicitly requests sensitive evidence.
