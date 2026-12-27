// Browser checks for the JWT analysis frontend. run.mjs opens page.html in headless
// Chrome. The frontend under test is served at /frontend/index.js; the fake host below
// answers the RPC names the Desktop host serves, with fixed data.

const JOB_ID = "job-1";
const DEFAULT_VIEWPORT = { width: 1040, height: 900 };
const PRIMARY_FILL = "rgb(1, 105, 204)";
const WHITE = "rgb(255, 255, 255)";
const LIGHT_SURFACE = "rgb(255, 255, 255)";
const DARK_SURFACE = "rgb(25, 25, 28)";

// Values the Desktop host sends as --xsec-<key>, from themeVars in go/internal/app/webplugins.go.
const HOST_THEMES = {
  light: {
    "window-background": "#f7f7f8", "content-surface": "#ffffff", "bg-subtle": "#f0f0f2", "bg-hover": "#eaeaed",
    "text-primary": "#18181b", "text-secondary": "#62626b", "text-accent": "#0169cc", "accent": "#015fb8",
    "border-default": "#dcdce1", "border-subtle": "#dcdce1", "status-error": "#b42318", "status-success": "#187344",
    "status-warning": "#8a5700", "radius-md": "8px", "radius-lg": "12px", "on-primary": "#ffffff", "on-accent": "#ffffff",
    "color-mode": "light", "density": "comfortable", "reduced-motion": "false",
  },
  dark: {
    "window-background": "#111113", "content-surface": "#19191c", "bg-subtle": "#232327", "bg-hover": "#2d2d33",
    "text-primary": "#f4f4f5", "text-secondary": "#a1a1aa", "text-accent": "#0169cc", "accent": "#67a5e0",
    "border-default": "#35353c", "border-subtle": "#35353c", "status-error": "#ff938a", "status-success": "#7ad6a0",
    "status-warning": "#e9bd70", "radius-md": "8px", "radius-lg": "12px", "on-primary": "#ffffff", "on-accent": "#ffffff",
    "color-mode": "dark", "density": "comfortable", "reduced-motion": "false",
  },
};
const THEME_KEYS = Object.keys(HOST_THEMES.light);

const TOKENS = [
  { token_fingerprint: "tok-hs", algorithm: "HS256", key_id: "k1", header: { alg: "HS256", typ: "JWT", kid: "k1" },
    payload: { sub: "alice", role: "user" }, signature: "dGVzdC1zaWduYXR1cmU" },
  { token_fingerprint: "tok-rs", algorithm: "RS256", header: { alg: "RS256", typ: "JWT" },
    payload: { sub: "bob", admin: true }, signature: "c2Vjb25kLXNpZw" },
];
const TESTS = [
  { test_id: "weak-secret", token_fingerprint: "tok-hs", status: "vulnerable", severity: "high", cve: "CVE-2022-23529",
    confidence: "confirmed", evidence_id: "ev-1", details: { reason: "密钥命中 jwt-common" } },
  { test_id: "alg-none", token_fingerprint: "tok-rs", status: "candidate", severity: "medium", cve: "CVE-2015-9235",
    confidence: "medium", evidence_id: "ev-2", details: { reason: "未签名令牌被接受" } },
  { test_id: "kid-injection", token_fingerprint: "tok-hs", status: "not_run", severity: "low", cve: "", details: {} },
  { test_id: "jku-header", token_fingerprint: "tok-rs", status: "not_vulnerable", severity: "informational", cve: "", details: {} },
];
const EXTRA_TEST = { test_id: "exp-alg", token_fingerprint: "tok-rs", status: "not_run", severity: "low", cve: "", details: {} };
const EVENTS = [
  { stage: "parse-tokens", status: "completed", created_at: "2026-12-07T08:00:01Z" },
  { stage: "weak-secret", status: "completed", created_at: "2026-12-07T08:00:04Z" },
  { stage: "algorithm", status: "running", created_at: "2026-12-07T08:00:06Z" },
];
const REPORT_MARKDOWN = [
  "# JWT 分析报告 job-1",
  "",
  "## 概要",
  "",
  "本次分析了 **2** 个令牌，确认 `1` 项风险。",
  "",
  "1. 更换弱密钥",
  "2. 禁用 `none` 算法",
  "",
  "- 复核 `kid` 取值",
  "- 保留脱敏证据",
  "",
  "| 测试 | CVE | 状态 | 严重性 |",
  "| --- | --- | --- | --- |",
  "| weak-secret | CVE-2022-23529 | 确认风险 | 高 |",
  "| alg-none | CVE-2015-9235 | 候选 | 中 |",
  "| jku-header | — | 未发现 | 信息 |",
].join("\n");
const SETTINGS = {
  wordlists: ["jwt-common"], custom_wordlists: [], rate_limit: 10, request_timeout_seconds: 10,
  max_concurrent_jobs: 2, max_requests_per_job: 100, redirect_policy: "disabled", tls_verify: true,
  evidence_redaction: "standard", public_key: "",
};
const WORKSPACE_CONTEXT = { project: { projectId: "demo-project" } };
const SETTINGS_CONTEXT = { kind: "settings-page", project: { projectId: "demo-project" } };

function job(overrides = {}) {
  return {
    job_id: JOB_ID, status: "completed", profile: "full", created_at: "2026-12-07T08:00:00Z",
    tokens: structuredClone(TOKENS), tests: structuredClone(TESTS),
    wordlist_runs: [{ wordlist_id: "jwt-common", candidates: 120, invalid_utf8: 2, token_fingerprint: "tok-hs", matched: true }],
    ...overrides,
  };
}

// The Desktop host hands an MCP-bound method the tool's CallToolResult unchanged: the business object
// in structuredContent and the same object as JSON text. Plugin config methods are host methods and
// return plain values.
function toolResult(value) {
  return { content: [{ type: "text", text: JSON.stringify(value) }], structuredContent: value, isError: false };
}

// Answers the host RPCs the frontend calls and records every call for the checks.
function fakeHost(overrides = {}) {
  const replies = {
    "xsec.jwt-analysis.diagnostics": () => toolResult({ sidecar: "ready", jwt_tool_version: "0.4.2" }),
    "xsec.jwt-analysis.jobs.list": () => toolResult({ items: [{ job_id: JOB_ID, status: "completed" }] }),
    "xsec.jwt-analysis.jobs.get": () => toolResult(job()),
    "xsec.jwt-analysis.jobs.events": () => toolResult({ items: EVENTS }),
    "xsec.jwt-analysis.report": () => toolResult({ report: REPORT_MARKDOWN }),
    "xsec.jwt-analysis.evidence.get": (params) => toolResult({ evidence_id: params.evidence_id, request: { method: "POST", path: "/login" }, response: { status: 401 } }),
    "host.config.get": () => ({ value: structuredClone(SETTINGS) }),
    "host.config.set": () => ({ ok: true }),
    ...overrides,
  };
  const calls = [];
  return {
    apiVersion: 1,
    calls,
    request(method, params) {
      calls.push({ method, params });
      return new Promise((resolve) => {
        if (!(method in replies)) throw new Error(`unexpected host call ${method}`);
        resolve(replies[method](params));
      });
    },
  };
}

function hostWithState(overrides = {}, initialState = undefined) {
  let stored = initialState === undefined ? undefined : JSON.parse(JSON.stringify(initialState));
  const stateUpdates = [];
  const base = fakeHost(overrides);
  return {
    ...base,
    apiVersion: 2,
    stateUpdates,
    getState() { return stored; },
    setState(value, options) {
      stored = value === undefined ? undefined : JSON.parse(JSON.stringify(value));
      stateUpdates.push({ value: stored, dirty: Boolean(options?.dirty) });
    },
  };
}

function applyTheme(name) {
  const style = document.documentElement.style;
  for (const key of THEME_KEYS) {
    if (name) style.setProperty(`--xsec-${key}`, HOST_THEMES[name][key]);
    else style.removeProperty(`--xsec-${key}`);
  }
}

let active = null;
function cleanup() {
  active?.dispose();
  active = null;
  document.body.replaceChildren();
}

async function mountView(host, context) {
  cleanup();
  const { activate } = await import("/frontend/index.js");
  const root = document.createElement("main");
  document.body.append(root);
  const frontend = await activate(host);
  active = frontend;
  await frontend.mount(root, context);
  return { root, frontend };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const $ = (selector, scope = document) => scope.querySelector(selector);
const $$ = (selector, scope = document) => [...scope.querySelectorAll(selector)];

function expect(actual, expected, message) {
  if (actual !== expected) throw new Error(`${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

// Colours compare as sRGB, so "oklch(1 0 0)" and "rgb(255, 255, 255)" count as the same colour.
// An unparsable value leaves the sentinel fill, which matches no expected colour.
function srgb(value) {
  const canvas = document.createElement("canvas");
  canvas.width = 1;
  canvas.height = 1;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.fillStyle = "rgb(1, 2, 3)";
  ctx.fillStyle = value;
  ctx.clearRect(0, 0, 1, 1);
  ctx.fillRect(0, 0, 1, 1);
  const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
  return a === 255 ? `rgb(${r}, ${g}, ${b})` : `rgba(${r}, ${g}, ${b}, ${a})`;
}

function expectColor(actual, expected, message) {
  expect(srgb(actual), srgb(expected), message);
}

async function waitFor(check, message, timeout = 5000) {
  const started = performance.now();
  for (;;) {
    const value = check();
    if (value) return value;
    if (performance.now() - started > timeout) throw new Error(`timed out waiting for ${message}`);
    await sleep(50);
  }
}

function cardByTitle(title) {
  return $$("section.jwt-card").find((section) => section.querySelector("h2")?.textContent === title) ?? null;
}

function fieldInput(labelText) {
  const label = $$("label.jwt-field").find((node) => node.firstElementChild?.textContent === labelText);
  if (!label) throw new Error(`no field labelled ${labelText}`);
  return label.querySelector(":scope > :is(input, select, textarea)");
}

function pick(select, value) {
  select.value = value;
  select.dispatchEvent(new Event("change", { bubbles: true }));
}

function typeInto(input, text) {
  input.value = text;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

function openReport() {
  $('button[title="报告预览 / 下载"]').click();
}

function shownNode(selector) {
  const node = $(selector);
  return node && !node.hidden ? node : null;
}

function assertNoOverflow(label) {
  const html = document.documentElement;
  if (html.scrollWidth > html.clientWidth) throw new Error(`${label}: horizontal overflow ${html.scrollWidth} > ${html.clientWidth}`);
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

const CASES = [];
function test(name, options, body) {
  CASES.push({
    name,
    scheme: options.scheme ?? "light",
    viewport: options.viewport ?? DEFAULT_VIEWPORT,
    theme: options.theme,
    body,
  });
}

test("host light theme: primary button uses the host fill and on-primary text", { theme: "light" }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  const save = $("button.primary");
  expectColor(getComputedStyle(save).backgroundColor, PRIMARY_FILL, "primary fill");
  expectColor(getComputedStyle(save).color, WHITE, "primary text");
});

test("host dark theme: primary button keeps the fill and white text", { theme: "dark", scheme: "dark" }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  const save = $("button.primary");
  expectColor(getComputedStyle(save).backgroundColor, PRIMARY_FILL, "primary fill in dark");
  expectColor(getComputedStyle(save).color, WHITE, "primary text in dark");
  expectColor(getComputedStyle($(".jwt-settings")).backgroundColor, DARK_SURFACE, "dark surface");
});

test("focus ring uses the host accent in light and dark", { theme: "light" }, async () => {
  for (const [theme, ring] of [["light", "rgb(1, 95, 184)"], ["dark", "rgb(103, 165, 224)"]]) {
    applyTheme(theme);
    await mountView(fakeHost(), SETTINGS_CONTEXT);
    const rate = fieldInput("主动请求速率（每分钟）");
    rate.focus();
    expect(rate.matches(":focus-visible"), true, `${theme}: focus-visible`);
    expectColor(getComputedStyle(rate).outlineColor, ring, `${theme}: focus ring`);
  }
});

test("without host variables the surface follows the light system scheme", { scheme: "light", theme: null }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  expectColor(getComputedStyle($(".jwt-settings")).backgroundColor, LIGHT_SURFACE, "light fallback surface");
});

test("without host variables the surface follows the dark system scheme", { scheme: "dark", theme: null }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  expectColor(getComputedStyle($(".jwt-settings")).backgroundColor, DARK_SURFACE, "dark fallback surface");
});

test("no RockYou checkbox or badge on the workspace or settings", { theme: "light" }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  const checkboxes = $$("label.jwt-check").map((label) => label.textContent);
  expect(checkboxes.includes("启用 jwt-common 字典"), true, "jwt-common checkbox");
  expect(checkboxes.some((text) => /rockyou/i.test(text)), false, "RockYou checkbox");
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  const badges = $$(".jwt-badge, .jwt-tag").map((node) => node.textContent);
  expect(badges.some((text) => /rockyou/i.test(text)), false, "RockYou badge");
  expect(/rockyou/i.test(document.body.textContent), false, "RockYou text on the workspace");
});

test("save sends the jwt-common wordlist and confirms", { theme: "light" }, async () => {
  const host = fakeHost();
  await mountView(host, SETTINGS_CONTEXT);
  $("button.primary").click();
  const sent = await waitFor(() => host.calls.find((call) => call.method === "host.config.set"), "config.set call");
  expect(sent.params.key, "analysis", "config key");
  expect(JSON.stringify(sent.params.value.wordlists), JSON.stringify(["jwt-common"]), "wordlists");
  const saved = await waitFor(() => shownNode(".jwt-saved"), "saved confirmation");
  expect(saved.textContent, "已保存", "saved text");
  expect($("button.primary").disabled, false, "save button enabled again");
});

test("custom wordlist paths are split by line and add the custom list", { theme: "light" }, async () => {
  const host = fakeHost();
  await mountView(host, SETTINGS_CONTEXT);
  fieldInput("自定义字典路径，每行一个").value = " /data/a.txt \n\n/data/b.tar.gz\n";
  $("button.primary").click();
  const sent = await waitFor(() => host.calls.find((call) => call.method === "host.config.set"), "config.set call");
  expect(JSON.stringify(sent.params.value.custom_wordlists), JSON.stringify(["/data/a.txt", "/data/b.tar.gz"]), "custom paths");
  expect(JSON.stringify(sent.params.value.wordlists), JSON.stringify(["jwt-common", "custom"]), "wordlist ids");
});

test("save failure shows the error inline and keeps the form usable", { theme: "light" }, async () => {
  const host = fakeHost({ "host.config.set": () => { throw new Error("磁盘已满"); } });
  await mountView(host, SETTINGS_CONTEXT);
  $("button.primary").click();
  const notice = await waitFor(() => shownNode(".jwt-notice"), "failure notice");
  expect(notice.textContent, "保存失败：磁盘已满", "notice text");
  expect($(".jwt-saved").hidden, true, "no success message after a failure");
  expect($("button.primary").disabled, false, "save button enabled again");
});

test("out-of-range numbers block the save and explain the allowed range", { theme: "light" }, async () => {
  const host = fakeHost();
  await mountView(host, SETTINGS_CONTEXT);
  const rate = fieldInput("主动请求速率（每分钟）");
  typeInto(rate, "0");
  $("button.primary").click();
  expect(host.calls.some((call) => call.method === "host.config.set"), false, "no save request");
  const note = rate.parentElement.querySelector("small");
  expect(note.hidden, false, "range note shown");
  expect(note.textContent, "请输入 1 到 60 的整数", "range note text");
});

test("report preview renders the table head, body rows and list styles", { theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  openReport();
  const markdown = await waitFor(() => $(".jwt-markdown"), "report preview");
  expect(JSON.stringify($$("thead th", markdown).map((node) => node.textContent)), JSON.stringify(["测试", "CVE", "状态", "严重性"]), "table head");
  expect($$("tbody tr", markdown).length, 3, "table body rows");
  expect(getComputedStyle($("ol", markdown)).listStyleType, "decimal", "ordered list style");
  expect(getComputedStyle($("ul", markdown)).listStyleType, "disc", "unordered list style");
});

test("report download stays valid until the report view closes", { theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  openReport();
  const link = await waitFor(() => $("a[download]"), "download link");
  const href = link.href;
  expect(href.startsWith("blob:"), true, "download uses a blob URL");
  link.click();
  await sleep(1500);
  expect(await fetch(href).then((response) => response.text()), REPORT_MARKDOWN, "blob readable after the click");
  $('button[aria-label="关闭报告"]').click();
  const revoked = await fetch(href).then(() => false, () => true);
  expect(revoked, true, "blob revoked when the report closes");
});

test("CVE input keeps focus and text when a refresh changes the data", { theme: "light" }, async () => {
  let reads = 0;
  const host = fakeHost({
    "xsec.jwt-analysis.jobs.get": () => {
      reads += 1;
      return toolResult(job({ tests: reads > 1 ? [...structuredClone(TESTS), structuredClone(EXTRA_TEST)] : structuredClone(TESTS) }));
    },
  });
  await mountView(host, WORKSPACE_CONTEXT);
  const cve = $('input[aria-label="CVE"]');
  const subtitle = cardByTitle("安全测试矩阵").querySelector(".jwt-card-subtitle");
  expect(subtitle.textContent, "4 项测试", "initial count");
  cve.focus();
  typeInto(cve, "CVE-2022");
  await waitFor(() => subtitle.textContent === "5 项测试", "refreshed count", 8000);
  expect(document.activeElement, cve, "focus kept after refresh");
  expect(cve.value, "CVE-2022", "typed text kept after refresh");
});

test("status, algorithm and CVE filters narrow the test matrix", { theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  const matrix = cardByTitle("安全测试矩阵");
  const rows = () => $$("table.jwt-tests tbody tr", matrix).map((row) => row.firstElementChild.textContent);
  const status = $('select[aria-label="状态"]');
  const algorithm = $('select[aria-label="算法"]');
  const cve = $('input[aria-label="CVE"]');
  expect(JSON.stringify(rows()), JSON.stringify(["weak-secret", "alg-none", "kid-injection", "jku-header"]), "all rows");
  expect(JSON.stringify([...algorithm.options].map((option) => option.textContent)), JSON.stringify(["全部算法", "HS256", "RS256"]), "algorithm options");
  pick(status, "vulnerable");
  expect(JSON.stringify(rows()), JSON.stringify(["weak-secret"]), "vulnerable only");
  pick(status, "all");
  pick(algorithm, "RS256");
  expect(JSON.stringify(rows()), JSON.stringify(["alg-none", "jku-header"]), "RS256 tokens");
  pick(status, "candidate");
  expect(JSON.stringify(rows()), JSON.stringify(["alg-none"]), "RS256 candidates");
  pick(status, "all");
  pick(algorithm, "all");
  typeInto(cve, "2022");
  expect(JSON.stringify(rows()), JSON.stringify(["weak-secret"]), "CVE filter");
  typeInto(cve, "zzz");
  expect(rows().length, 0, "no rows for an unknown CVE");
  const empty = $$("p", matrix).find((node) => node.textContent === "没有匹配的测试");
  expect(empty.hidden, false, "empty message shown");
});

test("evidence button opens the redacted evidence for its row", { theme: "light" }, async () => {
  const host = fakeHost();
  await mountView(host, WORKSPACE_CONTEXT);
  const row = $$("table.jwt-tests tbody tr").find((node) => node.firstElementChild.textContent === "weak-secret");
  row.querySelector("button").click();
  const evidence = await waitFor(() => cardByTitle("脱敏证据"), "evidence card");
  expect(evidence.querySelector(".jwt-card-subtitle").textContent, "ev-1", "evidence id");
  expect(host.calls.some((call) => call.method === "xsec.jwt-analysis.evidence.get" && call.params.evidence_id === "ev-1"), true, "evidence RPC");
});

test("dispose stops host polling and rejects later updates", { theme: "light" }, async () => {
  const host = fakeHost();
  const { frontend } = await mountView(host, WORKSPACE_CONTEXT);
  await sleep(200);
  frontend.dispose();
  const before = host.calls.length;
  await sleep(3000);
  expect(host.calls.length, before, "host calls after dispose");
  const rejected = await frontend.update(WORKSPACE_CONTEXT).then(() => false, (error) => /disposed/.test(error.message));
  expect(rejected, true, "update after dispose rejects");
});

test("320px viewport: workspace, report and settings do not overflow", { viewport: { width: 320, height: 800 }, theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  assertNoOverflow("workspace");
  openReport();
  await waitFor(() => $(".jwt-markdown"), "report preview");
  assertNoOverflow("report");
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  assertNoOverflow("settings");
});

test("diagnostics row shows the sidecar state and the jwt_tool version", { theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  const runtime = await waitFor(() => $(".jwt-runtime"), "runtime row");
  expect(JSON.stringify($$(".jwt-tag", runtime).map((tag) => tag.textContent)), JSON.stringify(["Sidecar ready", "jwt_tool 0.4.2"]), "runtime tags");
});

test("missing diagnostics fields show 未知 instead of undefined", { theme: "light" }, async () => {
  await mountView(fakeHost({ "xsec.jwt-analysis.diagnostics": () => toolResult({}) }), WORKSPACE_CONTEXT);
  const runtime = await waitFor(() => $(".jwt-runtime"), "runtime row");
  expect(JSON.stringify($$(".jwt-tag", runtime).map((tag) => tag.textContent)), JSON.stringify(["Sidecar 未知", "jwt_tool 未知"]), "runtime tags");
});

test("the job list shows the project's jobs and opens the first one", { theme: "light" }, async () => {
  await mountView(fakeHost(), WORKSPACE_CONTEXT);
  const select = await waitFor(() => $(".jwt-job-select"), "job select");
  expect(select.disabled, false, "job select enabled");
  expect(select.options.length, 1, "jobs listed");
  expect(select.value, JOB_ID, "first job opened");
  expect($(".jwt-empty").hidden, true, "empty state hidden");
  expect($$("table.jwt-tests tbody tr").length, 4, "test matrix of the opened job");
});

test("a tool result with only text content is read as its JSON", { theme: "light" }, async () => {
  const textOnly = { content: [{ type: "text", text: JSON.stringify({ items: [{ job_id: JOB_ID, status: "completed" }] }) }], isError: false };
  await mountView(fakeHost({ "xsec.jwt-analysis.jobs.list": () => textOnly }), WORKSPACE_CONTEXT);
  const select = await waitFor(() => $(".jwt-job-select"), "job select");
  expect(select.value, JOB_ID, "job read from the text part");
});

test("a failing tool call shows the tool's message in the notice", { theme: "light" }, async () => {
  const failing = { content: [{ type: "text", text: "分析服务暂不可用" }], isError: true };
  await mountView(fakeHost({ "xsec.jwt-analysis.jobs.list": () => failing }), WORKSPACE_CONTEXT).then(
    () => { throw new Error("mount resolved for a failing tool call"); },
    (error) => expect(error.message, "分析服务暂不可用", "mount rejects with the tool message"),
  );
  expect($(".jwt-notice").textContent, "读取 JWT 分析任务失败：分析服务暂不可用", "notice text");
});

test("a failing report call shows its error in the report view", { theme: "light" }, async () => {
  const failing = { content: [{ type: "text", text: "报告生成失败" }], isError: true };
  await mountView(fakeHost({ "xsec.jwt-analysis.report": () => failing }), WORKSPACE_CONTEXT);
  openReport();
  const notice = await waitFor(() => $$(".jwt-notice").find((node) => node.textContent.startsWith("读取 JWT 报告失败")), "report failure notice");
  expect(notice.textContent, "读取 JWT 报告失败：报告生成失败", "report failure text");
});

test("a failing evidence call keeps its error in the evidence view through a poll", { theme: "light" }, async () => {
  const failing = { content: [{ type: "text", text: "证据已过期" }], isError: true };
  await mountView(fakeHost({ "xsec.jwt-analysis.evidence.get": () => failing }), WORKSPACE_CONTEXT);
  const row = $$("table.jwt-tests tbody tr").find((node) => node.firstElementChild.textContent === "weak-secret");
  row.querySelector("button").click();
  const failure = () => $$(".jwt-notice").find((node) => node.textContent.startsWith("读取脱敏证据失败"));
  await waitFor(failure, "evidence failure notice");
  // Longer than one poll (POLL_INTERVAL_MS is 2500 in index.js); each poll clears the refresh notice.
  await sleep(2800);
  expect(failure()?.textContent, "读取脱敏证据失败：证据已过期", "evidence failure text after a poll");
});

test("host dark mode sets the native colour scheme even under a light system scheme", { theme: "dark", scheme: "light" }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  expect(document.documentElement.style.colorScheme, "dark", "inline colour scheme");
  expect(getComputedStyle(document.documentElement).colorScheme, "dark", "computed colour scheme");
});

test("without a host mode the native colour scheme follows the system", { theme: null, scheme: "dark" }, async () => {
  await mountView(fakeHost(), SETTINGS_CONTEXT);
  expect(document.documentElement.style.colorScheme, "", "no inline colour scheme");
});

test("a host mode change reaches the open view, and dispose releases it", { theme: "light" }, async () => {
  const { frontend } = await mountView(fakeHost(), SETTINGS_CONTEXT);
  expect(document.documentElement.style.colorScheme, "light", "light at mount");
  document.documentElement.style.setProperty("--xsec-color-mode", "dark");
  await waitFor(() => document.documentElement.style.colorScheme === "dark", "dark after the host switches");
  frontend.dispose();
  expect(document.documentElement.style.colorScheme, "", "colour scheme released on dispose");
});

test("workspace recycle restores selected job, matrix filters, evidence, report and scroll", { theme: "light" }, async () => {
  const twoJobs = {
    "xsec.jwt-analysis.jobs.list": () => toolResult({ items: [{ job_id: JOB_ID, status: "completed" }, { job_id: "job-2", status: "completed" }] }),
    "xsec.jwt-analysis.jobs.get": (params) => toolResult(job({ job_id: params.job_id })),
    "xsec.jwt-analysis.report": (params) => toolResult({ report: `# JWT 分析报告 ${params.job_id}\n\n已恢复报告` }),
  };
  const firstHost = hostWithState(twoJobs);
  const { frontend } = await mountView(firstHost, WORKSPACE_CONTEXT);
  pick($(".jwt-job-select"), "job-2");
  await waitFor(() => firstHost.calls.some((call) => call.method === "xsec.jwt-analysis.jobs.get" && call.params.job_id === "job-2"), "job-2 loaded");
  pick($('select[aria-label="状态"]'), "candidate");
  pick($('select[aria-label="严重性"]'), "medium");
  pick($('select[aria-label="算法"]'), "RS256");
  typeInto($('input[aria-label="CVE"]'), "2015");
  $$("table.jwt-tests tbody tr")[0].querySelector("button").click();
  await waitFor(() => cardByTitle("脱敏证据"), "evidence opened");
  openReport();
  await waitFor(() => $(".jwt-markdown"), "report opened");
  window.scrollTo(0, 120);
  const snapshot = JSON.parse(JSON.stringify(frontend.serializeState()));
  expect(snapshot.selectedJobId, "job-2", "serialized job");
  expect(snapshot.evidenceId, "ev-2", "serialized evidence");
  expect(snapshot.reportOpen, true, "serialized reportOpen");
  frontend.dispose();
  window.scrollTo(0, 0);

  const secondHost = hostWithState(twoJobs, snapshot);
  await mountView(secondHost, WORKSPACE_CONTEXT);
  expect($(".jwt-job-select").value, "job-2", "restored selected job");
  expect($('select[aria-label="状态"]').value, "candidate", "restored status filter");
  expect($('select[aria-label="严重性"]').value, "medium", "restored severity filter");
  expect($('select[aria-label="算法"]').value, "RS256", "restored algorithm filter");
  expect($('input[aria-label="CVE"]').value, "2015", "restored CVE filter");
  expect(JSON.stringify($$("table.jwt-tests tbody tr").map((row) => row.firstElementChild.textContent)), JSON.stringify(["alg-none"]), "filtered matrix rows");
  const restoredEvidence = await waitFor(() => cardByTitle("脱敏证据"), "restored evidence");
  expect(restoredEvidence.querySelector(".jwt-card-subtitle").textContent, "ev-2", "restored evidence id");
  const restoredReport = await waitFor(() => cardByTitle("JWT 分析报告"), "restored report");
  expect(restoredReport.querySelector(".jwt-card-subtitle").textContent, "job-2", "restored report job");
  expect(window.scrollY > 0, true, "restored scroll position");
});

test("settings recycle restores unsaved draft, excludes private keys, and clears on save", { theme: "light" }, async () => {
  const firstHost = hostWithState();
  const { frontend } = await mountView(firstHost, SETTINGS_CONTEXT);
  expect(frontend.serializeState(), undefined, "clean settings has no draft");
  typeInto(fieldInput("主动请求速率（每分钟）"), "42");
  typeInto(fieldInput("自定义字典路径，每行一个"), "/tmp/words.txt");
  typeInto(fieldInput("RS/HS 混淆测试公钥（PEM，可选）"), "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----");
  expect(frontend.serializeState().draftFields.publicKey, "", "private key never enters snapshot");
  typeInto(fieldInput("RS/HS 混淆测试公钥（PEM，可选）"), "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----");
  expect(firstHost.stateUpdates.at(-1)?.dirty, true, "dirty flag set on edit");
  const snapshot = JSON.parse(JSON.stringify(frontend.serializeState()));
  frontend.dispose();

  const secondHost = hostWithState({}, snapshot);
  const { frontend: restored } = await mountView(secondHost, SETTINGS_CONTEXT);
  expect(fieldInput("主动请求速率（每分钟）").value, "42", "restored rate draft");
  expect(fieldInput("自定义字典路径，每行一个").value, "/tmp/words.txt", "restored paths draft");
  expect(fieldInput("RS/HS 混淆测试公钥（PEM，可选）").value.includes("BEGIN PUBLIC KEY"), true, "restored public key draft");
  $("button.primary").click();
  await waitFor(() => shownNode(".jwt-saved"), "saved confirmation");
  expect(restored.serializeState(), undefined, "draft cleared after save");
  expect(secondHost.stateUpdates.at(-1)?.dirty, false, "dirty cleared after save");
});

test("workspace recycle falls back cleanly when restored job or evidence no longer exists", { theme: "light" }, async () => {
  const stale = {
    version: 1,
    kind: "workspace",
    projectId: "demo-project",
    selectedJobId: "job-deleted",
    filters: { status: "all", severity: "all", algorithm: "all", cve: "" },
    evidenceId: "ev-deleted",
    reportOpen: false,
    scrollTop: 0,
  };
  await mountView(hostWithState({}, stale), WORKSPACE_CONTEXT);
  expect($(".jwt-job-select").value, JOB_ID, "falls back to existing job");
  expect(cardByTitle("脱敏证据"), null, "missing evidence not opened");
});

test("info static results stay out of candidates and job error is shown in summary", { theme: "light" }, async () => {
  const infoTests = [
    ...structuredClone(TESTS),
    { test_id: "timestamps", token_fingerprint: "tok-hs", status: "info", severity: "informational", cve: null,
      confidence: "low", details: { claims: { exp: 4102444800 } } },
  ];
  await mountView(fakeHost({
    "xsec.jwt-analysis.jobs.get": () => toolResult(job({
      status: "error",
      error: "JWT header is not valid UTF-8 JSON",
      summary: { vulnerable: 1, candidate: 1, not_vulnerable: 1, info: 1, not_run: 1 },
      tests: infoTests,
    })),
  }), WORKSPACE_CONTEXT);
  const summary = cardByTitle("任务概览");
  expect($(".jwt-notice", summary)?.textContent, "JWT header is not valid UTF-8 JSON", "top-level job error notice");
  const candidates = cardByTitle("候选发现");
  const candidateIds = $$(".jwt-row-main b", candidates).map((node) => node.textContent);
  expect(candidateIds.includes("timestamps"), false, "info result excluded from candidates");
  pick($('select[aria-label="状态"]'), "info");
  const matrixRows = $$("table.jwt-tests tbody tr", cardByTitle("安全测试矩阵")).map((row) => row.firstElementChild.textContent);
  expect(JSON.stringify(matrixRows), JSON.stringify(["timestamps"]), "info status filter shows timestamps");
});

async function runCase(name) {
  const entry = CASES.find((candidate) => candidate.name === name);
  if (!entry) return { name, ok: false, error: "unknown case" };
  try {
    applyTheme(entry.theme);
    await withTimeout(entry.body(), 30000, name);
    return { name, ok: true };
  } catch (error) {
    return { name, ok: false, error: error?.message || String(error) };
  } finally {
    cleanup();
    applyTheme(undefined);
  }
}

// Used by run.mjs for the screenshots: mounts one view under one host theme and returns the
// page height so the capture can cover the whole view.
async function setupView(view, theme) {
  applyTheme(theme);
  if (view === "settings") {
    await mountView(fakeHost(), SETTINGS_CONTEXT);
  } else if (view === "report-error") {
    const failing = { content: [{ type: "text", text: "报告生成失败" }], isError: true };
    await mountView(fakeHost({ "xsec.jwt-analysis.report": () => failing }), WORKSPACE_CONTEXT);
    openReport();
    await waitFor(() => $$(".jwt-notice").find((node) => node.textContent.startsWith("读取 JWT 报告失败")), "report failure notice");
  } else if (view === "evidence-error") {
    const failing = { content: [{ type: "text", text: "证据已过期" }], isError: true };
    await mountView(fakeHost({ "xsec.jwt-analysis.evidence.get": () => failing }), WORKSPACE_CONTEXT);
    $$("table.jwt-tests tbody tr").find((node) => node.firstElementChild.textContent === "weak-secret").querySelector("button").click();
    await waitFor(() => $$(".jwt-notice").find((node) => node.textContent.startsWith("读取脱敏证据失败")), "evidence failure notice");
  } else {
    await mountView(fakeHost(), WORKSPACE_CONTEXT);
    if (view === "report") {
      openReport();
      await waitFor(() => $(".jwt-markdown"), "report preview");
    }
  }
  return Math.max(DEFAULT_VIEWPORT.height, Math.ceil(document.documentElement.scrollHeight));
}

window.jwtFrontendTests = {
  cases: CASES.map(({ name, scheme, viewport }) => ({ name, scheme, viewport })),
  run: runCase,
  setupView,
};
