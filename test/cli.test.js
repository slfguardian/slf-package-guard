"use strict";
// CLI tests: mock API server, temp fixtures, temp git repo. No live network (except optional LIVE=1 smoke).
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const cp = require("node:child_process");

const BIN = path.join(__dirname, "..", "bin", "slf-package-guard.js");

function runCli(args, { cwd, env = {} } = {}) {
  return new Promise((resolve) => {
    const child = cp.spawn(process.execPath, [BIN, ...args], {
      cwd: cwd || process.cwd(),
      env: { ...process.env, SLF_GUARDIAN_API_KEY: "test-key", ...env },
    });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

// Mock API: per package name => verdict. Records requests.
function startMockApi(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      let body = null;
      try { body = JSON.parse(raw || "{}"); } catch (e) {}
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      if (req.method === "POST" && req.url === "/v1/package") {
        const pkgs = Array.isArray(body && body.packages) ? body.packages : [];
        const packages = pkgs.map((p) => handler(p, body));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, checked: packages.length, packages }));
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "not_found" }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ url: `http://127.0.0.1:${server.address().port}`, requests, close: () => new Promise((r) => server.close(() => r())) });
    });
  });
}

function mkTmp(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "slf-cli-"));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

const defaultHandler = (p) => {
  if (p.name === "evil-pkg") return { ecosystem: p.ecosystem, name: p.name, version: p.version, verdict: "block", flags: [{ id: "install_script_network", sev: "critical", note: "Install script downloads remote code" }], advisories: [] };
  if (p.name === "risky-pkg") return { ecosystem: p.ecosystem, name: p.name, version: p.version, verdict: "review", flags: [{ id: "typosquat_risk", sev: "high", note: "Looks like a typo of a popular package" }], advisories: [] };
  if (p.name === "warn-pkg") return { ecosystem: p.ecosystem, name: p.name, version: p.version, verdict: "warn", flags: [{ id: "very_new", sev: "medium", note: "Published last week" }], advisories: [] };
  return { ecosystem: p.ecosystem, name: p.name, version: p.version, verdict: "pass", flags: [], advisories: [] };
};

test("check all deps (npm + PyPI manifests), text output, API call shape", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({
    "package.json": JSON.stringify({ name: "demo", dependencies: { "left-pad": "^1.3.0", "evil-pkg": "^2.0.0" }, devDependencies: { "risky-pkg": "1.0.0" } }, null, 2),
    "requirements.txt": "requests==2.31.0\nwarn-pkg==0.1.0\n",
  });
  const r = await runCli(["check", "--api-url", api.url], { cwd: dir });
  assert.equal(r.code, 1, r.stderr + r.stdout); // block reached default fail-on
  assert.match(r.stdout, /PACKAGE\tVERSION\tVERDICT\tNOTES/);
  assert.match(r.stdout, /npm:evil-pkg\t2\.0\.0\tblock\t/);
  assert.match(r.stdout, /pypi:requests\t2\.31\.0\tpass/);
  assert.match(r.stdout, /Checked 5 package\(s\): 1 block, 1 review, 1 warn, 2 pass/);
  assert.equal(api.requests.length, 1);
  const req = api.requests[0];
  assert.equal(req.headers.authorization, "Bearer test-key");
  assert.equal(req.headers["content-type"], "application/json");
  assert.equal(req.body.packages.length, 5);
  assert.ok(!req.body.packages.some((p) => p.name === "demo")); // meta keys are not deps
});

test("batching: 45 packages are sent in 3 calls of <= 20", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const deps = {};
  for (let i = 0; i < 45; i++) deps["pkg-" + i] = "^1.0.0";
  const dir = mkTmp({ "package.json": JSON.stringify({ dependencies: deps }) });
  const r = await runCli(["check", "--api-url", api.url], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(api.requests.length, 3);
  const sizes = api.requests.map((q) => q.body.packages.length);
  assert.deepEqual(sizes, [20, 20, 5]);
});

test("--fail-on values and --max and --output", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({ "package.json": JSON.stringify({ dependencies: { "left-pad": "^1.3.0", "risky-pkg": "1.0.0" } }) });
  let r = await runCli(["check", "--api-url", api.url, "--fail-on", "never"], { cwd: dir });
  assert.equal(r.code, 0);
  r = await runCli(["check", "--api-url", api.url, "--fail-on", "review"], { cwd: dir });
  assert.equal(r.code, 1);
  r = await runCli(["check", "--api-url", api.url, "--fail-on", "warn"], { cwd: dir });
  assert.equal(r.code, 1);
  const outFile = path.join(dir, "report.json");
  r = await runCli(["check", "--api-url", api.url, "--fail-on", "block", "--format", "json", "--output", outFile], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout, "");
  const j = JSON.parse(fs.readFileSync(outFile, "utf8"));
  assert.equal(j.checked, 2);
  assert.equal(j.results.length, 2);

  const d2 = mkTmp({ "package.json": JSON.stringify({ dependencies: { aaa: "1.0.0", bbb: "1.0.0", ccc: "1.0.0" } }) });
  r = await runCli(["check", "--api-url", api.url, "--max", "2"], { cwd: d2 });
  assert.equal(r.code, 0);
  assert.match(r.stderr, /checking the first 2/);
});

test("formats: json, sarif 2.1.0 and cyclonedx 1.5", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({
    "package.json": JSON.stringify({ dependencies: { "evil-pkg": "^2.0.0", "left-pad": "^1.3.0" } }, null, 2),
    "requirements.txt": "risky-pkg==1.0.0\n",
  });
  let r = await runCli(["check", "--api-url", api.url, "--format", "json"], { cwd: dir });
  assert.equal(r.code, 1);
  let j = JSON.parse(r.stdout);
  assert.equal(j.tool, "slf-package-guard");
  const evil = j.results.find((x) => x.name === "evil-pkg");
  assert.equal(evil.file, "package.json");
  assert.equal(evil.line, 3);

  r = await runCli(["check", "--api-url", api.url, "--format", "sarif"], { cwd: dir });
  assert.equal(r.code, 1);
  const sarif = JSON.parse(r.stdout);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  const results = sarif.runs[0].results;
  assert.equal(results.length, 2); // block + review (pass omitted)
  const blockRes = results.find((x) => x.ruleId === "install_script_network");
  assert.ok(blockRes);
  assert.equal(blockRes.level, "error");
  assert.equal(blockRes.locations[0].physicalLocation.artifactLocation.uri, "package.json");
  assert.equal(blockRes.locations[0].physicalLocation.region.startLine, 3);
  const reviewRes = results.find((x) => x.level === "warning");
  assert.equal(reviewRes.locations[0].physicalLocation.artifactLocation.uri, "requirements.txt");
  assert.ok(sarif.runs[0].tool.driver.rules.some((x) => x.id === "install_script_network"));

  r = await runCli(["check", "--api-url", api.url, "--format", "cyclonedx"], { cwd: dir });
  const cdx = JSON.parse(r.stdout);
  assert.equal(cdx.bomFormat, "CycloneDX");
  assert.equal(cdx.specVersion, "1.5");
  const comp = cdx.components.find((c) => c.name === "evil-pkg");
  assert.equal(comp.properties.find((p) => p.name === "slfguardian:verdict").value, "block");
  assert.match(comp.properties.find((p) => p.name === "slfguardian:flags").value, /install_script_network/);
  assert.match(comp.purl, /^pkg:npm\/evil-pkg@/);
  const pypi = cdx.components.find((c) => c.name === "risky-pkg");
  assert.match(pypi.purl, /^pkg:pypi\/risky-pkg@/);
});

test("--base <git-ref> only checks deps added or changed vs the ref", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({});
  const g = (...args) => {
    const r = cp.spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  g("init", "-q");
  g("config", "user.email", "test@example.com");
  g("config", "user.name", "Test");
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { "left-pad": "^1.3.0", "same-pkg": "1.0.0" } }, null, 2));
  g("add", "-A");
  g("commit", "-q", "-m", "base");
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ dependencies: { "left-pad": "^1.4.0", "same-pkg": "1.0.0", "new-pkg": "^2.0.0" } }, null, 2));
  g("add", "-A");
  g("commit", "-q", "-m", "head");

  const r = await runCli(["check", "--api-url", api.url, "--base", "HEAD~1", "--fail-on", "never"], { cwd: dir });
  assert.equal(r.code, 0, r.stderr + r.stdout);
  const sent = api.requests.flatMap((q) => q.body.packages).map((p) => p.name).sort();
  assert.deepEqual(sent, ["left-pad", "new-pkg"]); // changed + added; unchanged same-pkg not checked
  const lp = api.requests[0].body.packages.find((p) => p.name === "left-pad");
  assert.equal(lp.version, "1.4.0");
});

test("policy file: allow, deny, failOn, minReleaseAgeDays, unknown key", async (t) => {
  const api = await startMockApi((p) => {
    if (p.name === "fresh-pkg") return { ...defaultHandler(p), released_at: new Date().toISOString() };
    if (p.name === "old-pkg") return { ...defaultHandler(p), released_at: "2020-01-01T00:00:00Z" };
    return defaultHandler(p);
  });
  t.after(() => api.close());
  const dir = mkTmp({
    "package.json": JSON.stringify({ dependencies: { "allowed-pkg": "1.0.0", "denied-pkg": "1.0.0", "left-pad": "1.0.0" } }),
    ".slf-package-guard.json": JSON.stringify({ allow: ["allowed-pkg"], deny: ["npm:denied-pkg"], failOn: "never", minReleaseAgeDays: 7 }),
  });
  let r = await runCli(["check", "--api-url", api.url], { cwd: dir });
  assert.equal(r.code, 0, r.stderr + r.stdout); // policy failOn never
  const sent = api.requests.flatMap((q) => q.body.packages).map((p) => p.name);
  assert.ok(!sent.includes("allowed-pkg"), "allowed package must not be sent to the API");
  assert.match(r.stdout, /npm:allowed-pkg\t1\.0\.0\tallowed\t/);
  assert.match(r.stdout, /npm:denied-pkg\t1\.0\.0\tblock\t.*denied by policy/);
  assert.match(r.stdout, /1 allowed by policy/);

  // CLI flag overrides policy failOn
  r = await runCli(["check", "--api-url", api.url, "--fail-on", "block"], { cwd: dir });
  assert.equal(r.code, 1);

  // minReleaseAgeDays: fresh version raised to review
  const d2 = mkTmp({
    "package.json": JSON.stringify({ dependencies: { "fresh-pkg": "1.0.0", "old-pkg": "1.0.0" } }),
    ".slf-package-guard.json": JSON.stringify({ failOn: "never", minReleaseAgeDays: 7 }),
  });
  r = await runCli(["check", "--api-url", api.url], { cwd: d2 });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /npm:fresh-pkg\t1\.0\.0\treview\t.*minReleaseAgeDays/);
  assert.match(r.stdout, /npm:old-pkg\t1\.0\.0\tpass/);

  // unknown key -> exit 2
  const d3 = mkTmp({ "package.json": "{}", ".slf-package-guard.json": JSON.stringify({ bogus: 1 }) });
  r = await runCli(["check", "--api-url", api.url], { cwd: d3 });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /unknown key "bogus"/);
  // invalid JSON -> exit 2
  const d4 = mkTmp({ "package.json": "{}", ".slf-package-guard.json": "{not json" });
  r = await runCli(["check", "--api-url", api.url], { cwd: d4 });
  assert.equal(r.code, 2);
});

test("no API key: warning line, exit 0, no request", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({ "package.json": JSON.stringify({ dependencies: { "evil-pkg": "1.0.0" } }) });
  const r = await runCli(["check", "--api-url", api.url], { cwd: dir, env: { SLF_GUARDIAN_API_KEY: "" } });
  assert.equal(r.code, 0);
  assert.match(r.stderr, /SLF_GUARDIAN_API_KEY is not set/);
  assert.match(r.stderr, /https:\/\/slfguardian\.com\/v1\/keys/);
  assert.equal(api.requests.length, 0);
  assert.equal(r.stdout, "");
});

test("API failure / 402 / unreachable: warning + exit 0 (fail-open)", async (t) => {
  const dir = mkTmp({ "package.json": JSON.stringify({ dependencies: { "evil-pkg": "1.0.0" } }) });
  let r = await runCli(["check", "--api-url", "http://127.0.0.1:1"], { cwd: dir });
  assert.equal(r.code, 0);
  assert.match(r.stderr, /not failing the build/);

  const srv = http.createServer((req, res) => { res.writeHead(402, { "content-type": "application/json" }); res.end("{}"); });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
  t.after(() => new Promise((ok) => srv.close(() => ok())));
  r = await runCli(["check", "--api-url", `http://127.0.0.1:${srv.address().port}`], { cwd: dir });
  assert.equal(r.code, 0);
  assert.match(r.stderr, /payment_required/);
});

test("usage errors exit 2", async () => {
  let r = await runCli(["check", "--nope"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /unknown option/);
  r = await runCli(["frobnicate"]);
  assert.equal(r.code, 2);
  r = await runCli(["check", "--format", "xml"]);
  assert.equal(r.code, 2);
  r = await runCli(["check", "--fail-on", "sometimes"]);
  assert.equal(r.code, 2);
  r = await runCli(["check", "--max", "0"]);
  assert.equal(r.code, 2);
  r = await runCli(["--help"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /Usage:/);
  r = await runCli(["--version"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /^\d+\.\d+\.\d+/);
});

test("no manifests: checked 0 packages, exit 0", async (t) => {
  const api = await startMockApi(defaultHandler);
  t.after(() => api.close());
  const dir = mkTmp({ "README.md": "nothing here" });
  const r = await runCli(["check", "--api-url", api.url], { cwd: dir });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(api.requests.length, 0);
  assert.match(r.stdout, /Checked 0 package\(s\)/);
});

test("LIVE=1 optional smoke test against the real API (<= 20 live checks)", { skip: !process.env.LIVE }, async () => {
  const kr = await fetch("https://slfguardian.com/v1/keys", { method: "POST" });
  assert.equal(kr.ok, true, "could not create a free key");
  const kj = await kr.json();
  const key = kj.api_key || kj.key || (kj.data && kj.data.key);
  assert.ok(key, "no key in /v1/keys response");
  const dir = mkTmp({ "package.json": JSON.stringify({ dependencies: { "left-pad": "1.3.0" } }) });
  const r = await runCli(["check", "--api-url", "https://slfguardian.com"], { cwd: dir, env: { SLF_GUARDIAN_API_KEY: key } });
  assert.equal(r.code, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /npm:left-pad/);
});
