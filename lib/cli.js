"use strict";
// slf-package-guard CLI — check npm/PyPI dependencies with the SLF Guardian API.
const fs = require("fs");
const path = require("path");
const { parseManifest, dedupe, readRootManifests } = require("./manifests.js");
const { checkAll } = require("./api.js");
const { loadPolicy, isAllowed, isDenied, releaseDateOf, PolicyError } = require("./policy.js");
const { newDepsFromBase } = require("./git.js");
const formats = require("./formats.js");

const DEFAULT_API = "https://slfguardian.com";
const FAIL_ON_VALUES = new Set(["block", "review", "warn", "never"]);
const FORMAT_VALUES = new Set(["text", "json", "sarif", "cyclonedx"]);

const HELP = `slf-package-guard — supply-chain check for npm and PyPI dependencies

Usage:
  slf-package-guard check [options]

Options:
  --base <git-ref>            only deps added/changed vs <git-ref> (CI mode)
  --fail-on block|review|warn|never   fail threshold (default: block, or policy failOn)
  --format text|json|sarif|cyclonedx  output format (default: text)
  --output <file>             write the report to a file
  --max <n>                   max packages to check (default: 200)
  --api-url <url>             API base URL (default: https://slfguardian.com)
  -h, --help                  show this help
  -v, --version               show version

Environment:
  SLF_GUARDIAN_API_KEY        API key (free key: POST https://slfguardian.com/v1/keys)

Policy file (optional): .slf-package-guard.json
  { "allow": ["name", "npm:name@1.2.3"], "deny": ["name"], "failOn": "review", "minReleaseAgeDays": 7 }

Exit codes: 0 ok, 1 verdict reached --fail-on, 2 usage/config error.
`;

function parseArgs(argv) {
  const out = { command: null, base: null, failOn: null, format: "text", output: null, apiUrl: null, max: 200, help: false, version: false };
  const args = [...argv];
  if (args.length && !args[0].startsWith("-")) out.command = args.shift();
  while (args.length) {
    const a = args.shift();
    const need = () => {
      if (!args.length) throw new PolicyError(`missing value for ${a}`);
      return args.shift();
    };
    if (a === "-h" || a === "--help") out.help = true;
    else if (a === "-v" || a === "--version") out.version = true;
    else if (a === "--base") out.base = need();
    else if (a === "--fail-on") out.failOn = need().toLowerCase();
    else if (a === "--format") out.format = need().toLowerCase();
    else if (a === "--output") out.output = need();
    else if (a === "--api-url") out.apiUrl = need();
    else if (a === "--max") out.max = Number(need());
    else throw new PolicyError(`unknown option: ${a}`);
  }
  if (out.command && out.command !== "check") throw new PolicyError(`unknown command: ${out.command} (try --help)`);
  if (out.failOn !== null && !FAIL_ON_VALUES.has(out.failOn)) throw new PolicyError(`--fail-on must be one of block, review, warn, never`);
  if (!FORMAT_VALUES.has(out.format)) throw new PolicyError(`--format must be one of text, json, sarif, cyclonedx`);
  if (!Number.isInteger(out.max) || out.max < 1 || out.max > 100000) throw new PolicyError(`--max must be a positive integer`);
  return out;
}

function applyPolicyToResult(pkg, result, policy) {
  const r = { ...result, ecosystem: result.ecosystem || pkg.ecosystem, name: result.name || pkg.name };
  if (pkg.version) r.version = r.version || pkg.version;
  if (pkg.file) { r.file = pkg.file; r.line = pkg.line; }
  r.flags = Array.isArray(r.flags) ? [...r.flags] : [];
  r.advisories = Array.isArray(r.advisories) ? r.advisories : [];
  if (pkg.allowed) {
    r.allowed = true;
    r.verdict = "pass";
    return r;
  }
  if (isDenied(pkg, policy)) {
    r.verdict = "block";
    r.flags.unshift({ id: "policy_deny", sev: "critical", note: "denied by policy (.slf-package-guard.json)" });
  }
  if (policy.minReleaseAgeDays > 0) {
    const t = releaseDateOf(r);
    if (t !== null && Date.now() - t < policy.minReleaseAgeDays * 86400000) {
      if ((formats.RANK[String(r.verdict || "pass").toLowerCase()] ?? 0) < formats.RANK.review) r.verdict = "review";
      r.flags.unshift({ id: "policy_min_release_age", sev: "high", note: `version is younger than minReleaseAgeDays=${policy.minReleaseAgeDays}` });
    }
  }
  r.verdict = String(r.verdict || "pass").toLowerCase();
  if (!(r.verdict in formats.RANK)) r.verdict = "warn";
  return r;
}

async function run(argv, io = {}) {
  const cwd = io.cwd || process.cwd();
  const env = io.env || process.env;
  const stdout = io.stdout || ((s) => process.stdout.write(s));
  const stderr = io.stderr || ((s) => process.stderr.write(s));

  let opts;
  let policy;
  try {
    opts = parseArgs(argv);
    if (opts.version) { stdout(require("../package.json").version + "\n"); return 0; }
    if (opts.help || !opts.command) {
      stdout(HELP);
      return opts.help ? 0 : 2;
    }
    policy = loadPolicy(cwd).policy;
  } catch (e) {
    if (e instanceof PolicyError) { stderr("slf-package-guard: " + e.message + "\n"); return 2; }
    throw e;
  }

  const apiUrl = (opts.apiUrl || env.SLF_API_URL || DEFAULT_API).replace(/\/+$/, "");
  const apiKey = env.SLF_GUARDIAN_API_KEY || "";
  if (!apiKey) {
    stderr("slf-package-guard: SLF_GUARDIAN_API_KEY is not set; skipping the check. Get a free key (500 checks/month) with: curl -s -X POST https://slfguardian.com/v1/keys\n");
    return 0;
  }

  let pkgs;
  try {
    if (opts.base) {
      const { pkgs: changed } = newDepsFromBase(cwd, opts.base);
      pkgs = changed;
    } else {
      pkgs = [];
      for (const m of readRootManifests(cwd)) pkgs = pkgs.concat(parseManifest(m.file, m.text));
    }
  } catch (e) {
    stderr("slf-package-guard: " + e.message + "\n");
    return 2;
  }
  pkgs = dedupe(pkgs);
  if (pkgs.length > opts.max) {
    stderr(`slf-package-guard: ${pkgs.length} packages found, checking the first ${opts.max} (--max).\n`);
    pkgs = pkgs.slice(0, opts.max);
  }

  // Policy: allow skips the API call; deny still queries for details and forces block.
  for (const p of pkgs) {
    if (isAllowed(p, policy)) p.allowed = true;
    else if (isDenied(p, policy)) p.denied = true;
  }
  const toCheck = pkgs.filter((p) => !p.allowed);

  let apiResults = [];
  if (toCheck.length) {
    try {
      apiResults = await checkAll(apiUrl, apiKey, toCheck);
    } catch (e) {
      stderr(`slf-package-guard: check could not complete (${e && e.message ? e.message : e}); not failing the build.\n`);
      return 0;
    }
  }

  const byKey = new Map();
  for (const r of apiResults) {
    if (!r || !r.name) continue;
    byKey.set(String(r.ecosystem || "npm").toLowerCase() + ":" + String(r.name).toLowerCase(), r);
  }
  const results = pkgs.map((p) => {
    if (p.allowed) {
      return applyPolicyToResult(p, { ecosystem: p.ecosystem, name: p.name, verdict: "pass", flags: [], advisories: [], allowed: true }, policy);
    }
    const raw = byKey.get(p.ecosystem.toLowerCase() + ":" + p.name.toLowerCase());
    const base = raw || { ecosystem: p.ecosystem, name: p.name, verdict: "warn", flags: [{ id: "no_api_result", sev: "medium", note: "The API returned no result for this package." }], advisories: [] };
    return applyPolicyToResult(p, base, policy);
  });

  const failOn = opts.failOn || policy.failOn || "block";
  const failRank = failOn === "never" ? 99 : formats.RANK[failOn];
  let worst = 0;
  for (const r of results) {
    if (r.allowed) continue;
    worst = Math.max(worst, formats.RANK[r.verdict] ?? 0);
  }

  const outText = formats.format(opts.format, results, { base: opts.base, failOn });
  if (opts.output) {
    try {
      fs.writeFileSync(path.resolve(cwd, opts.output), outText);
    } catch (e) {
      stderr("slf-package-guard: could not write output file: " + e.message + "\n");
      return 2;
    }
  } else {
    stdout(outText);
  }

  if (worst >= failRank) {
    if (opts.format === "text") stderr(`slf-package-guard: failing: a package verdict reached "${Object.keys(formats.RANK).find((k) => formats.RANK[k] === worst)}" (fail-on=${failOn}).\n`);
    return 1;
  }
  return 0;
}

module.exports = { run, parseArgs, applyPolicyToResult, HELP };
