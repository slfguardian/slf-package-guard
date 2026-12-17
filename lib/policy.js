"use strict";
// Optional policy file .slf-package-guard.json
const fs = require("fs");
const path = require("path");

const POLICY_FILE = ".slf-package-guard.json";
const KNOWN_KEYS = new Set(["allow", "deny", "failOn", "minReleaseAgeDays"]);
const FAIL_VALUES = new Set(["block", "review", "warn", "never"]);

class PolicyError extends Error {}

function loadPolicy(cwd) {
  const file = path.join(cwd, POLICY_FILE);
  if (!fs.existsSync(file)) return { policy: { allow: [], deny: [], minReleaseAgeDays: 0 }, found: false };
  let j;
  try {
    j = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    throw new PolicyError(`invalid JSON in ${POLICY_FILE}: ${e.message}`);
  }
  if (!j || typeof j !== "object" || Array.isArray(j)) throw new PolicyError(`${POLICY_FILE} must be a JSON object`);
  for (const k of Object.keys(j)) {
    if (!KNOWN_KEYS.has(k)) throw new PolicyError(`unknown key "${k}" in ${POLICY_FILE} (allowed: allow, deny, failOn, minReleaseAgeDays)`);
  }
  const strList = (v, name) => {
    if (v === undefined) return [];
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x.trim())) {
      throw new PolicyError(`${POLICY_FILE}: "${name}" must be an array of non-empty strings`);
    }
    return v.map((x) => x.trim().toLowerCase());
  };
  const allow = strList(j.allow, "allow");
  const deny = strList(j.deny, "deny");
  let failOn;
  if (j.failOn !== undefined) {
    if (typeof j.failOn !== "string" || !FAIL_VALUES.has(j.failOn.toLowerCase())) {
      throw new PolicyError(`${POLICY_FILE}: "failOn" must be one of block, review, warn, never`);
    }
    failOn = j.failOn.toLowerCase();
  }
  let minReleaseAgeDays = 0;
  if (j.minReleaseAgeDays !== undefined) {
    if (typeof j.minReleaseAgeDays !== "number" || !Number.isFinite(j.minReleaseAgeDays) || j.minReleaseAgeDays < 0 || j.minReleaseAgeDays > 3650) {
      throw new PolicyError(`${POLICY_FILE}: "minReleaseAgeDays" must be a number between 0 and 3650`);
    }
    minReleaseAgeDays = j.minReleaseAgeDays;
  }
  return { policy: { allow, deny, failOn, minReleaseAgeDays }, found: true };
}

// Entry forms: "name", "npm:name", "pypi:name@1.2.3", "name@1.2.3"
function entryMatches(pkg, entry) {
  const e = String(entry).toLowerCase();
  let eco = null;
  let rest = e;
  const ci = e.indexOf(":");
  if (ci > 0) { eco = e.slice(0, ci); rest = e.slice(ci + 1); }
  let name = rest;
  let version = null;
  const at = rest.lastIndexOf("@");
  if (at > 0) { name = rest.slice(0, at); version = rest.slice(at + 1); }
  if (eco && eco !== String(pkg.ecosystem).toLowerCase()) return false;
  if (name !== String(pkg.name).toLowerCase()) return false;
  if (version && String(pkg.version || "").toLowerCase() !== version) return false;
  return true;
}

function isAllowed(pkg, policy) {
  return (policy.allow || []).some((e) => entryMatches(pkg, e));
}
function isDenied(pkg, policy) {
  return (policy.deny || []).some((e) => entryMatches(pkg, e));
}

// Extract a release date from an API result, if the API returns one.
function releaseDateOf(result) {
  const cands = [
    result && result.released_at, result && result.published_at, result && result.upload_time, result && result.version_created,
    result && result.facts && result.facts.released_at, result && result.facts && result.facts.published_at,
    result && result.facts && result.facts.version_created, result && result.facts && result.facts.latest_published_at,
    result && result.facts && result.facts.created_at,
  ];
  for (const c of cands) {
    if (typeof c === "string" && c.trim()) {
      const t = Date.parse(c);
      if (Number.isFinite(t)) return t;
    }
    if (typeof c === "number" && Number.isFinite(c)) return c > 1e12 ? c : c * 1000;
  }
  return null;
}

module.exports = { POLICY_FILE, PolicyError, loadPolicy, entryMatches, isAllowed, isDenied, releaseDateOf };
