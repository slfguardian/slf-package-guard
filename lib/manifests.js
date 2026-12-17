"use strict";
// Manifest parsing shared by the CLI. Behaviour matches the GitHub Action (package-guard/dist/index.js).
const fs = require("fs");
const path = require("path");

const MANIFEST_RE = /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)$/;
const NPM_DEP_KEYS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const NPM_META = new Set(["name", "version", "description", "main", "module", "types", "license", "author", "homepage", "repository", "bugs", "type", "private", "scripts", "engines", "bin", "exports", "keywords", "files", "packageManager", "sideEffects", "browser", "funding", "workspaces"]);
const SPEC_SKIP_RE = /^(https?:|git\+|git:|file:|workspace:|link:|npm:|github:|[\w.-]+\/[\w.-]+#?)/;

function isManifestFile(file) {
  return MANIFEST_RE.test(String(file || ""));
}

function lineOf(text, needle) {
  const lines = String(text || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function pkgsFromPackageJsonText(text, file) {
  const out = [];
  let j = null;
  try { j = JSON.parse(text || "{}"); } catch (e) { j = null; }
  if (j && typeof j === "object") {
    for (const k of NPM_DEP_KEYS) {
      const deps = j[k] && typeof j[k] === "object" ? j[k] : {};
      for (const [name, spec0] of Object.entries(deps)) {
        const spec = String(spec0 || "");
        if (SPEC_SKIP_RE.test(spec)) continue;
        const version = spec.replace(/^[\^~>=<\s]+/, "").split(/\s|\|/)[0];
        out.push({ ecosystem: "npm", name, version: /^\d/.test(version) ? version : undefined, file, line: lineOf(text, '"' + name + '"') });
      }
    }
    return out;
  }
  // Fallback: scan quoted "name": "spec" pairs across lines.
  const re = /"(@?[A-Za-z0-9][A-Za-z0-9._\/-]*)"\s*:\s*"([^"]*)"/g;
  let m;
  const lines = String(text || "").split("\n");
  lines.forEach((ln, i) => {
    let mm;
    const r = new RegExp(re.source, "g");
    while ((mm = r.exec(ln)) !== null) {
      const name = mm[1], spec = mm[2] || "";
      if (NPM_META.has(name) || SPEC_SKIP_RE.test(spec)) continue;
      const version = spec.replace(/^[\^~>=<\s]+/, "").split(/\s|\|/)[0];
      out.push({ ecosystem: "npm", name, version: /^\d/.test(version) ? version : undefined, file, line: i + 1 });
    }
  });
  return out;
}

function pkgsFromRequirements(text, file) {
  const out = [];
  const lines = String(text || "").split("\n");
  lines.forEach((raw, i) => {
    let l = raw.replace(/#.*$/, "").trim();
    if (!l || l.startsWith("-") || l.startsWith("git+") || l.includes("://")) return;
    const m = l.match(/^([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(?:==\s*([A-Za-z0-9._]+))?/);
    if (m) out.push({ ecosystem: "pypi", name: m[1], version: m[2], file, line: i + 1 });
  });
  return out;
}

function pkgsFromPyproject(text, file) {
  const out = [];
  const lines = String(text || "").split("\n");
  lines.forEach((raw, i) => {
    const l = raw.replace(/#.*$/, "").trim();
    if (!l) return;
    let m = l.match(/^"?([A-Za-z0-9._-]+)"?\s*=\s*"([^"]*)"/);
    if (m && !["python", "name", "version", "description"].includes(m[1].toLowerCase())) {
      const v = (m[2] || "").replace(/^[\^~>=<\s]+/, "");
      out.push({ ecosystem: "pypi", name: m[1], version: /^\d/.test(v) ? v : undefined, file, line: i + 1 });
      return;
    }
    m = l.match(/"([A-Za-z0-9._-]+)\s*(?:==|>=|~=)\s*([A-Za-z0-9._]+)"/);
    if (m) out.push({ ecosystem: "pypi", name: m[1], version: m[2], file, line: i + 1 });
  });
  return out;
}

function pkgsFromPipfile(text, file) {
  const out = [];
  let section = "";
  const lines = String(text || "").split("\n");
  lines.forEach((raw, i) => {
    const l = raw.replace(/#.*$/, "").trim();
    if (!l) return;
    const sec = l.match(/^\[([^\]]+)\]$/);
    if (sec) { section = sec[1].toLowerCase(); return; }
    if (section !== "packages" && section !== "dev-packages") return;
    const m = l.match(/^"?([A-Za-z0-9._-]+)"?\s*=\s*"([^"]*)"/);
    if (!m) return;
    const v = (m[2] || "").replace(/^==/, "").replace(/^[\^~>=<\s]+/, "");
    out.push({ ecosystem: "pypi", name: m[1], version: /^\d/.test(v) ? v : undefined, file, line: i + 1 });
  });
  return out;
}

function parseManifest(file, text) {
  if (/package\.json$/.test(file)) return pkgsFromPackageJsonText(text, file);
  if (/requirements[\w.-]*\.txt$/.test(file)) return pkgsFromRequirements(text, file);
  if (/Pipfile$/.test(file)) return pkgsFromPipfile(text, file);
  return pkgsFromPyproject(text, file);
}

function dedupe(pkgs) {
  const seen = new Set();
  const list = [];
  for (const p of pkgs) {
    if (!p.name) continue;
    const k = p.ecosystem + ":" + p.name.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    const o = { ecosystem: p.ecosystem, name: p.name };
    if (p.version) o.version = p.version;
    if (p.file) o.file = p.file;
    if (p.line) o.line = p.line;
    if (p.allowed) o.allowed = true;
    if (p.denied) o.denied = true;
    list.push(o);
  }
  return list;
}

// All root-level manifest files of the current directory (check without --base).
function readRootManifests(cwd) {
  let entries = [];
  try { entries = fs.readdirSync(cwd); } catch (e) { return []; }
  const out = [];
  for (const f of entries.sort()) {
    if (!/^(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)$/.test(f)) continue;
    const full = path.join(cwd, f);
    try {
      const st = fs.statSync(full);
      if (!st.isFile() || st.size > 2 * 1024 * 1024) continue;
      out.push({ file: f, text: fs.readFileSync(full, "utf8") });
    } catch (e) {}
  }
  return out;
}

module.exports = {
  MANIFEST_RE, isManifestFile, parseManifest, dedupe, readRootManifests,
  pkgsFromPackageJsonText, pkgsFromRequirements, pkgsFromPyproject, pkgsFromPipfile,
};
