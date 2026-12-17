"use strict";
// Output formatters: text, json, sarif (2.1.0), cyclonedx (1.5).
const RANK = { pass: 0, warn: 1, review: 2, block: 3 };
const TOOL_NAME = "SLF Guardian Package Guard";
const TOOL_VERSION = require("../package.json").version;

function reasonsOf(r) {
  const notes = [];
  if (r.suggestion) notes.push("did you mean " + r.suggestion + "?");
  for (const f of r.flags || []) notes.push(f.note || f.id || "flag");
  for (const a of r.advisories || []) notes.push(((a.id || "") + " " + (a.summary || "")).trim());
  return notes;
}

function pctEncodeName(ecosystem, name) {
  if (ecosystem === "npm" && name.startsWith("@")) return name.replace("/", "%2F");
  return encodeURIComponent(name);
}

function purlOf(r) {
  const eco = r.ecosystem === "pypi" ? "pypi" : "npm";
  const name = pctEncodeName(eco, String(r.name || ""));
  const ver = r.version ? "@" + encodeURIComponent(String(r.version)) : "";
  return `pkg:${eco}/${name}${ver}`;
}

function formatText(results, meta) {
  const lines = [];
  lines.push("PACKAGE\tVERSION\tVERDICT\tNOTES");
  for (const r of results) {
    const v = r.allowed ? "allowed" : (r.verdict || "pass");
    const notes = reasonsOf(r).join("; ").replace(/\s+/g, " ").slice(0, 200);
    lines.push(`${r.ecosystem}:${r.name}\t${r.version || "-"}\t${v}\t${notes || "-"}`);
  }
  const counts = { block: 0, review: 0, warn: 0, pass: 0, allowed: 0 };
  for (const r of results) {
    if (r.allowed) { counts.allowed += 1; continue; }
    const v = String(r.verdict || "pass").toLowerCase();
    counts[v] = (counts[v] || 0) + 1;
  }
  lines.push(`Checked ${results.length} package(s): ${counts.block} block, ${counts.review} review, ${counts.warn} warn, ${counts.pass} pass${counts.allowed ? `, ${counts.allowed} allowed by policy` : ""}.`);
  return lines.join("\n") + "\n";
}

function formatJson(results, meta) {
  return JSON.stringify({
    tool: "slf-package-guard",
    version: TOOL_VERSION,
    checked: results.length,
    results,
    meta: { base: meta.base || null, fail_on: meta.failOn || null },
  }, null, 2) + "\n";
}

function sarifLevel(verdict) {
  if (verdict === "block") return "error";
  if (verdict === "review") return "warning";
  return "note";
}

function formatSarif(results, meta) {
  const ruleIds = new Map();
  const out = [];
  for (const r of results) {
    if (r.allowed) continue;
    const v = String(r.verdict || "pass").toLowerCase();
    if (v === "pass" || !RANK[v]) continue;
    const ids = [];
    for (const f of r.flags || []) if (f && f.id) ids.push(String(f.id));
    for (const a of r.advisories || []) if (a && a.id) ids.push(String(a.id));
    if (!ids.length) ids.push("slf-" + v);
    for (const id of ids) if (!ruleIds.has(id)) ruleIds.set(id, { id, shortDescription: { text: id } });
    const notes = reasonsOf(r);
    out.push({
      ruleId: ids[0],
      level: sarifLevel(v),
      message: { text: `${r.ecosystem}:${r.name}${r.version ? "@" + r.version : ""} verdict ${v}${notes.length ? ": " + notes.join("; ") : ""}`.slice(0, 1000) },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: r.file || "package.json" },
          region: { startLine: Math.max(1, Number(r.line) || 1) },
        },
      }],
      properties: { verdict: v, ecosystem: r.ecosystem, package: r.name, version: r.version || null },
    });
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: TOOL_NAME, version: TOOL_VERSION, informationUri: "https://slfguardian.com/api", rules: [...ruleIds.values()] } },
      results: out,
    }],
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}

function formatCycloneDx(results) {
  const components = results.map((r, i) => {
    const flags = [...(r.flags || []).map((f) => f && f.id).filter(Boolean), ...(r.advisories || []).map((a) => a && a.id && "advisory:" + a.id).filter(Boolean)];
    const comp = {
      "type": "library",
      "bom-ref": `${r.ecosystem}:${r.name}${r.version ? "@" + r.version : ""}#${i}`,
      "name": r.name,
      "purl": purlOf(r),
      "properties": [
        { name: "slfguardian:verdict", value: r.allowed ? "allowed" : String(r.verdict || "pass") },
        { name: "slfguardian:flags", value: flags.join(",") },
      ],
    };
    if (r.version) comp.version = String(r.version);
    return comp;
  });
  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: { tools: { components: [{ type: "application", name: "slf-package-guard", version: TOOL_VERSION }] } },
    components,
  };
  return JSON.stringify(bom, null, 2) + "\n";
}

function format(formatName, results, meta) {
  switch (formatName) {
    case "text": return formatText(results, meta);
    case "json": return formatJson(results, meta);
    case "sarif": return formatSarif(results, meta);
    case "cyclonedx": return formatCycloneDx(results, meta);
    default: throw new Error("unknown format " + formatName);
  }
}

module.exports = { RANK, formatText, formatJson, formatSarif, formatCycloneDx, format, reasonsOf };
