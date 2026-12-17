"use strict";
// API client + policy handling for the CLI.

const BATCH_SIZE = 20;
const USER_AGENT = "slf-package-guard/1.0 (+https://slfguardian.com)";

async function checkBatch(apiUrl, apiKey, pkgs, timeoutMs = 30000) {
  const headers = { "content-type": "application/json", "user-agent": USER_AGENT };
  if (apiKey) headers["authorization"] = "Bearer " + apiKey;
  const res = await fetch(String(apiUrl).replace(/\/+$/, "") + "/v1/package", {
    method: "POST",
    headers,
    body: JSON.stringify({ packages: pkgs }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status === 402) {
    const e = new Error("payment_required");
    e.code = 402;
    throw e;
  }
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    const e = new Error(`API ${res.status}: ${t.slice(0, 200)}`);
    e.code = res.status;
    throw e;
  }
  const j = await res.json();
  if (Array.isArray(j.packages)) return j.packages;
  if (Array.isArray(j.results)) return j.results;
  return [j];
}

async function checkAll(apiUrl, apiKey, pkgs) {
  let results = [];
  for (let i = 0; i < pkgs.length; i += BATCH_SIZE) {
    const chunk = pkgs.slice(i, i + BATCH_SIZE);
    const part = await checkBatch(apiUrl, apiKey, chunk.map((p) => {
      const o = { ecosystem: p.ecosystem, name: p.name };
      if (p.version) o.version = p.version;
      return o;
    }));
    results = results.concat(part);
  }
  return results;
}

module.exports = { BATCH_SIZE, checkBatch, checkAll };
