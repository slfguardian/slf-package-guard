"use strict";
// Git helpers for `check --base <ref>`.
const cp = require("child_process");
const { isManifestFile, parseManifest } = require("./manifests.js");

function git(cwd, args) {
  const r = cp.spawnSync("git", args, { cwd, encoding: "utf8" });
  return { ok: r.status === 0, out: r.stdout || "", err: (r.stderr || "").trim(), status: r.status };
}

function gitShow(cwd, ref, file) {
  const r = git(cwd, ["show", `${ref}:${file}`]);
  return r.ok ? r.out : "";
}

function gitDiffNames(cwd, ref) {
  const r = git(cwd, ["diff", "--name-only", ref, "HEAD"]);
  if (!r.ok) throw new Error(`git diff failed for ref "${ref}": ${r.err.split("\n")[0] || "unknown error"}`);
  return r.out.split("\n").map((s) => s.trim()).filter(Boolean);
}

// Dependencies added or version-changed between base ref and HEAD in changed manifest files.
function newDepsFromBase(cwd, ref) {
  const files = gitDiffNames(cwd, ref).filter(isManifestFile);
  const pkgs = [];
  for (const file of files) {
    const base = gitShow(cwd, ref, file);
    const headText = gitShow(cwd, "HEAD", file);
    const before = new Map();
    for (const p of parseManifest(file, base)) before.set(p.ecosystem + ":" + p.name.toLowerCase(), p.version || "");
    for (const p of parseManifest(file, headText)) {
      const k = p.ecosystem + ":" + p.name.toLowerCase();
      if (!before.has(k) || before.get(k) !== (p.version || "")) pkgs.push(p);
    }
  }
  return { files, pkgs };
}

module.exports = { git, gitShow, gitDiffNames, newDepsFromBase };
