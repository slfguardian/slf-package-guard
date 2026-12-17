#!/usr/bin/env node
"use strict";
const { run } = require("../lib/cli.js");

run(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err) => {
    process.stderr.write("slf-package-guard: unexpected error: " + (err && err.message ? err.message : err) + "\n");
    process.exitCode = 2;
  }
);
