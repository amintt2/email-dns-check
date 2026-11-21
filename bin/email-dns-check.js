#!/usr/bin/env node
import { run } from "../src/cli.js";

run(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err) => {
    process.stderr.write(`email-dns-check: ${err?.message || err}\n`);
    process.exitCode = 3;
  },
);
