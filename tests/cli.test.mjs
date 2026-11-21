// The CLI against a fake resolver: arguments, output, exit codes. No network.
import test from "node:test";
import assert from "node:assert/strict";
import { run, parseArgs, EXIT } from "../src/cli.js";

const absent = () => Object.assign(new Error("absent"), { code: "ENODATA" });
function fakeResolver(zone) {
  const get = (name, type) => {
    const z = zone[name];
    if (!z) throw Object.assign(new Error("nx"), { code: "ENOTFOUND" });
    if (!z[type]) throw absent();
    return z[type];
  };
  return {
    resolveTxt: async (n) => get(n, "txt").map((s) => [s]),
    resolveMx: async (n) => get(n, "mx"),
    resolveNs: async (n) => get(n, "ns"),
  };
}
const sink = () => {
  let text = "";
  return { write: (s) => { text += s; }, get text() { return text; }, isTTY: false };
};
const KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx" + "A".repeat(40);

const healthy = {
  "example.com": { ns: ["ns1.example.net"], mx: [{ priority: 10, exchange: "mx.example.net" }], txt: ["v=spf1 -all"] },
  "_dmarc.example.com": { txt: ["v=DMARC1; p=reject; rua=mailto:d@example.com"] },
  "google._domainkey.example.com": { txt: [`v=DKIM1; k=rsa; p=${KEY}`] },
};

test("parses flags, repeated and comma selectors, --flag=value", () => {
  const o = parseArgs(["example.com", "-s", "a,b", "--selector=c", "--json", "--lang", "fr", "--server", "1.1.1.1"]);
  assert.equal(o.domain, "example.com");
  assert.deepEqual(o.selectors, ["a", "b", "c"]);
  assert.equal(o.json, true);
  assert.equal(o.locale, "fr");
  assert.deepEqual(o.servers, ["1.1.1.1"]);
});

test("usage errors exit 2", async () => {
  for (const argv of [[], ["--nope", "example.com"], ["a.com", "b.com"], ["example.com", "--lang", "de"], ["localhost"], ["example.com", "-s"]]) {
    const err = sink();
    assert.equal(await run(argv, { stdout: sink(), stderr: err, resolver: fakeResolver({}) }), EXIT.USAGE, argv.join(" "));
    assert.ok(err.text.length > 0);
  }
});

test("--help and --version exit 0", async () => {
  const out = sink();
  assert.equal(await run(["--help"], { stdout: out, stderr: sink() }), EXIT.OK);
  assert.match(out.text, /Usage/);
  const v = sink();
  assert.equal(await run(["-v"], { stdout: v, stderr: sink() }), EXIT.OK);
  assert.match(v.text, /^\d+\.\d+\.\d+\n$/);
});

test("a healthy domain exits 0 and prints every check plus the web link", async () => {
  const out = sink();
  const code = await run(["https://www.example.com/contact"], { stdout: out, stderr: sink(), resolver: fakeResolver(healthy) });
  assert.equal(code, EXIT.OK);
  for (const id of ["SPF", "DKIM", "DMARC", "MX"]) assert.match(out.text, new RegExp(id));
  assert.match(out.text, /mailbase\.studio\/tools\/domain-check/);
  assert.doesNotMatch(out.text, /\u001b\[/, "no colour when stdout is not a terminal");
});

test("a failing check exits 1; --json prints the report", async () => {
  const zone = { "bad.com": { ns: ["ns1.example.net"], txt: [] } };
  const out = sink();
  const code = await run(["bad.com", "--json"], { stdout: out, stderr: sink(), resolver: fakeResolver(zone) });
  assert.equal(code, EXIT.FAIL);
  const report = JSON.parse(out.text);
  assert.equal(report.domain, "bad.com");
  assert.equal(report.checks.find((c) => c.id === "spf").status, "fail");
  assert.equal(report.checks.find((c) => c.id === "dmarc").status, "fail");
});

test("a domain that does not exist exits 3", async () => {
  const err = sink();
  assert.equal(await run(["nothing-here.example"], { stdout: sink(), stderr: err, resolver: fakeResolver({}) }), EXIT.LOOKUP);
  assert.match(err.text, /does not exist/);
});

test("French messages with --lang fr", async () => {
  const out = sink();
  await run(["example.com", "--lang", "fr"], { stdout: out, stderr: sink(), resolver: fakeResolver(healthy) });
  assert.match(out.text, /DMARC est appliqué/);
});
