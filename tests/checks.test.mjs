// Public domain check (lib/dns-health.js): parsers and verdicts against a
// fake resolver — no network.
import test from "node:test";
import assert from "node:assert/strict";
import {
  checkDkim,
  checkDmarc,
  checkDomainHealth,
  checkMx,
  checkSpf,
  countSpfLookups,
  normalizeDomainInput,
  normalizeSelector,
  parseDmarc,
  parseSpf,
} from "../src/index.js";

function absent() {
  return Object.assign(new Error("absent"), { code: "ENODATA" });
}

// zone: { "name": { txt: [...], mx: [...], ns: [...] } }; a name missing from
// the zone is NXDOMAIN; `fail` names a host whose lookups time out.
function fakeResolver(zone, { fail = new Set() } = {}) {
  const calls = [];
  const get = (name, type) => {
    calls.push(`${type} ${name}`);
    if (fail.has(name)) throw Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    const z = zone[name];
    if (!z) throw Object.assign(new Error("nx"), { code: "ENOTFOUND" });
    if (!z[type]) throw absent();
    return z[type];
  };
  return {
    calls,
    resolveTxt: async (n) => get(n, "txt").map((s) => [s]),
    resolveMx: async (n) => get(n, "mx"),
    resolveNs: async (n) => get(n, "ns"),
  };
}

test("normalizes what people paste into a hostname", () => {
  assert.equal(normalizeDomainInput("Example.FR"), "example.fr");
  assert.equal(normalizeDomainInput("https://www.atelier-exemple.fr/contact?x=1"), "atelier-exemple.fr");
  assert.equal(normalizeDomainInput("claire@atelier-exemple.fr"), "atelier-exemple.fr");
  assert.equal(normalizeDomainInput("mail.example.co.uk."), "mail.example.co.uk");
  assert.equal(normalizeDomainInput("example.fr:443"), "example.fr");
  assert.equal(normalizeDomainInput("localhost"), null);
  assert.equal(normalizeDomainInput("10.0.0.1"), null);
  assert.equal(normalizeDomainInput("-bad-.fr"), null);
  assert.equal(normalizeDomainInput("a..fr"), null);
  assert.equal(normalizeDomainInput("example.123"), null);
  assert.equal(normalizeDomainInput(""), null);
  assert.equal(normalizeDomainInput(null), null);
});

test("selectors are one or more DNS labels", () => {
  assert.equal(normalizeSelector(" Google "), "google");
  assert.equal(normalizeSelector("abc123._domainkey.example.fr"), "abc123");
  assert.equal(normalizeSelector("s1.eu"), "s1.eu");
  assert.equal(normalizeSelector("bad selector"), null);
  assert.equal(normalizeSelector("x/y"), null);
});

test("parses SPF terms and the final all", () => {
  const spf = parseSpf("v=spf1 ip4:1.2.3.4 include:_spf.google.com -all");
  assert.equal(spf.all, "-");
  assert.deepEqual(spf.mechanisms.map((m) => m.name), ["ip4", "include", "all"]);
  assert.equal(parseSpf("v=spf1 a mx").all, null);
  assert.equal(parseSpf("v=spf1 redirect=_spf.example.com").redirect, "_spf.example.com");
  assert.equal(parseSpf("v=spf1 all").all, "+");
});

test("parses DMARC tags", () => {
  assert.deepEqual(parseDmarc("v=DMARC1; p=quarantine; rua=mailto:d@x.fr; pct=50"), {
    v: "DMARC1",
    p: "quarantine",
    rua: "mailto:d@x.fr",
    pct: "50",
  });
});

test("SPF lookups are counted through includes and redirects", async () => {
  const r = fakeResolver({
    "a.example": { txt: ["v=spf1 include:b.example mx ~all"] },
    "b.example": { txt: ["v=spf1 include:c.example a -all"] },
    "c.example": { txt: ["v=spf1 ip4:1.1.1.1 -all"] },
  });
  const { lookups, broken } = await countSpfLookups(r, "v=spf1 include:a.example redirect=a.example");
  // include:a (1) → include:b (1) + mx (1) → include:c (1) + a (1); redirect (1), a.example already seen.
  assert.equal(lookups, 6);
  assert.deepEqual(broken, []);
});

test("SPF: missing, duplicated, too many lookups, +all", async () => {
  const none = await checkSpf(fakeResolver({ "x.fr": { txt: ["google-site-verification=abc"] } }), "x.fr");
  assert.equal(none.status, "fail");

  const two = await checkSpf(fakeResolver({ "x.fr": { txt: ["v=spf1 -all", "v=spf1 mx -all"] } }), "x.fr");
  assert.equal(two.status, "fail");
  assert.match(two.title, /More than one/);

  const zone = { "x.fr": { txt: [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:i${i}.fr`).join(" ")} ~all`] } };
  for (let i = 0; i < 11; i++) zone[`i${i}.fr`] = { txt: ["v=spf1 ip4:1.1.1.1 -all"] };
  const many = await checkSpf(fakeResolver(zone), "x.fr");
  assert.equal(many.status, "fail");
  assert.equal(many.lookups, 11);

  const open = await checkSpf(fakeResolver({ "x.fr": { txt: ["v=spf1 +all"] } }), "x.fr");
  assert.equal(open.status, "fail");

  const good = await checkSpf(fakeResolver({
    "x.fr": { txt: ["v=spf1 include:_spf.google.com ~all"] },
    "_spf.google.com": { txt: ["v=spf1 ip4:1.1.1.1 ~all"] },
  }), "x.fr");
  assert.equal(good.status, "pass");
  assert.equal(good.lookups, 1);

  const brokenInclude = await checkSpf(fakeResolver({ "x.fr": { txt: ["v=spf1 include:gone.fr ~all"] } }), "x.fr");
  assert.equal(brokenInclude.status, "warn");
  assert.match(brokenInclude.detail, /gone\.fr/);
});

test("a resolver failure is 'unknown', never 'missing'", async () => {
  const r = fakeResolver({}, { fail: new Set(["x.fr", "_dmarc.x.fr"]) });
  assert.equal((await checkSpf(r, "x.fr")).status, "unknown");
  assert.equal((await checkMx(r, "x.fr")).status, "unknown");
  assert.equal((await checkDmarc(r, "x.fr")).status, "unknown");
});

test("DMARC: none warns, enforcement passes, subdomains inherit sp=", async () => {
  const none = await checkDmarc(fakeResolver({ "_dmarc.x.fr": { txt: ["v=DMARC1; p=none"] } }), "x.fr");
  assert.equal(none.status, "warn");
  assert.match(none.detail, /No rua=/);

  const rej = await checkDmarc(fakeResolver({ "_dmarc.x.fr": { txt: ["v=DMARC1; p=reject; rua=mailto:a@x.fr"] } }), "x.fr");
  assert.equal(rej.status, "pass");

  const sub = await checkDmarc(fakeResolver({ "_dmarc.x.fr": { txt: ["v=DMARC1; p=reject; sp=none; rua=mailto:a@x.fr"] } }), "mail.x.fr");
  assert.equal(sub.policy, "none");
  assert.match(sub.detail, /Inherited from x\.fr/);

  const missing = await checkDmarc(fakeResolver({}), "x.fr");
  assert.equal(missing.status, "fail");
  assert.match(missing.fix, /_dmarc\.x\.fr/);

  const invalid = await checkDmarc(fakeResolver({ "_dmarc.x.fr": { txt: ["v=DMARC1; rua=mailto:a@x.fr"] } }), "x.fr");
  assert.equal(invalid.status, "fail");
});

test("MX: none fails, null MX fails, records pass", async () => {
  assert.equal((await checkMx(fakeResolver({ "x.fr": { txt: [] } }), "x.fr")).status, "fail");
  const nul = await checkMx(fakeResolver({ "x.fr": { mx: [{ priority: 0, exchange: "" }] } }), "x.fr");
  assert.match(nul.title, /Null MX/);
  const ok = await checkMx(fakeResolver({ "x.fr": { mx: [{ priority: 10, exchange: "b.mx." }, { priority: 1, exchange: "a.mx" }] } }), "x.fr");
  assert.equal(ok.status, "pass");
  assert.deepEqual(ok.records, ["1 a.mx", "10 b.mx"]);
});

test("DKIM: common selector found, revoked key, unguessable selector", async () => {
  const key = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "x".repeat(40);
  const found = await checkDkim(fakeResolver({ "google._domainkey.x.fr": { txt: [key] } }), "x.fr");
  assert.equal(found.status, "pass");
  assert.deepEqual(found.selectors, ["google"]);

  const revoked = await checkDkim(fakeResolver({ "s1._domainkey.x.fr": { txt: ["v=DKIM1; p="] } }), "x.fr");
  assert.equal(revoked.status, "warn");

  const unknown = await checkDkim(fakeResolver({}), "x.fr");
  assert.equal(unknown.status, "unknown");

  const custom = await checkDkim(fakeResolver({ "abc123._domainkey.x.fr": { txt: [key] } }), "x.fr", { selectors: ["abc123"] });
  assert.deepEqual(custom.selectors, ["abc123"]);

  const wrongCustom = await checkDkim(fakeResolver({}), "x.fr", { selectors: ["nope"] });
  assert.equal(wrongCustom.status, "fail");
});

test("the report: a non-existent domain is said once; a healthy one meets the sender rules", async () => {
  const gone = await checkDomainHealth("nope.fr", { resolver: fakeResolver({}) });
  assert.equal(gone.exists, false);
  assert.deepEqual(gone.checks, []);

  const key = "v=DKIM1; k=rsa; p=" + "A".repeat(60);
  const r = fakeResolver({
    "x.fr": { ns: ["ns1.x.fr"], txt: ["v=spf1 mx ~all"], mx: [{ priority: 10, exchange: "mx.x.fr" }] },
    "_dmarc.x.fr": { txt: ["v=DMARC1; p=none; rua=mailto:d@x.fr"] },
    "google._domainkey.x.fr": { txt: [key] },
  });
  const report = await checkDomainHealth("x.fr", { resolver: r });
  assert.equal(report.exists, true);
  assert.deepEqual(report.checks.map((c) => c.id), ["spf", "dkim", "dmarc", "mx"]);
  assert.equal(report.bulkSender.ok, true);
});
