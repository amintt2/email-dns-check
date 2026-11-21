import { readFileSync } from "node:fs";
import { checkDomain, normalizeDomainInput, DNS_LOCALES } from "./index.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const WEB = "https://mailbase.studio/tools/domain-check";

export const EXIT = { OK: 0, FAIL: 1, USAGE: 2, LOOKUP: 3 };

const HELP = `email-dns-check ${pkg.version}
Check the SPF, DKIM, DMARC and MX records of a sending domain.

Usage
  email-dns-check <domain> [options]

Options
  -s, --selector <name>   DKIM selector to try first (repeat or comma-separate).
                          Common selectors (google, selector1, k1, s1, ...) are always tried.
      --json              Print the report as JSON.
      --lang <en|fr>      Language of the messages (default: en).
      --server <ip>       DNS server to ask instead of the system one (repeatable).
      --timeout <ms>      Per-query timeout (default: 5000).
      --no-color          Plain output (NO_COLOR is honoured too).
  -h, --help              Show this help.
  -v, --version           Show the version.

Exit codes
  0  no check failed (warnings allowed)
  1  at least one check failed
  2  usage error
  3  the domain does not exist, or DNS could not be read

Examples
  npx email-dns-check example.com
  npx email-dns-check mail.example.com --selector mb1 --json
`;

export function parseArgs(argv) {
  const out = { selectors: [], servers: [], json: false, color: true, locale: "en", timeout: 5000, help: false, version: false, domain: null };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    let inline = null;
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    if (eq > 0) { inline = a.slice(eq + 1); a = a.slice(0, eq); }
    const take = (flag) => {
      if (inline != null) return inline;
      const v = argv[i + 1];
      if (v === undefined || v.startsWith("-")) throw new UsageError(`${flag} needs a value`);
      i += 1;
      return v;
    };
    switch (a) {
      case "-h": case "--help": out.help = true; break;
      case "-v": case "--version": out.version = true; break;
      case "--json": out.json = true; break;
      case "--no-color": out.color = false; break;
      case "-s": case "--selector": out.selectors.push(...String(take(a)).split(",").map((s) => s.trim()).filter(Boolean)); break;
      case "--server": out.servers.push(...String(take(a)).split(",").map((s) => s.trim()).filter(Boolean)); break;
      case "--lang": {
        const l = String(take(a)).toLowerCase();
        if (!DNS_LOCALES.includes(l)) throw new UsageError(`--lang must be one of ${DNS_LOCALES.join(", ")}`);
        out.locale = l; break;
      }
      case "--timeout": {
        const n = Number(take(a));
        if (!Number.isInteger(n) || n < 100 || n > 60000) throw new UsageError("--timeout must be an integer between 100 and 60000 (ms)");
        out.timeout = n; break;
      }
      default:
        if (a.startsWith("-")) throw new UsageError(`unknown option ${a}`);
        if (out.domain) throw new UsageError(`one domain at a time (got ${out.domain} and ${a})`);
        out.domain = a;
    }
  }
  return out;
}

export class UsageError extends Error {}

const ICON = { pass: "✓", warn: "!", fail: "✗", unknown: "?" };
const COLOR = { pass: 32, warn: 33, fail: 31, unknown: 90 };

export function formatReport(report, { color = false } = {}) {
  const paint = (code, s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const lines = [`${paint(1, report.domain)}`, ""];
  for (const c of report.checks) {
    lines.push(`${paint(COLOR[c.status], ICON[c.status])} ${c.id.toUpperCase().padEnd(5)} ${c.title}`);
    if (c.detail) lines.push(`        ${c.detail}`);
    for (const r of c.records || []) lines.push(paint(90, `        ${r}`));
    if (c.fix) lines.push(`        ${paint(36, "Fix:")} ${c.fix}`);
    lines.push("");
  }
  if (report.bulkSender) {
    const s = report.bulkSender.items.map((i) => `${i.label} ${i.unknown ? "?" : i.met ? "✓" : "✗"}`).join("  ");
    lines.push(`Gmail / Yahoo sender rules visible in DNS: ${s}`);
    lines.push(paint(90, "Alignment, one-click unsubscribe and spam rate can only be seen on real mail."));
    lines.push("");
  }
  lines.push(paint(90, `Web version: ${WEB}`));
  return `${lines.join("\n")}\n`;
}

export async function run(argv, { stdout = process.stdout, stderr = process.stderr, resolver, env = process.env } = {}) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    if (!(err instanceof UsageError)) throw err;
    stderr.write(`email-dns-check: ${err.message}\nRun email-dns-check --help for usage.\n`);
    return EXIT.USAGE;
  }
  if (opts.help) { stdout.write(HELP); return EXIT.OK; }
  if (opts.version) { stdout.write(`${pkg.version}\n`); return EXIT.OK; }
  if (!opts.domain) { stderr.write(`email-dns-check: missing <domain>\n\n${HELP}`); return EXIT.USAGE; }
  const domain = normalizeDomainInput(opts.domain);
  if (!domain) { stderr.write(`email-dns-check: "${opts.domain}" is not a domain name\n`); return EXIT.USAGE; }

  const report = await checkDomain(domain, {
    selectors: opts.selectors,
    locale: opts.locale,
    resolver,
    servers: opts.servers,
    timeout: opts.timeout,
  });

  if (opts.json) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (!report.exists) {
    stderr.write(`email-dns-check: ${domain} does not exist in DNS\n`);
  } else {
    const color = opts.color && !env.NO_COLOR && Boolean(stdout.isTTY);
    stdout.write(formatReport(report, { color }));
  }
  if (!report.exists) return EXIT.LOOKUP;
  if (report.checks.some((c) => c.status === "fail")) return EXIT.FAIL;
  if (report.checks.every((c) => c.status === "unknown")) return EXIT.LOOKUP;
  return EXIT.OK;
}
