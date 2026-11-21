// email-dns-check: SPF, DKIM, DMARC and MX checks for a sending domain,
// read from public DNS with Node's built-in resolver. Zero dependencies.
import { Resolver } from "node:dns/promises";
import { checkDomainHealth } from "./checks.js";

export * from "./checks.js";

// A resolver with a sane timeout. `servers` (e.g. ["1.1.1.1"]) overrides the
// system resolvers.
export function createResolver({ servers, timeout = 5000, tries = 2 } = {}) {
  const resolver = new Resolver({ timeout, tries });
  if (servers && servers.length) resolver.setServers(servers);
  return resolver;
}

// checkDomain("example.com") → { domain, exists, checks: [...], bulkSender }
// Each check is { id: "spf" | "dkim" | "dmarc" | "mx", status: "pass" | "warn" | "fail" | "unknown",
// title, detail, fix?, records? }.
export async function checkDomain(domain, { selectors = [], locale = "en", resolver, servers, timeout } = {}) {
  return checkDomainHealth(domain, {
    resolver: resolver || createResolver({ servers, timeout }),
    selectors,
    locale,
  });
}
