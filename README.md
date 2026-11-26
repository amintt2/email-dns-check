# email-dns-check

Check the **SPF, DKIM, DMARC and MX** records of a sending domain, from the
command line or from Node. It reads public DNS with Node's built-in resolver:
zero dependencies, no API key, nothing sent anywhere else.

```sh
npx email-dns-check example.com
```

```
example.com

✓ SPF   SPF is set
        Ends with ~all: other servers are soft-failed, the usual setting. 4 of 10 DNS lookups used.
        v=spf1 include:_spf.google.com ~all

✓ DKIM  DKIM key found
        Signing key published under google._domainkey.

! DMARC DMARC is monitoring
        Policy p=none: monitoring only. It meets Gmail and Yahoo's requirement; once the reports
        are clean, move to quarantine so nobody can spoof you.

✓ MX    Receives mail
        1 mail server accepts replies for this domain.

Gmail / Yahoo sender rules visible in DNS: SPF ✓  DKIM ✓  DMARC ✓
```

## What it checks

| Check | What it looks at |
| --- | --- |
| SPF | One `v=spf1` record, the final `all` qualifier, `redirect=`, and the number of DNS lookups it costs (includes are followed; the RFC 7208 limit is 10) |
| DKIM | Your selector(s) plus common ones (`google`, `selector1`/`selector2`, `k1`, `s1`, `mail`, `zoho`, `fm1`, ...). A selector it cannot guess is reported as unknown, never as missing |
| DMARC | `_dmarc` on the domain, then on its parents (a subdomain inherits `sp=` or `p=`), policy, `pct`, `rua` |
| MX | Whether the domain can receive replies, including null MX |

Every check returns `pass`, `warn`, `fail` or `unknown`. A resolver error is
`unknown`, never `fail`. Messages are in English or French (`--lang fr`).

## CLI

```
email-dns-check <domain> [options]

  -s, --selector <name>   DKIM selector to try first (repeat or comma-separate)
      --json              Print the report as JSON
      --lang <en|fr>      Language of the messages (default: en)
      --server <ip>       DNS server to ask instead of the system one
      --timeout <ms>      Per-query timeout (default: 5000)
      --no-color          Plain output (NO_COLOR is honoured too)
```

It accepts what people paste: `example.com`, `https://www.example.com/contact`
or `claire@example.com`.

| Exit code | Meaning |
| --- | --- |
| 0 | No check failed (warnings allowed) |
| 1 | At least one check failed |
| 2 | Usage error |
| 3 | The domain does not exist, or DNS could not be read |

That makes it usable in CI, for example to guard a DNS change:

```sh
npx email-dns-check mail.example.com --selector mb1 || exit 1
```

## Library

```js
import { checkDomain } from "email-dns-check";

const report = await checkDomain("example.com", { selectors: ["mb1"] });
for (const check of report.checks) {
  console.log(check.id, check.status, check.title);
}
```

`checkDomain(domain, options)` resolves to
`{ domain, exists, checks: [{ id, status, title, detail, fix?, records? }], bulkSender }`.

Options: `selectors`, `locale` (`"en"` or `"fr"`), `servers`, `timeout`, or your
own `resolver` (any object with `resolveTxt`, `resolveMx` and optionally
`resolveNs`, such as a `Resolver` from `node:dns/promises`, or a fake one in tests).

The parsers are exported too: `parseSpf`, `parseDmarc`, `countSpfLookups`,
`normalizeDomainInput`, and the individual `checkSpf`, `checkDkim`, `checkDmarc`, `checkMx`.

## Limits

DNS shows what a domain publishes, not how its mail is actually signed.
Alignment, one-click unsubscribe and the spam rate that Gmail and Yahoo also
require can only be seen on real messages.

## Development

```sh
npm test    # node --test, fake resolver, no network
```

Node 18 or newer.

---

Hosted browser versions of the same checks (no install required):

- [Full domain check (SPF, DKIM, DMARC, MX)](https://mailbase.studio/tools/domain-check)
- [SPF checker](https://mailbase.studio/tools/spf-checker)
- [DKIM checker](https://mailbase.studio/tools/dkim-checker)
- [DMARC checker](https://mailbase.studio/tools/dmarc-checker)

## License

MIT
