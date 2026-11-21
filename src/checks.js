// What the DNS of a sending domain says about it.
//
// The same checks power the hosted tool at https://mailbase.studio/tools/domain-check.
// Everything here is read from
// public DNS: MX, SPF, DKIM, DMARC. No mail is sent, nothing is stored, and the
// answer is only what DNS can prove — a DKIM selector we could not guess is
// "unknown", never "missing", because the selector is the sender's choice.
//
// Pure apart from the resolver, which is injected (tests pass a fake), so every
// parser and verdict is testable without a network.

// Selectors the big senders publish under. The list is a guess list, not a
// verdict: Amazon SES, for one, uses random per-domain tokens no list can know.
export const COMMON_DKIM_SELECTORS = [
  "google",        // Google Workspace
  "selector1",     // Microsoft 365
  "selector2",
  "k1",            // Mailchimp / Mandrill
  "k2",
  "s1",            // SendGrid
  "s2",
  "mail",          // Brevo, many hosts
  "default",
  "dkim",
  "smtp",
  "mandrill",
  "zoho",          // Zoho Mail
  "protonmail",    // Proton
  "mxvault",
  "fm1",           // Fastmail
  "mailjet",
  "ovh",           // OVH
  "ionos",
];

// RFC 7208 §4.6.4: evaluating SPF may cost at most 10 DNS lookups.
export const SPF_LOOKUP_LIMIT = 10;
// Our own budget for following includes, so a hostile record can't make one
// check fan out into hundreds of queries.
const SPF_RESOLVE_BUDGET = 20;

const LOOKUP_MECHANISMS = new Set(["include", "a", "mx", "ptr", "exists"]);

// ─── Input ───────────────────────────────────────────────────────────────

// Accepts what people paste: "example.fr", "https://www.example.fr/contact",
// "claire@example.fr". Returns a lowercase hostname, or null when it can't be
// one (an IP, a single label, a malformed name).
export function normalizeDomainInput(raw) {
  if (typeof raw !== "string") return null;
  let s = raw.trim().toLowerCase();
  if (!s || s.length > 300) return null;
  if (s.includes("@")) s = s.slice(s.lastIndexOf("@") + 1);
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  s = s.split(/[/?#:\s]/)[0];
  s = s.replace(/\.$/, "");
  if (s.startsWith("www.")) s = s.slice(4);
  if (s.length > 253) return null;
  if (/^\d+(\.\d+){3}$/.test(s)) return null;
  const labels = s.split(".");
  if (labels.length < 2) return null;
  const label = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
  if (!labels.every((l) => label.test(l) || /^xn--[a-z0-9-]{1,59}$/.test(l))) return null;
  if (!/[a-z]/.test(labels[labels.length - 1])) return null;
  return s;
}

// A selector is one DNS label (or a few, dotted). Anything else is dropped.
export function normalizeSelector(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase().replace(/\._domainkey.*$/, "");
  if (!s || s.length > 100) return null;
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(s) ? s : null;
}

// ─── Parsers ─────────────────────────────────────────────────────────────

// One SPF record → its terms. Qualifier defaults to "+".
export function parseSpf(record) {
  const terms = String(record || "").trim().split(/\s+/).slice(1);
  const mechanisms = [];
  const modifiers = {};
  for (const term of terms) {
    if (!term) continue;
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(term);
    if (mod) {
      modifiers[mod[1].toLowerCase()] = mod[2];
      continue;
    }
    const m = /^([+\-~?]?)([a-z0-9]+)(?:[:/](.*))?$/i.exec(term);
    if (!m) continue;
    mechanisms.push({ qualifier: m[1] || "+", name: m[2].toLowerCase(), value: m[3] || null });
  }
  const all = mechanisms.find((x) => x.name === "all") || null;
  return { mechanisms, modifiers, all: all ? all.qualifier : null, redirect: modifiers.redirect || null };
}

// "v=DMARC1; p=none; rua=mailto:x" → { v, p, rua, ... }
export function parseDmarc(record) {
  const tags = {};
  for (const part of String(record || "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    const v = part.slice(i + 1).trim();
    if (k) tags[k] = v;
  }
  return tags;
}

export function isSpfRecord(txt) {
  return /^v=spf1(\s|$)/i.test(String(txt).trim());
}

export function isDmarcRecord(txt) {
  return /^v=DMARC1\s*(;|$)/i.test(String(txt).trim());
}

// ─── DNS helpers ─────────────────────────────────────────────────────────

// Node's "no such name" / "no record of this type" codes. Anything else is a
// resolver failure we must not read as "missing".
const ABSENT = new Set(["ENOTFOUND", "ENODATA", "NXDOMAIN", "ENONAME"]);

async function txtAt(resolver, name) {
  try {
    const rows = await resolver.resolveTxt(name);
    return { ok: true, records: rows.map((chunks) => (Array.isArray(chunks) ? chunks.join("") : String(chunks))) };
  } catch (err) {
    if (ABSENT.has(err?.code)) return { ok: true, records: [], code: err.code };
    return { ok: false, records: [], code: err?.code || "ERROR" };
  }
}

async function mxAt(resolver, name) {
  try {
    const rows = await resolver.resolveMx(name);
    return { ok: true, records: rows };
  } catch (err) {
    if (ABSENT.has(err?.code)) return { ok: true, records: [], code: err.code };
    return { ok: false, records: [], code: err?.code || "ERROR" };
  }
}

// Counts the DNS lookups an SPF record costs, following include: and
// redirect= the way a receiver would. Stops at our own resolve budget.
export async function countSpfLookups(resolver, record, { budget = SPF_RESOLVE_BUDGET, seen = new Set() } = {}) {
  const state = { lookups: 0, resolves: 0, budget, truncated: false, broken: [] };

  async function walk(rec) {
    const spf = parseSpf(rec);
    for (const m of spf.mechanisms) {
      if (!LOOKUP_MECHANISMS.has(m.name)) continue;
      state.lookups += 1;
      if (m.name === "include" && m.value) await follow(m.value);
    }
    if (spf.redirect) {
      state.lookups += 1;
      await follow(spf.redirect);
    }
  }

  async function follow(name) {
    const host = name.toLowerCase();
    if (seen.has(host)) return;
    seen.add(host);
    if (state.resolves >= state.budget) {
      state.truncated = true;
      return;
    }
    state.resolves += 1;
    const res = await txtAt(resolver, host);
    const spf = res.records.filter(isSpfRecord);
    if (!res.ok || spf.length !== 1) {
      state.broken.push(host);
      return;
    }
    await walk(spf[0]);
  }

  await walk(record);
  return { lookups: state.lookups, truncated: state.truncated, broken: state.broken };
}

// ─── Messages ────────────────────────────────────────────────────────────

// Every sentence a verdict can say, per language. English is the default and
// the wording the tests pin; French is written, not translated word for word.
// Functions take the numbers and names a sentence needs.
const plural = (n) => (n > 1 ? "s" : "");

const MESSAGES = {
  en: {
    lookupFailed: "The DNS lookup failed. Try again in a minute.",
    mx: {
      unreadable: "Couldn't read MX records",
      noneTitle: "No MX record",
      noneDetail: "Nobody can write back to this domain: replies to your emails bounce, and some receivers distrust a sender that can't receive.",
      noneFix: "Add the MX records your mailbox provider gives you (Google Workspace, Microsoft 365, OVH…).",
      nullTitle: "Null MX: this domain refuses all mail",
      nullDetail: "The domain publishes a \"null MX\", which tells every server it never receives mail. Replies to your emails will bounce.",
      okTitle: "Receives mail",
      okDetail: (n) => (n > 1 ? `${n} mail servers accept replies for this domain.` : "1 mail server accepts replies for this domain."),
    },
    spf: {
      unreadable: "Couldn't read SPF",
      noneTitle: "No SPF record",
      noneDetail: "Receivers can't tell which servers may send as this domain. Gmail and Yahoo require SPF or DKIM for every sender, and both for bulk senders.",
      noneFix: "Add one TXT record on the domain, for example: v=spf1 include:<your provider> ~all",
      manyTitle: "More than one SPF record",
      manyDetail: "A domain may publish only one SPF record. With two, receivers return a permanent error and SPF fails for every email.",
      manyFix: "Merge them into a single record with all the include: entries.",
      plusAll: "It ends with +all, which lets any server in the world send as you.",
      questionAll: "It ends with ?all (neutral), which tells receivers nothing about other servers.",
      noAll: "It has no \"all\" at the end, so mail from other servers is treated as neutral.",
      hardAll: "Ends with -all: other servers are rejected.",
      softAll: "Ends with ~all: other servers are soft-failed, the usual setting.",
      redirect: (host) => `Delegates to ${host} (redirect=).`,
      overLimit: (n, limit) => `It needs ${n} DNS lookups; the limit is ${limit}. Past it, SPF fails for every email.`,
      lookups: (n, limit, truncated) => `${n} of ${limit} DNS lookups used${truncated ? " (we stopped following includes early)" : ""}.`,
      broken: (hosts) => `Included name${plural(hosts.length)} without a valid SPF record: ${hosts.join(", ")}.`,
      okTitle: "SPF is set",
      warnTitle: "SPF needs a look",
      failTitle: "SPF is broken",
    },
    dmarc: {
      unreadable: "Couldn't read DMARC",
      manyTitle: "More than one DMARC record",
      manyDetail: "With two records at _dmarc, receivers ignore both: the domain has no DMARC policy.",
      invalidTitle: "DMARC record is invalid",
      invalidDetail: "The record has no valid policy (p=none, quarantine or reject), so receivers ignore it.",
      inherited: (host) => `Inherited from ${host}.`,
      none: "Policy p=none: monitoring only. It meets Gmail and Yahoo's requirement; once the reports are clean, move to quarantine so nobody can spoof you.",
      enforced: (policy) => `Policy p=${policy}: mail failing SPF and DKIM is ${policy === "reject" ? "rejected" : "sent to spam"}.`,
      pct: (n) => `Applied to ${n}% of mail only.`,
      noRua: "No rua= address, so you get no reports of who sends as you.",
      monitoringTitle: "DMARC is monitoring",
      enforcedTitle: "DMARC is enforced",
      missingTitle: "No DMARC record",
      missingDetail: "Since February 2024 Gmail and Yahoo require a DMARC record from anyone sending them volume. Without one, anyone can send email that looks like it comes from you.",
      missingFix: (domain) => `Add a TXT record at _dmarc.${domain}: v=DMARC1; p=none; rua=mailto:dmarc@${domain}`,
    },
    dkim: {
      foundTitle: "DKIM key found",
      foundDetail: (names) => `Signing key published under ${names}.`,
      revokedTitle: "DKIM key revoked",
      revokedDetail: (names) => `The key under ${names} is empty (revoked). Email signed with it fails DKIM.`,
      noneTitle: "This domain publishes no DKIM key",
      noneDetail: "Every common selector answers with an empty key, which is how a domain declares that it signs no mail with DKIM. If you do send from it, publish your provider's key, or check your own selector.",
      customTitle: "No DKIM key for that selector",
      customDetail: (names) => `Nothing is published at ${names}. Check the selector in your provider's settings.`,
      unknownTitle: "DKIM selector not guessed",
      unknownDetail: "DKIM keys live under a name the sender chooses, and none of the common ones answered. That doesn't mean DKIM is missing. Open an email you sent, find the DKIM-Signature header, and check its s= value as the selector.",
    },
  },
  fr: {
    lookupFailed: "La requête DNS a échoué. Réessayez dans une minute.",
    mx: {
      unreadable: "Impossible de lire les enregistrements MX",
      noneTitle: "Aucun enregistrement MX",
      noneDetail: "Personne ne peut répondre à ce domaine : les réponses à vos emails rebondissent, et certains destinataires se méfient d’un expéditeur qui ne sait pas recevoir.",
      noneFix: "Ajoutez les enregistrements MX que vous donne votre fournisseur de messagerie (Google Workspace, Microsoft 365, OVH…).",
      nullTitle: "MX nul : ce domaine refuse tout courrier",
      nullDetail: "Le domaine publie un « MX nul », qui indique à tous les serveurs qu’il ne reçoit jamais de courrier. Les réponses à vos emails rebondiront.",
      okTitle: "Reçoit le courrier",
      okDetail: (n) => (n > 1 ? `${n} serveurs de messagerie acceptent les réponses pour ce domaine.` : "1 serveur de messagerie accepte les réponses pour ce domaine."),
    },
    spf: {
      unreadable: "Impossible de lire le SPF",
      noneTitle: "Aucun enregistrement SPF",
      noneDetail: "Les destinataires ne savent pas quels serveurs peuvent envoyer au nom de ce domaine. Gmail et Yahoo exigent SPF ou DKIM de tout expéditeur, et les deux pour les envois en volume.",
      noneFix: "Ajoutez un enregistrement TXT sur le domaine, par exemple : v=spf1 include:<votre fournisseur> ~all",
      manyTitle: "Plus d’un enregistrement SPF",
      manyDetail: "Un domaine ne peut publier qu’un seul enregistrement SPF. Avec deux, les destinataires renvoient une erreur permanente et le SPF échoue pour tous les emails.",
      manyFix: "Fusionnez-les en un seul enregistrement contenant toutes les entrées include:.",
      plusAll: "Il se termine par +all, ce qui autorise n’importe quel serveur au monde à envoyer en votre nom.",
      questionAll: "Il se termine par ?all (neutre), ce qui n’apprend rien aux destinataires sur les autres serveurs.",
      noAll: "Il n’a pas de « all » à la fin : le courrier des autres serveurs est traité comme neutre.",
      hardAll: "Se termine par -all : les autres serveurs sont rejetés.",
      softAll: "Se termine par ~all : les autres serveurs sont en échec doux, le réglage habituel.",
      redirect: (host) => `Délègue à ${host} (redirect=).`,
      overLimit: (n, limit) => `Il demande ${n} requêtes DNS ; la limite est de ${limit}. Au-delà, le SPF échoue pour tous les emails.`,
      lookups: (n, limit, truncated) => `${n} requêtes DNS utilisées sur ${limit}${truncated ? " (nous avons arrêté de suivre les include plus tôt)" : ""}.`,
      broken: (hosts) => `Nom${plural(hosts.length)} inclus sans enregistrement SPF valide : ${hosts.join(", ")}.`,
      okTitle: "Le SPF est en place",
      warnTitle: "Le SPF mérite un coup d’œil",
      failTitle: "Le SPF est cassé",
    },
    dmarc: {
      unreadable: "Impossible de lire le DMARC",
      manyTitle: "Plus d’un enregistrement DMARC",
      manyDetail: "Avec deux enregistrements sur _dmarc, les destinataires ignorent les deux : le domaine n’a aucune politique DMARC.",
      invalidTitle: "L’enregistrement DMARC est invalide",
      invalidDetail: "L’enregistrement n’a pas de politique valide (p=none, quarantine ou reject), les destinataires l’ignorent donc.",
      inherited: (host) => `Hérité de ${host}.`,
      none: "Politique p=none : surveillance seulement. Elle répond à l’exigence de Gmail et Yahoo ; quand les rapports sont propres, passez à quarantine pour que personne ne puisse usurper votre domaine.",
      enforced: (policy) => `Politique p=${policy} : le courrier qui échoue au SPF et au DKIM est ${policy === "reject" ? "rejeté" : "envoyé en spam"}.`,
      pct: (n) => `Appliquée à ${n} % du courrier seulement.`,
      noRua: "Pas d’adresse rua= : vous ne recevez aucun rapport sur qui envoie en votre nom.",
      monitoringTitle: "Le DMARC est en surveillance",
      enforcedTitle: "Le DMARC est appliqué",
      missingTitle: "Aucun enregistrement DMARC",
      missingDetail: "Depuis février 2024, Gmail et Yahoo exigent un enregistrement DMARC de quiconque leur envoie du volume. Sans lui, n’importe qui peut envoyer un email qui semble venir de vous.",
      missingFix: (domain) => `Ajoutez un enregistrement TXT sur _dmarc.${domain} : v=DMARC1; p=none; rua=mailto:dmarc@${domain}`,
    },
    dkim: {
      foundTitle: "Clé DKIM trouvée",
      foundDetail: (names) => `Clé de signature publiée sous ${names}.`,
      revokedTitle: "Clé DKIM révoquée",
      revokedDetail: (names) => `La clé sous ${names} est vide (révoquée). Les emails signés avec elle échouent au DKIM.`,
      noneTitle: "Ce domaine ne publie aucune clé DKIM",
      noneDetail: "Tous les sélecteurs courants répondent par une clé vide : c’est ainsi qu’un domaine déclare qu’il ne signe aucun message en DKIM. Si vous envoyez depuis ce domaine, publiez la clé de votre fournisseur ou vérifiez votre propre sélecteur.",
      customTitle: "Aucune clé DKIM pour ce sélecteur",
      customDetail: (names) => `Rien n’est publié sous ${names}. Vérifiez le sélecteur dans les réglages de votre fournisseur.`,
      unknownTitle: "Sélecteur DKIM non deviné",
      unknownDetail: "Les clés DKIM se trouvent sous un nom choisi par l’expéditeur, et aucun des noms courants n’a répondu. Cela ne veut pas dire que le DKIM est absent. Ouvrez un email que vous avez envoyé, repérez l’en-tête DKIM-Signature et vérifiez sa valeur s= comme sélecteur.",
    },
  },
};

export const DNS_LOCALES = Object.keys(MESSAGES);
const msgs = (locale) => MESSAGES[locale] || MESSAGES.en;

// ─── Checks ──────────────────────────────────────────────────────────────

function verdict(id, status, title, detail, extra = {}) {
  return { id, status, title, detail, ...extra };
}

export async function checkMx(resolver, domain, locale = "en") {
  const M = msgs(locale);
  const res = await mxAt(resolver, domain);
  if (!res.ok) return verdict("mx", "unknown", M.mx.unreadable, M.lookupFailed);
  const records = res.records
    .map((r) => ({ priority: r.priority, exchange: String(r.exchange || "").replace(/\.$/, "") }))
    .sort((a, b) => a.priority - b.priority);
  if (!records.length) {
    return verdict("mx", "fail", M.mx.noneTitle, M.mx.noneDetail, { fix: M.mx.noneFix });
  }
  if (records.length === 1 && records[0].exchange === "") {
    return verdict("mx", "fail", M.mx.nullTitle, M.mx.nullDetail, {
      records: records.map((r) => `${r.priority} .`),
    });
  }
  return verdict("mx", "pass", M.mx.okTitle, M.mx.okDetail(records.length), {
    records: records.map((r) => `${r.priority} ${r.exchange}`),
  });
}

export async function checkSpf(resolver, domain, locale = "en") {
  const M = msgs(locale);
  const res = await txtAt(resolver, domain);
  if (!res.ok) return verdict("spf", "unknown", M.spf.unreadable, M.lookupFailed);
  const spf = res.records.filter(isSpfRecord);
  if (!spf.length) {
    return verdict("spf", "fail", M.spf.noneTitle, M.spf.noneDetail, { fix: M.spf.noneFix });
  }
  if (spf.length > 1) {
    return verdict("spf", "fail", M.spf.manyTitle, M.spf.manyDetail, { records: spf, fix: M.spf.manyFix });
  }
  const record = spf[0];
  const parsed = parseSpf(record);
  const { lookups, truncated, broken } = await countSpfLookups(resolver, record, { seen: new Set([domain]) });
  const notes = [];
  let status = "pass";

  if (parsed.all === "+") {
    status = "fail";
    notes.push(M.spf.plusAll);
  } else if (parsed.all === "?") {
    status = "warn";
    notes.push(M.spf.questionAll);
  } else if (parsed.all == null && !parsed.redirect) {
    status = "warn";
    notes.push(M.spf.noAll);
  } else if (parsed.all === "-") {
    notes.push(M.spf.hardAll);
  } else if (parsed.all === "~") {
    notes.push(M.spf.softAll);
  }
  if (parsed.all == null && parsed.redirect) notes.push(M.spf.redirect(parsed.redirect));

  if (lookups > SPF_LOOKUP_LIMIT) {
    status = "fail";
    notes.push(M.spf.overLimit(lookups, SPF_LOOKUP_LIMIT));
  } else {
    notes.push(M.spf.lookups(lookups, SPF_LOOKUP_LIMIT, truncated));
  }
  if (broken.length) {
    if (status === "pass") status = "warn";
    notes.push(M.spf.broken(broken));
  }

  return verdict("spf", status, status === "pass" ? M.spf.okTitle : status === "warn" ? M.spf.warnTitle : M.spf.failTitle, notes.join(" "), {
    records: [record],
    lookups,
  });
}

// DMARC is looked up on the domain, then on each parent: a subdomain without
// its own record inherits its organisation's policy (sp=, or p=).
export async function checkDmarc(resolver, domain, locale = "en") {
  const M = msgs(locale);
  const labels = domain.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    const host = labels.slice(i).join(".");
    const res = await txtAt(resolver, `_dmarc.${host}`);
    if (!res.ok) return verdict("dmarc", "unknown", M.dmarc.unreadable, M.lookupFailed);
    const dmarc = res.records.filter(isDmarcRecord);
    if (!dmarc.length) continue;
    if (dmarc.length > 1) {
      return verdict("dmarc", "fail", M.dmarc.manyTitle, M.dmarc.manyDetail, { records: dmarc });
    }
    const tags = parseDmarc(dmarc[0]);
    const inherited = host !== domain;
    const policy = String((inherited && tags.sp) || tags.p || "").toLowerCase();
    const notes = [];
    if (inherited) notes.push(M.dmarc.inherited(host));
    let status;
    if (!["none", "quarantine", "reject"].includes(policy)) {
      return verdict("dmarc", "fail", M.dmarc.invalidTitle, M.dmarc.invalidDetail, { records: dmarc });
    }
    if (policy === "none") {
      status = "warn";
      notes.push(M.dmarc.none);
    } else {
      status = "pass";
      notes.push(M.dmarc.enforced(policy));
    }
    const pct = Number(tags.pct);
    if (tags.pct != null && Number.isFinite(pct) && pct < 100) notes.push(M.dmarc.pct(pct));
    if (!tags.rua) notes.push(M.dmarc.noRua);
    return verdict("dmarc", status, policy === "none" ? M.dmarc.monitoringTitle : M.dmarc.enforcedTitle, notes.join(" "), {
      records: dmarc,
      policy,
    });
  }
  return verdict("dmarc", "fail", M.dmarc.missingTitle, M.dmarc.missingDetail, { fix: M.dmarc.missingFix(domain) });
}

function isDkimKey(txt) {
  return /(^|;)\s*p=/i.test(txt) && (/v=DKIM1/i.test(txt) || /k=(rsa|ed25519)/i.test(txt) || /p=[A-Za-z0-9+/]{40,}/.test(txt));
}

export async function checkDkim(resolver, domain, { selectors = [], locale = "en" } = {}) {
  const M = msgs(locale);
  const custom = selectors.map(normalizeSelector).filter(Boolean);
  const list = [...new Set([...custom, ...COMMON_DKIM_SELECTORS])];
  const results = await Promise.all(
    list.map(async (sel) => {
      const res = await txtAt(resolver, `${sel}._domainkey.${domain}`);
      const key = res.records.find(isDkimKey);
      if (!key) return null;
      const revoked = /(^|;)\s*p=\s*(;|$)/i.test(key);
      return { selector: sel, revoked };
    })
  );
  const found = results.filter(Boolean);
  const live = found.filter((f) => !f.revoked);
  const triedCustom = custom.length > 0;

  if (live.length) {
    return verdict("dkim", "pass", M.dkim.foundTitle, M.dkim.foundDetail(live.map((f) => `${f.selector}._domainkey`).join(", ")), {
      selectors: live.map((f) => f.selector),
    });
  }
  // A wildcard "empty key" (v=DKIM1; p=) answers for every selector: say it once
  // instead of listing forty names.
  if (found.length > 3) {
    return verdict("dkim", "warn", M.dkim.noneTitle, M.dkim.noneDetail);
  }
  if (found.length) {
    return verdict("dkim", "warn", M.dkim.revokedTitle, M.dkim.revokedDetail(found.map((f) => `${f.selector}._domainkey`).join(", ")), {
      selectors: found.map((f) => f.selector),
    });
  }
  if (triedCustom) {
    return verdict("dkim", "fail", M.dkim.customTitle, M.dkim.customDetail(custom.map((s) => `${s}._domainkey.${domain}`).join(", ")));
  }
  return verdict("dkim", "unknown", M.dkim.unknownTitle, M.dkim.unknownDetail);
}

// ─── The report ──────────────────────────────────────────────────────────

// Gmail and Yahoo's sender rules that DNS can show: SPF, DKIM, DMARC.
// Alignment, one-click unsubscribe and the spam rate are only visible on real
// mail, so the summary says so instead of pretending to know.
function bulkSenderSummary(checks) {
  const by = Object.fromEntries(checks.map((c) => [c.id, c.status]));
  const met = (s) => s === "pass" || s === "warn";
  const items = [
    { id: "spf", label: "SPF", met: met(by.spf), unknown: by.spf === "unknown" },
    { id: "dkim", label: "DKIM", met: met(by.dkim), unknown: by.dkim === "unknown" },
    { id: "dmarc", label: "DMARC", met: met(by.dmarc), unknown: by.dmarc === "unknown" },
  ];
  return { items, ok: items.every((i) => i.met) };
}

export async function checkDomainHealth(domain, { resolver, selectors = [], locale = "en" } = {}) {
  if (!resolver) throw new Error("resolver required");
  // A name that doesn't exist answers "absent" to everything; say that once
  // rather than as four separate failures (and skip the twenty lookups).
  if ((await domainExists(resolver, domain)) === false) {
    return { domain, exists: false, checks: [], bulkSender: null };
  }
  const [mx, spf, dmarc, dkim] = await Promise.all([
    checkMx(resolver, domain, locale),
    checkSpf(resolver, domain, locale),
    checkDmarc(resolver, domain, locale),
    checkDkim(resolver, domain, { selectors, locale }),
  ]);
  const checks = [spf, dkim, dmarc, mx];
  return { domain, exists: true, checks, bulkSender: bulkSenderSummary(checks) };
}

async function domainExists(resolver, domain) {
  if (typeof resolver.resolveNs !== "function") return null;
  try {
    const ns = await resolver.resolveNs(domain);
    return ns.length > 0 ? true : null;
  } catch (err) {
    if (err?.code === "ENOTFOUND" || err?.code === "NXDOMAIN") return false;
    // ENODATA on a subdomain is normal (no NS of its own); it still exists.
    return null;
  }
}
