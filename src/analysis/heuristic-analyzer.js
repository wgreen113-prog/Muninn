'use strict';

/**
 * Heuristic threat analyzer — ZERO API cost.
 *
 * Rule-based scorer that returns the SAME output shape as the Claude analyzer,
 * so it's a drop-in replacement. Used when no API credit is available, and
 * later as a cheap pre-screen tier before escalating ambiguous emails to Claude.
 *
 * It will never be as smart as Claude at novel/subtle attacks, but it reliably
 * catches the bread-and-butter phishing patterns — which is most of them.
 */

const { matchScams } = require('../intel/scam-matcher');

// ── Signal dictionaries (South-Africa-aware) ─────────────────────────────────

const URGENCY_PATTERNS = [
  /\burgent\b/i, /\bimmediate(?:ly)?\b/i, /within \d+\s*(?:hours?|hrs?|days?)/i,
  /\bact now\b/i, /\bexpir(?:e|es|ing|ed)\b/i, /\bsuspend(?:ed|ing)?\b/i,
  /\bdeactivat/i, /\bfinal (?:notice|warning|reminder)\b/i, /\blast chance\b/i,
  /failure to (?:do so|comply|respond)/i, /\bavoid (?:penalt|charge|fee|suspension)/i,
  /\bbefore .{0,20}(?:close|deactivat|lock|terminat)/i,
];

const CREDENTIAL_PATTERNS = [
  /\bpassword\b/i, /\bpin\b/i, /\bone[\s-]?time pin\b/i, /\botp\b/i,
  /\bid number\b/i, /\bid no\b/i, /\bidentity number\b/i,
  /\bcard number\b/i, /\bcvv\b/i, /\bexpiry date\b/i,
  /\baccount (?:number|details|credentials)\b/i,
  /\bbanking (?:details|login|profile)\b/i,
  /\b(?:verify|confirm|update|validate) your (?:account|identity|details|information)\b/i,
  /\blog ?in (?:to|and) (?:verify|confirm|update)/i,
];

// Requests for clusters of personal info under a pretext
const PII_REQUEST_PATTERNS = [
  /\bfull name\b/i, /\bphysical address\b/i, /\bresidential address\b/i,
  /\bdate of birth\b/i, /\bcontact number\b/i, /\bnext of kin\b/i,
];

const GENERIC_GREETING_PATTERNS = [
  /\bdear (?:valued )?(?:customer|client|user|member|account holder)\b/i,
  /\bdear (?:sir|madam)\b/i, /\bdear (?:sir\/madam|sir or madam)\b/i,
  /\battention (?:account holder|customer)\b/i,
];

const PRIZE_LURE_PATTERNS = [
  /\b(?:you(?:'ve| have)? won|congratulations)\b/i, /\blottery\b/i,
  /\bclaim your (?:prize|reward|refund|voucher)\b/i, /\bselected (?:winner|recipient)\b/i,
  /\btax refund\b/i, /\bunclaimed (?:funds|money)\b/i,
];

// Free / disposable / commonly-abused TLDs and hosts
const SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.link', '.live', '.online', '.site', '.icu'];
const URL_SHORTENERS  = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at'];

// ── Helpers ──────────────────────────────────────────────────────────────────

function countMatches(text, patterns) {
  if (!text) return [];
  const hits = [];
  for (const re of patterns) {
    if (re.test(text)) hits.push(re);
  }
  return hits;
}

function linkDomain(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return null;
  }
}

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

// Deep-inspect a single URL for structural deception tricks.
// Returns { host, flags:[...], score }.
function inspectLink(rawUrl) {
  const flags = [];
  let score = 0;
  let url;
  try { url = new URL(rawUrl); } catch { return { host: null, flags, score }; }

  const host = url.hostname.toLowerCase().replace(/^www\./, '');

  // The "@" trick — text before @ in the authority is ignored by browsers, so
  // https://www.fnb.co.za@evil.com actually goes to evil.com.
  const authority = (rawUrl.split('//')[1] || '').split('/')[0];
  if (url.username || authority.includes('@')) {
    score += 18;
    flags.push(`A link disguises its destination with an "@" trick — it actually goes to ${host}`);
  }

  // Raw IP address instead of a domain
  if (IPV4_RE.test(host) || (host.includes(':') && /[0-9a-f]/i.test(host))) {
    score += 18;
    flags.push(`A link points to a raw IP address (${host}) instead of a real domain`);
  }

  // Punycode / internationalised domain — classic lookalike disguise
  if (host.includes('xn--')) {
    score += 15;
    flags.push(`A link uses a punycode/internationalised domain (${host}) often used to fake a real one`);
  }

  // Brand-name-stuffed subdomain chain, e.g. fnb.co.za.secure-login.xyz
  if (host.split('.').length >= 5) {
    score += 10;
    flags.push(`A link buries the real domain behind a long subdomain chain (${host})`);
  }

  return { host, flags, score };
}

// ── Main ─────────────────────────────────────────────────────────────────────

function analyzeEmailHeuristic({ sender, displayName, domain, domainVerification, subject, body, links }) {
  const haystack = `${subject || ''}\n${body || ''}`;
  const redFlags = [];
  let score = 0;

  // ── 1. Domain verification result is the strongest single signal ──────────
  if (domainVerification) {
    if (domainVerification.brandImpersonated) {
      score += 45;
      redFlags.push(
        `Sender domain impersonates ${domainVerification.brandImpersonated} — ` +
        `the real domain is ${domainVerification.legitimateDomains?.join(' or ') || 'different'}`
      );
    }
    if (domainVerification.domainAge !== null && domainVerification.domainAge <= 30) {
      score += 20;
      redFlags.push(`Sender domain was registered only ${domainVerification.domainAge} days ago`);
    }
    // Fold in any residual domain risk not already captured
    if (!domainVerification.brandImpersonated && domainVerification.riskScore >= 40) {
      score += 15;
    }
  }

  // ── 2. Urgency / pressure language ────────────────────────────────────────
  const urgency = countMatches(haystack, URGENCY_PATTERNS);
  if (urgency.length) {
    score += Math.min(20, urgency.length * 8);
    redFlags.push('Uses urgency or pressure language to rush you into acting');
  }

  // ── 3. Credential / banking harvesting ────────────────────────────────────
  const creds = countMatches(haystack, CREDENTIAL_PATTERNS);
  if (creds.length) {
    score += Math.min(30, creds.length * 12);
    redFlags.push('Asks you to enter or confirm login credentials, PIN, or card details');
  }

  // ── 4. Clusters of personal info (PII harvesting) ─────────────────────────
  const pii = countMatches(haystack, PII_REQUEST_PATTERNS);
  if (pii.length >= 2) {
    score += 18;
    redFlags.push('Requests multiple pieces of personal information (a common data-harvesting tactic)');
  }

  // ── 5. Generic greeting ───────────────────────────────────────────────────
  if (countMatches(haystack, GENERIC_GREETING_PATTERNS).length) {
    score += 8;
    redFlags.push('Uses a generic greeting ("Dear Customer") instead of your name');
  }

  // ── 6. Prize / refund / lottery lures ─────────────────────────────────────
  if (countMatches(haystack, PRIZE_LURE_PATTERNS).length) {
    score += 15;
    redFlags.push('Promises a prize, refund, or unexpected money — a classic scam hook');
  }

  // ── 7. Link analysis ──────────────────────────────────────────────────────
  const seenLinkFlags = new Set();
  const addLinkFlag = (pts, msg) => {
    if (seenLinkFlags.has(msg)) return;
    seenLinkFlags.add(msg);
    score += pts;
    redFlags.push(msg);
  };

  for (const url of links || []) {
    const host = linkDomain(url);
    if (!host) continue;

    // Structural deception (the @-trick, IP hosts, punycode, subdomain stuffing)
    const deep = inspectLink(url);
    deep.flags.forEach(f => addLinkFlag(deep.score / deep.flags.length, f));

    if (URL_SHORTENERS.some(s => host === s || host.endsWith(`.${s}`))) {
      addLinkFlag(12, `Contains a shortened link (${host}) that hides its real destination`);
    }
    if (SUSPICIOUS_TLDS.some(tld => host.endsWith(tld))) {
      addLinkFlag(12, `Links to a domain on a commonly-abused TLD (${host})`);
    }
    // Link host doesn't match the sending domain, and sender claims a known brand
    if (domain && domainVerification?.brandImpersonated) {
      const linkBase = host.split('.').slice(-2).join('.');
      const legit = domainVerification.legitimateDomains || [];
      if (!legit.some(l => host === l || host.endsWith(`.${l}`))) {
        addLinkFlag(10, `A link points to ${linkBase}, which is not an official ${domainVerification.brandImpersonated} domain`);
      }
    }
  }

  // ── 8. Known scam archetype ───────────────────────────────────────────────
  // Name the *kind* of scam (419, BEC, sextortion, delivery, SARS, …) when the
  // text matches a curated pattern. This both raises the score and lets Muninn
  // explain the playbook to the user.
  const scamMatches = matchScams(haystack);
  const topScam = scamMatches[0] || null;
  if (topScam) {
    score += Math.min(24, 10 + (topScam.hits - 1) * 6);
    redFlags.unshift(`This matches a known scam pattern — ${topScam.name}: ${topScam.description}`);
  }

  // ── Classify ──────────────────────────────────────────────────────────────
  score = Math.min(100, score);

  let threat_level, recommended_action;
  if (score >= 70) {
    threat_level = 'SCAM';
    recommended_action = 'Do not click any links or reply. Delete this email. If you were expecting something from this company, contact them directly using a number or website you already trust.';
  } else if (score >= 45) {
    threat_level = 'DANGER';
    recommended_action = 'Treat this as a likely phishing attempt. Do not enter any details or click links. Verify with the company through an official channel before doing anything.';
  } else if (score >= 22) {
    threat_level = 'SUSPICIOUS';
    recommended_action = 'Be cautious. Check the sender address carefully and do not enter personal information unless you are certain this is genuine.';
  } else {
    threat_level = 'SAFE';
    recommended_action = 'No strong threat signals found. Stay alert as always, but this looks routine.';
  }

  // Prefer the archetype's specific advice when we've named a scam and it's a real threat
  if (topScam && (threat_level === 'DANGER' || threat_level === 'SCAM')) {
    recommended_action = topScam.recommendedAction;
  }

  // ── Plain-language explanation ────────────────────────────────────────────
  let explanation;
  if (threat_level === 'SAFE') {
    explanation = 'Muninn did not find the usual signs of a scam in this email — no fake domain, no pressure tactics, and no requests for sensitive information.';
  } else if (topScam) {
    const brand = domainVerification?.brandImpersonated;
    const brandBit = brand ? ` It also impersonates ${brand}.` : '';
    explanation = `This looks like a known scam — ${topScam.name}. ${topScam.description}${brandBit}`;
  } else {
    const brand = domainVerification?.brandImpersonated;
    const lead = brand
      ? `This email appears to be impersonating ${brand}. `
      : 'This email shows several warning signs of a phishing attempt. ';
    explanation = lead + describeTopFlags(redFlags);
  }

  // Confidence: heuristics are decisive at the extremes, hazier in the middle
  const confidence = score >= 70 ? 90
    : score >= 45 ? 78
    : score >= 22 ? 60
    : 70;

  return {
    threat_level,
    confidence,
    explanation,
    red_flags: redFlags,
    recommended_action,
    scam_type: topScam ? topScam.name : null,   // null when no archetype matched
    engine: 'heuristic',   // marks which engine produced this verdict
  };
}

function describeTopFlags(flags) {
  if (!flags.length) return 'Several characteristics are inconsistent with a legitimate message.';
  const top = flags.slice(0, 3).map(f => f.charAt(0).toLowerCase() + f.slice(1));
  if (top.length === 1) return `The main warning sign: ${top[0]}.`;
  const last = top.pop();
  return `Warning signs include: ${top.join('; ')}; and ${last}.`;
}

module.exports = { analyzeEmailHeuristic };
