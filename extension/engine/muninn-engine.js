'use strict';
/* eslint-disable */

/**
 * Muninn — on-device threat engine (serverless build).
 *
 * This is the whole free heuristic pipeline, ported to run INSIDE the Chrome
 * extension with no backend at all. It is a faithful port of the Node modules:
 *   src/domain-verifier/fuzzy.js       → homoglyph / lookalike detection
 *   src/domain-verifier/index.js       → brand-impersonation check (WHOIS removed)
 *   src/intel/scam-matcher.js          → scam-archetype matching
 *   src/analysis/heuristic-analyzer.js → the rule-based scorer
 *   src/utils/email-parser.js          → sender / link parsing
 *   src/intel/threat-log.js            → threat memory (fs/JSON → chrome.storage.local)
 *
 * The ONE thing that needs a server — WHOIS domain-age — is dropped here. The
 * scorer already handles domainAge:null gracefully (brand-impersonation +
 * homoglyph + scam-matching carry the verdict), so on-device mode loses almost
 * nothing. Claude stays an optional online upgrade, added later behind a key.
 *
 * Depends on data.js (loaded first) which sets globalThis.__MUNINN_DATA__.
 * Exposes globalThis.MuninnEngine.
 */

(function (root) {

  const DATA   = (root.__MUNINN_DATA__) ||
                 (typeof require !== 'undefined' ? require('./data.js') : { brands: [], scams: [] });
  const BRANDS = DATA.brands || [];
  const SCAMS  = DATA.scams  || [];

  // ══════════════════════════════════════════════════════════════════════════
  // fuzzy.js  — Levenshtein + homoglyph skeletons
  // ══════════════════════════════════════════════════════════════════════════

  function levenshteinDistance(a, b) {
    const m = a.length, n = b.length;
    const dp = [];
    for (let i = 0; i <= m; i++) {
      dp[i] = [i];
      for (let j = 1; j <= n; j++) dp[i][j] = 0;
    }
    for (let j = 0; j <= n; j++) dp[0][j] = j;

    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        if (a[i - 1] === b[j - 1]) {
          dp[i][j] = dp[i - 1][j - 1];
        } else {
          dp[i][j] = 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
        }
      }
    }
    return dp[m][n];
  }

  function similarity(a, b) {
    const maxLen = Math.max(a.length, b.length);
    if (maxLen === 0) return 1;
    return 1 - levenshteinDistance(a, b) / maxLen;
  }

  function normalizeDomain(domain) {
    return domain
      .toLowerCase()
      .replace(/\.(co\.za|gov\.za|org\.za|ac\.za|com|net|org|io|xyz|biz|info)$/i, '')
      .replace(/[-_.\s]/g, '');
  }

  const CONFUSABLES = {
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '6': 'g',
    '7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'i', '|': 'l',
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
    'і': 'i', 'ѕ': 's', 'ј': 'j', 'к': 'k', 'н': 'h', 'м': 'm', 'т': 't',
    'в': 'b', 'г': 'r', 'ԁ': 'd', 'ո': 'n',
    'ο': 'o', 'α': 'a', 'ρ': 'p', 'ε': 'e', 'ν': 'v', 'τ': 't',
    'κ': 'k', 'ι': 'i', 'υ': 'u', 'χ': 'x', 'β': 'b',
  };

  function skeleton(str) {
    const base = str.toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '');
    let out = '';
    for (const ch of base) out += (CONFUSABLES[ch] !== undefined ? CONFUSABLES[ch] : ch);
    out = out.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
    return out.replace(/[-_.\s]/g, '');
  }

  function hasConfusableUnicode(str) {
    for (const ch of str) {
      if (ch.charCodeAt(0) > 127 && CONFUSABLES[ch] !== undefined) return true;
    }
    return false;
  }

  function extractDomainParts(fullDomain) {
    const lower = fullDomain.toLowerCase();
    const parts = lower.split('.');

    let base, subs;
    if (
      parts.length >= 3 &&
      ['co', 'gov', 'org', 'ac', 'net'].includes(parts[parts.length - 2]) &&
      parts[parts.length - 1] === 'za'
    ) {
      base = parts.slice(-3).join('.');
      subs = parts.slice(0, -3);
    } else if (parts.length >= 2) {
      base = parts.slice(-2).join('.');
      subs = parts.slice(0, -2);
    } else {
      base = lower;
      subs = [];
    }

    return { base, subs, full: lower };
  }

  // ══════════════════════════════════════════════════════════════════════════
  // email-parser.js
  // ══════════════════════════════════════════════════════════════════════════

  const LINK_RE   = /https?:\/\/[^\s"'<>)\]]+/gi;
  const SENDER_RE = /^(?:"?([^"<>]+)"?\s+)?<?([^\s<>@]+@[^\s<>@]+)>?$/;

  function extractLinks(text) {
    if (!text) return [];
    return [...new Set(text.match(LINK_RE) || [])];
  }

  function extractDomain(emailOrAddress) {
    if (!emailOrAddress) return null;
    const at = emailOrAddress.indexOf('@');
    if (at === -1) return null;
    return emailOrAddress.slice(at + 1).toLowerCase().trim();
  }

  function parseSender(from) {
    if (!from) return { displayName: null, email: null, domain: null };
    const match = from.trim().match(SENDER_RE);
    if (!match) {
      return { displayName: null, email: from, domain: extractDomain(from) };
    }
    const email = match[2].trim();
    return {
      displayName: (match[1] && match[1].trim()) || null,
      email,
      domain: extractDomain(email),
    };
  }

  function getBaseDomain(domain) {
    if (!domain) return null;
    const parts = domain.split('.');
    if (
      parts.length >= 3 &&
      ['co', 'gov', 'org', 'ac', 'net'].includes(parts[parts.length - 2]) &&
      parts[parts.length - 1] === 'za'
    ) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  // ══════════════════════════════════════════════════════════════════════════
  // scam-matcher.js
  // ══════════════════════════════════════════════════════════════════════════

  const COMPILED_SCAMS = SCAMS.map(s => ({
    id: s.id,
    name: s.name,
    category: s.category,
    description: s.description,
    recommendedAction: s.recommendedAction,
    minHits: s.minHits || 1,
    patterns: s.signals.map(src => {
      try { return new RegExp(src, 'i'); }
      catch { return null; }
    }).filter(Boolean),
  }));

  function matchScams(text) {
    if (!text || typeof text !== 'string') return [];
    const matches = [];
    for (const s of COMPILED_SCAMS) {
      let hits = 0;
      for (const re of s.patterns) {
        if (re.test(text)) hits++;
      }
      if (hits >= s.minHits) {
        matches.push({
          id: s.id, name: s.name, category: s.category,
          description: s.description, recommendedAction: s.recommendedAction, hits,
        });
      }
    }
    return matches.sort((a, b) => (b.hits - a.hits) || (b.minHits - a.minHits));
  }

  // ══════════════════════════════════════════════════════════════════════════
  // domain-verifier/index.js  — WHOIS removed (on-device); domainAge is null.
  // ══════════════════════════════════════════════════════════════════════════

  const FUZZY_THRESHOLD = 0.72;
  const STRENGTH = { claimed: 100, keyword: 90, homoglyph: 85, fuzzy: 70 };

  function toBaseDomain(input) {
    let domain = input.includes('@') ? input.split('@')[1] : input;
    domain = domain.toLowerCase().trim().replace(/[<>]/g, '');
    const parts = domain.split('.');
    if (
      parts.length >= 3 &&
      ['co', 'gov', 'org', 'ac', 'net'].includes(parts[parts.length - 2]) &&
      parts[parts.length - 1] === 'za'
    ) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  // Freemail providers where "same base domain" carries no organizational
  // meaning — two strangers who both use gmail.com aren't coworkers. Internal-
  // mail detection only makes sense for a real company/Workspace domain.
  const FREEMAIL_DOMAINS = new Set([
    'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'hotmail.com',
    'outlook.com', 'live.com', 'msn.com', 'icloud.com', 'me.com', 'aol.com',
    'protonmail.com', 'proton.me', 'mail.com', 'gmx.com', 'yandex.com', 'zoho.com',
  ]);

  // Distinguish internal (coworker) mail from external mail by comparing the
  // sender's domain to the Gmail account owner's own domain. An exact match is
  // internal — the noisy soft-signal flags below (urgency language, generic
  // greetings) fire constantly on ordinary internal work email and aren't
  // meaningful there. A NEAR match that ISN'T exact — a homoglyph or fuzzy
  // lookalike of the user's OWN domain — is actually a strong red flag: it's
  // the classic Business Email Compromise (BEC) trick of spoofing a domain
  // that looks like the target's own employer, distinct from impersonating one
  // of the 45 known consumer brands in brands.json.
  function checkInternalDomain(senderInput, accountInput) {
    if (!senderInput || !accountInput) return { isInternal: false, isSpoofedInternal: false };

    const senderBase  = toBaseDomain(senderInput);
    const accountBase = toBaseDomain(accountInput);
    if (!senderBase || !accountBase || FREEMAIL_DOMAINS.has(accountBase)) {
      return { isInternal: false, isSpoofedInternal: false };
    }

    if (senderBase === accountBase) {
      return { isInternal: true, isSpoofedInternal: false };
    }

    const looksLikeIt =
      skeleton(senderBase) === skeleton(accountBase) ||
      similarity(senderBase, accountBase) >= FUZZY_THRESHOLD;

    return { isInternal: false, isSpoofedInternal: looksLikeIt };
  }

  function checkBrandMatch(domainParts, claimedBrand) {
    const { base, subs, full } = domainParts;
    const normBase = normalizeDomain(base);
    const tokens = [normBase, ...subs.map(s => s.replace(/[-_]/g, ''))];

    for (const brand of BRANDS) {
      if (brand.legitimateDomains.some(ld => base === ld || full === ld)) {
        return { matched: true, brand, isLegitimate: true, matchType: 'exact' };
      }
    }

    let best = null;

    for (const brand of BRANDS) {
      const normKeywords   = brand.keywords.map(k => k.replace(/[-_\s]/g, ''));
      const normLegitimate = brand.legitimateDomains.map(normalizeDomain);
      const skelKeywords   = brand.keywords.map(k => skeleton(k));

      let matchType = null;

      if (claimedBrand && (
        brand.name.toLowerCase().includes(claimedBrand.toLowerCase()) ||
        brand.keywords.some(k => claimedBrand.toLowerCase().includes(k))
      )) {
        matchType = 'claimed';
      }
      else if (tokens.some(t => normKeywords.some(k => t.includes(k) || k.includes(t)))) {
        matchType = 'keyword';
      }
      else if (tokens.some(t => {
        const st = skeleton(t);
        return skelKeywords.some(sk => sk.length >= 4 && (st === sk || st.includes(sk)));
      })) {
        matchType = 'homoglyph';
      }
      else if (
        tokens.some(t => normKeywords.some(k => similarity(t, k) >= FUZZY_THRESHOLD)) ||
        tokens.some(t => normLegitimate.some(l => similarity(t, l) >= FUZZY_THRESHOLD))
      ) {
        matchType = 'fuzzy';
      }

      if (matchType) {
        const strength = STRENGTH[matchType];
        if (!best || strength > best.strength) best = { brand, matchType, strength };
      }
    }

    if (best) {
      return {
        matched: true,
        brand: best.brand,
        isLegitimate: false,
        legitimateDomains: best.brand.legitimateDomains,
        matchType: best.matchType,
      };
    }

    return { matched: false, brand: null, isLegitimate: null, matchType: null };
  }

  // Synchronous — no network. domainAge is always null in on-device mode.
  function verifyDomainLocal(emailSender, claimedBrand = null) {
    const fullDomain = emailSender.includes('@')
      ? emailSender.split('@')[1].toLowerCase().trim()
      : emailSender.toLowerCase().trim();
    const baseDomain  = toBaseDomain(emailSender);
    const domainParts = extractDomainParts(fullDomain);

    const brandMatch = checkBrandMatch(domainParts, claimedBrand);
    const confusableUnicode = hasConfusableUnicode(fullDomain);

    const reasons = [];
    let riskScore = 0;

    if (brandMatch.isLegitimate === true) {
      return {
        domain: fullDomain,
        baseDomain,
        isLegitimate: true,
        brandImpersonated: null,
        legitimateDomains: null,
        domainAge: null,
        domainCreated: null,
        riskScore: 0,
        reasoning: `Domain verified as legitimate ${brandMatch.brand.name}`,
        whoisError: null,
      };
    }

    if (brandMatch.matched && brandMatch.isLegitimate === false) {
      riskScore += brandMatch.matchType === 'homoglyph' ? 55 : 50;
      const technique = brandMatch.matchType === 'homoglyph'
        ? ' using lookalike characters to disguise the fake'
        : '';
      reasons.push(
        `Domain is impersonating ${brandMatch.brand.name}${technique} — ` +
        `real domain is ${brandMatch.legitimateDomains.join(' or ')}`
      );
    }

    if (confusableUnicode) {
      riskScore += brandMatch.matched ? 10 : 35;
      reasons.push('Domain contains non-standard characters that imitate normal letters (a lookalike/homoglyph trick)');
    }

    // WHOIS domain-age is a server-only capability. On-device we treat age as
    // unverified — identical to how the server behaved when WHOIS was blocked
    // (a very common case), so verdicts stay consistent with the backend build.
    reasons.push('Domain age not checked in on-device mode (WHOIS needs a server)');
    riskScore += 5;

    riskScore = Math.min(100, riskScore);

    return {
      domain: fullDomain,
      baseDomain,
      isLegitimate: brandMatch.isLegitimate,
      brandImpersonated: brandMatch.brand ? brandMatch.brand.name : null,
      legitimateDomains: brandMatch.legitimateDomains || null,
      domainAge: null,
      domainCreated: null,
      riskScore,
      reasoning: reasons.length ? reasons.join('. ') : 'No specific threats detected',
      whoisError: null,
    };
  }

  function detectClaimedBrand(displayName) {
    if (!displayName) return null;
    const name = displayName.toLowerCase();
    for (const brand of BRANDS) {
      if (brand.name.toLowerCase() && name.includes(brand.name.toLowerCase())) return brand.name;
      if (brand.keywords.some(k => k.length >= 3 && name.includes(k))) return brand.name;
    }
    return null;
  }

  // ══════════════════════════════════════════════════════════════════════════
  // heuristic-analyzer.js  — the rule-based scorer
  // ══════════════════════════════════════════════════════════════════════════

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

  const SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.link', '.live', '.online', '.site', '.icu'];
  const URL_SHORTENERS  = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at'];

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

  function inspectLink(rawUrl) {
    const flags = [];
    let score = 0;
    let url;
    try { url = new URL(rawUrl); } catch { return { host: null, flags, score }; }

    const host = url.hostname.toLowerCase().replace(/^www\./, '');

    const authority = (rawUrl.split('//')[1] || '').split('/')[0];
    if (url.username || authority.includes('@')) {
      score += 18;
      flags.push(`A link disguises its destination with an "@" trick — it actually goes to ${host}`);
    }

    if (IPV4_RE.test(host) || (host.includes(':') && /[0-9a-f]/i.test(host))) {
      score += 18;
      flags.push(`A link points to a raw IP address (${host}) instead of a real domain`);
    }

    if (host.includes('xn--')) {
      score += 15;
      flags.push(`A link uses a punycode/internationalised domain (${host}) often used to fake a real one`);
    }

    if (host.split('.').length >= 5) {
      score += 10;
      flags.push(`A link buries the real domain behind a long subdomain chain (${host})`);
    }

    return { host, flags, score };
  }

  function describeTopFlags(flags) {
    if (!flags.length) return 'Several characteristics are inconsistent with a legitimate message.';
    const top = flags.slice(0, 3).map(f => f.charAt(0).toLowerCase() + f.slice(1));
    if (top.length === 1) return `The main warning sign: ${top[0]}.`;
    const last = top.pop();
    return `Warning signs include: ${top.join('; ')}; and ${last}.`;
  }

  function analyzeEmailHeuristic({ sender, displayName, domain, domainVerification, subject, body, links, accountDomain }) {
    const haystack = `${subject || ''}\n${body || ''}`;
    const redFlags = [];
    let score = 0;

    const internalCheck = checkInternalDomain(domain || sender, accountDomain);
    if (internalCheck.isSpoofedInternal) {
      score += 48;
      redFlags.unshift(
        'Sender domain looks like your own organization\'s domain but doesn\'t quite match — ' +
        'a classic Business Email Compromise (BEC) trick'
      );
    }

    if (domainVerification) {
      if (domainVerification.brandImpersonated) {
        score += 45;
        redFlags.push(
          `Sender domain impersonates ${domainVerification.brandImpersonated} — ` +
          `the real domain is ${(domainVerification.legitimateDomains && domainVerification.legitimateDomains.join(' or ')) || 'different'}`
        );
      }
      if (domainVerification.domainAge !== null && domainVerification.domainAge <= 30) {
        score += 20;
        redFlags.push(`Sender domain was registered only ${domainVerification.domainAge} days ago`);
      }
      if (!domainVerification.brandImpersonated && domainVerification.riskScore >= 40) {
        score += 15;
      }
    }

    const urgency = countMatches(haystack, URGENCY_PATTERNS);
    if (urgency.length && !internalCheck.isInternal) {
      score += Math.min(20, urgency.length * 8);
      redFlags.push('Uses urgency or pressure language to rush you into acting');
    }

    const creds = countMatches(haystack, CREDENTIAL_PATTERNS);
    if (creds.length) {
      score += Math.min(30, creds.length * 12);
      redFlags.push('Asks you to enter or confirm login credentials, PIN, or card details');
    }

    const pii = countMatches(haystack, PII_REQUEST_PATTERNS);
    if (pii.length >= 2) {
      score += 18;
      redFlags.push('Requests multiple pieces of personal information (a common data-harvesting tactic)');
    }

    if (countMatches(haystack, GENERIC_GREETING_PATTERNS).length && !internalCheck.isInternal) {
      score += 8;
      redFlags.push('Uses a generic greeting ("Dear Customer") instead of your name');
    }

    if (countMatches(haystack, PRIZE_LURE_PATTERNS).length) {
      score += 15;
      redFlags.push('Promises a prize, refund, or unexpected money — a classic scam hook');
    }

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

      const deep = inspectLink(url);
      deep.flags.forEach(f => addLinkFlag(deep.score / deep.flags.length, f));

      if (URL_SHORTENERS.some(s => host === s || host.endsWith(`.${s}`))) {
        addLinkFlag(12, `Contains a shortened link (${host}) that hides its real destination`);
      }
      if (SUSPICIOUS_TLDS.some(tld => host.endsWith(tld))) {
        addLinkFlag(12, `Links to a domain on a commonly-abused TLD (${host})`);
      }
      if (domain && domainVerification && domainVerification.brandImpersonated) {
        const linkBase = host.split('.').slice(-2).join('.');
        const legit = domainVerification.legitimateDomains || [];
        if (!legit.some(l => host === l || host.endsWith(`.${l}`))) {
          addLinkFlag(10, `A link points to ${linkBase}, which is not an official ${domainVerification.brandImpersonated} domain`);
        }
      }
    }

    const scamMatches = matchScams(haystack);
    const topScam = scamMatches[0] || null;
    if (topScam) {
      score += Math.min(24, 10 + (topScam.hits - 1) * 6);
      redFlags.unshift(`This matches a known scam pattern — ${topScam.name}: ${topScam.description}`);
    }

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

    if (topScam && (threat_level === 'DANGER' || threat_level === 'SCAM')) {
      recommended_action = topScam.recommendedAction;
    }

    let explanation;
    if (threat_level === 'SAFE') {
      explanation = 'Muninn did not find the usual signs of a scam in this email — no fake domain, no pressure tactics, and no requests for sensitive information.';
    } else if (topScam) {
      const brand = domainVerification && domainVerification.brandImpersonated;
      const brandBit = brand ? ` It also impersonates ${brand}.` : '';
      explanation = `This looks like a known scam — ${topScam.name}. ${topScam.description}${brandBit}`;
    } else {
      const brand = domainVerification && domainVerification.brandImpersonated;
      const lead = brand
        ? `This email appears to be impersonating ${brand}. `
        : 'This email shows several warning signs of a phishing attempt. ';
      explanation = lead + describeTopFlags(redFlags);
    }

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
      scam_type: topScam ? topScam.name : null,
      engine: 'heuristic',
      is_internal: internalCheck.isInternal,
    };
  }

  // ══════════════════════════════════════════════════════════════════════════
  // threat-log.js  — threat memory on chrome.storage.local (was fs + crypto)
  // ══════════════════════════════════════════════════════════════════════════

  const STORE_KEY  = 'muninn_threats';
  const RECORDABLE = ['SUSPICIOUS', 'DANGER', 'SCAM'];
  const LEVEL_RANK = { SAFE: 0, SUSPICIOUS: 1, DANGER: 2, SCAM: 3 };
  const USER_ACTIONS = ['REPORTED', 'DELETED', 'BLOCKED', 'MARKED_SAFE'];

  // Storage abstraction: chrome.storage.local in the extension, an in-memory
  // fallback anywhere else (page world without permission, or Node tests without
  // a shim) so a missing API degrades gracefully instead of throwing.
  const _mem = {};
  function storageGet(key) {
    return new Promise((resolve) => {
      try {
        if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
          chrome.storage.local.get(key, (o) => resolve(o ? o[key] : undefined));
          return;
        }
      } catch { /* fall through to memory */ }
      resolve(_mem[key]);
    });
  }
  function storageSet(key, val) {
    return new Promise((resolve) => {
      try {
        if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
          chrome.storage.local.set({ [key]: val }, () => resolve());
          return;
        }
      } catch { /* fall through to memory */ }
      _mem[key] = val;
      resolve();
    });
  }

  function emptyDB() {
    return { threats: {}, stats: { totalRecorded: 0 }, allowlist: {} };
  }

  async function loadDB() {
    const db = await storageGet(STORE_KEY);
    if (!db || typeof db !== 'object') return emptyDB();
    db.threats   = db.threats   || {};
    db.stats     = db.stats     || { totalRecorded: 0 };
    db.allowlist = db.allowlist || {};
    return db;
  }

  function saveDB(db) {
    return storageSet(STORE_KEY, db);
  }

  // No Node crypto in the browser — a small synchronous FNV-1a hash is plenty
  // for a local, non-security-sensitive campaign key.
  function fingerprint(baseDomain, brand) {
    const s = `${(baseDomain || '').toLowerCase()}|${(brand || '').toLowerCase()}`;
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return ('00000000' + h.toString(16)).slice(-8);
  }

  async function checkKnownThreat(baseDomain, brand) {
    const db = await loadDB();
    return db.threats[fingerprint(baseDomain, brand)] || null;
  }

  async function recordThreat({ baseDomain, fullDomain, brandImpersonated, threatLevel, confidence, subject }) {
    if (!RECORDABLE.includes(threatLevel)) return null;

    const db  = await loadDB();
    const fp  = fingerprint(baseDomain, brandImpersonated);
    const now = new Date().toISOString();
    const existing = db.threats[fp];

    if (existing) {
      existing.reportCount += 1;
      existing.lastSeen     = now;
      if (LEVEL_RANK[threatLevel] > LEVEL_RANK[existing.threatLevel]) {
        existing.threatLevel = threatLevel;
        existing.confidence  = confidence;
      }
    } else {
      db.threats[fp] = {
        fingerprint:       fp,
        baseDomain,
        fullDomain,
        brandImpersonated: brandImpersonated || null,
        threatLevel,
        confidence,
        sampleSubject:     subject || null,
        firstSeen:         now,
        lastSeen:          now,
        reportCount:       1,
      };
    }

    db.stats.totalRecorded = (db.stats.totalRecorded || 0) + 1;
    await saveDB(db);
    return db.threats[fp];
  }

  async function getStats() {
    const db = await loadDB();
    const records = Object.values(db.threats);
    const byBrand = {};
    const byLevel = { SUSPICIOUS: 0, DANGER: 0, SCAM: 0 };

    for (const r of records) {
      if (r.brandImpersonated) byBrand[r.brandImpersonated] = (byBrand[r.brandImpersonated] || 0) + 1;
      if (byLevel[r.threatLevel] !== undefined) byLevel[r.threatLevel]++;
    }

    return {
      uniqueCampaigns: records.length,
      totalSightings:  db.stats.totalRecorded || 0,
      byLevel,
      byBrand,
    };
  }

  async function recentThreats(limit = 10) {
    const db = await loadDB();
    return Object.values(db.threats)
      .sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen))
      .slice(0, limit);
  }

  async function recordUserAction({ baseDomain, brand, action }) {
    if (!USER_ACTIONS.includes(action)) return null;
    const db = await loadDB();

    const fp = fingerprint(baseDomain, brand);
    if (db.threats[fp]) {
      db.threats[fp].userActions = db.threats[fp].userActions || {};
      db.threats[fp].userActions[action] = (db.threats[fp].userActions[action] || 0) + 1;
    }

    if (action === 'MARKED_SAFE' && baseDomain) {
      db.allowlist[baseDomain.toLowerCase()] = new Date().toISOString();
    }

    db.stats.userActions = (db.stats.userActions || 0) + 1;
    await saveDB(db);
    return { allowlisted: action === 'MARKED_SAFE' ? baseDomain : null };
  }

  async function isAllowlisted(baseDomain) {
    if (!baseDomain) return false;
    const db = await loadDB();
    return !!(db.allowlist && db.allowlist[baseDomain.toLowerCase()]);
  }

  // ══════════════════════════════════════════════════════════════════════════
  // Orchestrator — mirrors api/routes/analyze.js, fully on-device.
  // ══════════════════════════════════════════════════════════════════════════

  async function analyzeEmail({ from, subject, body, claimedBrand, accountDomain } = {}) {
    if (!from) throw new Error('Missing required field: from');

    const sender = parseSender(from);
    const links  = extractLinks(body || '');
    const brand  = claimedBrand || detectClaimedBrand(sender.displayName);

    const domainVerification = verifyDomainLocal(sender.domain || from, brand || null);

    // Honour a prior "Not a scam" — trust the sender, skip scoring.
    if (await isAllowlisted(domainVerification.baseDomain)) {
      return {
        sender,
        domainVerification,
        analysis: {
          threat_level: 'SAFE',
          confidence: 95,
          explanation: 'You marked this sender as safe, so Muninn trusts it. It will not flag emails from this sender.',
          red_flags: [],
          recommended_action: 'No action needed.',
          scam_type: null,
          engine: 'allowlist',
        },
        intel: { knownThreat: false, timesSeen: 0, firstSeen: null, allowlisted: true },
        processedAt: new Date().toISOString(),
      };
    }

    const analysis = analyzeEmailHeuristic({
      sender:      sender.email || from,
      displayName: sender.displayName,
      domain:      sender.domain,
      domainVerification,
      subject,
      body,
      links,
      accountDomain,
    });

    // Threat memory — "It Never Forgets"
    const known = await checkKnownThreat(
      domainVerification.baseDomain,
      domainVerification.brandImpersonated
    );
    const record = await recordThreat({
      baseDomain:        domainVerification.baseDomain,
      fullDomain:        domainVerification.domain,
      brandImpersonated: domainVerification.brandImpersonated,
      threatLevel:       analysis.threat_level,
      confidence:        analysis.confidence,
      subject,
    });

    return {
      sender,
      domainVerification,
      analysis,
      intel: {
        knownThreat: Boolean(known),
        timesSeen:   record ? record.reportCount : 0,
        firstSeen:   known ? known.firstSeen : (record ? record.firstSeen : null),
      },
      processedAt: new Date().toISOString(),
    };
  }

  // Record a one-click action from a raw "From" header (content-script feedback).
  async function recordUserActionFromEmail({ from, action } = {}) {
    if (!from || !action) return null;
    const sender     = parseSender(from);
    const brand      = detectClaimedBrand(sender.displayName);
    const baseDomain = getBaseDomain(sender.domain || '');
    return recordUserAction({ baseDomain, brand, action: String(action).toUpperCase() });
  }

  // Quick domain check for the popup (no threat memory side-effects).
  async function checkDomain(domain, claimedBrand = null) {
    if (!domain) throw new Error('Missing domain');
    return verifyDomainLocal(domain, claimedBrand || null);
  }

  // ══════════════════════════════════════════════════════════════════════════

  const MuninnEngine = {
    analyzeEmail,
    recordUserAction: recordUserActionFromEmail,
    getStats,
    recentThreats,
    checkDomain,
    version: '1.0-serverless',
    // Low-level internals, exposed for the Node test harness.
    _internals: {
      analyzeEmailHeuristic, matchScams, verifyDomainLocal, detectClaimedBrand,
      parseSender, extractLinks, skeleton, hasConfusableUnicode, checkInternalDomain,
      isAllowlisted, checkKnownThreat, recordThreat, recordUserAction, fingerprint,
    },
  };

  root.MuninnEngine = MuninnEngine;
  if (typeof module !== 'undefined' && module.exports) module.exports = MuninnEngine;

})(typeof globalThis !== 'undefined' ? globalThis : self);
