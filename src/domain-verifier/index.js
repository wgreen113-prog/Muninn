'use strict';

const path = require('path');
const { similarity, normalizeDomain, extractDomainParts, skeleton, hasConfusableUnicode } = require('./fuzzy');
const { lookupDomain } = require('./whois-lookup');
const { brands } = require(path.join(__dirname, '../../brands.json'));

const FUZZY_THRESHOLD = 0.72;   // similarity score to flag as lookalike
const RECENT_DAYS     = 30;     // domains younger than this are flagged
const VERY_RECENT     = 7;      // even higher risk if this young

// Pull the registrable base domain from a full sender address or domain string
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

// Match-type strengths — higher wins when several brands match. Ensures an exact
// keyword/homoglyph hit beats a coincidental fuzzy near-miss on another brand.
const STRENGTH = { claimed: 100, keyword: 90, homoglyph: 85, fuzzy: 70 };

// Returns { matched: bool, brand, isLegitimate, legitimateDomains, matchType }
function checkBrandMatch(domainParts, claimedBrand) {
  const { base, subs, full } = domainParts;
  const normBase = normalizeDomain(base);
  // Tokens to check: base domain + every subdomain segment
  const tokens = [normBase, ...subs.map(s => s.replace(/[-_]/g, ''))];

  // Exact match against known-good domains → legitimate, short-circuit
  for (const brand of brands) {
    if (brand.legitimateDomains.some(ld => base === ld || full === ld)) {
      return { matched: true, brand, isLegitimate: true, matchType: 'exact' };
    }
  }

  // Otherwise score every brand and keep the strongest match
  let best = null;   // { brand, matchType, strength }

  for (const brand of brands) {
    const normKeywords   = brand.keywords.map(k => k.replace(/[-_\s]/g, ''));
    const normLegitimate = brand.legitimateDomains.map(normalizeDomain);
    const skelKeywords   = brand.keywords.map(k => skeleton(k));

    let matchType = null;

    // Does the supplied claimedBrand string name this brand?
    if (claimedBrand && (
      brand.name.toLowerCase().includes(claimedBrand.toLowerCase()) ||
      brand.keywords.some(k => claimedBrand.toLowerCase().includes(k))
    )) {
      matchType = 'claimed';
    }
    // Token literally contains (or is contained by) a brand keyword
    else if (tokens.some(t => normKeywords.some(k => t.includes(k) || k.includes(t)))) {
      matchType = 'keyword';
    }
    // Visual-skeleton match (homoglyph: paypa1→paypal, Cyrillic аbsa→absa)
    else if (tokens.some(t => {
      const st = skeleton(t);
      return skelKeywords.some(sk => sk.length >= 4 && (st === sk || st.includes(sk)));
    })) {
      matchType = 'homoglyph';
    }
    // Fuzzy edit-distance near-miss on a keyword or legitimate domain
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

async function verifyDomain(emailSender, claimedBrand = null) {
  const fullDomain  = emailSender.includes('@')
    ? emailSender.split('@')[1].toLowerCase().trim()
    : emailSender.toLowerCase().trim();
  const baseDomain  = toBaseDomain(emailSender);
  const domainParts = extractDomainParts(fullDomain);

  // Run WHOIS lookup in parallel with brand check (brand check is sync)
  const [whoisResult, brandMatch] = await Promise.all([
    lookupDomain(baseDomain),
    Promise.resolve(checkBrandMatch(domainParts, claimedBrand)),
  ]);

  const reasons = [];
  let riskScore = 0;

  // ── Unicode homoglyph attack (Cyrillic/Greek lookalike characters) ────────
  const confusableUnicode = hasConfusableUnicode(fullDomain);

  // ── Brand legitimacy ────────────────────────────────────────────────────
  if (brandMatch.isLegitimate === true) {
    // Confirmed legitimate — zero risk, short-circuit
    return {
      domain: fullDomain,
      baseDomain,
      isLegitimate: true,
      brandImpersonated: null,
      legitimateDomains: null,
      domainAge: whoisResult.ageDays,
      domainCreated: whoisResult.creationDate,
      riskScore: 0,
      reasoning: `Domain verified as legitimate ${brandMatch.brand.name}`,
      whoisError: whoisResult.error,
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

  // A domain using Cyrillic/Greek characters that mimic Latin letters is almost
  // always a deliberate spoof, even if it didn't match a known brand.
  if (confusableUnicode) {
    riskScore += brandMatch.matched ? 10 : 35;
    reasons.push('Domain contains non-standard characters that imitate normal letters (a lookalike/homoglyph trick)');
  }

  // ── Domain age ──────────────────────────────────────────────────────────
  if (whoisResult.ageDays !== null) {
    if (whoisResult.ageDays <= VERY_RECENT) {
      riskScore += 40;
      reasons.push(`Domain registered just ${whoisResult.ageDays} day(s) ago`);
    } else if (whoisResult.ageDays <= RECENT_DAYS) {
      riskScore += 30;
      reasons.push(`Domain registered only ${whoisResult.ageDays} days ago`);
    } else if (whoisResult.ageDays <= 90) {
      riskScore += 10;
      reasons.push(`Domain is ${whoisResult.ageDays} days old`);
    }
  } else {
    reasons.push('Domain age could not be verified (WHOIS unavailable or restricted)');
    riskScore += 5;
  }

  riskScore = Math.min(100, riskScore);

  return {
    domain: fullDomain,
    baseDomain,
    isLegitimate: brandMatch.isLegitimate,   // false = impersonation, null = unknown
    brandImpersonated: brandMatch.brand ? brandMatch.brand.name : null,
    legitimateDomains: brandMatch.legitimateDomains || null,
    domainAge: whoisResult.ageDays,
    domainCreated: whoisResult.creationDate,
    riskScore,
    reasoning: reasons.length ? reasons.join('. ') : 'No specific threats detected',
    whoisError: whoisResult.error,
  };
}

// Detect which registered brand a sender's DISPLAY NAME claims to be.
// Catches the "From: FNB <random@gmail.com>" trick where the visible name names a
// brand but the domain has nothing to do with it (so fuzzy matching alone misses it).
function detectClaimedBrand(displayName) {
  if (!displayName) return null;
  const name = displayName.toLowerCase();
  for (const brand of brands) {
    if (brand.name.toLowerCase() && name.includes(brand.name.toLowerCase())) return brand.name;
    if (brand.keywords.some(k => k.length >= 3 && name.includes(k))) return brand.name;
  }
  return null;
}

module.exports = { verifyDomain, detectClaimedBrand };
