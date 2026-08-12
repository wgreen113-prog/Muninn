'use strict';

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

// Strip TLD and punctuation so "courierit.co.za" → "courierit"
function normalizeDomain(domain) {
  return domain
    .toLowerCase()
    .replace(/\.(co\.za|gov\.za|org\.za|ac\.za|com|net|org|io|xyz|biz|info)$/i, '')
    .replace(/[-_.\s]/g, '');
}

// ── Homoglyph / lookalike detection ──────────────────────────────────────────
// Maps characters that LOOK like a Latin letter to that letter, so a "skeleton"
// of the domain can be compared against a brand's real name. Catches:
//   paypa1.com → paypal   |   g00gle → google   |   nedbаnk (Cyrillic а) → nedbank
const CONFUSABLES = {
  // digit / symbol substitutions
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '6': 'g',
  '7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'i', '|': 'l',
  // Cyrillic lookalikes
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
  'і': 'i', 'ѕ': 's', 'ј': 'j', 'к': 'k', 'н': 'h', 'м': 'm', 'т': 't',
  'в': 'b', 'г': 'r', 'ԁ': 'd', 'ո': 'n',
  // Greek lookalikes
  'ο': 'o', 'α': 'a', 'ρ': 'p', 'ε': 'e', 'ν': 'v', 'τ': 't',
  'κ': 'k', 'ι': 'i', 'υ': 'u', 'χ': 'x', 'β': 'b',
};

// Reduce a string to its visual skeleton in canonical Latin.
function skeleton(str) {
  const base = str.toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '');
  let out = '';
  for (const ch of base) out += (CONFUSABLES[ch] !== undefined ? CONFUSABLES[ch] : ch);
  // multi-character visual confusables
  out = out.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd');
  return out.replace(/[-_.\s]/g, '');
}

// True if the string contains non-ASCII characters that mimic Latin letters —
// a strong IDN-homoglyph attack signal (legit SA brand domains are pure ASCII).
function hasConfusableUnicode(str) {
  for (const ch of str) {
    if (ch.charCodeAt(0) > 127 && CONFUSABLES[ch] !== undefined) return true;
  }
  return false;
}

// Split a full domain into its registered base and any subdomains.
// "courierit-tracking.thefucoidan.com" → { base: "thefucoidan.com", subs: ["courierit-tracking"] }
function extractDomainParts(fullDomain) {
  const lower = fullDomain.toLowerCase();
  const parts = lower.split('.');

  let base, subs;
  // Handle .co.za, .gov.za etc (3-part TLD)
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

module.exports = {
  levenshteinDistance, similarity, normalizeDomain, extractDomainParts,
  skeleton, hasConfusableUnicode,
};
