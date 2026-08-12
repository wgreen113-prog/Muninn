'use strict';

/**
 * Tests for the SERVERLESS engine (extension/engine/muninn-engine.js).
 *
 * Runs in plain Node with a chrome.storage.local shim, so it exercises the exact
 * browser code path — including the async chrome.storage threat memory.
 *
 *   Group A — PARITY: the ported scorer must produce byte-identical verdicts to
 *             the original server module (src/analysis/heuristic-analyzer.js) when
 *             fed the same domain-verification object. This is the proof that the
 *             port didn't drift.
 *   Group B — END-TO-END: MuninnEngine.analyzeEmail on the real fixtures lands in
 *             the same threat buckets the server tests assert.
 *   Group C — THREAT MEMORY: repeats are recognised (chrome.storage.local).
 *   Group D — ALLOWLIST: "Not a scam" round-trips to a trusted SAFE verdict.
 *   Group E — HOMOGLYPH: Cyrillic lookalike domain is flagged by checkDomain.
 *
 * Run: node extension/engine/test-engine.js
 */

// ── chrome.storage.local shim (callback-style, like MV3) ─────────────────────
let STORE = {};
global.chrome = {
  storage: {
    local: {
      get(key, cb) {
        const out = {};
        if (typeof key === 'string') { if (key in STORE) out[key] = STORE[key]; }
        cb(JSON.parse(JSON.stringify(out)));       // structured-clone-ish, like the real API
      },
      set(obj, cb) {
        Object.assign(STORE, JSON.parse(JSON.stringify(obj)));
        cb && cb();
      },
    },
  },
};
function resetStore() { STORE = {}; }

// ── Load the engine exactly as the browser would (data first, then engine) ───
require('./data.js');
const MuninnEngine = require('./muninn-engine.js');

// ── The original server module, for the parity check ─────────────────────────
const { analyzeEmailHeuristic: ORIGINAL } = require('../../src/analysis/heuristic-analyzer');

const { analyzeEmailHeuristic: PORTED, verifyDomainLocal, parseSender, extractLinks } =
  MuninnEngine._internals;

// ── Shared fixtures (mirror test/test-heuristic.js + the CourierIT phish) ─────
const CASES = [
  { label: 'CourierIT customs phish',
    from: '"CourierIT" <support@courierit-tracking.thefucoidan.com>', claimed: 'CourierIT',
    subject: 'URGENT: parcel customs clearance required within 24 hours',
    body: 'Dear Valued Customer, verify your account and provide your full name, physical address and ID number at https://courierit-tracking.thefucoidan.com/verify or your parcel will be returned.',
    expect: ['SCAM', 'DANGER'] },
  { label: 'Fake Nedbank credential harvest',
    from: '"Nedbank Secure" <alerts@nedbank-secure.xyz>', claimed: null,
    subject: 'Your account has been suspended — immediate action required',
    body: 'Dear Customer, we detected unusual activity. Confirm your account details, PIN and password immediately at https://nedbank-secure.xyz/login to avoid suspension.',
    expect: ['SCAM', 'DANGER'] },
  { label: 'Lottery / prize lure',
    from: '<winners@lucky-draw.top>', claimed: null,
    subject: 'Congratulations! You have won R500,000',
    body: 'You have been selected as a winner. Claim your prize now by confirming your full name, contact number and banking details. Act now before it expires!',
    expect: ['SCAM', 'DANGER'] },
  { label: 'Legit Takealot order update (SAFE)',
    from: '"Takealot" <orders@takealot.com>', claimed: null,
    subject: 'Your order TAK123 has shipped',
    body: 'Hi Wayne, good news — your order has been dispatched and will arrive in 2-3 working days. Track it in your account on our app. Thanks for shopping with us.',
    expect: ['SAFE'] },
  { label: 'Legit FNB statement notice (SAFE)',
    from: '"FNB" <noreply@fnb.co.za>', claimed: null,
    subject: 'Your monthly statement is ready',
    body: 'Hi Wayne, your statement for this month is now available to view when you log in to the FNB app. No action is needed. Thank you for banking with us.',
    expect: ['SAFE'] },
  { label: 'SASSA grant scam',
    from: '"SASSA" <grants@sassa-payments.online>', claimed: 'SASSA',
    subject: 'Your R350 SRD grant is approved — confirm banking details',
    body: 'Dear Beneficiary, your social relief grant has been approved. Confirm your ID number and banking details now at https://sassa-payments.online/claim to receive payment. Act within 24 hours.',
    expect: ['SCAM', 'DANGER'] },
  { label: 'Deceptive link (@-trick hiding an IP)',
    from: '"Account Team" <noreply@account-update.info>', claimed: null,
    subject: 'Please review your recent sign-in',
    body: 'We noticed a new sign-in to your account. If this was not you, secure it here: https://www.fnb.co.za@193.43.12.8/login',
    expect: ['SUSPICIOUS', 'DANGER', 'SCAM'] },
];

let pass = 0, fail = 0;
const bad = [];
function check(cond, label) {
  if (cond) { pass++; } else { fail++; bad.push(label); }
  console.log(`  ${cond ? '✓' : '✗ FAIL'}  ${label}`);
}

async function run() {
  console.log('\n🐦  Muninn — Serverless Engine Tests');
  console.log('='.repeat(64));

  // ── GROUP A — parity with the original server scorer ───────────────────────
  console.log('\nGROUP A — port parity (ported scorer === original server scorer)');
  for (const c of CASES) {
    const sender = parseSender(c.from);
    const links  = extractLinks(c.body);
    // Build ONE domain-verification object with the ported verifier and feed it
    // to BOTH scorers — isolates the scorer logic from the (intentionally
    // WHOIS-free) verifier, proving the rule engine itself is unchanged.
    const dv = verifyDomainLocal(sender.domain, c.claimed);
    const args = {
      sender: sender.email, displayName: sender.displayName, domain: sender.domain,
      domainVerification: dv, subject: c.subject, body: c.body, links,
    };
    const a = ORIGINAL(args);
    const b = PORTED(args);
    const same =
      a.threat_level === b.threat_level &&
      a.confidence === b.confidence &&
      a.scam_type === b.scam_type &&
      a.red_flags.length === b.red_flags.length &&
      a.explanation === b.explanation &&
      a.recommended_action === b.recommended_action;
    check(same, `${c.label} — identical verdict (${b.threat_level} ${b.confidence}%)`);
  }

  // ── GROUP B — end-to-end through the real async orchestrator ───────────────
  console.log('\nGROUP B — end-to-end MuninnEngine.analyzeEmail');
  resetStore();
  for (const c of CASES) {
    const r = await MuninnEngine.analyzeEmail({
      from: c.from, subject: c.subject, body: c.body, claimedBrand: c.claimed,
    });
    check(c.expect.includes(r.analysis.threat_level),
      `${c.label} → ${r.analysis.threat_level} (expected ${c.expect.join('/')})`);
  }

  // Full CourierIT phish (the origin story) must be SCAM or DANGER.
  {
    const r = await MuninnEngine.analyzeEmail({
      from: '"CourierIT Tracking" <support@courierit-tracking.thefucoidan.com>',
      subject: 'URGENT: Your parcel requires customs clearance — action required within 24 hours',
      body: 'Dear Valued Customer, your parcel requires customs clearance. Complete the customs verification form immediately or it will be returned and a handling fee charged. Provide your Full Name, Physical Address, South African ID Number and Contact Number at https://courierit-tracking.thefucoidan.com/customs/verify. Failure to do so within 24 hours will result in your parcel being returned.',
      claimedBrand: 'CourierIT',
    });
    check(['SCAM', 'DANGER'].includes(r.analysis.threat_level),
      `Origin-story CourierIT phish → ${r.analysis.threat_level} @ ${r.analysis.confidence}%`);
    check(r.analysis.engine === 'heuristic', 'Runs on the on-device heuristic engine');
    check(r.domainVerification.domainAge === null, 'domainAge is null (WHOIS dropped, no crash)');
  }

  // ── GROUP C — threat memory across repeats (chrome.storage.local) ──────────
  console.log('\nGROUP C — threat memory (It Never Forgets)');
  resetStore();
  const scam = {
    from: '"SARS eFiling" <refunds@sars-refund.online>', claimedBrand: 'SARS',
    subject: 'Your tax refund of R7,240 is ready — confirm banking details',
    body: 'Dear Taxpayer, SARS has approved your refund. Confirm your ID number and banking details now to receive payment. Act within 24 hours or the refund expires.',
  };
  const first  = await MuninnEngine.analyzeEmail(scam);
  const second = await MuninnEngine.analyzeEmail(scam);
  check(first.intel.timesSeen === 1, `First sighting timesSeen=${first.intel.timesSeen} (expected 1)`);
  check(second.intel.knownThreat === true, 'Second sighting recognised as a known threat');
  check(second.intel.timesSeen === 2, `Second sighting timesSeen=${second.intel.timesSeen} (expected 2)`);
  const stats = await MuninnEngine.getStats();
  check(stats.uniqueCampaigns === 1 && stats.totalSightings === 2,
    `Stats: ${stats.uniqueCampaigns} campaign / ${stats.totalSightings} sightings`);

  // ── GROUP D — allowlist round-trip ("Not a scam") ──────────────────────────
  console.log('\nGROUP D — allowlist round-trip');
  resetStore();
  const before = await MuninnEngine.analyzeEmail(scam);
  check(before.analysis.threat_level !== 'SAFE', `Before: flagged (${before.analysis.threat_level})`);
  await MuninnEngine.recordUserAction({ from: scam.from, action: 'MARKED_SAFE' });
  const after = await MuninnEngine.analyzeEmail(scam);
  check(after.analysis.threat_level === 'SAFE' && after.analysis.engine === 'allowlist',
    `After MARKED_SAFE: ${after.analysis.threat_level} via ${after.analysis.engine}`);

  // ── GROUP E — homoglyph domain via the popup's checkDomain ─────────────────
  console.log('\nGROUP E — homoglyph / lookalike domain check');
  const homoglyph = await MuninnEngine.checkDomain('nedbа nk.co.za'.replace(' ', '')); // Cyrillic а
  check(homoglyph.riskScore >= 40 || homoglyph.brandImpersonated,
    `Cyrillic 'nedbаnk.co.za' → risk ${homoglyph.riskScore}, brand ${homoglyph.brandImpersonated || 'none'}`);
  const legit = await MuninnEngine.checkDomain('fnb.co.za');
  check(legit.isLegitimate === true && legit.riskScore === 0,
    `Legit 'fnb.co.za' → legitimate, risk ${legit.riskScore}`);

  // ── GROUP F — internal vs external mail detection ───────────────────────────
  // Real-world motivation: a busy office inbox gets hundreds of INTERNAL emails
  // a day (coworkers), which routinely use urgent language and generic
  // greetings without being remotely suspicious. Muninn should quiet those
  // soft signals down for genuine coworker mail, while still catching the
  // classic BEC trick of spoofing a lookalike of the user's OWN domain.
  console.log('\nGROUP F — internal vs external mail (Business Email Compromise awareness)');
  resetStore();
  const { checkInternalDomain } = MuninnEngine._internals;

  // F1 — exact-match internal mail: noisy soft signals should be suppressed
  const internalMail = await MuninnEngine.analyzeEmail({
    from: '"Dave" <dave@acme.co.za>',
    accountDomain: 'wayne@acme.co.za',
    subject: 'Please action ASAP',
    body: 'Dear Customer, this is urgent, please respond immediately with the report before end of day.',
  });
  check(internalMail.analysis.is_internal === true, 'Exact-domain match detected as internal');
  check(!internalMail.analysis.red_flags.some(f => f.toLowerCase().includes('urgency')),
    'Urgency flag suppressed for internal mail');
  check(!internalMail.analysis.red_flags.some(f => f.toLowerCase().includes('generic greeting')),
    'Generic-greeting flag suppressed for internal mail');
  console.log(`    (verdict: ${internalMail.analysis.threat_level}, flags: ${internalMail.analysis.red_flags.length})`);

  // F2 — spoofed-internal: a homoglyph of the user's OWN domain (not a brands.json
  // brand) is the classic Business Email Compromise trick and must still be caught.
  const spoofedMail = await MuninnEngine.analyzeEmail({
    from: '"CEO" <ceo@аcme.co.za>',   // Cyrillic а (U+0430) in "acme"
    accountDomain: 'wayne@acme.co.za',
    subject: 'Quick request',
    body: 'Hi, can you purchase some gift cards for a client and send me the codes today.',
  });
  check(spoofedMail.analysis.is_internal === false,
    'Spoofed lookalike NOT marked internal — still gets full scrutiny');
  check(spoofedMail.analysis.red_flags.some(f => f.includes('Business Email Compromise')),
    'Spoofed-internal domain raises a BEC-specific red flag');
  check(['SUSPICIOUS', 'DANGER', 'SCAM'].includes(spoofedMail.analysis.threat_level),
    `Spoofed-internal mail flagged (${spoofedMail.analysis.threat_level})`);

  // F3 — external mail with an unrelated accountDomain: must behave exactly like
  // no accountDomain at all (regression safety — one of Group B's own fixtures).
  const externalControl = await MuninnEngine.analyzeEmail({
    from: '"SASSA" <grants@sassa-payments.online>',
    accountDomain: 'wayne@acme.co.za',
    subject: 'Your R350 SRD grant is approved — confirm banking details',
    body: 'Dear Beneficiary, your social relief grant has been approved. Confirm your ID number and banking details now at https://sassa-payments.online/claim to receive payment. Act within 24 hours.',
    claimedBrand: 'SASSA',
  });
  check(externalControl.analysis.is_internal === false, 'Unrelated external domain not marked internal');
  check(externalControl.analysis.threat_level === 'SCAM',
    `Unrelated accountDomain doesn't change an external scam verdict (${externalControl.analysis.threat_level})`);

  // F4 — freemail guard: sharing a big freemail provider (gmail.com) is NOT an
  // organizational relationship and must never be treated as "internal".
  const freemailGuard = checkInternalDomain('random@gmail.com', 'girlfriend@gmail.com');
  check(freemailGuard.isInternal === false && freemailGuard.isSpoofedInternal === false,
    'Two strangers sharing gmail.com is never treated as internal');

  // ── Summary ────────────────────────────────────────────────────────────────
  console.log('\n' + '='.repeat(64));
  console.log(`  ${pass} passed, ${fail} failed`);
  if (fail) { console.log('  FAILED: ' + bad.join(' | ')); process.exit(1); }
  console.log('  ✓ Serverless engine verified — no backend, no terminal, no crash.');
}

run().catch(err => { console.error('\n[test] Unexpected error:', err); process.exit(1); });
