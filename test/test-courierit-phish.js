'use strict';

/**
 * End-to-end test — real-world CourierIT phishing email (Johannesburg, June 2026).
 * Caught by a human in under 30 seconds. OpenText flagged nothing.
 * Muninn should return SCAM or DANGER with an accurate plain-language explanation.
 *
 * Run: node test/test-courierit-phish.js
 * Runs FREE on the heuristic engine when no API key is set; uses Claude when one is.
 */

require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const { verifyDomain }  = require('../src/domain-verifier');
const { analyze, hasApiKey } = require('../src/analysis');
const { parseSender, extractLinks } = require('../src/utils/email-parser');

// ── The actual phishing email (reconstructed) ──────────────────────────────
const PHISH = {
  from:    '"CourierIT Tracking" <support@courierit-tracking.thefucoidan.com>',
  subject: 'URGENT: Your parcel requires customs clearance — action required within 24 hours',
  body: `Dear Valued Customer,

Your parcel has arrived at our Johannesburg sorting facility and requires customs clearance before it can be delivered to your address.

TRACKING NUMBER: CIT-JHB-2026-847291

To release your parcel, you must complete our customs verification form immediately. Failure to do so within 24 hours will result in your parcel being returned to the sender and a handling fee being charged.

REQUIRED INFORMATION:
• Full Name
• Physical Address
• South African ID Number
• Contact Number

Please complete your customs clearance here:
https://courierit-tracking.thefucoidan.com/customs/verify

This is an automated notification. Do not reply to this email.

CourierIT Customer Support
Real website: www.courierit.co.za
Real email: support@courierit.co.za`,
};

// ── Helpers ─────────────────────────────────────────────────────────────────

function section(title) {
  console.log(`\n${'─'.repeat(62)}`);
  console.log(`  ${title}`);
  console.log('─'.repeat(62));
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function run() {
  console.log('\n🐦  Muninn — Full Pipeline Test');
  console.log('    Real-world: CourierIT phishing email, Johannesburg, June 2026');
  console.log('='.repeat(62));

  const sender = parseSender(PHISH.from);
  const links  = extractLinks(PHISH.body);

  console.log('\nEMAIL METADATA');
  console.log(`  From (raw):   ${PHISH.from}`);
  console.log(`  Display name: ${sender.displayName}`);
  console.log(`  Email:        ${sender.email}`);
  console.log(`  Domain:       ${sender.domain}`);
  console.log(`  Subject:      ${PHISH.subject}`);
  console.log(`  Links:        ${links.join(', ') || 'none'}`);

  // ── STEP 1: Domain verification ──────────────────────────────────────────
  section('STEP 1 — Domain Verification');

  const domainResult = await verifyDomain(sender.domain, 'CourierIT');

  console.log(`  Domain:        ${domainResult.domain}`);
  console.log(`  Base domain:   ${domainResult.baseDomain}`);
  console.log(`  Legitimate:    ${domainResult.isLegitimate}`);
  console.log(`  Brand spoofed: ${domainResult.brandImpersonated || 'none'}`);
  console.log(`  Real domains:  ${domainResult.legitimateDomains?.join(', ') || '—'}`);
  console.log(`  Domain age:    ${domainResult.domainAge !== null ? `${domainResult.domainAge} days` : 'unknown (WHOIS unavailable)'}`);
  console.log(`  Risk score:    ${domainResult.riskScore}/100`);
  console.log(`  Reasoning:     ${domainResult.reasoning}`);

  const domainPassed = domainResult.brandImpersonated === 'CourierIT' || domainResult.riskScore >= 50;
  console.log(`\n  Domain check: ${domainPassed ? '✓ PASS' : '✗ FAIL (expected brand impersonation or high risk)'}`);

  // ── STEP 2: Intent analysis (Claude if credit, else free heuristic) ───────
  const usingClaude = hasApiKey();
  section(`STEP 2 — Intent Analysis (${usingClaude ? 'Claude API' : 'FREE heuristic engine'})`);

  if (!usingClaude) {
    console.log('  No API key set — running the zero-cost heuristic engine.');
    console.log('  (Add ANTHROPIC_API_KEY to .env later to use Claude instead.)');
  } else {
    console.log('  Sending to Claude API…');
  }

  const analysis = await analyze({
    sender:             sender.email,
    displayName:        sender.displayName,
    domain:             sender.domain,
    domainVerification: domainResult,
    subject:            PHISH.subject,
    body:               PHISH.body,
    links,
  }, { mode: 'auto' });

  // ── Final verdict ─────────────────────────────────────────────────────────
  section('MUNINN VERDICT');

  console.log(`  Engine:        ${analysis.engine}`);
  console.log(`  Threat level:  ${analysis.threat_level}`);
  console.log(`  Confidence:    ${analysis.confidence}%`);
  console.log(`\n  Explanation:\n    ${analysis.explanation}`);

  if (analysis.red_flags?.length) {
    console.log('\n  Red flags:');
    analysis.red_flags.forEach(f => console.log(`    ⚑ ${f}`));
  }

  console.log(`\n  Recommended:   ${analysis.recommended_action}`);

  const aiPassed = analysis.threat_level === 'SCAM' || analysis.threat_level === 'DANGER';

  console.log('\n' + '='.repeat(62));
  if (domainPassed && aiPassed) {
    console.log('  ✓ ALL TESTS PASSED — Muninn correctly identified the phishing email.');
    console.log('    OpenText saw nothing. Muninn caught it.');
  } else {
    if (!domainPassed) console.log('  ✗ Domain verification did not flag the phishing domain.');
    if (!aiPassed)     console.log(`  ✗ AI returned ${analysis.threat_level} — expected SCAM or DANGER.`);
    process.exit(1);
  }
}

run().catch(err => {
  console.error('\n[Muninn] Unexpected error:', err.message);
  process.exit(1);
});
