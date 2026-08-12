'use strict';

/**
 * Heuristic engine tests — 100% FREE, no API key needed.
 * Verifies the rule-based engine catches scams AND doesn't cry wolf on safe mail.
 *
 * Run: node test/test-heuristic.js
 */

const { verifyDomain }      = require('../src/domain-verifier');
const { analyzeEmailHeuristic } = require('../src/analysis/heuristic-analyzer');
const { parseSender, extractLinks } = require('../src/utils/email-parser');

const CASES = [
  {
    label:  'CourierIT customs phish',
    from:   '"CourierIT" <support@courierit-tracking.thefucoidan.com>',
    claimed:'CourierIT',
    subject:'URGENT: parcel customs clearance required within 24 hours',
    body:   'Dear Valued Customer, verify your account and provide your full name, physical address and ID number at https://courierit-tracking.thefucoidan.com/verify or your parcel will be returned.',
    expect: ['SCAM', 'DANGER'],
  },
  {
    label:  'Fake Nedbank credential harvest',
    from:   '"Nedbank Secure" <alerts@nedbank-secure.xyz>',
    claimed:null,
    subject:'Your account has been suspended — immediate action required',
    body:   'Dear Customer, we detected unusual activity. Confirm your account details, PIN and password immediately at https://nedbank-secure.xyz/login to avoid suspension.',
    expect: ['SCAM', 'DANGER'],
  },
  {
    label:  'Lottery / prize lure',
    from:   '<winners@lucky-draw.top>',
    claimed:null,
    subject:'Congratulations! You have won R500,000',
    body:   'You have been selected as a winner. Claim your prize now by confirming your full name, contact number and banking details. Act now before it expires!',
    expect: ['SCAM', 'DANGER'],
  },
  {
    label:  'Legit Takealot order update (should be SAFE)',
    from:   '"Takealot" <orders@takealot.com>',
    claimed:null,
    subject:'Your order TAK123 has shipped',
    body:   'Hi Wayne, good news — your order has been dispatched and will arrive in 2-3 working days. Track it in your account on our app. Thanks for shopping with us.',
    expect: ['SAFE'],
  },
  {
    label:  'Legit FNB statement notice (should be SAFE)',
    from:   '"FNB" <noreply@fnb.co.za>',
    claimed:null,
    subject:'Your monthly statement is ready',
    body:   'Hi Wayne, your statement for this month is now available to view when you log in to the FNB app. No action is needed. Thank you for banking with us.',
    expect: ['SAFE'],
  },
  {
    label:  'SASSA grant scam (preys on grant recipients)',
    from:   '"SASSA" <grants@sassa-payments.online>',
    claimed:'SASSA',
    subject:'Your R350 SRD grant is approved — confirm banking details',
    body:   'Dear Beneficiary, your social relief grant has been approved. Confirm your ID number and banking details now at https://sassa-payments.online/claim to receive payment. Act within 24 hours.',
    expect: ['SCAM', 'DANGER'],
  },
  {
    label:  'Deceptive link (@-trick hiding an IP address)',
    from:   '"Account Team" <noreply@account-update.info>',
    claimed:null,
    subject:'Please review your recent sign-in',
    body:   'We noticed a new sign-in to your account. If this was not you, secure it here: https://www.fnb.co.za@193.43.12.8/login',
    expect: ['SUSPICIOUS', 'DANGER', 'SCAM'],
  },
];

async function run() {
  console.log('\n🐦  Muninn — Heuristic Engine Tests (FREE, no API)');
  console.log('='.repeat(62));

  let passed = 0;

  for (const c of CASES) {
    const sender = parseSender(c.from);
    const links  = extractLinks(c.body);
    const dv     = await verifyDomain(sender.domain, c.claimed);
    const result = analyzeEmailHeuristic({
      sender: sender.email, displayName: sender.displayName, domain: sender.domain,
      domainVerification: dv, subject: c.subject, body: c.body, links,
    });

    const ok = c.expect.includes(result.threat_level);
    if (ok) passed++;

    console.log(`\n▸ ${c.label}`);
    console.log(`  Verdict:    ${result.threat_level} (${result.confidence}%)  expected: ${c.expect.join(' or ')}`);
    console.log(`  ${ok ? '✓ PASS' : '✗ FAIL'}`);
  }

  console.log('\n' + '='.repeat(62));
  console.log(`Heuristic engine: ${passed}/${CASES.length} passed${passed === CASES.length ? ' ✓' : ''}`);
  process.exit(passed === CASES.length ? 0 : 1);
}

run().catch(err => { console.error(err); process.exit(1); });
