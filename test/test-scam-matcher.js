'use strict';

/**
 * Scam archetype matcher tests — FREE, no API.
 * Verifies Muninn names the right kind of scam, and stays quiet on legit mail.
 *
 * Run: node test/test-scam-matcher.js
 */

const { matchScams, archetypeCount } = require('../src/intel/scam-matcher');

let passed = 0, failed = 0;
function expectTop(label, text, expectedId) {
  const m = matchScams(text);
  const top = m[0];
  const ok = top && top.id === expectedId;
  if (ok) { passed++; console.log(`  ✓ ${label}  →  ${top.name}`); }
  else { failed++; console.log(`  ✗ ${label}  →  got ${top ? top.id : 'no match'}, expected ${expectedId}`); }
}
function expectNone(label, text) {
  const m = matchScams(text);
  const ok = m.length === 0;
  if (ok) { passed++; console.log(`  ✓ ${label}  →  no scam archetype (correct)`); }
  else { failed++; console.log(`  ✗ ${label}  →  unexpectedly matched ${m[0].id}`); }
}

console.log('\n🐦  Muninn — Scam Archetype Matcher Tests (FREE)');
console.log('='.repeat(62));
console.log(`  Library loaded: ${archetypeCount} archetypes\n`);

expectTop('Advance-fee / 419',
  'From the desk of Barrister John. I am contacting you regarding the next of kin and unclaimed inheritance of millions of dollars. This is a confidential business proposal and your share is 100% risk-free.',
  'advance_fee_419');

expectTop('Lottery / prize',
  'Congratulations! You have won the lottery. You are a lucky winner — claim your prize now.',
  'lottery_prize');

expectTop('Sextortion',
  'I have your password. I recorded you through your webcam and will share the footage unless you pay bitcoin to the address below.',
  'sextortion');

expectTop('Business email compromise',
  'Are you available? I need you to process a payment urgently and buy some gift cards. Keep this confidential, I am in a meeting.',
  'business_email_compromise');

expectTop('Delivery / courier',
  'Your parcel is being held at customs and requires customs clearance. Pay the release fee using the tracking number to receive your package.',
  'delivery_courier');

expectTop('SARS / tax impersonation',
  'SARS has issued a Letter of Demand. Your tax refund is pending action required. Log in to eFiling to resolve this outstanding tax matter.',
  'tax_authority_impersonation');

expectTop('Tech-support / antivirus',
  'A virus has been detected on your computer. Your device is infected. Call this number immediately. Your Norton subscription has been renewed and charged.',
  'tech_support');

expectTop('Government grant / benefit',
  'Your SASSA SRD R350 grant is approved. Confirm your ID number and banking details to receive payment.',
  'grant_benefit');

// Legit mail should NOT match any archetype
expectNone('Legit Takealot dispatch',
  'Hi Wayne, good news — your order has been dispatched and will arrive in 2-3 working days. Thanks for shopping with us.');

expectNone('Legit FNB statement',
  'Hi Wayne, your statement for this month is now available in the FNB app. No action is needed. Thank you for banking with us.');

console.log('\n' + '='.repeat(62));
console.log(`Scam matcher: ${passed}/${passed + failed} passed${failed ? ` — ${failed} failed` : ' ✓'}`);
process.exit(failed ? 1 : 0);
