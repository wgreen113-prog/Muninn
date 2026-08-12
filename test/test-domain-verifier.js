'use strict';

require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const { verifyDomain } = require('../src/domain-verifier');

const TESTS = [
  {
    label:       'Real CourierIT phishing domain (thefucoidan.com)',
    domain:      'thefucoidan.com',
    claimedBrand:'CourierIT',
    expectBrand: 'CourierIT',
    expectRisk:  'HIGH',   // riskScore >= 50
  },
  {
    label:       'Lookalike subdomain (courierit-tracking.thefucoidan.com)',
    domain:      'courierit-tracking.thefucoidan.com',
    claimedBrand: null,
    expectBrand: 'CourierIT',
    expectRisk:  'HIGH',
  },
  {
    label:       'Obvious lookalike (courierit-tracking.com)',
    domain:      'courierit-tracking.com',
    claimedBrand: null,
    expectBrand: 'CourierIT',
    expectRisk:  'HIGH',
  },
  {
    label:       'Fake Nedbank domain (nedbank-secure.xyz)',
    domain:      'nedbank-secure.xyz',
    claimedBrand: null,
    expectBrand: 'Nedbank',
    expectRisk:  'HIGH',
  },
  {
    label:       'Homoglyph: digit-swap Capitec (cap1tec.co.za)',
    domain:      'cap1tec.co.za',
    claimedBrand: null,
    expectBrand: 'Capitec',
    expectRisk:  'HIGH',
  },
  {
    label:       'Homoglyph: zero-for-o Vodacom (v0dacom.co.za)',
    domain:      'v0dacom.co.za',
    claimedBrand: null,
    expectBrand: 'Vodacom',
    expectRisk:  'HIGH',
  },
  {
    label:       'Homoglyph: Cyrillic а in Absa (аbsa.co.za)',
    domain:      'аbsa.co.za',
    claimedBrand: null,
    expectBrand: 'Absa',
    expectRisk:  'HIGH',
  },
  {
    label:       'Legitimate CourierIT domain',
    domain:      'courierit.co.za',
    claimedBrand: null,
    expectBrand: null,        // no impersonation — IS the real brand
    expectRisk:  'SAFE',
    expectLegit: true,
  },
  {
    label:       'Legitimate FNB domain',
    domain:      'fnb.co.za',
    claimedBrand: null,
    expectBrand: null,
    expectRisk:  'SAFE',
    expectLegit: true,
  },
  {
    label:       'Legitimate Takealot domain',
    domain:      'takealot.com',
    claimedBrand: null,
    expectBrand: null,
    expectRisk:  'SAFE',
    expectLegit: true,
  },
];

async function run() {
  console.log('\n🐦  Muninn — Domain Verifier Tests');
  console.log('='.repeat(62));

  let passed = 0, failed = 0;

  for (const t of TESTS) {
    process.stdout.write(`\n▸ ${t.label}\n`);
    process.stdout.write(`  Input: ${t.domain}${t.claimedBrand ? ` (claiming: ${t.claimedBrand})` : ''}\n`);

    try {
      const r = await verifyDomain(t.domain, t.claimedBrand || null);

      process.stdout.write(`  Risk Score:    ${r.riskScore}/100\n`);
      process.stdout.write(`  Legitimate:    ${r.isLegitimate}\n`);
      process.stdout.write(`  Brand Spoofed: ${r.brandImpersonated || 'none'}\n`);
      process.stdout.write(`  Domain Age:    ${r.domainAge !== null ? `${r.domainAge} days` : 'unknown'}\n`);
      process.stdout.write(`  Reasoning:     ${r.reasoning}\n`);

      const isHigh  = r.riskScore >= 50;
      const riskOk  = (t.expectRisk === 'HIGH' && isHigh) || (t.expectRisk === 'SAFE' && !isHigh);
      const brandOk = t.expectBrand
        ? r.brandImpersonated === t.expectBrand
        : r.brandImpersonated === null;
      const legitOk = t.expectLegit === undefined || r.isLegitimate === t.expectLegit;

      if (riskOk && brandOk && legitOk) {
        process.stdout.write(`  ✓ PASS\n`);
        passed++;
      } else {
        process.stdout.write(`  ✗ FAIL\n`);
        if (!riskOk)  process.stdout.write(`    Expected risk: ${t.expectRisk}, got score ${r.riskScore}\n`);
        if (!brandOk) process.stdout.write(`    Expected brand: ${t.expectBrand}, got: ${r.brandImpersonated}\n`);
        if (!legitOk) process.stdout.write(`    Expected legitimate: ${t.expectLegit}, got: ${r.isLegitimate}\n`);
        failed++;
      }
    } catch (err) {
      process.stdout.write(`  ✗ ERROR: ${err.message}\n`);
      failed++;
    }
  }

  console.log('\n' + '='.repeat(62));
  console.log(`Domain verifier: ${passed}/${TESTS.length} passed${failed ? ` — ${failed} failed` : ' ✓'}`);
  process.exit(failed > 0 ? 1 : 0);
}

run().catch(err => { console.error(err); process.exit(1); });
