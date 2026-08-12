'use strict';

/**
 * Threat memory tests — FREE, no API. Verifies "It Never Forgets":
 * scams are remembered, repeat sightings are recognised, SAFE mail is not logged.
 *
 * Run: node test/test-threat-log.js
 */

const fs   = require('fs');
const path = require('path');
const os   = require('os');

// Use a throwaway store so we never touch real data/threats.json
const TMP = path.join(os.tmpdir(), `muninn-threats-${Date.now()}.json`);
process.env.MUNINN_THREAT_STORE = TMP;

const threatLog = require('../src/intel/threat-log');

let passed = 0, failed = 0;
function check(label, cond) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else      { failed++; console.log(`  ✗ ${label}`); }
}

console.log('\n🐦  Muninn — Threat Memory Tests (FREE)');
console.log('='.repeat(62));

// 1. A brand-new scam is recorded
const first = threatLog.recordThreat({
  baseDomain: 'thefucoidan.com', fullDomain: 'courierit-tracking.thefucoidan.com',
  brandImpersonated: 'CourierIT', threatLevel: 'SCAM', confidence: 90, subject: 'customs',
});
check('First sighting recorded', first && first.reportCount === 1);

// 2. It's now a known threat
const known = threatLog.checkKnownThreat('thefucoidan.com', 'CourierIT');
check('Recognised as a known threat', Boolean(known));

// 3. Second sighting increments the counter (the network effect)
const second = threatLog.recordThreat({
  baseDomain: 'thefucoidan.com', fullDomain: 'courierit-tracking.thefucoidan.com',
  brandImpersonated: 'CourierIT', threatLevel: 'SCAM', confidence: 90,
});
check('Repeat sighting increments count to 2', second && second.reportCount === 2);

// 4. A different campaign is tracked separately
threatLog.recordThreat({
  baseDomain: 'nedbank-secure.xyz', fullDomain: 'nedbank-secure.xyz',
  brandImpersonated: 'Nedbank', threatLevel: 'DANGER', confidence: 78,
});
const stats = threatLog.getStats();
check('Two distinct campaigns tracked', stats.uniqueCampaigns === 2);
check('Total sightings = 3', stats.totalSightings === 3);

// 5. SAFE mail is NOT recorded
const safe = threatLog.recordThreat({
  baseDomain: 'takealot.com', fullDomain: 'takealot.com',
  brandImpersonated: null, threatLevel: 'SAFE', confidence: 70,
});
check('SAFE mail is not stored', safe === null);
check('Still only 2 campaigns after SAFE', threatLog.getStats().uniqueCampaigns === 2);

// 6. Worst level is remembered if a campaign escalates
threatLog.recordThreat({
  baseDomain: 'nedbank-secure.xyz', fullDomain: 'nedbank-secure.xyz',
  brandImpersonated: 'Nedbank', threatLevel: 'SCAM', confidence: 95,
});
const escalated = threatLog.checkKnownThreat('nedbank-secure.xyz', 'Nedbank');
check('Campaign escalation upgrades stored level to SCAM', escalated.threatLevel === 'SCAM');

// 7. User feedback loop — "Not a scam" allowlists the sender
check('Sender not allowlisted initially', threatLog.isAllowlisted('newsletter.example.com') === false);
threatLog.recordUserAction({ baseDomain: 'newsletter.example.com', brand: null, action: 'MARKED_SAFE' });
check('MARKED_SAFE allowlists the sender', threatLog.isAllowlisted('newsletter.example.com') === true);

// 8. REPORTED tallies on the existing threat record, does not allowlist
threatLog.recordUserAction({ baseDomain: 'thefucoidan.com', brand: 'CourierIT', action: 'REPORTED' });
check('REPORTED does not allowlist a scam domain', threatLog.isAllowlisted('thefucoidan.com') === false);

// 9. Unknown action type is ignored
check('Unknown action is rejected', threatLog.recordUserAction({ baseDomain: 'x.com', action: 'NUKE' }) === null);

console.log('\n' + '='.repeat(62));
console.log(`Threat memory: ${passed}/${passed + failed} passed${failed ? ` — ${failed} failed` : ' ✓'}`);

try { fs.unlinkSync(TMP); } catch {}
process.exit(failed ? 1 : 0);
