'use strict';

/**
 * Credential-path tests — FREE, no API key, no network.
 *
 * Verifies the code that runs *behind* the Claude key works, so that adding the
 * key is the only remaining step:
 *   1. parseAnalysis() robustly extracts/validates the verdict JSON
 *   2. the router falls back to the heuristic engine when Claude errors
 *
 * Run: node test/test-claude-path.js
 */

const { parseAnalysis } = require('../src/analysis/claude-analyzer');

let passed = 0, failed = 0;
function check(label, cond) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else      { failed++; console.log(`  ✗ ${label}`); }
}

console.log('\n🐦  Muninn — Credential-Path Tests (FREE, no API)');
console.log('='.repeat(62));

console.log('\nparseAnalysis() — tolerant JSON extraction');

// 1. Clean JSON
let r = parseAnalysis('{"threat_level":"SCAM","confidence":95,"explanation":"x","red_flags":["a"],"recommended_action":"delete"}');
check('Clean JSON parses', r.threat_level === 'SCAM' && r.confidence === 95);

// 2. Markdown code fences
r = parseAnalysis('```json\n{"threat_level":"DANGER","confidence":80,"explanation":"y","red_flags":[],"recommended_action":"z"}\n```');
check('Fenced ```json``` is stripped', r.threat_level === 'DANGER');

// 3. Prose before and after the JSON
r = parseAnalysis('Here is my assessment:\n{"threat_level":"SAFE","confidence":70,"explanation":"ok","red_flags":[],"recommended_action":"none"}\nHope that helps!');
check('Surrounding prose is ignored', r.threat_level === 'SAFE');

// 4. Invalid threat_level → safe default (SUSPICIOUS)
r = parseAnalysis('{"threat_level":"NUCLEAR","confidence":50,"explanation":"e","red_flags":[],"recommended_action":"a"}');
check('Bogus threat_level defaults to SUSPICIOUS', r.threat_level === 'SUSPICIOUS');

// 5. Missing / out-of-range confidence is coerced
r = parseAnalysis('{"threat_level":"SCAM","explanation":"e","red_flags":[],"recommended_action":"a"}');
check('Missing confidence defaults to 50', r.confidence === 50);
r = parseAnalysis('{"threat_level":"SCAM","confidence":250,"explanation":"e","red_flags":[],"recommended_action":"a"}');
check('Over-range confidence clamped to 100', r.confidence === 100);

// 6. Non-string red_flags entries are filtered out
r = parseAnalysis('{"threat_level":"SCAM","confidence":90,"explanation":"e","red_flags":["good",123,null,"also"],"recommended_action":"a"}');
check('Junk red_flags entries filtered', r.red_flags.length === 2);

// 7. Garbage with no JSON object throws (router will catch → heuristic)
let threw = false;
try { parseAnalysis('I cannot help with that.'); } catch { threw = true; }
check('Response with no JSON object throws', threw);

console.log('\nRouter — graceful fallback when Claude fails');

// Make the router believe a key exists, then force the Claude engine to throw.
process.env.ANTHROPIC_API_KEY = 'sk-ant-dummy-not-real';
const claude = require('../src/analysis/claude-analyzer');
claude.analyzeEmail = async () => { throw new Error('simulated: credit balance too low'); };

const { analyze, hasApiKey } = require('../src/analysis');

(async () => {
  check('hasApiKey() true with a key set', hasApiKey() === true);

  const result = await analyze({
    sender: 'support@courierit-tracking.thefucoidan.com',
    displayName: 'CourierIT',
    domain: 'courierit-tracking.thefucoidan.com',
    domainVerification: { brandImpersonated: 'CourierIT', legitimateDomains: ['courierit.co.za'], domainAge: null, riskScore: 55 },
    subject: 'URGENT: confirm your details within 24 hours',
    body: 'Dear Customer, confirm your ID number and password now.',
    links: ['https://courierit-tracking.thefucoidan.com/verify'],
  }, { mode: 'auto' });

  check('Auto mode falls back to heuristic on Claude error', result.engine === 'heuristic-fallback');
  check('Fallback still returns a real verdict', ['DANGER', 'SCAM'].includes(result.threat_level));
  check('Fallback records why it fell back', typeof result.fallbackReason === 'string');

  console.log('\n' + '='.repeat(62));
  console.log(`Credential path: ${passed}/${passed + failed} passed${failed ? ` — ${failed} failed` : ' ✓'}`);
  process.exit(failed ? 1 : 0);
})();
