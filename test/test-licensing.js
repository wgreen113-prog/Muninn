'use strict';

/**
 * Licensing / payments tests — FREE, no real Paystack or Anthropic calls.
 * Covers the license store (keys, quota, idempotency), the webhook signature
 * scheme, and a real HTTP round trip through api/server.js proving the raw-body
 * capture + signature verification actually works end-to-end.
 *
 * Run: node test/test-licensing.js
 */

const fs     = require('fs');
const path   = require('path');
const os     = require('os');
const crypto = require('crypto');

// Throwaway store + fake secrets so this never touches real data/licenses.json
// or needs a real Paystack account.
const TMP = path.join(os.tmpdir(), `muninn-licenses-${Date.now()}.json`);
process.env.MUNINN_LICENSE_STORE = TMP;
process.env.PAYSTACK_SECRET_KEY  = process.env.PAYSTACK_SECRET_KEY || 'sk_test_fixture_only';
process.env.MUNINN_MONTHLY_CAP   = '3';   // small cap so exhaustion is cheap to test

let passed = 0, failed = 0;
function check(label, cond) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else      { failed++; console.log(`  ✗ ${label}`); }
}

console.log('\n🐦  Muninn — Licensing Tests (FREE)');
console.log('='.repeat(62));

// ── Part 1: license-store.js ────────────────────────────────────────────────
console.log('\nPart 1 — license store (keys, quota, idempotency)');

const store = require('../src/licensing/license-store');

const key = store.generateKey();
check('Key matches MUNINN-XXXX-XXXX-XXXX format', /^MUNINN-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(key));

const lic = store.createLicense({ email: 'test@example.com', reference: 'ref_1' });
check('createLicense returns the generated key on record', typeof lic.key === 'string');
check('Default cap picked up from MUNINN_MONTHLY_CAP', lic.cap === 3);

const dup = store.createLicense({ email: 'test@example.com', reference: 'ref_1' });
check('Same reference is idempotent — no duplicate license issued', dup.key === lic.key);

const v1 = store.validateLicense(lic.key);
check('Fresh license validates with full quota', v1.valid && v1.remaining === 3);

check('Missing key rejected', store.validateLicense(undefined).reason === 'missing_key');
check('Unknown key rejected', store.validateLicense('MUNINN-FAKE-FAKE-FAKE').reason === 'not_found');

const c1 = store.consumeUsage(lic.key);
const c2 = store.consumeUsage(lic.key);
const c3 = store.consumeUsage(lic.key);
const c4 = store.consumeUsage(lic.key);
check('Scan 1 succeeds (remaining 2)', c1.ok && c1.remaining === 2);
check('Scan 2 succeeds (remaining 1)', c2.ok && c2.remaining === 1);
check('Scan 3 succeeds (remaining 0)', c3.ok && c3.remaining === 0);
check('Scan 4 rejected — quota exceeded', c4.ok === false && c4.reason === 'quota_exceeded');

store.refundUsage(lic.key);
const afterRefund = store.validateLicense(lic.key);
check('Refund gives back exactly one scan', afterRefund.remaining === 1);

// ── Part 2: Paystack webhook signature ──────────────────────────────────────
console.log('\nPart 2 — Paystack webhook signature verification');

const paystack = require('../src/licensing/paystack');

const rawBody = JSON.stringify({ event: 'charge.success', data: { reference: 'ref_sig_test' } });
const validSig = crypto.createHmac('sha512', process.env.PAYSTACK_SECRET_KEY).update(rawBody).digest('hex');

check('Valid signature accepted', paystack.verifyWebhookSignature(rawBody, validSig) === true);
check('Tampered signature rejected', paystack.verifyWebhookSignature(rawBody, validSig.slice(0, -1) + '0') === false);
check('Missing signature rejected', paystack.verifyWebhookSignature(rawBody, undefined) === false);
check('Wrong-length signature rejected', paystack.verifyWebhookSignature(rawBody, 'deadbeef') === false);

// ── Part 3: real HTTP round trip through api/server.js ──────────────────────
// Proves the raw-body capture in server.js actually lines up with what
// verifyWebhookSignature expects — the one thing unit tests alone can't catch,
// since JSON.stringify(req.body) after parsing is NOT guaranteed byte-identical
// to what the client sent.
console.log('\nPart 3 — real HTTP webhook round trip (api/server.js)');

async function httpPart() {
  process.env.PORT = process.env.MUNINN_TEST_PORT || '3902';
  const PORT = process.env.PORT;

  delete require.cache[require.resolve('../api/server.js')];
  const serverApp = require('../api/server.js');
  await new Promise(r => setTimeout(r, 400));   // let app.listen() bind

  const base = `http://localhost:${PORT}`;

  // A charge.success webhook, signed exactly like Paystack would sign it.
  const body = JSON.stringify({
    event: 'charge.success',
    data: { reference: 'ref_http_test', customer: { email: 'http-test@example.com' } },
  });
  const sig = crypto.createHmac('sha512', process.env.PAYSTACK_SECRET_KEY).update(body).digest('hex');

  const goodRes = await fetch(`${base}/api/paystack/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-paystack-signature': sig },
    body,
  });
  check('Webhook with a valid signature is accepted (200)', goodRes.status === 200);

  const badRes = await fetch(`${base}/api/paystack/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-paystack-signature': 'not-a-real-signature' },
    body,
  });
  check('Webhook with a bad signature is rejected (401)', badRes.status === 401);

  const statusRes = await fetch(`${base}/api/checkout/status/ref_http_test`);
  const statusData = await statusRes.json();
  check('License issued via the webhook is retrievable via checkout/status', statusData.status === 'issued' && !!statusData.licenseKey);

  const validateRes = await fetch(`${base}/api/license/validate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key: statusData.licenseKey }),
  });
  const validateData = await validateRes.json();
  check('Webhook-issued license validates over HTTP', validateData.valid === true);

  const dupWebhook = await fetch(`${base}/api/paystack/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-paystack-signature': sig },
    body,
  });
  check('Replaying the same webhook event is accepted but does not double-issue', dupWebhook.status === 200);
  const stillOneLicense = store.findByReference('ref_http_test');
  check('Idempotent — still the same license key after a webhook retry', stillOneLicense.key === statusData.licenseKey);

  await new Promise(resolve => serverApp.server.close(resolve));
}

httpPart().then(() => {
  console.log('\n' + '='.repeat(62));
  console.log(`Licensing: ${passed}/${passed + failed} passed${failed ? ` — ${failed} failed` : ' ✓'}`);
  try { fs.unlinkSync(TMP); } catch {}
  // Set the exit code and let the process end naturally now that the server
  // is closed — calling process.exit() immediately after server.close() races
  // libuv's own handle teardown on Windows and can abort with a spurious
  // "UV_HANDLE_CLOSING" assertion even though every check above passed.
  process.exitCode = failed ? 1 : 0;
}).catch(err => {
  console.error('\n[Muninn] Licensing test crashed:', err);
  try { fs.unlinkSync(TMP); } catch {}
  process.exitCode = 1;
});
