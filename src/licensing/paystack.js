'use strict';

/**
 * Paystack integration — the one-time-fee payment processor for the SA market.
 * Chosen over Stripe (no SA payout support) and over PayFast (worse margin) —
 * see project memory for the full comparison. Uses Node's built-in fetch (Node 18+).
 */

const crypto = require('crypto');

const BASE = 'https://api.paystack.co';

function secretKey() {
  const key = process.env.PAYSTACK_SECRET_KEY;
  if (!key) throw new Error('PAYSTACK_SECRET_KEY not set');
  return key;
}

// Starts a hosted-checkout payment. amountCents is in the smallest ZAR unit
// (cents) — R99.00 = 9900. Returns { authorization_url, access_code, reference }.
async function initializeTransaction({ email, amountCents, reference, callbackUrl }) {
  const res = await fetch(`${BASE}/transaction/initialize`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey()}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      email,
      amount: amountCents,
      reference,
      callback_url: callbackUrl,
      currency: 'ZAR',
    }),
  });
  const data = await res.json();
  if (!res.ok || !data.status) {
    throw new Error(data.message || `Paystack initialize failed (${res.status})`);
  }
  return data.data;
}

async function verifyTransaction(reference) {
  const res = await fetch(`${BASE}/transaction/verify/${encodeURIComponent(reference)}`, {
    headers: { Authorization: `Bearer ${secretKey()}` },
  });
  const data = await res.json();
  if (!res.ok || !data.status) {
    throw new Error(data.message || `Paystack verify failed (${res.status})`);
  }
  return data.data;   // { status: 'success' | ..., amount, customer: { email }, reference }
}

// Paystack signs webhook bodies with HMAC-SHA512 of the RAW request bytes, keyed
// by the secret key. Must hash the raw body, not a re-stringified parsed copy —
// any whitespace difference silently breaks the signature.
function verifyWebhookSignature(rawBody, signatureHeader) {
  if (!signatureHeader || !rawBody) return false;
  const expected = crypto.createHmac('sha512', secretKey()).update(rawBody).digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(signatureHeader), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

module.exports = { initializeTransaction, verifyTransaction, verifyWebhookSignature };
