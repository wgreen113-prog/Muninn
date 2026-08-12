'use strict';

const express = require('express');
const crypto  = require('crypto');
const path    = require('path');
const router  = express.Router();

const paystack     = require(path.join(__dirname, '../../src/licensing/paystack'));
const licenseStore = require(path.join(__dirname, '../../src/licensing/license-store'));
const { analyze }  = require(path.join(__dirname, '../../src/analysis'));
const { parseSender, extractLinks } = require(path.join(__dirname, '../../src/utils/email-parser'));
const { verifyDomain, detectClaimedBrand } = require(path.join(__dirname, '../../src/domain-verifier'));
const threatLog = require(path.join(__dirname, '../../src/intel/threat-log'));

// R99.00 one-time by default — see project memory for the margin math. Override
// via env once Wayne locks in a final price.
const PRICE_CENTS = Number(process.env.MUNINN_PRICE_CENTS) || 9900;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// POST /api/checkout — body { email }. Starts a Paystack hosted-checkout payment
// and returns the URL to redirect the browser to.
router.post('/checkout', async (req, res) => {
  try {
    const email = String(req.body?.email || '').trim();
    if (!EMAIL_RE.test(email)) {
      return res.status(400).json({ error: 'Valid email required' });
    }

    const reference = `muninn_${crypto.randomBytes(12).toString('hex')}`;
    const callbackUrl = process.env.MUNINN_CHECKOUT_CALLBACK_URL
      || `${req.protocol}://${req.get('host')}/store/checkout-success.html`;

    const data = await paystack.initializeTransaction({
      email, amountCents: PRICE_CENTS, reference, callbackUrl,
    });

    res.json({ authorization_url: data.authorization_url, reference });
  } catch (err) {
    console.error('[Muninn] Checkout error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// GET /api/checkout/status/:reference — polled by the success page after Paystack
// redirects back. Issues the license on first confirmation (idempotent), whether
// or not the webhook has already fired — so this works even before Wayne has a
// public webhook URL for Paystack to call.
router.get('/checkout/status/:reference', async (req, res) => {
  try {
    const { reference } = req.params;

    const existing = licenseStore.findByReference(reference);
    if (existing) {
      return res.json({ status: 'issued', licenseKey: existing.key, cap: existing.cap });
    }

    const tx = await paystack.verifyTransaction(reference);
    if (tx.status !== 'success') return res.json({ status: 'pending' });

    const license = licenseStore.createLicense({ email: tx.customer?.email, reference });
    res.json({ status: 'issued', licenseKey: license.key, cap: license.cap });
  } catch (err) {
    console.error('[Muninn] Checkout status error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/paystack/webhook — Paystack calls this server-to-server on payment
// events. Verified via HMAC over the RAW body (server.js captures req.rawBody).
router.post('/paystack/webhook', (req, res) => {
  try {
    const signature = req.get('x-paystack-signature');
    if (!paystack.verifyWebhookSignature(req.rawBody, signature)) {
      console.warn('[Muninn] Webhook signature mismatch — rejected');
      return res.status(401).end();
    }

    const event = req.body;
    if (event?.event === 'charge.success' && event.data?.reference) {
      const license = licenseStore.createLicense({
        email:     event.data.customer?.email,
        reference: event.data.reference,
      });
      console.log(`[Muninn] License issued via webhook: ${license.key} (${license.email})`);
    }
    res.status(200).end();   // ack fast — Paystack retries on anything but 2xx
  } catch (err) {
    console.error('[Muninn] Webhook handling error:', err.message);
    res.status(500).end();
  }
});

// POST /api/license/validate — body { key }. Extension popup calls this to show
// remaining-scans status. No auth beyond the key itself — same trust model as
// a serial number.
router.post('/license/validate', (req, res) => {
  res.json(licenseStore.validateLicense(req.body?.key));
});

// POST /api/analyze/premium — body { key, from, subject, body, claimedBrand? }.
// The paid Claude-powered deep scan. Explicitly opt-in per email from the
// extension (the free on-device engine stays automatic and unlimited) — gates
// on a valid license with remaining monthly quota BEFORE calling Claude, which
// is what actually bounds Wayne's ongoing API cost against the one-time fee.
router.post('/analyze/premium', async (req, res) => {
  const { key, from, subject, body, claimedBrand } = req.body || {};
  if (!from) return res.status(400).json({ error: 'Missing required field: from' });

  const usage = licenseStore.consumeUsage(key);
  if (!usage.ok) {
    const status = usage.reason === 'quota_exceeded' ? 402 : 403;
    return res.status(status).json({ error: usage.reason });
  }

  try {
    const sender = parseSender(from);
    const links  = extractLinks(body || '');
    const brand  = claimedBrand || detectClaimedBrand(sender.displayName);
    const domainVerification = await verifyDomain(sender.domain || from, brand || null);

    const analysis = await analyze({
      sender:      sender.email || from,
      displayName: sender.displayName,
      domain:      sender.domain,
      domainVerification,
      subject, body, links,
    }, { mode: 'claude' });

    threatLog.recordThreat({
      baseDomain:        domainVerification.baseDomain,
      fullDomain:        domainVerification.domain,
      brandImpersonated: domainVerification.brandImpersonated,
      threatLevel:       analysis.threat_level,
      confidence:        analysis.confidence,
      subject,
    });

    res.json({ analysis, license: { remaining: usage.remaining, cap: usage.cap } });
  } catch (err) {
    // Claude/network failure after we already reserved a slot — give it back.
    // The user shouldn't lose quota to an outage that isn't their fault.
    licenseStore.refundUsage(key);
    console.error('[Muninn] Premium analyze error:', err.message);
    res.status(502).json({ error: 'AI analysis temporarily unavailable — your scan was not counted.', message: err.message });
  }
});

module.exports = router;
