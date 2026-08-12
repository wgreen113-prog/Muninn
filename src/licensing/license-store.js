'use strict';

/**
 * License store — the paid tier, without a full accounts system.
 *
 * A one-time Paystack payment issues a license key. The key carries a monthly
 * scan allowance (not unlimited) so a single upfront fee can never turn into
 * unbounded ongoing Claude API cost for Wayne. Same JSON-file pattern as
 * threat-log.js — fine at solo-founder scale, no DB needed yet.
 */

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');

const STORE       = process.env.MUNINN_LICENSE_STORE || path.join(__dirname, '../../data/licenses.json');
const DEFAULT_CAP = Number(process.env.MUNINN_MONTHLY_CAP) || 150;

function load() {
  try {
    return JSON.parse(fs.readFileSync(STORE, 'utf8'));
  } catch {
    return { licenses: {}, byReference: {} };
  }
}

function save(db) {
  fs.mkdirSync(path.dirname(STORE), { recursive: true });
  fs.writeFileSync(STORE, JSON.stringify(db, null, 2));
}

// Key format: MUNINN-XXXX-XXXX-XXXX. Alphabet drops 0/O/1/I so a key read aloud
// or hand-typed doesn't get miscopied.
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function randomSegment(len) {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += ALPHABET[bytes[i] % ALPHABET.length];
  return out;
}
function generateKey() {
  return `MUNINN-${randomSegment(4)}-${randomSegment(4)}-${randomSegment(4)}`;
}

function currentPeriod() {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
}

// A Paystack webhook can legitimately fire more than once for the same transaction
// (it retries on anything but a 2xx). Never issue two keys for one payment.
function findByReference(reference) {
  if (!reference) return null;
  const db = load();
  const key = db.byReference[reference];
  return key ? db.licenses[key] : null;
}

function createLicense({ email, reference, cap, tier = 'premium' }) {
  const existing = findByReference(reference);
  if (existing) return existing;   // idempotent — webhook + poll-fallback can both call this

  const db  = load();
  const key = generateKey();
  const record = {
    key,
    email:     email || null,
    tier,
    cap:       Number(cap) || DEFAULT_CAP,
    period:    currentPeriod(),
    used:      0,
    status:    'active',
    reference: reference || null,
    createdAt: new Date().toISOString(),
  };
  db.licenses[key] = record;
  if (reference) db.byReference[reference] = key;
  save(db);
  return record;
}

function getLicense(key) {
  const db = load();
  return db.licenses[key] || null;
}

// Rolls the usage window over on a new UTC month. Checked on every read/write so
// it stays current without any cron job.
function rollPeriod(record) {
  const period = currentPeriod();
  if (record.period !== period) {
    record.period = period;
    record.used = 0;
  }
}

function validateLicense(key) {
  if (!key) return { valid: false, reason: 'missing_key' };
  const db = load();
  const record = db.licenses[key];
  if (!record) return { valid: false, reason: 'not_found' };
  if (record.status !== 'active') return { valid: false, reason: 'revoked' };

  rollPeriod(record);
  save(db);

  return {
    valid:     true,
    tier:      record.tier,
    cap:       record.cap,
    used:      record.used,
    remaining: Math.max(0, record.cap - record.used),
    period:    record.period,
  };
}

// Reserves one scan against the monthly cap. Callers must check `ok` BEFORE
// invoking Claude — this is what actually bounds the ongoing API cost against
// the one-time fee. Returns the same shape either way so callers don't need
// a separate validate() round trip first.
function consumeUsage(key) {
  if (!key) return { ok: false, reason: 'missing_key' };
  const db = load();
  const record = db.licenses[key];
  if (!record) return { ok: false, reason: 'not_found' };
  if (record.status !== 'active') return { ok: false, reason: 'revoked' };

  rollPeriod(record);
  if (record.used >= record.cap) {
    save(db);
    return { ok: false, reason: 'quota_exceeded', remaining: 0, cap: record.cap };
  }

  record.used += 1;
  save(db);
  return { ok: true, remaining: record.cap - record.used, cap: record.cap };
}

// Gives a scan back when Claude itself failed after the slot was reserved
// (the user should never lose quota to an outage that isn't their fault).
function refundUsage(key) {
  const db = load();
  const record = db.licenses[key];
  if (!record) return;
  rollPeriod(record);
  record.used = Math.max(0, record.used - 1);
  save(db);
}

module.exports = {
  generateKey, createLicense, getLicense, findByReference,
  validateLicense, consumeUsage, refundUsage,
};
