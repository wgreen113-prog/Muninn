'use strict';

/**
 * Local threat memory — "It Never Forgets", made literal.
 *
 * Every scam Muninn sees is fingerprinted and remembered in a local JSON store.
 * When the same campaign shows up again — same malicious domain, same impersonated
 * brand — Muninn recognises it instantly without re-analysing.
 *
 * This is the network effect running locally. In Phase 2 the same logic points at
 * a shared cloud database so a scam caught in Cape Town protects a user in Durban.
 * For now it's per-machine, zero-cost, and zero-dependency.
 */

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');

// Store location — overridable via env so tests can use a throwaway file.
const STORE = process.env.MUNINN_THREAT_STORE || path.join(__dirname, '../../data/threats.json');
const RECORDABLE = ['SUSPICIOUS', 'DANGER', 'SCAM'];
const LEVEL_RANK = { SAFE: 0, SUSPICIOUS: 1, DANGER: 2, SCAM: 3 };

function load() {
  try {
    return JSON.parse(fs.readFileSync(STORE, 'utf8'));
  } catch {
    return { threats: {}, stats: { totalRecorded: 0 } };
  }
}

function save(db) {
  fs.mkdirSync(path.dirname(STORE), { recursive: true });
  fs.writeFileSync(STORE, JSON.stringify(db, null, 2));
}

// A campaign is identified by its sending domain + the brand it impersonates.
// Reusing the same fake domain → same fingerprint → instant recognition.
function fingerprint(baseDomain, brand) {
  return crypto
    .createHash('sha256')
    .update(`${(baseDomain || '').toLowerCase()}|${(brand || '').toLowerCase()}`)
    .digest('hex')
    .slice(0, 16);
}

// Has Muninn seen this domain/brand before? Returns the stored record or null.
function checkKnownThreat(baseDomain, brand) {
  const db = load();
  return db.threats[fingerprint(baseDomain, brand)] || null;
}

// Record a verdict. Only real threats are stored; SAFE mail is not logged.
// Returns the (new or updated) threat record, or null if nothing was recorded.
function recordThreat({ baseDomain, fullDomain, brandImpersonated, threatLevel, confidence, subject }) {
  if (!RECORDABLE.includes(threatLevel)) return null;

  const db  = load();
  const fp  = fingerprint(baseDomain, brandImpersonated);
  const now = new Date().toISOString();
  const existing = db.threats[fp];

  if (existing) {
    existing.reportCount += 1;
    existing.lastSeen     = now;
    // Remember the worst level ever seen for this campaign
    if (LEVEL_RANK[threatLevel] > LEVEL_RANK[existing.threatLevel]) {
      existing.threatLevel = threatLevel;
      existing.confidence  = confidence;
    }
  } else {
    db.threats[fp] = {
      fingerprint:       fp,
      baseDomain,
      fullDomain,
      brandImpersonated: brandImpersonated || null,
      threatLevel,
      confidence,
      sampleSubject:     subject || null,
      firstSeen:         now,
      lastSeen:          now,
      reportCount:       1,
    };
  }

  db.stats.totalRecorded = (db.stats.totalRecorded || 0) + 1;
  save(db);
  return db.threats[fp];
}

function getStats() {
  const db = load();
  const records = Object.values(db.threats);
  const byBrand = {};
  const byLevel = { SUSPICIOUS: 0, DANGER: 0, SCAM: 0 };

  for (const r of records) {
    if (r.brandImpersonated) byBrand[r.brandImpersonated] = (byBrand[r.brandImpersonated] || 0) + 1;
    if (byLevel[r.threatLevel] !== undefined) byLevel[r.threatLevel]++;
  }

  return {
    uniqueCampaigns: records.length,
    totalSightings:  db.stats.totalRecorded || 0,
    byLevel,
    byBrand,
  };
}

function recentThreats(limit = 10) {
  const db = load();
  return Object.values(db.threats)
    .sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen))
    .slice(0, limit);
}

// ── User feedback loop ─────────────────────────────────────────────────────
// When the user acts on a verdict (reported / deleted / marked-safe), record it.
// The strongest signal of all is a human decision — it both tallies on the threat
// record and, for "marked safe", allowlists the sender so Muninn stops nagging.
const USER_ACTIONS = ['REPORTED', 'DELETED', 'BLOCKED', 'MARKED_SAFE'];

function recordUserAction({ baseDomain, brand, action }) {
  if (!USER_ACTIONS.includes(action)) return null;
  const db = load();

  // Tally the action on the matching threat record (if we have one)
  const fp = fingerprint(baseDomain, brand);
  if (db.threats[fp]) {
    db.threats[fp].userActions = db.threats[fp].userActions || {};
    db.threats[fp].userActions[action] = (db.threats[fp].userActions[action] || 0) + 1;
  }

  // "Not a scam" → trust this sender's domain going forward (false-positive correction)
  db.allowlist = db.allowlist || {};
  if (action === 'MARKED_SAFE' && baseDomain) {
    db.allowlist[baseDomain.toLowerCase()] = new Date().toISOString();
  }

  db.stats.userActions = (db.stats.userActions || 0) + 1;
  save(db);
  return { allowlisted: action === 'MARKED_SAFE' ? baseDomain : null };
}

// Has the user explicitly trusted this sending domain?
function isAllowlisted(baseDomain) {
  if (!baseDomain) return false;
  const db = load();
  return !!(db.allowlist && db.allowlist[baseDomain.toLowerCase()]);
}

module.exports = {
  checkKnownThreat, recordThreat, getStats, recentThreats, fingerprint,
  recordUserAction, isAllowlisted,
};
