'use strict';

const express  = require('express');
const router   = express.Router();
const path     = require('path');

const { verifyDomain, detectClaimedBrand } = require(path.join(__dirname, '../../src/domain-verifier'));
const { analyze }       = require(path.join(__dirname, '../../src/analysis'));
const { parseSender, extractLinks } = require(path.join(__dirname, '../../src/utils/email-parser'));
const threatLog         = require(path.join(__dirname, '../../src/intel/threat-log'));

// POST /api/analyze
// Body: { from, subject, body, claimedBrand?, mode? }
//   mode: "auto" (default) | "heuristic" | "claude"
router.post('/analyze', async (req, res) => {
  try {
    const { from, subject, body, claimedBrand, mode } = req.body;
    if (!from) return res.status(400).json({ error: 'Missing required field: from' });

    const sender = parseSender(from);
    const links  = extractLinks(body || '');

    // If the caller didn't say which brand, infer it from the display name
    // (catches "From: FNB <scammer@gmail.com>" — display-name impersonation).
    const brand = claimedBrand || detectClaimedBrand(sender.displayName);

    const domainVerification = await verifyDomain(sender.domain || from, brand || null);

    // If the user previously tapped "Not a scam" for this sender, honour it —
    // trust the sender and skip threat scoring (closes the feedback loop).
    if (threatLog.isAllowlisted(domainVerification.baseDomain)) {
      return res.json({
        sender,
        domainVerification,
        analysis: {
          threat_level: 'SAFE',
          confidence: 95,
          explanation: 'You marked this sender as safe, so Muninn trusts it. It will not flag emails from this sender.',
          red_flags: [],
          recommended_action: 'No action needed.',
          scam_type: null,
          engine: 'allowlist',
        },
        intel: { knownThreat: false, timesSeen: 0, firstSeen: null, allowlisted: true },
        processedAt: new Date().toISOString(),
      });
    }

    const analysis = await analyze({
      sender:             sender.email || from,
      displayName:        sender.displayName,
      domain:             sender.domain,
      domainVerification,
      subject,
      body,
      links,
    }, { mode: mode || 'auto' });

    // ── Threat memory — "It Never Forgets" ──────────────────────────────────
    const known = threatLog.checkKnownThreat(
      domainVerification.baseDomain,
      domainVerification.brandImpersonated
    );

    const record = threatLog.recordThreat({
      baseDomain:        domainVerification.baseDomain,
      fullDomain:        domainVerification.domain,
      brandImpersonated: domainVerification.brandImpersonated,
      threatLevel:       analysis.threat_level,
      confidence:        analysis.confidence,
      subject,
    });

    res.json({
      sender,
      domainVerification,
      analysis,
      intel: {
        knownThreat:    Boolean(known),
        timesSeen:      record ? record.reportCount : 0,
        firstSeen:      known ? known.firstSeen : (record ? record.firstSeen : null),
      },
      processedAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error('[Muninn] Analysis error:', err.message);
    res.status(500).json({ error: 'Analysis failed', message: err.message });
  }
});

// POST /api/verify-domain
// Body: { domain, claimedBrand? }
router.post('/verify-domain', async (req, res) => {
  try {
    const { domain, claimedBrand } = req.body;
    if (!domain) return res.status(400).json({ error: 'Missing required field: domain' });

    const result = await verifyDomain(domain, claimedBrand || null);
    res.json(result);
  } catch (err) {
    console.error('[Muninn] Domain verify error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// GET /api/threats — what Muninn remembers (recent campaigns + stats)
router.get('/threats', (_req, res) => {
  res.json({
    stats:  threatLog.getStats(),
    recent: threatLog.recentThreats(20),
  });
});

// POST /api/feedback — record a user's one-click action on a verdict.
// Body: { from, action }  action: REPORTED | DELETED | BLOCKED | MARKED_SAFE
router.post('/feedback', (req, res) => {
  try {
    const { from, action } = req.body;
    if (!from || !action) return res.status(400).json({ error: 'Missing from or action' });

    const sender = parseSender(from);
    const brand  = detectClaimedBrand(sender.displayName);
    // Reuse the verifier's base-domain logic via a lightweight parse
    const baseDomain = require(path.join(__dirname, '../../src/utils/email-parser'))
      .getBaseDomain(sender.domain || '');

    const result = threatLog.recordUserAction({
      baseDomain,
      brand,
      action: String(action).toUpperCase(),
    });

    res.json({ ok: true, ...result });
  } catch (err) {
    console.error('[Muninn] Feedback error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
