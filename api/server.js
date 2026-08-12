'use strict';

require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const express = require('express');
const cors    = require('cors');
const path    = require('path');

const analyzeRouter = require('./routes/analyze');
const licenseRouter = require('./routes/license');
const { hasApiKey } = require('../src/analysis');

const app  = express();
const PORT = process.env.PORT || 3001;

app.disable('x-powered-by');   // don't advertise Express

// ── CORS allowlist ───────────────────────────────────────────────────────────
// Only the surfaces that legitimately call Muninn: the Gmail content script,
// the extension popup, and localhost (demo/dashboard/dev). Override in production
// via MUNINN_ALLOWED_ORIGINS (comma-separated). Requests with no Origin (curl,
// same-origin) are allowed.
const EXTRA_ORIGINS = (process.env.MUNINN_ALLOWED_ORIGINS || '')
  .split(',').map(s => s.trim()).filter(Boolean);

function isAllowedOrigin(origin) {
  if (!origin) return true;                              // curl / same-origin / server-to-server
  if (EXTRA_ORIGINS.includes(origin)) return true;
  if (origin === 'https://mail.google.com') return true;
  if (origin.startsWith('chrome-extension://')) return true;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return true;
  return false;
}

app.use(cors({
  origin: (origin, cb) => cb(null, isAllowedOrigin(origin)),
}));
// Capture the raw body alongside the parsed one — the Paystack webhook signature
// is an HMAC over the exact raw bytes, which is gone once JSON re-stringifies it.
app.use(express.json({
  limit: '512kb',   // emails are small; cap the body
  verify: (req, _res, buf) => { req.rawBody = buf; },
}));

// ── Lightweight in-memory rate limiter (no dependency) ─────────────────────────
// Fixed window per client IP. Protects /api from abuse / DoS — the kind of thing
// an annoyed scammer might try. Tune via MUNINN_RATE_MAX / MUNINN_RATE_WINDOW_MS.
const RATE_MAX    = Number(process.env.MUNINN_RATE_MAX) || 60;
const RATE_WINDOW = Number(process.env.MUNINN_RATE_WINDOW_MS) || 60_000;
const hits = new Map();   // ip -> { count, resetAt }

function rateLimit(req, res, next) {
  const ip  = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  let rec = hits.get(ip);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + RATE_WINDOW };
    hits.set(ip, rec);
  }
  rec.count++;
  if (rec.count > RATE_MAX) {
    res.set('Retry-After', Math.ceil((rec.resetAt - now) / 1000));
    return res.status(429).json({ error: 'Too many requests — slow down.' });
  }
  next();
}

// Periodically evict stale buckets so the map can't grow unbounded
setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of hits) if (now > rec.resetAt) hits.delete(ip);
}, RATE_WINDOW).unref?.();

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'Muninn', version: '1.0.0', engine: hasApiKey() ? 'claude' : 'heuristic' });
});

app.use('/api', rateLimit, analyzeRouter);
app.use('/api', rateLimit, licenseRouter);

// Live demo page — open http://localhost:3001/demo in a browser
app.use('/demo', express.static(path.join(__dirname, '../demo')));
// Threat dashboard — visualises what Muninn remembers
app.use('/dashboard', express.static(path.join(__dirname, '../dashboard')));
// Buy page + payment-success page (license checkout)
app.use('/store', express.static(path.join(__dirname, '../store')));
app.get('/', (_req, res) => res.redirect('/demo'));

// Dev convenience — preview the extension popup UI at /ext/popup.html
// (chrome.* APIs are absent outside the extension, so the Gmail row shows "Unknown")
app.use('/ext', express.static(path.join(__dirname, '../extension')));
// Dev convenience — mock-Gmail harness for the content script at /test/gmail-mock.html
app.use('/test', express.static(path.join(__dirname, '../test')));

const server = app.listen(PORT, () => {
  console.log(`🐦‍⬛  Muninn running — http://localhost:${PORT}`);
  console.log(`     Engine:         ${hasApiKey() ? 'Claude AI' : 'FREE heuristic'}`);
  console.log(`     Live demo:      http://localhost:${PORT}/demo`);
  console.log(`     Dashboard:      http://localhost:${PORT}/dashboard`);
  console.log(`     Health:         GET  /health`);
  console.log(`     Full analysis:  POST /api/analyze`);
  console.log(`     Domain check:   POST /api/verify-domain`);
  console.log(`     Threat memory:  GET  /api/threats`);
  console.log(`     Buy premium:    http://localhost:${PORT}/store/buy.html`);
});

// Exposing the underlying http.Server (not just the Express app) lets tests
// close it cleanly instead of process.exit()-ing over an open socket.
module.exports = app;
module.exports.server = server;
