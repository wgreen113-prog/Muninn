'use strict';

// Serverless: the whole threat engine runs on-device (engine/muninn-engine.js,
// loaded before this script). No backend, no localhost, no terminal.
const DEBOUNCE_MS  = 900;

const LEVEL_COLOR = { SAFE: '#44FF88', SUSPICIOUS: '#FFB344', DANGER: '#FF4444', SCAM: '#FF4444' };
const LEVEL_ICON  = { SAFE: '✓', SUSPICIOUS: '⚠', DANGER: '☠', SCAM: '☠' };

// Escape ALL dynamic values before they touch innerHTML. The banner renders inside
// the user's Gmail page, and the analysis text can reflect attacker-controlled email
// content — without this, a crafted email could inject script into Gmail (stored XSS).
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ── One-click actions ─────────────────────────────────────────────────────────
// Muninn never acts on its own — the user taps a button, and we drive Gmail's own
// native control. Both Report-spam (→ Spam) and Delete (→ Trash) are reversible.

// Find and click Gmail's native toolbar button by its accessible label.
function clickGmailNative(kind) {
  const labels = kind === 'report'
    ? ['Report spam', 'Report spam & unsubscribe', 'Report as spam', 'Report spam and unsubscribe']
    : ['Delete'];
  for (const label of labels) {
    const candidates = document.querySelectorAll(`[aria-label="${label}"],[data-tooltip="${label}"]`);
    for (const el of candidates) {
      if (el.offsetParent !== null) { el.click(); return true; }   // visible button only
    }
  }
  return false;
}

// Record the user's decision so Muninn learns (and allowlists on "Not a scam").
// Writes straight to the on-device threat memory (chrome.storage.local).
function sendFeedback(action, from) {
  try {
    const p = globalThis.MuninnEngine && globalThis.MuninnEngine.recordUserAction({ from, action });
    if (p && p.catch) p.catch(() => {});
  } catch { /* never block the UI on feedback */ }
}

// Replace the banner with a short confirmation line.
function confirmBanner(msg) {
  const b = document.getElementById('muninn-banner');
  if (b) b.innerHTML = `<div style="background:#141820;border:1px solid #1E2430;border-left:3px solid #6B7FFF;
    border-radius:6px;padding:10px 14px;font-size:12px;color:#8892A4;
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;">🐦 ${esc(msg)}</div>`;
}

function handleAction(act, ctx) {
  const from = ctx?.from || '';
  if (act === 'report') {
    const ok = clickGmailNative('report');
    sendFeedback('REPORTED', from);
    confirmBanner(ok
      ? 'Reported as spam and moved out of your inbox. Future emails from this sender will go to Spam.'
      : 'Logged it. Couldn\'t find Gmail\'s "Report spam" button automatically — use it from the toolbar to finish.');
  } else if (act === 'delete') {
    const ok = clickGmailNative('delete');
    sendFeedback('DELETED', from);
    if (ok) document.getElementById('muninn-banner')?.remove();
    else confirmBanner('Logged it. Couldn\'t find Gmail\'s Delete button automatically — use it from the toolbar to finish.');
  } else if (act === 'safe') {
    sendFeedback('MARKED_SAFE', from);
    confirmBanner('Got it — Muninn will trust this sender and stop flagging emails from it.');
  } else if (act === 'deepscan') {
    runDeepScan(ctx);
  }
}

// ── Premium: AI Deep Scan ────────────────────────────────────────────────────
// Explicitly opt-in, per email, one click at a time — never automatic. This is
// the ONLY thing in Muninn that ever sends email content off-device, and only
// when the user has a valid Premium license with quota remaining.
async function runDeepScan(ctx) {
  const btn = document.querySelector('#muninn-banner [data-act="deepscan"]');
  if (btn) { btn.textContent = '🔍 Scanning…'; btn.disabled = true; btn.style.opacity = '0.7'; }

  try {
    const { muninnLicenseKey } = await chrome.storage.local.get('muninnLicenseKey');
    if (!muninnLicenseKey) {
      confirmBanner('Add a Premium license key in the Muninn popup first, then try Deep Scan again.');
      return;
    }

    const res = await fetch(`${MUNINN_API_BASE}/api/analyze/premium`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: muninnLicenseKey, from: ctx.from, subject: ctx.subject, body: ctx.body }),
    });
    const data = await res.json();

    if (!res.ok) {
      const msg = res.status === 402
        ? 'Monthly AI scan limit reached — resets next month. The free engine keeps working as normal.'
        : res.status === 403
          ? 'License invalid or revoked — check the Premium section in the Muninn popup.'
          : (data.error || 'Deep scan failed.');
      confirmBanner(msg);
      return;
    }

    const banner = buildBanner(data.analysis, null, null, ctx, false);
    document.getElementById('muninn-banner')?.replaceWith(banner);
  } catch (err) {
    confirmBanner(`Deep scan couldn't reach Muninn's server — try again in a moment. (${err.message})`);
  }
}

let _lastId   = null;
let _timer    = null;
let _observer = null;

// ── Gmail DOM helpers ────────────────────────────────────────────────────────
// Gmail obfuscates and periodically rotates its class names, so we never rely on a
// single selector. Each field has an ordered list of candidates plus structural
// fallbacks. If Gmail changes its markup, add new selectors here — the rest of the
// pipeline keeps working. readDiagnostics() reports what's currently readable.

const SUBJECT_SELECTORS = [
  'h2.hP',                         // classic open-email subject
  '[data-thread-perm-id] h2',
  '.ha h2',
  'h2[data-legacy-thread-id]',
  'div[role="main"] h2',
];
const BODY_SELECTORS = [
  '.a3s.aiL',                      // message body, quoted text stripped
  '.a3s',
  '.ii.gt div[dir]',
  '.ii.gt',
  'div[role="listitem"] .a3s',
];
const SENDER_SELECTORS = [
  '.gD[email]', 'span[email]', '[data-hovercard-id*="@"]', '.go .g2', '.gD',
];
// The logged-in Gmail account's OWN email — Google's account-switcher button
// consistently exposes it in an aria-label ("Google Account: Name (you@x.com)").
// Best-effort, same as the other selector lists: if Gmail's markup shifts,
// isInternal/isSpoofedInternal just quietly stay off rather than break anything.
const ACCOUNT_EMAIL_SELECTORS = [
  'a[aria-label*="Google Account"]',
  'a[href^="https://accounts.google.com/SignOutOptions"]',
  '.gb_A[aria-label]',
];

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

function firstMatch(root, selectors) {
  for (const sel of selectors) {
    const el = root.querySelector(sel);
    if (el) return el;
  }
  return null;
}

// Pull sender email + display name from the open message header, trying several
// strategies in order of reliability.
function extractSender(root) {
  let email = '', name = '';

  // 1. An element carrying an `email` attribute (Gmail's .gD[email])
  let el = root.querySelector('[email]');
  if (el) { email = el.getAttribute('email') || ''; name = el.getAttribute('name') || el.textContent?.trim() || ''; }

  // 2. data-hovercard-id holding an address
  if (!email) {
    el = root.querySelector('[data-hovercard-id*="@"]');
    if (el) { email = el.getAttribute('data-hovercard-id') || ''; name = name || el.getAttribute('name') || el.textContent?.trim() || ''; }
  }
  // 3. A mailto: link in the header
  if (!email) {
    const mailto = root.querySelector('a[href^="mailto:"]');
    if (mailto) email = decodeURIComponent((mailto.getAttribute('href') || '').slice(7).split('?')[0]);
  }
  // 4. Regex an address out of the sender region's text
  if (!email) {
    const region = firstMatch(root, SENDER_SELECTORS);
    const m = (region?.textContent || '').match(EMAIL_RE);
    if (m) email = m[0];
  }

  // Normalise — make sure we end up with a clean address or nothing
  email = (email || '').trim().replace(/^mailto:/i, '');
  if (email && !EMAIL_RE.test(email)) {
    const m = email.match(EMAIL_RE);
    email = m ? m[0] : '';
  }
  return { email, name: (name || '').replace(/\s+/g, ' ').trim() };
}

// Find the logged-in account's own email, so Muninn can tell internal
// (coworker) mail from external mail. Cached after first success — the
// account doesn't change mid-session, no need to re-scan the DOM every time.
let _accountDomain = null;
function extractAccountEmail(root) {
  if (_accountDomain) return _accountDomain;
  for (const sel of ACCOUNT_EMAIL_SELECTORS) {
    const el = root.querySelector(sel);
    if (!el) continue;
    const text = el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || '';
    const m = text.match(EMAIL_RE);
    if (m) { _accountDomain = m[0]; return _accountDomain; }
  }
  return null;
}

// root defaults to document on real Gmail; tests pass a mock DOM root.
function readEmail(root = document) {
  const subjectEl = firstMatch(root, SUBJECT_SELECTORS);
  const bodyEl    = firstMatch(root, BODY_SELECTORS);
  const { email: senderEmail, name: senderName } = extractSender(root);

  if (!subjectEl && !bodyEl) return null;

  const subject = subjectEl?.textContent?.trim() || '';
  const body    = (bodyEl?.innerText || bodyEl?.textContent || '').trim();
  if (!subject && !body) return null;

  // Fingerprint includes a slice of the body so different emails from the same
  // sender with the same subject still get re-analysed.
  const id = btoa(encodeURIComponent(`${senderEmail}|${subject}|${body.slice(0, 80)}`)).slice(0, 40);

  return {
    from: senderName && senderEmail ? `"${senderName}" <${senderEmail}>`
        : senderEmail || senderName || 'unknown',
    subject,
    body,
    accountDomain: extractAccountEmail(root),
    _id: id,
  };
}

// What can Muninn currently read off the page? Powers the popup's field self-test.
function readDiagnostics(root = document) {
  const subjectEl = firstMatch(root, SUBJECT_SELECTORS);
  const bodyEl    = firstMatch(root, BODY_SELECTORS);
  const { email } = extractSender(root);
  const accountDomain = extractAccountEmail(root);
  return {
    foundSubject: !!subjectEl,
    foundBody:    !!bodyEl,
    foundSender:  !!email,
    foundAccountDomain: !!accountDomain,
    canRead:      !!((subjectEl || bodyEl) && email),
  };
}

// ── Banner rendering ─────────────────────────────────────────────────────────

function buildBanner(analysis, domainVerification, intel, ctx, premiumAvailable) {
  const level = analysis.threat_level || 'SUSPICIOUS';
  const color = LEVEL_COLOR[level] || LEVEL_COLOR.SUSPICIOUS;
  const icon  = LEVEL_ICON[level]  || '⚠';
  const isClaude = analysis.engine === 'claude';

  // One-click action buttons — only when Muninn actually flagged something.
  const btn = (act, label, accent) =>
    `<button class="muninn-act" data-act="${act}" style="background:${accent}14;color:${accent};
      border:1px solid ${accent}40;border-radius:4px;padding:5px 11px;font-size:12px;font-weight:600;
      cursor:pointer;font-family:inherit;">${label}</button>`;
  const actionsHtml = level !== 'SAFE'
    ? `<div style="display:flex;gap:8px;margin-top:11px;flex-wrap:wrap;">
        ${btn('report', '🚩 Report spam', '#FF4444')}
        ${btn('delete', '🗑 Delete', '#8892A4')}
        ${btn('safe', '✓ Not a scam', '#44FF88')}
        ${premiumAvailable && !isClaude ? btn('deepscan', '🔍 Deep scan (AI)', '#6B7FFF') : ''}
      </div>`
    : '';

  const flagsHtml = (analysis.red_flags || [])
    .map(f => `<div style="font-size:12px;color:#8892A4;display:flex;gap:6px;align-items:flex-start;margin-top:4px;">
        <span style="color:${color};flex-shrink:0;margin-top:1px;">⚑</span><span>${esc(f)}</span></div>`)
    .join('');

  const actionHtml = analysis.recommended_action
    ? `<div style="margin-top:10px;padding:8px 10px;background:#080A0F;border-radius:4px;font-size:12px;color:#8892A4;">
        <strong style="color:#E8ECF4;">What to do:</strong> ${esc(analysis.recommended_action)}</div>`
    : '';

  // Threat memory — the network effect, visible to the user
  let memoryHtml = '';
  if (intel && intel.timesSeen > 0 && level !== 'SAFE') {
    const text = intel.knownThreat
      ? `🧠 Muninn has seen this campaign before — <strong style="color:#E8ECF4;">${intel.timesSeen} sighting${intel.timesSeen === 1 ? '' : 's'}</strong>. Flagged from memory instantly.`
      : `🧠 New campaign — Muninn has logged it. Every user is now protected from this pattern.`;
    memoryHtml = `<div style="margin-top:9px;font-family:'JetBrains Mono',monospace;font-size:11px;color:#6B7FFF;line-height:1.5;">${text}</div>`;
  }

  const wrap = document.createElement('div');
  wrap.id = 'muninn-banner';
  wrap.style.cssText = 'margin:6px 0 10px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;';
  wrap.innerHTML = `
    <div style="position:relative;background:#141820;border:1px solid ${color}30;border-left:3px solid ${color};
      border-radius:6px;padding:12px 36px 12px 14px;color:#E8ECF4;line-height:1.5;">
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap;">
        <span style="background:${color}18;color:${color};border:1px solid ${color}45;
          padding:2px 9px;border-radius:3px;font-family:'JetBrains Mono',monospace;
          font-size:11px;font-weight:600;letter-spacing:0.08em;">${icon} ${esc(level)}</span>
        ${isClaude ? `<span style="background:rgba(107,127,255,0.14);color:#6B7FFF;border:1px solid rgba(107,127,255,0.35);padding:2px 8px;border-radius:3px;font-family:'JetBrains Mono',monospace;font-size:10px;font-weight:600;">🔍 AI DEEP SCAN</span>` : ''}
        ${analysis.scam_type ? `<span style="background:rgba(107,127,255,0.14);color:#6B7FFF;border:1px solid rgba(107,127,255,0.35);padding:2px 8px;border-radius:3px;font-family:'JetBrains Mono',monospace;font-size:10px;font-weight:600;">${esc(analysis.scam_type)}</span>` : ''}
        <span style="color:#8892A4;font-size:11px;">Confidence: ${Number(analysis.confidence) || '—'}%</span>
        <span style="margin-left:auto;color:#4A5568;font-size:11px;">🐦 Muninn</span>
      </div>
      <p style="margin:0;font-size:13px;color:#CBD5E0;">${esc(analysis.explanation)}</p>
      ${flagsHtml}
      ${actionHtml}
      ${memoryHtml}
      ${actionsHtml}
      <button id="muninn-close" style="position:absolute;top:8px;right:10px;background:none;border:none;
        color:#4A5568;cursor:pointer;font-size:18px;line-height:1;padding:2px 4px;"
        title="Dismiss">×</button>
    </div>`;

  wrap.querySelector('#muninn-close').addEventListener('click', () => wrap.remove());
  wrap.querySelectorAll('.muninn-act').forEach(b =>
    b.addEventListener('click', (e) => { e.stopPropagation(); handleAction(b.dataset.act, ctx); }));
  return wrap;
}

function buildLoadingBanner() {
  const wrap = document.createElement('div');
  wrap.id = 'muninn-banner';
  wrap.style.cssText = 'margin:6px 0 10px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;';
  wrap.innerHTML = `<div style="background:#141820;border:1px solid #1E2430;border-left:3px solid #6B7FFF;
    border-radius:6px;padding:10px 14px;font-size:12px;color:#8892A4;">
    🐦 Muninn is scanning this email…</div>`;
  return wrap;
}

function buildErrorBanner(msg) {
  const wrap = document.createElement('div');
  wrap.id = 'muninn-banner';
  wrap.style.cssText = 'margin:6px 0 10px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;';
  wrap.innerHTML = `<div style="background:#141820;border:1px solid #FF444430;border-left:3px solid #FF4444;
    border-radius:6px;padding:10px 14px;font-size:12px;color:#8892A4;">
    🐦 Muninn: ${esc(msg)}</div>`;
  return wrap;
}

// ── Injection ─────────────────────────────────────────────────────────────────

function injectBanner(banner) {
  // Remove any existing banner first
  document.getElementById('muninn-banner')?.remove();

  // Preferred injection points in order
  const anchors = [
    // Above the email subject line
    () => document.querySelector('h2.hP')?.closest('table'),
    // Above the quoted/body area
    () => document.querySelector('.a3s.aiL')?.parentElement,
    // Generic fallback
    () => document.querySelector('.ii.gt'),
  ];

  for (const fn of anchors) {
    const el = fn();
    if (el) {
      el.parentNode.insertBefore(banner, el);
      return;
    }
  }
}

// ── Core analysis flow ────────────────────────────────────────────────────────

async function analyse() {
  const email = readEmail();
  if (!email || email._id === _lastId) return;
  _lastId = email._id;

  injectBanner(buildLoadingBanner());

  try {
    if (!globalThis.MuninnEngine) throw new Error('engine-not-loaded');

    // Analysis happens entirely on-device — no network call.
    const data = await globalThis.MuninnEngine.analyzeEmail(email);

    // Only affects whether the opt-in Deep Scan button is offered — never
    // triggers a network call on its own.
    let premiumAvailable = false;
    try {
      const { muninnLicenseKey } = await chrome.storage.local.get('muninnLicenseKey');
      premiumAvailable = !!muninnLicenseKey;
    } catch { /* chrome.storage unavailable outside a real extension context */ }

    const ctx    = { from: email.from, subject: email.subject, body: email.body };
    const banner = buildBanner(data.analysis, data.domainVerification, data.intel, ctx, premiumAvailable);
    document.getElementById('muninn-banner')?.replaceWith(banner) ?? injectBanner(banner);
  } catch (err) {
    const msg = err.message === 'engine-not-loaded'
      ? 'Engine did not load — reload this Gmail tab to finish setting Muninn up.'
      : `Error: ${err.message}`;
    document.getElementById('muninn-banner')?.replaceWith(buildErrorBanner(msg))
      ?? injectBanner(buildErrorBanner(msg));
    console.warn('[Muninn]', err);
  }
}

function scheduleAnalysis() {
  clearTimeout(_timer);
  _timer = setTimeout(analyse, DEBOUNCE_MS);
}

// ── MutationObserver — Gmail is a SPA ─────────────────────────────────────────

function startObserver() {
  _observer?.disconnect();
  _observer = new MutationObserver(() => {
    // React when an email body appears (any of our fallback selectors)
    if (firstMatch(document, BODY_SELECTORS)) scheduleAnalysis();
  });
  _observer.observe(document.body, { childList: true, subtree: true });
}

// Let the popup ask the content script "can you read the open email right now?"
if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'MUNINN_DIAG') {
      sendResponse(readDiagnostics());
      return true;
    }
  });
}

// Expose internals for the off-Gmail test harness (test/gmail-mock.html)
if (typeof window !== 'undefined') {
  window.__muninn = { readEmail, readDiagnostics, extractSender, extractAccountEmail };
}

// Only drive the live pipeline on actual Gmail — this guard keeps content.js safe
// to load in the test harness (where it must NOT start scanning).
const IS_GMAIL = typeof location !== 'undefined' && /(^|\.)mail\.google\.com$/i.test(location.hostname);
if (IS_GMAIL) {
  startObserver();
  setTimeout(analyse, 1500);   // initial scan once Gmail has rendered
}
