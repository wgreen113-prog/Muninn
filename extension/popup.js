'use strict';

// Escape dynamic values before innerHTML — stored domains are attacker-controlled.
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// The engine now runs on-device (engine/muninn-engine.js is loaded before this).
// There's no server to reach — just confirm the bundle loaded.
function checkApi() {
  const dot = document.getElementById('api-dot');
  const val = document.getElementById('api-val');
  if (globalThis.MuninnEngine) {
    dot.className = 'dot dot-green';
    val.textContent = 'On-device ✓';
  } else {
    dot.className = 'dot dot-red';
    val.textContent = 'Not loaded';
  }
}

async function checkGmail() {
  const dot = document.getElementById('gmail-dot');
  const val = document.getElementById('gmail-val');
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url?.includes('mail.google.com')) {
      dot.className = 'dot';
      val.textContent = 'Not in Gmail';
      return;
    }
    // In Gmail — ask the content script what it can actually read right now
    let diag = null;
    try { diag = await chrome.tabs.sendMessage(tab.id, { type: 'MUNINN_DIAG' }); } catch { /* no listener */ }

    if (diag?.canRead) {
      dot.className = 'dot dot-green';
      val.textContent = 'Reading ✓';
    } else if (diag) {
      dot.className = 'dot dot-yellow';
      val.textContent = 'Open an email';
    } else {
      dot.className = 'dot dot-yellow';
      val.textContent = 'Active (reload tab)';
    }
  } catch {
    dot.className = 'dot';
    val.textContent = 'Unknown';
  }
}

async function loadThreats() {
  const campaignsEl = document.getElementById('stat-campaigns');
  const sightingsEl = document.getElementById('stat-sightings');
  const listEl      = document.getElementById('threat-list');

  try {
    if (!globalThis.MuninnEngine) throw new Error('engine-not-loaded');
    const stats  = await globalThis.MuninnEngine.getStats();
    const recent = await globalThis.MuninnEngine.recentThreats(20);

    campaignsEl.textContent = stats.uniqueCampaigns;
    sightingsEl.textContent = stats.totalSightings;

    if (!recent.length) {
      listEl.innerHTML = '<div class="empty-note">Nothing logged yet — Muninn learns as it scans.</div>';
      return;
    }

    listEl.innerHTML = recent.slice(0, 5).map(t => {
      const cls = (t.threatLevel === 'SCAM' || t.threatLevel === 'DANGER') ? 'pill-danger' : 'pill-warn';
      const name = t.brandImpersonated || t.baseDomain || 'unknown';
      return `<div class="threat-row">
        <span class="tpill ${cls}">${esc(t.threatLevel)}</span>
        <span class="threat-brand" title="${esc(t.baseDomain || '')}">${esc(name)}</span>
        <span class="threat-meta">×${Number(t.reportCount)}</span>
      </div>`;
    }).join('');
  } catch {
    campaignsEl.textContent = '—';
    sightingsEl.textContent = '—';
    listEl.innerHTML = '<div class="empty-note">Threat memory unavailable — reload the extension.</div>';
  }
}

function showResult(pillClass, pillText, text) {
  const box = document.getElementById('result');
  const pill = document.getElementById('pill');
  const resultText = document.getElementById('result-text');
  box.className = 'result show';
  pill.className = `pill ${pillClass}`;
  pill.textContent = pillText;
  resultText.textContent = text;
}

document.getElementById('check-btn').addEventListener('click', async () => {
  const domain = document.getElementById('domain-in').value.trim();
  if (!domain) return;

  showResult('', '…', 'Checking…');

  try {
    if (!globalThis.MuninnEngine) throw new Error('Engine not loaded — reload the extension.');
    const data = await globalThis.MuninnEngine.checkDomain(domain);

    let pillClass, pillText;
    if (data.riskScore >= 70)      { pillClass = 'pill-danger'; pillText = '☠ HIGH RISK'; }
    else if (data.riskScore >= 40) { pillClass = 'pill-warn';   pillText = '⚠ SUSPICIOUS'; }
    else                           { pillClass = 'pill-safe';   pillText = '✓ LOOKS SAFE'; }

    const parts = [data.reasoning];
    if (data.domainAge !== null) parts.push(`Domain age: ${data.domainAge} days.`);
    if (data.brandImpersonated)  parts.push(`Impersonating: ${data.brandImpersonated}.`);

    showResult(pillClass, pillText, parts.join(' '));
  } catch (err) {
    showResult('pill-danger', '✕ ERROR', err.message);
  }
});

document.getElementById('domain-in').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('check-btn').click();
});

// ── Premium license ──────────────────────────────────────────────────────────
// Storing the license key is the only thing in the extension that ever talks to
// the network — validated against Muninn's backend, never checked automatically
// against any email content. See content.js for the actual opt-in Deep Scan call.

function setPremiumStatus({ valid, remaining, cap, reason }) {
  const dot   = document.getElementById('premium-dot');
  const label = document.getElementById('premium-label');
  const value = document.getElementById('premium-value');
  const inputRow = document.getElementById('license-input-row');

  if (valid) {
    dot.className = 'dot dot-green';
    label.textContent = 'Premium active';
    value.textContent = `${remaining}/${cap} left this month`;
    inputRow.style.display = 'none';
  } else {
    dot.className = reason === 'missing_key' ? 'dot' : 'dot dot-red';
    label.textContent = 'Free tier';
    value.textContent = reason === 'missing_key' ? '—' : (reason || 'invalid key');
    inputRow.style.display = 'flex';
  }
}

async function validateStoredLicense() {
  try {
    const { muninnLicenseKey } = await chrome.storage.local.get('muninnLicenseKey');
    if (!muninnLicenseKey) return setPremiumStatus({ valid: false, reason: 'missing_key' });

    const res  = await fetch(`${MUNINN_API_BASE}/api/license/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: muninnLicenseKey }),
    });
    const data = await res.json();
    setPremiumStatus(data);
  } catch {
    setPremiumStatus({ valid: false, reason: 'offline — try again later' });
  }
}

document.getElementById('activate-btn').addEventListener('click', async () => {
  const errEl = document.getElementById('license-error');
  errEl.style.display = 'none';
  const key = document.getElementById('license-in').value.trim().toUpperCase();
  if (!key) return;

  try {
    const res  = await fetch(`${MUNINN_API_BASE}/api/license/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key }),
    });
    const data = await res.json();
    if (!data.valid) {
      errEl.textContent = `That key didn't validate (${data.reason || 'unknown error'}).`;
      errEl.style.display = 'block';
      return;
    }
    await chrome.storage.local.set({ muninnLicenseKey: key });
    setPremiumStatus(data);
  } catch {
    errEl.textContent = "Couldn't reach Muninn's server — try again in a moment.";
    errEl.style.display = 'block';
  }
});

document.getElementById('license-in').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('activate-btn').click();
});

document.getElementById('get-premium-link').addEventListener('click', (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: `${MUNINN_API_BASE}/store/buy.html` });
});

checkApi();
checkGmail();
loadThreats();
validateStoredLicense();
