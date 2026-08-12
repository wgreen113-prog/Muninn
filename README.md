# 🐦‍⬛ Muninn — It Never Forgets

AI-powered email threat detection for South Africa. Catches phishing, scams, and brand
impersonation that enterprise filters miss — in plain language anyone can understand.

Born from a real CourierIT phishing email that sailed past OpenText into a Johannesburg
inbox in June 2026. A human caught it in 30 seconds. Muninn catches it automatically.

---

## Quick start

```bash
npm install
npm start
```

Then open:
- **http://localhost:3001/demo** — a live inbox demo. Click any email and watch Muninn scan it.
- **http://localhost:3001/dashboard** — the threat dashboard: everything Muninn remembers.

> **No API key needed.** Muninn runs on a free, built-in heuristic engine by default.
> Add an Anthropic API key later (see below) to upgrade the analysis to Claude AI.

---

## Two analysis engines

| Engine | Cost | When it's used |
|--------|------|----------------|
| **Heuristic** (built-in) | Free | Default. Rule-based detection — domain checks, urgency language, credential harvesting, lookalike links. |
| **Claude AI** | ~R0.05–0.14 / email | When `ANTHROPIC_API_KEY` is set. Smarter on novel/subtle attacks. |

The router (`src/analysis/index.js`) auto-selects: Claude if a key is present, otherwise
heuristic — and **falls back to heuristic if Claude ever errors**, so the pipeline never dies.

### Enabling Claude

1. Get a key at https://console.anthropic.com/settings/keys and add a little credit.
2. Uncomment the key line in `.env`:
   ```
   ANTHROPIC_API_KEY=sk-ant-...
   ```
3. Restart. Muninn now uses Claude automatically.

That's the **only** step — everything behind the key is built and tested. The model is
configurable via `MUNINN_MODEL` in `.env` (defaults to `claude-sonnet-4-6`). If Claude ever
errors (no credit, network), the router silently falls back to the heuristic engine, so the
product never goes down. The parsing and fallback are covered by `npm run test:claude` — which
runs **without** a key.

---

## What it detects

- **Brand impersonation** — fake domains posing as 45 SA brands (FNB, Capitec, CourierIT,
  Takealot, SARS, SASSA, NSFAS, MTN, DStv, Luno…). Real domains are in `brands.json`.
- **Display-name spoofing** — "From: FNB &lt;scammer@gmail.com&gt;" where the visible name
  names a brand the domain has nothing to do with.
- **Lookalike / homoglyph domains** — `cap1tec.co.za`, `v0dacom.co.za`, Cyrillic `аbsa.co.za`.
- **Domain age** — domains registered in the last 30 days (WHOIS).
- **Urgency & pressure language** — "within 24 hours", "account suspended".
- **Credential & data harvesting** — requests for passwords, PINs, ID numbers.
- **Malicious links** — shorteners, abused TLDs, links that don't match the sender, plus
  structural tricks: the `@`-trick (`https://fnb.co.za@evil.com`), raw IP-address hosts,
  punycode/IDN domains, and brand-stuffed subdomain chains.

- **Named scam archetypes** — beyond generic flags, Muninn identifies the *kind* of scam from a
  curated library of 14 patterns (`scams.json`): Advance-Fee (419), Lottery/Prize, Banking
  Phishing, Delivery/Courier, SARS/Tax Impersonation, Business Email Compromise, Fake Invoice,
  Sextortion, Job, Investment/Crypto, Account-Verification, Tech-Support, Government Grant
  (SASSA/NSFAS), and QR-Code (Quishing). Grounded in FTC, SARS, SAPS and ACFE reporting.

Every verdict is **SAFE / SUSPICIOUS / DANGER / SCAM** with a confidence score, plain-language
explanation, red-flag list, a recommended action, and — when matched — the **named scam type**.

## Threat memory — "It Never Forgets"

Every scam Muninn sees is fingerprinted and remembered (`src/intel/threat-log.js`, stored in
`data/threats.json`). When the same campaign reappears — same fake domain, same impersonated
brand — Muninn recognises it instantly and tells the user how many times it's been seen.

This is the network effect running locally; in Phase 2 the same logic points at a shared cloud
database so a scam caught in Cape Town protects a user in Durban. View what Muninn remembers:

```
GET /api/threats   →   { stats, recent[] }
```

---

## Tests (all free, no API key)

```bash
npm run test:all        # everything
npm run test:domain     # domain verifier (10 cases incl. homoglyphs)
npm run test:heuristic  # heuristic engine (7 cases incl. legit mail, SASSA scam, link tricks)
npm run test:threats    # threat memory (8 cases)
npm run test:scams      # scam archetype matcher (10 cases)
npm run test:claude     # credential path — parsing + graceful fallback (12 cases, no key)
npm test                # full pipeline on the real CourierIT scam
```

---

## Chrome extension (serverless)

The extension is **fully self-contained** — the entire free heuristic engine runs on-device
in `extension/engine/`. **No backend, no `npm start`, no `localhost`.** Muninn works offline.

1. Chrome → `chrome://extensions` → enable Developer mode → **Load unpacked** → select `extension/`.
2. Open Gmail (reload the tab after installing). Muninn injects a threat banner above each
   email you read — including the "seen this campaign N times" memory line.

The toolbar popup shows **live threat-memory stats** (campaigns remembered, total sightings,
recent campaigns — stored in `chrome.storage.local`), a quick domain checker, and a
**Gmail read-status** indicator ("Reading ✓" vs "Open an email") so you can tell at a glance
whether the content script is working.

**How it's wired:** `manifest.json` loads `engine/data.js` (bundled `brands.json` + `scams.json`)
and `engine/muninn-engine.js` (the ported analyzer, scam-matcher, domain-verifier and threat
memory) *before* `content.js`, which calls `MuninnEngine.analyzeEmail()` directly instead of
`fetch`-ing an API. The one server-only capability — WHOIS domain-age — is dropped on-device
(`domainAge` is `null`, which the scorer already handles); brand-impersonation, homoglyph and
scam-archetype matching carry the verdict. Proven byte-identical to the server scorer via
`npm run test:engine`. Claude stays an optional online upgrade for later.

The content script reads Gmail's page with **layered fallback selectors** (Gmail rotates its
markup) — see [EXTENSION-TESTING.md](EXTENSION-TESTING.md) for the 5-minute real-Gmail check and
the live `window.__muninn.readDiagnostics()` troubleshooting tool. An offline harness at
`/test/gmail-mock.html` runs the real extraction against mock Gmail markup (classic + fallbacks).

### One-click actions (human-in-the-loop)

When Muninn flags an email, the banner offers three buttons — **🚩 Report spam**, **🗑 Delete**,
**✓ Not a scam**. Muninn never acts on its own: you tap, and it drives Gmail's *own* native
controls (both Report→Spam and Delete→Trash are reversible). Your tap is recorded on-device via
`MuninnEngine.recordUserAction()`, and **"Not a scam" allowlists the sender** (in
`chrome.storage.local`) so Muninn stops flagging it — a real false-positive correction loop.
(Verified: a DANGER verdict → "Not a scam" → the same email re-scans as SAFE.)

> Dev tip: the popup is a normal HTML page — you can preview it with any static file server
> pointed at `extension/` (the Gmail status shows "Unknown" outside the real extension, and
> threat-memory reads from an in-memory fallback when `chrome.storage` isn't present — both
> expected). The old `npm start` dev server still hosts the demo + dashboard, but the
> extension no longer needs it.

---

## Project structure

```
muninn/
├── api/
│   ├── server.js            Express server (+ /demo, /dashboard, /health)
│   └── routes/analyze.js     POST /api/analyze, /api/verify-domain; GET /api/threats
├── src/
│   ├── domain-verifier/      WHOIS + fuzzy + homoglyph brand matching
│   ├── analysis/
│   │   ├── index.js          Engine router (auto/heuristic/claude + fallback)
│   │   ├── heuristic-analyzer.js   Free rule-based engine
│   │   └── claude-analyzer.js      Claude AI engine (MUNINN_MODEL configurable)
│   ├── intel/
│   │   ├── threat-log.js     Threat memory ("It Never Forgets")
│   │   └── scam-matcher.js   Matches email text against the scam archetype library
│   └── utils/email-parser.js
├── extension/                Chrome MV3 extension — SERVERLESS, engine runs on-device
│   ├── engine/
│   │   ├── data.js           Bundled brands.json + scams.json (auto-generated)
│   │   ├── build-data.js     Regenerates data.js from the source JSON
│   │   ├── muninn-engine.js  Ported engine (analyzer + matcher + verifier + memory)
│   │   └── test-engine.js    Node parity/behaviour tests (chrome.storage shim)
│   ├── content.js            Gmail scraper + banner → calls MuninnEngine.analyzeEmail()
│   └── popup.js/html         Popup (live stats + domain check, all on-device)
├── demo/index.html           Live browser demo (inbox simulator)
├── dashboard/index.html      Threat dashboard (visualises the memory)
├── brands.json               SA Brand Registry (45 brands)
├── scams.json                Scam archetype library (14 patterns)
├── data/threats.json         Local threat memory (gitignored, auto-created)
└── test/                     Test suites (all run free, no API key)
```

---

## Security

Muninn handles hostile input, so it's hardened against XSS (all rendered values escaped),
prompt injection (email treated as untrusted data), and API abuse (per-IP rate limiting + CORS
allowlist). `npm audit` is clean. Full threat model and production checklist in [SECURITY.md](SECURITY.md).

## Roadmap (not yet built)

- Gmail OAuth for live mailbox access (currently reads the open email in the DOM)
- Shared cloud threat database (the network effect)
- Outlook support, web dashboard, billing

---

*Built in Johannesburg. Built for Africa. Built to remember.*
