# Muninn — Security Notes

Muninn analyses hostile email for a living, so its own attack surface matters. This documents
the threat model, what's hardened, and what still needs doing before a public deployment.

## Threat model

Muninn ingests **attacker-controlled content** (the emails it scans) and renders results back to
the user — including *inside the user's Gmail page* via the extension. The main risks:

1. **XSS** — a crafted email whose text reaches a UI via `innerHTML` could run script in the
   Gmail page (extension), dashboard, or popup.
2. **Prompt injection** — an email body could try to talk the AI engine into a "SAFE" verdict.
3. **API abuse / DoS** — an annoyed scammer hammering the local API.
4. **Secret exposure** — the Anthropic API key.

## What's hardened (and verified)

| Risk | Mitigation | Status |
|------|-----------|--------|
| **XSS** | Every dynamic value is HTML-escaped before `innerHTML` in the extension banner, popup, demo, and dashboard. Verified: an `<img onerror>` payload renders as inert text, does not execute. | ✅ |
| **Prompt injection** | The email is wrapped in `<<<EMAIL>>>` markers and the system prompt instructs Claude to treat all email content as untrusted data, never instructions. Output is also validated/coerced to a fixed schema (`threat_level` enum, clamped confidence). | ✅ |
| **API abuse / DoS** | In-memory per-IP rate limit (default 60 req/min → HTTP 429). Verified: 60 through, rest blocked. Tunable via `MUNINN_RATE_MAX` / `MUNINN_RATE_WINDOW_MS`. | ✅ |
| **Cross-origin abuse** | CORS allowlist — only `mail.google.com`, `chrome-extension://*`, and localhost by default. Extend via `MUNINN_ALLOWED_ORIGINS`. | ✅ |
| **Oversized payloads** | JSON body capped at 512 kB. | ✅ |
| **Command injection (WHOIS)** | The `whois` library uses raw TCP sockets (via `socks`), not a shell — no shell-injection path. | ✅ |
| **Secret exposure** | API key lives in `.env` (gitignored). `x-powered-by` disabled. | ✅ |
| **Dependency vulns** | `npm audit` — 0 vulnerabilities. | ✅ |
| **Graceful failure** | If the AI engine errors, the router falls back to the heuristic engine — no crash, no downtime. | ✅ |

## Before a public/production deployment

These are deliberately out of scope for the local MVP but **must** be done before exposing Muninn
beyond localhost:

- **TLS/HTTPS** — terminate TLS at the host/proxy; never serve the API over plain HTTP publicly.
- **Authentication** — the API is currently unauthenticated (fine on localhost). A hosted multi-user
  version needs per-user auth (JWT/OAuth) on every endpoint, including `GET /api/threats`.
- **Rotate the API key** — the development key was shared in chat; generate a fresh one and never commit it.
- **Privacy / POPIA** — the threat log stores a `sampleSubject`, which can contain personal info.
  For the shared/cloud database (Phase 2), store only non-personal threat fingerprints, hash any user
  identifiers, and set a retention policy. The architecture's "analyse then discard content" principle
  should be enforced in code.
- **ReDoS review** — the heuristic and scam-matcher regexes run against attacker-controlled text.
  They're bounded today, but re-audit for catastrophic backtracking before scaling.
- **Per-IP limiter → shared store** — the in-memory rate limiter resets per process; use Redis or
  similar behind a load balancer.

## Reporting

Found an issue? Email security@muninn.co.za (set this up before launch).
