# Testing the Muninn Chrome extension in real Gmail

The content script reads Gmail's live page, and Google rotates its HTML/class names
periodically. This is the 5-minute check to confirm it still works — run it after
installing, and any time Gmail "feels" like it stopped reacting.

> **Serverless:** the whole threat engine now runs **on-device**, inside the extension
> (`extension/engine/`). There is **no backend to start** — no `npm start`, no
> `localhost:3001`. Muninn works with your machine offline.

## Setup (once)

1. Chrome → `chrome://extensions` → enable **Developer mode** → **Load unpacked** → select the `extension/` folder.
2. Open **https://mail.google.com** and **reload the tab** (the content script only attaches on a fresh page load after install).

That's it — no server.

## The check

| Step | Expected |
|------|----------|
| Open any email | A Muninn banner appears near the message with a verdict (SAFE / SUSPICIOUS / DANGER / SCAM). |
| Click the Muninn toolbar icon | **Engine → On-device ✓**, **Gmail → Reading ✓** |
| Open the inbox list (no email open), reopen the popup | **Gmail → Open an email** (correct — nothing to read yet) |
| Email yourself the CourierIT test text (see `test/test-courierit-phish.js`) | Banner shows **SCAM** + the **Delivery / Courier Scam** chip |
| Open the popup after a few scans | **Muninn Remembers** shows Campaigns / Sightings counting up (stored in `chrome.storage.local`) |

## If it's NOT working

**Popup says "Active (reload tab)"** → the content script didn't attach. Reload the Gmail tab. If it persists, check the extension is enabled in `chrome://extensions`.

**Banner says "Engine did not load — reload this Gmail tab"** → the engine bundle didn't
attach. Reload the Gmail tab. If it persists, open `chrome://extensions`, reload the Muninn
extension, then hard-reload Gmail. (The engine files load *before* `content.js` — see the
`js` order in `manifest.json`.)

**Banner never appears on any email** → Gmail likely changed its markup. Diagnose it live:

1. On the open Gmail email, open DevTools (F12) → Console.
2. Run:
   ```js
   window.__muninn.readDiagnostics()
   ```
3. You'll get `{ foundSubject, foundBody, foundSender, canRead }`. Whichever is `false`
   tells you which selector list in `extension/content.js` needs a new entry
   (`SUBJECT_SELECTORS`, `BODY_SELECTORS`, or `SENDER_SELECTORS`).
4. To find the new selector: right-click the subject / sender / body in Gmail → **Inspect**,
   note the element's tag/class/attribute, and add it to the relevant list. The fallback
   design means you just append — nothing else changes.

## Regression tests (no Gmail, no server needed)

- **Engine parity + behaviour:** `npm run test:engine` — runs the on-device engine in Node
  (with a `chrome.storage.local` shim) and asserts its verdicts are byte-identical to the
  original server scorer, plus threat-memory, allowlist and homoglyph coverage (25 checks).
- **Everything:** `npm run test:all` — the full suite including the engine test.
- **DOM extraction:** the old mock-Gmail harness (`test/gmail-mock.html`) is served by the
  dev server (`npm start` → http://localhost:3001/test/gmail-mock.html) if you want to
  re-check the selectors after editing them. The dev server is now **optional** — only used
  for the demo, dashboard, and this mock harness, never by the extension itself.

## Regenerating the engine's data

The extension can't read the project's JSON at runtime, so `brands.json` + `scams.json` are
bundled into `extension/engine/data.js`. After editing either JSON, regenerate:

```
npm run build:engine-data
```
