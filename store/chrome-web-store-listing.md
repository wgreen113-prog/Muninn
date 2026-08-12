# Muninn — Chrome Web Store listing & submission copy

Paste these into the Chrome Web Store Developer Dashboard
(chromewebstore.google.com/devconsole → your item → **Store listing** / **Privacy** tabs).

---

## Store listing

### Extension name
```
Muninn — Email Threat Detection
```

### Summary  (short — shown under the name in search results, ~132 chars)
```
Detects phishing and scam emails in Gmail, entirely on your device. Free, no account, no server needed.
```

### Description  (long)
```
Muninn reads the email you have open in Gmail and checks it for the patterns real phishing
and scam emails use — fake bank domains, urgency and pressure language, requests for your
PIN or ID number, lookalike/homoglyph domains, and 14+ known scam playbooks (delivery scams,
SARS/tax phishing, SASSA grant fraud, advance-fee 419s, sextortion, fake invoices, and more).

Everything runs ENTIRELY ON YOUR DEVICE. There is no backend server, no account to create,
and Muninn makes no network requests at all — the whole detection engine is bundled into the
extension itself. Nothing about your email ever leaves your browser.

WHAT MUNINN CATCHES
◈ Fake bank, courier, telecom, and government domains impersonating real SA brands
◈ Lookalike ("homoglyph") domains that swap letters for confusable characters
◈ Urgency tactics, credential requests, and generic "Dear Customer" phishing language
◈ Deceptive links — the @ trick, raw IP addresses, punycode domains
◈ 14+ named scam types, explained in plain language with specific advice for each

YOU'RE ALWAYS IN CONTROL
Muninn never acts on your behalf. When it flags something, you get one-click buttons to
report, delete, or mark it safe — but YOU tap the button. Muninn drives Gmail's own native
controls; nothing happens automatically, and every action is reversible.

IT NEVER FORGETS
Muninn remembers scam campaigns it has already seen (locally, on your device) so repeat
attacks are recognized instantly. Mark a sender "Not a scam" once, and Muninn stops flagging
them.

PRIVACY BY DESIGN
No servers. No accounts. No ads. No analytics. No data ever sold or shared — because none of
it ever leaves your device in the first place. Full privacy policy linked in this listing.

Built after a real phishing email slipped past enterprise email security and landed in a
South African inbox untouched. Muninn exists to catch what the big platforms miss.
```

### Category
```
Privacy & security
```
*(If unavailable, second choice: Productivity)*

### Language
```
English
```

---

## "Single purpose" description  (required field, Privacy tab)
```
Muninn's single purpose is to detect phishing and scam emails within Gmail and warn the user,
by analyzing the currently open email's sender, subject, and body against a local rule-based
and pattern-matching engine — entirely on the user's device.
```

---

## Permission justifications  (Privacy tab — one field per permission)

### `activeTab`
```
Used only when the user opens the Muninn toolbar popup. At that moment, Muninn checks whether
the active tab is Gmail and asks the content script (via a message, not a new injection)
whether it can currently read the open email, purely to show a status indicator in the popup.
Not used to access, read, or modify any other tab.
```

### `storage`
```
Used to store Muninn's local threat memory (fingerprints of scam campaigns previously flagged,
not the emails themselves) and the user's "trusted sender" allowlist created via the
"Not a scam" button. Stored only in chrome.storage.local, on the user's device. Never
transmitted anywhere — there is no server for it to go to.
```

### Host permission — `https://mail.google.com/*`
```
Required so Muninn's content script can read the sender, subject, and body of the email the
user currently has open in Gmail, in order to analyze it locally for phishing and scam
patterns. This is the extension's core function. Muninn does not request, and cannot access,
any website other than mail.google.com.
```

---

## Other Privacy-tab fields (expected answers)

| Question | Answer |
|---|---|
| Does this item collect or transmit user data? | Yes — reads personal communications (email content) but **processes it entirely locally; nothing is transmitted** |
| Is data sold to third parties? | No |
| Is data used for purposes unrelated to the item's core functionality? | No |
| Is data used to determine creditworthiness or for lending? | No |
| Certify compliance with the Limited Use policy | Yes |
| Does the item use remote code (remotely hosted code, eval, etc.)? | **No** — the entire engine (`engine/data.js`, `engine/muninn-engine.js`) is bundled and shipped inside the package; nothing is fetched at runtime |
| Privacy policy URL | *(host `privacy-policy.html`, paste the URL here)* |

---

## Screenshots

Chrome Web Store wants **1–5 screenshots**, either **1280×800** or **640×400**. Good shots to capture:
1. A SCAM-level banner on a real or test phishing email, with the one-click action buttons visible
2. A SAFE verdict on a legitimate email (shows it doesn't cry wolf)
3. The toolbar popup showing live threat-memory stats
4. The quick domain-checker in the popup, mid-result

*(Optional, only needed for a shot at being featured: a 440×280 small promo tile and/or
920×680 large promo tile — say the word and I'll design them.)*

---

## Metadata cheatsheet
| Field | Value |
|---|---|
| Visibility | Public |
| Price | Free |
| Regions | All regions (or South Africa first, if you want a soft launch) |
| Support email | wgreen113@gmail.com |
| Privacy policy URL | *(from Step 4 in the checklist)* |
