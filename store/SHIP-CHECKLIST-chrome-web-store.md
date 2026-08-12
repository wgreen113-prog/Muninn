# Muninn → Chrome Web Store — Ship Checklist

Everything needed to submit Muninn as a real, installable Chrome extension.

**What's in this `store/` folder (already done for you):**
- `chrome-web-store-listing.md` — all listing text, permission justifications, single-purpose statement
- `privacy-policy.html` — honest, CWS-compliant policy ("reads locally, transmits nothing")

**What's in `extension/` (already done for you):**
- `icons/icon16.png`, `icon48.png`, `icon128.png` — a from-scratch raven mark, wired into `manifest.json`
- `manifest.json` — updated with icons + a tightened permission list (removed the unused `scripting` permission)

---

## Step 1 — Host the privacy policy
Chrome Web Store **requires** a public privacy policy URL for any extension reading email
content. Easiest options:
- **GitHub Pages** — push `privacy-policy.html` to a repo, enable Pages.
- **Netlify Drop** — drag the file onto app.netlify.com/drop for an instant URL.
- Your existing MVC server's public static folder.

Copy the final URL — you'll paste it into the Privacy tab (Step 4).

---

## Step 2 — Register as a Chrome Web Store developer
1. Go to **chromewebstore.google.com/devconsole**.
2. Sign in with your Google account.
3. Accept the Developer Agreement.
4. Pay the one-time registration fee (historically a small one-time charge, a few dollars —
   confirm the exact current amount on the page, I couldn't verify the live figure).

This is a **one-time** account fee, not per-app — same account covers every extension you ever publish.

---

## Step 3 — Package the extension as a zip
**Already built and verified for you** at `store/muninn-extension.zip` — staged only the files
`manifest.json` actually references (excludes dev tooling like `build-data.js`,
`test-engine.js`, `build-icons.ps1`), zipped with `manifest.json` sitting at the **zip root**
(a nested folder is the #1 reason Chrome Web Store rejects a package — checked programmatically,
confirmed correct).

**Re-run this after any future edit to the extension:**
```
powershell -File C:\Users\Wayne\muninn\store\build-extension-zip.ps1
```
It re-stages, re-zips, and re-verifies the root-placement automatically — safe to run any time.

---

## Step 4 — Fill the dashboard (copy from `chrome-web-store-listing.md`)
In the Developer Console, create a new item and fill:

- **Store listing tab:** name, summary, description, category (**Privacy & security**),
  screenshots (see below).
- **Privacy tab:**
  - Single purpose description
  - Permission justifications (one per permission — `activeTab`, `storage`,
    `host_permissions` for mail.google.com)
  - Data usage questions (all answers are in the listing doc — short version: collects email
    content, processes it locally only, never sold/shared/transmitted)
  - "Does this item use remote code?" → **No**
  - Privacy policy URL → paste from Step 1
- **Distribution tab:** Public visibility, Free, choose regions.

---

## Step 5 — Screenshots
Need **1–5**, at **1280×800** or **640×400**. Fastest way to get them: load the unpacked
extension (you already have this working), open Gmail, and capture:
1. A flagged (SCAM/DANGER) banner with the one-click action buttons visible
2. A SAFE verdict on a legit email
3. The toolbar popup showing threat-memory stats
4. The quick domain-checker mid-result

---

## Step 6 — Upload & submit
1. Upload `muninn-extension.zip` in the **Package** tab.
2. Review the summary for warnings (Chrome flags obviously-missing fields before you can submit).
3. **Submit for review.**

## What to expect on review time
Because Muninn's content script runs on `mail.google.com` and reads email content, expect
**closer scrutiny than a typical extension** — Google is protective of anything touching Gmail.
Two things working in your favor:
- **No remote code** — the entire engine ships bundled in the package (nothing fetched at
  runtime), which reviewers can verify directly and tends to move faster than extensions that
  pull in remote scripts.
- **Zero network requests at all** — confirmed by grep across the whole extension before
  writing the privacy policy. The privacy story is as clean as a Gmail-reading tool can get.

Review can still take anywhere from a day to a couple of weeks for a first submission in this
category — there's no published guarantee. If Google requests changes, they'll cite the exact
policy section; the permission-justification text in `chrome-web-store-listing.md` is written
to answer the most common ones (why host access to Gmail, why storage, why activeTab) up front.

---

## Quick status
- [x] Icons designed + wired into manifest (16/48/128px raven mark)
- [x] Unused `scripting` permission removed from manifest.json
- [x] Privacy policy written (`privacy-policy.html`)
- [x] Listing copy + permission justifications written (`chrome-web-store-listing.md`)
- [ ] Privacy policy hosted (Step 1)
- [ ] Developer account registered (Step 2)
- [ ] Extension zipped (Step 3)
- [ ] Dashboard filled (Step 4)
- [ ] Screenshots captured (Step 5)
- [ ] Uploaded + submitted (Step 6)
