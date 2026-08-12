'use strict';

/**
 * Build the extension's bundled data file.
 *
 * The serverless engine runs entirely inside the Chrome extension, which cannot
 * synchronously read the project's JSON files. So we inline brands.json +
 * scams.json into a single browser-loadable script that attaches the data to
 * `globalThis.__MUNINN_DATA__`.
 *
 * Regenerate whenever brands.json or scams.json changes:
 *   node extension/engine/build-data.js
 */

const fs   = require('fs');
const path = require('path');

const root   = path.join(__dirname, '..', '..');
const brands = JSON.parse(fs.readFileSync(path.join(root, 'brands.json'), 'utf8')).brands;
const scams  = JSON.parse(fs.readFileSync(path.join(root, 'scams.json'),  'utf8')).scams;

const payload = JSON.stringify({ brands, scams }, null, 2);

const out = `'use strict';
/* eslint-disable */
// ─────────────────────────────────────────────────────────────────────────────
// AUTO-GENERATED — DO NOT EDIT BY HAND.
// Regenerate with: node extension/engine/build-data.js
// Source of truth: brands.json + scams.json (project root).
// ─────────────────────────────────────────────────────────────────────────────
(function (root) {
  const DATA = ${payload};
  root.__MUNINN_DATA__ = DATA;
  if (typeof module !== 'undefined' && module.exports) module.exports = DATA;
})(typeof globalThis !== 'undefined' ? globalThis : self);
`;

const dest = path.join(__dirname, 'data.js');
fs.writeFileSync(dest, out);
console.log(`✓ Wrote ${dest} — ${brands.length} brands, ${scams.length} scam archetypes (${out.length} bytes)`);
