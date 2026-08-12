'use strict';

/**
 * Scam archetype matcher — names the *kind* of scam, not just "this is suspicious".
 *
 * Matches an email's text against the curated library in scams.json. Each archetype
 * lists regex signal fragments; an archetype matches when at least `minHits` distinct
 * signals fire. Returns matches ranked by how many signals hit.
 *
 * This turns Muninn's output from "several red flags" into "this is an Advance-Fee
 * (419) scam — here's how it works and what to do."
 */

const path  = require('path');
const { scams } = require(path.join(__dirname, '../../scams.json'));

// Pre-compile every signal once at load (regex compilation is the costly part).
const COMPILED = scams.map(s => ({
  id: s.id,
  name: s.name,
  category: s.category,
  description: s.description,
  recommendedAction: s.recommendedAction,
  minHits: s.minHits || 1,
  patterns: s.signals.map(src => {
    try { return new RegExp(src, 'i'); }
    catch { return null; }   // skip a malformed pattern rather than crash the whole engine
  }).filter(Boolean),
}));

/**
 * Match text against the archetype library.
 * @returns {Array<{id,name,category,description,recommendedAction,hits}>} ranked, strongest first
 */
function matchScams(text) {
  if (!text || typeof text !== 'string') return [];
  const matches = [];

  for (const s of COMPILED) {
    let hits = 0;
    for (const re of s.patterns) {
      if (re.test(text)) hits++;
    }
    if (hits >= s.minHits) {
      matches.push({
        id: s.id,
        name: s.name,
        category: s.category,
        description: s.description,
        recommendedAction: s.recommendedAction,
        hits,
      });
    }
  }

  // Strongest match first; tie-break toward archetypes that needed more evidence (more specific)
  return matches.sort((a, b) => (b.hits - a.hits) || (b.minHits - a.minHits));
}

module.exports = { matchScams, archetypeCount: COMPILED.length };
