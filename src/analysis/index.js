'use strict';

/**
 * Analyzer router — chooses the threat-analysis engine based on what's available.
 *
 *   mode "heuristic"  → free rule-based engine, zero API cost
 *   mode "claude"     → Claude API (needs ANTHROPIC_API_KEY + credit)
 *   mode "auto"       → use Claude if a key is configured, else heuristic;
 *                       and if Claude fails (no credit, network), fall back
 *                       to the heuristic engine so the pipeline never dies.
 *
 * Both engines return the identical verdict shape, so callers don't care which ran.
 */

const { analyzeEmailHeuristic } = require('./heuristic-analyzer');

function hasApiKey() {
  const k = process.env.ANTHROPIC_API_KEY;
  return Boolean(k && k !== 'your_api_key_here');
}

// Lazy-require Claude so the heuristic path works even if the SDK/env is absent
function getClaude() {
  return require('./claude-analyzer').analyzeEmail;
}

async function analyze(emailData, { mode = 'auto' } = {}) {
  const wantClaude = mode === 'claude' || (mode === 'auto' && hasApiKey());

  if (!wantClaude) {
    return analyzeEmailHeuristic(emailData);
  }

  try {
    const result = await getClaude()(emailData);
    return { ...result, engine: 'claude' };
  } catch (err) {
    if (mode === 'claude') throw err;   // explicit Claude request — surface the error
    // auto mode: degrade gracefully to the free engine
    const fallback = analyzeEmailHeuristic(emailData);
    fallback.engine = 'heuristic-fallback';
    fallback.fallbackReason = err.message;
    return fallback;
  }
}

module.exports = { analyze, hasApiKey };
