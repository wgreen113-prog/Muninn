'use strict';

const LINK_RE = /https?:\/\/[^\s"'<>)\]]+/gi;
// "Display Name" <email@domain.com>  or  email@domain.com
const SENDER_RE = /^(?:"?([^"<>]+)"?\s+)?<?([^\s<>@]+@[^\s<>@]+)>?$/;

function extractLinks(text) {
  if (!text) return [];
  return [...new Set(text.match(LINK_RE) || [])];
}

function parseSender(from) {
  if (!from) return { displayName: null, email: null, domain: null };
  const match = from.trim().match(SENDER_RE);
  if (!match) {
    // Couldn't parse — treat the whole string as domain hint
    return { displayName: null, email: from, domain: extractDomain(from) };
  }
  const email = match[2].trim();
  return {
    displayName: match[1]?.trim() || null,
    email,
    domain: extractDomain(email),
  };
}

function extractDomain(emailOrAddress) {
  if (!emailOrAddress) return null;
  const at = emailOrAddress.indexOf('@');
  if (at === -1) return null;
  return emailOrAddress.slice(at + 1).toLowerCase().trim();
}

// Returns just the registrable domain (strips subdomains)
function getBaseDomain(domain) {
  if (!domain) return null;
  const parts = domain.split('.');
  if (
    parts.length >= 3 &&
    ['co', 'gov', 'org', 'ac', 'net'].includes(parts[parts.length - 2]) &&
    parts[parts.length - 1] === 'za'
  ) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

module.exports = { extractLinks, parseSender, extractDomain, getBaseDomain };
