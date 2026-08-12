'use strict';

const whois = require('whois');

// Different registrars use different field names for creation date
const DATE_PATTERNS = [
  /creation date:\s*(.+)/i,
  /created:\s*(.+)/i,
  /registered on:\s*(.+)/i,
  /domain registered:\s*(.+)/i,
  /registration date:\s*(.+)/i,
  /created date:\s*(.+)/i,
  /registered:\s*(.+)/i,
  /domain create date:\s*(.+)/i,
  /regdate:\s*(.+)/i,
];

function parseCreationDate(raw) {
  if (!raw) return null;
  for (const pattern of DATE_PATTERNS) {
    const match = raw.match(pattern);
    if (match) {
      const dateStr = match[1].trim().split('\n')[0].trim();
      const date = new Date(dateStr);
      if (!isNaN(date.getTime())) return date;
    }
  }
  return null;
}

function ageDays(date) {
  if (!date) return null;
  return Math.floor((Date.now() - date.getTime()) / 86_400_000);
}

function lookupDomain(domain) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      resolve({ raw: null, creationDate: null, ageDays: null, error: 'WHOIS timed out' });
    }, 10_000);

    whois.lookup(domain, (err, data) => {
      clearTimeout(timer);
      if (err || !data) {
        resolve({ raw: null, creationDate: null, ageDays: null, error: err?.message || 'No WHOIS data' });
        return;
      }
      const creationDate = parseCreationDate(data);
      resolve({ raw: data, creationDate, ageDays: ageDays(creationDate), error: null });
    });
  });
}

module.exports = { lookupDomain };
