'use strict';

chrome.runtime.onInstalled.addListener(() => {
  console.log('🐦 Muninn installed — It Never Forgets');
});

// Relay messages from content script if needed in future
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === 'PING') {
    sendResponse({ status: 'ok' });
  }
  return true;
});
