'use strict';

// Single place to point the extension at Muninn's backend (the only part of the
// premium tier that ever leaves the device — the free engine stays fully local).
// Update this to the deployed URL once hosted; popup.js and content.js both read it.
globalThis.MUNINN_API_BASE = 'http://localhost:3001';
