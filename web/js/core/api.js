// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { csrfKey } from './state.js';
import { showLogin } from '../shell/auth.js';

export async function json(url, options = {}, onRequestProgress = null) {
  const headers = new Headers(options.headers || {});
  const csrf = sessionStorage.getItem(csrfKey);
  if (csrf) headers.set('x-csrf-token', csrf);
  const r = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  onRequestProgress?.(`HTTP ${r.status} response received`);
  if (r.status === 401) {
    showLogin();
    throw new Error('Sign in required');
  }
  if (!r.ok) {
    const body = await r.text();
    let message = body;
    try {
      const payload = JSON.parse(body);
      if (typeof payload.error === 'string') message = payload.error;
    } catch {
      // Some proxy and static-server errors are plain text; keep those messages readable.
    }
    const error = new Error(message || `Request failed (${r.status})`);
    error.status = r.status;
    throw error;
  }
  if (r.status === 204 || r.headers?.get?.('content-length') === '0') {
    onRequestProgress?.('response decoded');
    return null;
  }
  let payload = null;
  try {
    payload = await r.json();
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  onRequestProgress?.('response decoded');
  return payload;
}

export async function optionalJson(url, fallback, options = {}) {
  try {
    return await json(url, options);
  } catch (error) {
    // A normal family/guest account may legitimately have no permission for Apps or a plugin
    // page. That must not make the entire Home workspace look offline.
    if (error.status === 403 || error.status === 404) return fallback;
    throw error;
  }
}
