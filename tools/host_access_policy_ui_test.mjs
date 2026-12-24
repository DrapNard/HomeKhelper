#!/usr/bin/env node
// Keep the server policy editor scoped to administrators and separate from elevation tokens.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
const app = readWebSource();
const tab = html.match(/<button\b(?=[^>]*data-settings-tab="security")[^>]*>/s)?.[0];
assert.ok(tab, 'server security settings tab exists');
assert.match(tab, /data-admin-only/);
assert.match(tab, /hidden/);
assert.match(html, /id="server-security"/);

const start = app.indexOf('async function renderHostAccessPolicy(root)');
const end = app.indexOf('\nasync function renderOidcProvider', start);
assert.ok(start >= 0 && end > start, 'server host access policy editor exists');
const editor = app.slice(start, end);
assert.ok(editor.includes("json('/api/v1/server/settings/host-access')"));
assert.ok(editor.includes("method: 'PUT'"));
assert.ok(editor.includes('elevation_ttl_seconds: Number(ttlInput.value)'));
assert.ok(editor.includes('require_second_factor: factor.checked'));
assert.ok(editor.includes('policy.passkey_verifier_configured'));
assert.ok(editor.includes("ttlInput.min = '30'"));
assert.ok(editor.includes("ttlInput.max = '900'"));
assert.ok(!editor.includes('/api/v1/auth/host-access-token'));
assert.ok(!editor.includes('hostAccessTokenKey'));
assert.ok(!editor.includes('token:'));
assert.ok(
  app.includes("document.querySelector('[data-settings-tab=\"security\"]').hidden = !isAdministrator;"),
  'the browser only exposes the policy tab to administrator-role subjects',
);

console.log('Host access policy settings UI checks passed.');
