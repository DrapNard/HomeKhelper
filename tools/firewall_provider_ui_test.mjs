#!/usr/bin/env node
// Keeps the firewall selection in Server settings and guards the selection-only UX contract.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const app = readWebSource();
const backend = readFileSync(
  new URL('../modules/external-exposure/src/plugin_impl.rs', import.meta.url),
  'utf8',
);
const settings = app.slice(
  app.indexOf('async function renderServerNetwork('),
  app.indexOf('async function renderPasskeyRegistration('),
);

assert.match(settings, /pluginOperation\('network\.external-exposure', 'firewall_status'/);
assert.match(
  settings,
  /pluginOperation\(\s*'network\.external-exposure',\s*'configure_firewall'/,
);
assert.match(settings, /currentSubject\?\.roles\?\.includes\('administrator'\)/);
assert.match(settings, /provider\.setAttribute\('aria-label', 'Linux host firewall provider'\)/);
assert.match(settings, /provider\.tagName|document\.createElement\('select'\)/);
assert.match(settings, /save\.type = 'button'/);
assert.match(settings, /window\.confirm\(/);
assert.match(settings, /This does not apply or remove host rules/);
assert.match(backend, /id: "firewall_status"[\s\S]*?network\.exposure\.view/);
assert.match(backend, /id: "configure_firewall"[\s\S]*?network\.firewall\.manage/);
assert.match(backend, /"selection_only": true/);

console.log('Firewall provider settings UI contract passed.');
