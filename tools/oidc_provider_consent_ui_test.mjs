#!/usr/bin/env node
// Keep the signed-in user's local OIDC grants visible and revoke through the CSRF-aware API.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function renderAccountOidcConsents(');
const end = source.indexOf('\nfunction renderNav(', start);
assert.ok(start >= 0 && end > start, 'account consent renderer exists');

class TestElement {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.hidden = false;
    this.disabled = false;
    this.textContent = '';
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes.set(name, value);
  }
}

const section = new TestElement('section');
const list = new TestElement('div');
const calls = [];
const toasts = [];
let activeConsents = [
  {
    client: { id: 'family-photos', name: 'Family Photos' },
    scopes: ['openid', 'profile'],
  },
];
let providerEnabled = true;
const context = vm.createContext({
  currentSubject: { username: 'alice' },
  document: {
    querySelector(selector) {
      if (selector === '#account-oidc-consents') return section;
      if (selector === '#account-oidc-consent-list') return list;
      throw new Error(`unexpected selector: ${selector}`);
    },
    createElement: (tagName) => new TestElement(tagName),
  },
  json: async (url, options) => {
    calls.push({ url, options });
    if (!options) {
      if (!providerEnabled) {
        const error = new Error('not found');
        error.status = 404;
        throw error;
      }
      return activeConsents;
    }
    assert.equal(options.method, 'DELETE');
    activeConsents = [];
    return null;
  },
  toast: (message) => toasts.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
  encodeURIComponent,
});
vm.runInContext(
  `${source.slice(start, end)}\nthis.renderConsents = renderAccountOidcConsents;`,
  context,
);

await context.renderConsents();
assert.equal(section.hidden, false);
assert.equal(list.children.length, 1);
const consentRow = list.children[0];
assert.equal(consentRow.className, 'account-consent-row');
assert.equal(consentRow.children[0].children[0].textContent, 'Family Photos');
assert.equal(consentRow.children[0].children[1].textContent, 'Access: openid, profile');
const revoke = consentRow.children[1];
assert.equal(revoke.textContent, 'Revoke');
await revoke.onclick();
assert.equal(calls[0].url, '/api/v1/oidc/provider/consents');
assert.equal(
  calls[1].url,
  '/api/v1/oidc/provider/consents/family-photos',
  'revocation targets only the consent client shown by the server',
);
assert.equal(calls[1].options.method, 'DELETE');
assert.equal(list.children.length, 1);
assert.equal(
  list.children[0].textContent,
  'No connected apps have access to your HomeKhelper account.',
);
assert.equal(toasts[0], 'Access for Family Photos was revoked.');

providerEnabled = false;
section.hidden = false;
await context.renderConsents();
assert.equal(section.hidden, true, 'hide this section when the optional provider is disabled');
context.currentSubject = null;
section.hidden = false;
await context.renderConsents();
assert.equal(section.hidden, true, 'do not load or display account consent without a session');

console.log('OIDC provider consent UI test passed.');
