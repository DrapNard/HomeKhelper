#!/usr/bin/env node
// Exercise the browser's real protected-access dialog handler without a server or host access.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const start = source.indexOf("document.querySelector('#host-access-form').onsubmit = async");
const end = source.indexOf('\n\nfunction renderServerUsers', start);
assert.ok(start >= 0 && end > start, 'host-access form handler must remain present in the shell');
const handler = source.slice(start, end);

function fixture({ passkeyAvailable = true } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const requests = [];
  const storage = new Map();
  const submit = { disabled: false };
  const error = { hidden: true, textContent: '' };
  const dialog = { open: true, close() { this.open = false; } };
  const deviceDialog = { open: false, close() { this.open = false; } };
  const deviceForm = { reset() {}, querySelector: () => submit };
  const form = {
    elements: { password: { value: 'fresh administrator password' } },
    querySelector: (selector) => {
      assert.equal(selector, '[type="submit"]');
      return submit;
    },
  };
  const document = {
    querySelectorAll: () => [],
    querySelector: (selector) => {
      if (selector === '#host-access-form') return form;
      if (selector === '#host-access-error') return error;
      if (selector === '#host-access-dialog') return dialog;
      if (selector === '#container-device-access-form') return deviceForm;
      if (selector === '#container-device-access-error') return error;
      if (selector === '#container-device-access-dialog') return deviceDialog;
      if (selector === '#container-device-access-scope') return { textContent: '' };
      throw new Error(`unexpected selector ${selector}`);
    },
  };
  class FormDataFixture {
    get(name) {
      return form.elements[name]?.value;
    }
  }
  const context = vm.createContext({
    document,
    FormData: FormDataFixture,
    JSON,
    Date,
    Number,
    Promise,
    setTimeout,
    sessionStorage: {
      getItem: (key) => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, String(value)),
      removeItem: (key) => storage.delete(key),
    },
    hostAccessTokenKey: 'homekhelper.host-access-token',
    hostAccessExpiryKey: 'homekhelper.host-access-expiry',
    activeWorkspaceRoute: () => 'home',
    publicKeyOptionsFromJson: (value) => value,
    credentialToJson: (credential) => ({ credential_id: credential.id }),
    navigator: passkeyAvailable
      ? { credentials: { get: async ({ publicKey }) => ({ id: `assertion:${publicKey.challenge}` }) } }
      : { credentials: {} },
    toast: () => {},
    errorMessage: (reason) => String(reason?.message || reason),
    json: async (url, options) => {
      requests.push({ url, options });
      if (url.endsWith('/host-access-token/challenge')) {
        return {
          requires_passkey: true,
          ceremony_id: 'session-bound-ceremony',
          public_key: { challenge: 'fresh-web-authn-challenge' },
        };
      }
      if (url.endsWith('/host-access-token')) {
        return { token: 'opaque-five-minute-token', expires_at_unix: now + 300 };
      }
      throw new Error(`unexpected request ${url}`);
    },
  });
  vm.runInContext(handler, context);
  return { form, dialog, error, requests, storage, submit };
}

const completed = fixture();
await completed.form.onsubmit({ preventDefault() {}, currentTarget: completed.form });
assert.equal(completed.requests.length, 2, 'fresh password and passkey must both reach the API');
assert.equal(completed.requests[0].url, '/api/v1/auth/host-access-token/challenge');
assert.deepEqual(JSON.parse(completed.requests[0].options.body), {
  password: 'fresh administrator password',
});
assert.equal(completed.requests[1].url, '/api/v1/auth/host-access-token');
assert.deepEqual(JSON.parse(completed.requests[1].options.body), {
  ceremony_id: 'session-bound-ceremony',
  credential: { credential_id: 'assertion:fresh-web-authn-challenge' },
});
assert.equal(completed.storage.get('homekhelper.host-access-token'), 'opaque-five-minute-token');
const browserExpiry = Number(completed.storage.get('homekhelper.host-access-expiry'));
assert.ok(browserExpiry > Math.floor(Date.now() / 1000) && browserExpiry <= Math.floor(Date.now() / 1000) + 301);
assert.equal(completed.dialog.open, false, 'the dialog closes only after step-up succeeds');
assert.equal(completed.error.hidden, true);
assert.equal(completed.submit.disabled, false);

const missingPasskey = fixture({ passkeyAvailable: false });
await missingPasskey.form.onsubmit({ preventDefault() {}, currentTarget: missingPasskey.form });
assert.equal(missingPasskey.requests.length, 1, 'a missing passkey must stop before token issuance');
assert.equal(missingPasskey.storage.has('homekhelper.host-access-token'), false);
assert.match(missingPasskey.error.textContent, /passkey is required/i);
assert.equal(missingPasskey.dialog.open, true, 'the protected-access dialog stays open after failure');
assert.equal(missingPasskey.submit.disabled, false);

console.log('Browser protected-access password+passkey UI flow passed.');
