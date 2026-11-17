#!/usr/bin/env node
// Exercise the two-step browser recovery form without a daemon, network, or account data.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const start = app.indexOf("document.querySelector('#browser-recovery-form').onsubmit = async");
const end = app.indexOf("\ndocument.querySelector('#passkey-login').onclick", start);
assert.ok(start >= 0 && end > start, 'browser recovery submit handler exists');
const handler = app.slice(start, end);

const values = {
  username: 'admin',
  recovery_code: 'a'.repeat(64),
  new_password: 'replacement password long enough',
  password_confirmation: 'replacement password long enough',
};
const requests = [];
const error = { hidden: true, textContent: '' };
const recoveryDialog = { close() {} };
const loginUsername = { value: '' };
const loginPassword = { value: '' };
const form = {};
const document = {
  querySelector(selector) {
    if (selector === '#browser-recovery-form') return form;
    if (selector === '#browser-recovery-error') return error;
    if (selector === '#browser-recovery-dialog') return recoveryDialog;
    if (selector === '#login-username') return loginUsername;
    if (selector === '#login-password') return loginPassword;
    throw new Error(`unexpected selector ${selector}`);
  },
};
class FormDataFixture {
  get(name) {
    return values[name];
  }
}

const context = vm.createContext({
  document,
  FormData: FormDataFixture,
  JSON,
  browserRecoveryCsrfToken: null,
  fetch: async (url, options) => {
    requests.push({ url, options });
    if (url.endsWith('/recovery/challenge')) {
      return { ok: true, json: async () => ({ csrf_token: 'short-lived-csrf' }) };
    }
    if (url.endsWith('/recovery/password')) {
      return { ok: true, json: async () => ({ recovered: true }) };
    }
    throw new Error(`unexpected request ${url}`);
  },
  showLogin() {},
  toast() {},
  errorMessage: (reason, fallback) => reason?.message || fallback,
});
vm.runInContext(handler, context);
await form.onsubmit({ preventDefault() {}, currentTarget: form });

assert.equal(requests.length, 2);
assert.equal(requests[0].url, '/api/v1/auth/recovery/challenge');
assert.equal(requests[0].options.credentials, 'same-origin');
assert.deepEqual(JSON.parse(requests[0].options.body), {
  username: 'admin',
  recovery_code: 'a'.repeat(64),
});
assert.equal(requests[1].url, '/api/v1/auth/recovery/password');
assert.equal(requests[1].options.credentials, 'same-origin');
assert.equal(requests[1].options.headers['x-csrf-token'], 'short-lived-csrf');
assert.equal(loginUsername.value, 'admin');
assert.equal(loginPassword.value, '');
assert.equal(context.browserRecoveryCsrfToken, null);
assert.equal(error.hidden, true);

console.log('Browser recovery challenge, cookie-backed CSRF handoff, and password reset UI passed.');
