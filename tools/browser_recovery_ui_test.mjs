#!/usr/bin/env node
// Exercise the two-step browser recovery form without a daemon, network, or account data.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const start = app.indexOf("document.querySelector('#browser-recovery-form').onsubmit = async");
const end = app.indexOf("\ndocument.querySelector('#passkey-login').onclick", start);
assert.ok(start >= 0 && end > start, 'browser recovery submit handler exists');
const handler = app.slice(start, end);
const cancelStart = app.indexOf(
  "document.querySelector('#browser-recovery-cancel').onclick = () => {",
);
const cancelEnd = app.indexOf(
  "\ndocument.querySelector('#browser-recovery-form').onsubmit = async",
  cancelStart,
);
assert.ok(cancelStart >= 0 && cancelEnd > cancelStart, 'browser recovery cancel handler exists');
const cancelHandler = app.slice(cancelStart, cancelEnd);
const openStart = app.indexOf("document.querySelector('#browser-recovery-open').onclick = () => {");
const openEnd = app.indexOf("\ndocument.querySelector('#browser-recovery-cancel').onclick", openStart);
assert.ok(openStart >= 0 && openEnd > openStart, 'browser recovery open handler exists');
const openHandler = app.slice(openStart, openEnd);

const values = {
  username: 'admin',
  recovery_code: 'a'.repeat(64),
  new_password: 'replacement password long enough',
  password_confirmation: 'replacement password long enough',
};
const requests = [];
const error = { hidden: true, textContent: '' };
const recoveryDialog = {
  open: true,
  showModal() {
    this.open = true;
  },
  close() {
    this.open = false;
  },
};
const loginDialog = { close() {} };
const loginUsername = { value: '' };
const loginPassword = { value: '' };
const cancelButton = {};
let resetCount = 0;
const form = {
  elements: { username: { value: '' } },
  reset() {
    resetCount += 1;
    for (const name of Object.keys(values)) values[name] = '';
    this.elements.username.value = '';
  },
};
const document = {
  querySelector(selector) {
    if (selector === '#browser-recovery-open') return openButton;
    if (selector === '#browser-recovery-form') return form;
    if (selector === '#browser-recovery-cancel') return cancelButton;
    if (selector === '#browser-recovery-error') return error;
    if (selector === '#browser-recovery-dialog') return recoveryDialog;
    if (selector === '#login-username') return loginUsername;
    if (selector === '#login-password') return loginPassword;
    if (selector === '#login-dialog') return loginDialog;
    throw new Error(`unexpected selector ${selector}`);
  },
};
const openButton = {};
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
  challengeCount: 0,
  passwordAttemptCount: 0,
  fetch: async (url, options) => {
    requests.push({ url, options });
    if (url.endsWith('/recovery/challenge')) {
      context.challengeCount += 1;
      return {
        ok: true,
        json: async () => ({ csrf_token: `short-lived-csrf-${context.challengeCount}` }),
      };
    }
    if (url.endsWith('/recovery/password')) {
      context.passwordAttemptCount += 1;
      if (context.passwordAttemptCount === 1) {
        return {
          ok: false,
          status: 403,
          json: async () => ({ error: 'Recovery challenge expired.' }),
        };
      }
      return { ok: true, json: async () => ({ recovered: true }) };
    }
    throw new Error(`unexpected request ${url}`);
  },
  showLogin() {},
  toast() {},
  errorMessage: (reason, fallback) => reason?.message || fallback,
});
vm.runInContext(handler, context);
vm.runInContext(openHandler, context);
loginUsername.value = ' admin ';
openButton.onclick();
assert.equal(form.elements.username.value, 'admin', 'recovery open prefills the login username');
assert.equal(resetCount, 1, 'opening recovery clears any previous code and password values');
values.username = 'admin';
values.recovery_code = 'a'.repeat(64);
values.new_password = 'replacement password long enough';
values.password_confirmation = 'replacement password long enough';
values.password_confirmation = 'different replacement password';
await form.onsubmit({ preventDefault() {}, currentTarget: form });
assert.equal(requests.length, 0, 'password mismatch must not request or consume a recovery code');
assert.equal(error.textContent, 'Passwords do not match.');
assert.equal(error.hidden, false);
assert.equal(recoveryDialog.open, true);

values.password_confirmation = values.new_password;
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
assert.equal(requests[1].options.headers['x-csrf-token'], 'short-lived-csrf-1');
const failedAttemptDiscardedChallenge = context.browserRecoveryCsrfToken === null;
assert.equal(error.textContent, 'Recovery challenge expired.');
assert.equal(error.hidden, false);

await form.onsubmit({ preventDefault() {}, currentTarget: form });
const retryObtainedFreshChallenge =
  requests.length === 4 &&
  requests[2].url === '/api/v1/auth/recovery/challenge' &&
  requests[3].url === '/api/v1/auth/recovery/password' &&
  requests[3].options.headers['x-csrf-token'] === 'short-lived-csrf-2';
assert.equal(loginUsername.value, 'admin');
assert.equal(loginPassword.value, '');
assert.equal(context.browserRecoveryCsrfToken, null);
assert.equal(recoveryDialog.open, false);
assert.equal(error.hidden, true);
assert.equal(values.recovery_code, '', 'successful recovery clears the one-time code from the form');
assert.equal(values.new_password, '', 'successful recovery clears the new password from the form');

context.browserRecoveryCsrfToken = 'challenge-to-discard-on-cancel';
recoveryDialog.open = true;
values.username = 'admin';
values.recovery_code = 'b'.repeat(64);
values.new_password = 'another replacement password';
error.textContent = 'stale error';
error.hidden = false;
vm.runInContext(cancelHandler, context);
cancelButton.onclick();
const cancelDiscardedChallenge = context.browserRecoveryCsrfToken === null;
assert.equal(values.recovery_code, '', 'cancelling recovery clears the one-time code');
assert.equal(values.new_password, '', 'cancelling recovery clears password fields');
assert.equal(error.textContent, '', 'cancelling recovery clears stale feedback');
assert.deepEqual(
  {
    failedAttemptDiscardedChallenge,
    retryObtainedFreshChallenge,
    cancelDiscardedChallenge,
  },
  {
    failedAttemptDiscardedChallenge: true,
    retryObtainedFreshChallenge: true,
    cancelDiscardedChallenge: true,
  },
  'recovery retries and cancellation must discard the old one-use challenge',
);

console.log(
  'Browser recovery challenge retry/cancel, cookie-backed CSRF handoff, and password reset UI passed.',
);
