#!/usr/bin/env node
// Exercise the browser's real protected-access dialog handler without a server or host access.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
function functionSource(name) {
  const signature = `function ${name}(`;
  const start = source.indexOf(signature);
  assert.ok(start >= 0, `${name} must be present in the browser shell`);
  const open = source.indexOf('{', start + signature.length);
  let depth = 0;
  for (let index = open; index < source.length; index += 1) {
    if (source[index] === '{') depth += 1;
    if (source[index] === '}') depth -= 1;
    if (depth === 0) return source.slice(start, index + 1);
  }
  assert.fail(`${name} must be complete`);
}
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
  const dialog = {
    open: true,
    close() {
      this.open = false;
    },
  };
  const deviceDialog = {
    open: false,
    close() {
      this.open = false;
    },
  };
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
      ? {
          credentials: {
            get: async ({ publicKey }) => ({ id: `assertion:${publicKey.challenge}` }),
          },
        }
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
assert.ok(
  browserExpiry > Math.floor(Date.now() / 1000) &&
    browserExpiry <= Math.floor(Date.now() / 1000) + 301,
);
assert.equal(completed.dialog.open, false, 'the dialog closes only after step-up succeeds');
assert.equal(completed.error.hidden, true);
assert.equal(completed.submit.disabled, false);

const missingPasskey = fixture({ passkeyAvailable: false });
await missingPasskey.form.onsubmit({ preventDefault() {}, currentTarget: missingPasskey.form });
assert.equal(
  missingPasskey.requests.length,
  1,
  'a missing passkey must stop before token issuance',
);
assert.equal(missingPasskey.storage.has('homekhelper.host-access-token'), false);
assert.match(missingPasskey.error.textContent, /passkey is required/i);
assert.equal(
  missingPasskey.dialog.open,
  true,
  'the protected-access dialog stays open after failure',
);
assert.equal(missingPasskey.submit.disabled, false);

const lockStart = source.indexOf('function clearHostFilesystemElevation() {');
const lockEnd = source.indexOf(
  '\ndocument.querySelectorAll(\'[data-action="close-host-access"]\')',
  lockStart,
);
assert.ok(
  lockStart >= 0 && lockEnd > lockStart,
  'host filesystem lock controls must remain present',
);
const lockSource = source.slice(lockStart, lockEnd);

function lockFixture({ status = 200, failureMessage, activeRoute = 'home' } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const storage = new Map([
    ['homekhelper.host-access-token', 'active-elevation-token'],
    ['homekhelper.host-access-expiry', String(now + 300)],
  ]);
  const requests = [];
  const notices = [];
  let hostBrowserRenders = 0;
  const hostPage = { hidden: false };
  const makeElement = (tagName) => ({
    tagName,
    children: [],
    append(...children) {
      for (const child of children) {
        child.parent = this;
        this.children.push(child);
      }
    },
    remove() {
      if (this.parent)
        this.parent.children = this.parent.children.filter((child) => child !== this);
    },
    setAttribute() {},
  });
  const root = {
    children: [],
    append(child) {
      child.parent = this;
      this.children.push(child);
    },
    querySelector(selector) {
      const expectedClass = selector.startsWith('.') ? selector.slice(1) : selector;
      return (
        this.children.find((child) => child.className.split(/\s+/).includes(expectedClass)) || null
      );
    },
  };
  const form = { reset() {} };
  const dialog = { showModal() {} };
  const document = {
    createElement: makeElement,
    querySelector(selector) {
      if (selector === '#host-access-error') return { hidden: true };
      if (selector === '#host-access-form') return form;
      if (selector === '#host-access-dialog') return dialog;
      if (selector === '#plugin-page') return hostPage;
      throw new Error(`unexpected selector ${selector}`);
    },
  };
  const context = vm.createContext({
    currentSubject: { roles: ['administrator'] },
    document,
    sessionStorage: {
      getItem: (key) => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, String(value)),
      removeItem: (key) => storage.delete(key),
    },
    hostAccessTokenKey: 'homekhelper.host-access-token',
    hostAccessExpiryKey: 'homekhelper.host-access-expiry',
    activeWorkspaceRoute: () => activeRoute,
    renderHostFileBrowser: async () => {
      hostBrowserRenders += 1;
    },
    Date,
    Number,
    errorMessage: (error) => String(error?.message || error),
    toast: (message) => notices.push(message),
    json: async (url, options) => {
      requests.push({ url, options });
      if (status !== 200) {
        const error = new Error(
          failureMessage || (status === 401 ? 'invalid or expired session' : 'CSRF rejected'),
        );
        error.status = status;
        throw error;
      }
      return { revoked: true };
    },
  });
  vm.runInContext(lockSource, context);
  context.renderHostFilesystemElevation(root);
  return { root, requests, storage, notices, get hostBrowserRenders() { return hostBrowserRenders; } };
}

const locked = lockFixture();
const lockButton = locked.root.children[0].children[1];
assert.equal(lockButton.textContent, 'Lock now');
await lockButton.onclick();
assert.equal(locked.requests.length, 1);
assert.equal(locked.requests[0].url, '/api/v1/auth/host-access-token');
assert.equal(locked.requests[0].options.method, 'DELETE');
assert.equal(
  locked.requests[0].options.headers['x-homekhelper-host-access-token'],
  'active-elevation-token',
);
assert.equal(locked.storage.has('homekhelper.host-access-token'), false);
assert.equal(locked.storage.has('homekhelper.host-access-expiry'), false);
assert.match(locked.notices.at(-1), /access is locked/i);
assert.equal(locked.root.children[0].children[1].textContent, 'Unlock protected files');

const lockedHostWorkspace = lockFixture({ activeRoute: 'plugin:files.host' });
await lockedHostWorkspace.root.children[0].children[1].onclick();
assert.equal(
  lockedHostWorkspace.hostBrowserRenders,
  1,
  'locking from Server settings immediately rerenders an open protected-files page',
);

const expiredLock = lockFixture({
  status: 403,
  failureMessage: 'invalid or expired host filesystem elevation token',
});
await expiredLock.root.children[0].children[1].onclick();
assert.equal(expiredLock.storage.has('homekhelper.host-access-token'), false);
assert.match(expiredLock.notices.at(-1), /expired/i);
assert.equal(expiredLock.root.children[0].children[1].textContent, 'Unlock protected files');

const failedLock = lockFixture({ status: 403 });
await failedLock.root.children[0].children[1].onclick();
assert.equal(failedLock.storage.get('homekhelper.host-access-token'), 'active-elevation-token');
assert.match(failedLock.notices.at(-1), /CSRF rejected/i);
assert.equal(failedLock.root.children[0].children[1].textContent, 'Lock now');

const expiredSession = lockFixture({ status: 401 });
await expiredSession.root.children[0].children[1].onclick();
assert.equal(expiredSession.storage.get('homekhelper.host-access-token'), 'active-elevation-token');
assert.match(expiredSession.notices.at(-1), /invalid or expired session/i);
assert.equal(expiredSession.root.children[0].children[1].textContent, 'Lock now');

const elevationErrorContext = vm.createContext({ RegExp });
vm.runInContext(
  `${functionSource('hostFilesystemElevationRejected')}\nthis.isRejected = hostFilesystemElevationRejected;`,
  elevationErrorContext,
);
assert.equal(
  elevationErrorContext.isRejected(new Error('Unlock protected host filesystem access first.')),
  true,
  'a locally expired elevation must return to the locked browser state',
);
assert.equal(
  elevationErrorContext.isRejected(
    Object.assign(new Error('valid administrator elevation required for protected operation'), {
      status: 403,
    }),
  ),
  true,
  'a server-rejected elevation must return to the locked browser state',
);
assert.equal(
  elevationErrorContext.isRejected(
    Object.assign(new Error('Access denied by filesystem ACL.'), { status: 403 }),
  ),
  false,
  'an ACL denial must remain an authorization error, not prompt for elevation',
);
const fileBrowserStart = source.indexOf('async function renderHostFileBrowser(');
const fileBrowserEnd = source.indexOf('\nfunction hostTextFileCreationForm(', fileBrowserStart);
const fileBrowserSource = source.slice(fileBrowserStart, fileBrowserEnd);
assert.match(fileBrowserSource, /hostFilesystemElevationRejected\(error\)/);
assert.match(fileBrowserSource, /await renderHostFileBrowser\(root\);/);

const lockedBrowserContext = vm.createContext({
  document: {
    createElement: (tagName) => ({
      tagName,
      children: [],
      append(...children) {
        this.children.push(...children);
      },
    }),
  },
  hostFileBrowserPath: '/',
  hostFilesystemElevationActive: () => false,
  hostFileBreadcrumb: () => ({ tagName: 'nav', children: [] }),
  ui: {
    button: (text) => ({ tagName: 'button', textContent: text }),
    card: () => ({
      tagName: 'section',
      children: [],
      append(...children) {
        this.children.push(...children);
      },
    }),
  },
});
vm.runInContext(`${fileBrowserSource}\nthis.render = renderHostFileBrowser`, lockedBrowserContext);
const lockedBrowserRoot = {
  children: [],
  replaceChildren(...children) { this.children = children; },
  append(...children) { this.children.push(...children); },
};
await lockedBrowserContext.render(lockedBrowserRoot);
const findText = (node, text) => {
  if (node?.textContent === text) return node;
  for (const child of node?.children || []) {
    const match = findText(child, text);
    if (match) return match;
  }
  return null;
};
assert.equal(
  findText(lockedBrowserRoot, 'Create file'),
  null,
  'the locked host-files page does not offer a write action before elevation',
);

console.log('Browser protected-access, locked host-files actions, and server lock UI flows passed.');
