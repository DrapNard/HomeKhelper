#!/usr/bin/env node
// Exercise the device step-up dialog and scoped invocation header without a runtime or host device.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
assert.match(
  source,
  /Elevated hardware access:.*bypass file ACLs; writable block devices can modify or erase host data/s,
  'the deployment review must explain host-data and ACL risk for device passthrough',
);
const handlerStart = source.indexOf(
  "document.querySelector('#container-device-access-form').onsubmit = async",
);
const requestStart = source.indexOf('function requestContainerDeviceGrant(appId, devices)');
const requestEnd = source.indexOf('\n}\n', requestStart) + 3;
// The submit handler now lives in the security module's wiring section, after the request helper.
const handlerEnd = source.indexOf('// Generated from', handlerStart);
assert.ok(handlerStart >= 0 && requestStart >= 0 && requestEnd > requestStart && handlerEnd > handlerStart);
const handler = source.slice(handlerStart, handlerEnd);
const requestFunction = source.slice(requestStart, requestEnd);
const jsonStart = source.indexOf('async function json(url, options = {}, onRequestProgress = null)');
const jsonEnd = source.indexOf('\n\nasync function optionalJson', jsonStart);
assert.ok(jsonStart >= 0 && jsonEnd > jsonStart);
const jsonFunction = source.slice(jsonStart, jsonEnd);
const operationStart = source.indexOf('async function pluginOperation(pluginId, operation, input, options = {})');
const operationEnd = source.indexOf('\n\nasync function confirmAdministratorElevation', operationStart);
assert.ok(operationStart >= 0 && operationEnd > operationStart);
const operationFunction = source.slice(operationStart, operationEnd);

const devices = [{ host_path: '/dev/dri/renderD128', read_only: true }];
const requests = [];
const storageWrites = [];
const submit = { disabled: false };
const error = { hidden: true, textContent: '' };
const scope = { textContent: '' };
let closeListener;
const dialog = {
  opened: false,
  showModal() { this.opened = true; },
  close() {
    this.opened = false;
    closeListener?.();
  },
  addEventListener(event, listener) {
    assert.equal(event, 'close');
    closeListener = listener;
  },
};
const form = {
  reset() {},
  querySelector(selector) {
    assert.equal(selector, '[type="submit"]');
    return submit;
  },
};
const document = {
  querySelectorAll(selector) {
    assert.equal(selector, '[data-action="close-container-device-access"]');
    return [];
  },
  querySelector(selector) {
    return new Map([
      ['#container-device-access-dialog', dialog],
      ['#container-device-access-form', form],
      ['#container-device-access-error', error],
      ['#container-device-access-scope', scope],
    ]).get(selector);
  },
};
class FormDataFixture {
  get(name) { return name === 'password' ? 'fresh-admin-password' : 'on'; }
}
const context = vm.createContext({
  document,
  FormData: FormDataFixture,
  JSON,
  Number,
  Promise,
  navigator: {
    credentials: { get: async ({ publicKey }) => ({ id: `passkey:${publicKey.challenge}` }) },
  },
  currentSubject: { roles: ['administrator'] },
  activeContainerDeviceGrantRequest: null,
  publicKeyOptionsFromJson: (value) => value,
  credentialToJson: (value) => ({ id: value.id }),
  errorMessage: (reason) => String(reason?.message || reason),
  json: async (url, options) => {
    requests.push({ url, options });
    if (url.endsWith('/container-device-grant/challenge')) {
      return {
        requires_passkey: true,
        ceremony_id: 'scoped-ceremony',
        public_key: { challenge: 'scoped-challenge' },
      };
    }
    if (url.endsWith('/container-device-grant')) {
      return { token: 'opaque-scoped-token', expires_at_unix: 1234567890 };
    }
    throw new Error(`unexpected URL ${url}`);
  },
  toast: () => {},
  hostAccessTokenKey: 'generic-host-token',
  hostAccessExpiryKey: 'generic-host-expiry',
  sessionStorage: {
    getItem: () => null,
    setItem: (...values) => storageWrites.push(values),
  },
  localStorage: {
    getItem: () => null,
    setItem: (...values) => storageWrites.push(values),
  },
  csrfKey: 'csrf-token-key',
  Headers,
  fetch: async (url, options) => {
    requests.push({ url, options });
    let payload;
    if (url.endsWith('/container-device-grant/challenge')) {
      payload = {
        requires_passkey: true,
        ceremony_id: 'scoped-ceremony',
        public_key: { challenge: 'scoped-challenge' },
      };
    } else if (url.endsWith('/container-device-grant')) {
      payload = { token: 'opaque-scoped-token', expires_at_unix: 1234567890 };
    } else {
      payload = { ok: true };
    }
    return { ok: true, status: 200, json: async () => payload, text: async () => '' };
  },
});
context.sessionStorage.getItem = (key) => (key === 'csrf-token-key' ? 'csrf-test-token' : null);
vm.runInContext(handler, context);
vm.runInContext(requestFunction, context);
vm.runInContext(jsonFunction, context);

const grantPromise = vm.runInContext(
  `requestContainerDeviceGrant('jellyfin', ${JSON.stringify(devices)})`,
  context,
);
assert.equal(dialog.opened, true, 'device requests must open the fresh-confirmation dialog');
assert.match(scope.textContent, /jellyfin.*\/dev\/dri\/renderD128 \(read-only\)/);
await form.onsubmit({ preventDefault() {}, currentTarget: form });
assert.equal(await grantPromise, 'opaque-scoped-token');
assert.equal(requests.length, 2);
assert.deepEqual(JSON.parse(requests[0].options.body), {
  password: 'fresh-admin-password',
  app_id: 'jellyfin',
  devices,
});
assert.deepEqual(JSON.parse(requests[1].options.body), {
  ceremony_id: 'scoped-ceremony',
  app_id: 'jellyfin',
  devices,
  credential: { id: 'passkey:scoped-challenge' },
});
assert.equal(dialog.opened, false);
const cancelled = vm.runInContext(
  `requestContainerDeviceGrant('immich', ${JSON.stringify(devices)})`,
  context,
);
dialog.close();
await assert.rejects(cancelled, /confirmation was cancelled/i);
assert.equal(requests.length, 2, 'cancelling must stop before requesting a server grant');

const beforeInvocation = requests.length;
context.requestContainerDeviceGrant = async () => 'unexpected-new-grant';
vm.runInContext(operationFunction, context);
await vm.runInContext(
  `pluginOperation('containers.docker', 'create', { id: 'jellyfin', devices: ${JSON.stringify(devices)} }, { deviceGrant: 'opaque-scoped-token' })`,
  context,
);
assert.equal(requests.length, beforeInvocation + 1);
const sentHeaders = requests.at(-1).options.headers;
assert.equal(sentHeaders.get('x-homekhelper-container-device-grant'), 'opaque-scoped-token');
assert.equal(sentHeaders.get('x-homekhelper-host-access-token'), null);
assert.equal(sentHeaders.get('x-csrf-token'), 'csrf-test-token');
assert.deepEqual(storageWrites, [], 'scoped grant must never enter browser storage');

console.log('Scoped container device confirmation UI passed.');
