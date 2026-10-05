#!/usr/bin/env node
// Exercise the real UI operation gateway without network or disk mutations.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const gateway = source.slice(
  source.indexOf('async function pluginOperation('),
  source.indexOf('function runtimePluginId('),
);
assert.ok(gateway.includes('async function confirmAdministratorElevation('));

function fixture({ active = false, administrator = true, cancel = false } = {}) {
  const calls = [];
  let confirmations = 0;
  let onClose;
  const dialog = {
    open: false,
    addEventListener(event, handler) {
      assert.equal(event, 'close');
      onClose = handler;
    },
    showModal() {
      confirmations++;
      this.open = true;
      queueMicrotask(() => {
        active = !cancel;
        this.open = false;
        onClose();
      });
    },
  };
  const context = vm.createContext({
    currentSubject: { roles: administrator ? ['administrator'] : [] },
    hostFilesystemElevationActive: () => active,
    hostAccessTokenKey: 'test-elevation',
    sessionStorage: { getItem: () => (active ? 'opaque-test-token' : null) },
    document: {
      querySelector: (selector) =>
        selector === '#host-access-dialog' ? dialog : { hidden: true, reset() {} },
    },
    json: async (url, options) => {
      calls.push({ url, options });
      return {};
    },
  });
  vm.runInContext(gateway, context);
  return { context, calls, confirmations: () => confirmations };
}

const inventory = fixture();
await inventory.context.pluginOperation('storage.apfs', 'list', {});
assert.equal(inventory.confirmations(), 0);
assert.equal(inventory.calls[0].options.headers['x-homekhelper-host-access-token'], undefined);

for (const [plugin, operation, input] of [
  ['storage.apfs', 'create', { id: 'workload' }],
  ['storage.apfs', 'delete', { id: 'workload' }],
  ['containers.apple', 'create', { volumes: [{ apfs: { id: 'workload' } }] }],
  ['storage.format', 'format', { device: 'test-only' }],
  ['containers.podman', 'create', { devices: [{ host_path: 'test-only' }] }],
]) {
  const protectedOperation = fixture();
  await protectedOperation.context.pluginOperation(plugin, operation, input);
  assert.equal(protectedOperation.confirmations(), 1);
  assert.equal(
    protectedOperation.calls[0].options.headers['x-homekhelper-host-access-token'],
    'opaque-test-token',
  );
}

const cancelled = fixture({ cancel: true });
await assert.rejects(
  cancelled.context.pluginOperation('storage.apfs', 'delete', { id: 'workload' }),
  /cancelled/,
);
assert.equal(cancelled.calls.length, 0);
const denied = fixture({ administrator: false });
await assert.rejects(
  denied.context.pluginOperation('storage.format', 'format', {}),
  /administrator/,
);
assert.equal(denied.calls.length, 0);
assert.equal(denied.confirmations(), 0);
const alreadyUnlocked = fixture({ active: true });
await alreadyUnlocked.context.pluginOperation('files.host', 'list', { path: '/' });
assert.equal(alreadyUnlocked.confirmations(), 0);
console.log('UI elevation gateway: inventory, confirmation, cancellation and denial passed.');
