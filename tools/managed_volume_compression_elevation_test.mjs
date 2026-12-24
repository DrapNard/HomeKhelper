#!/usr/bin/env node
// Verify the real browser gateway steps up before changing Btrfs compression.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function pluginOperation(');
const end = source.indexOf('async function confirmAdministratorElevation(', start);
assert.ok(start >= 0 && end > start, 'plugin operation gateway is present');

let confirmations = 0;
const calls = [];
const context = vm.createContext({
  hostAccessTokenKey: 'homekhelper.host-access-token',
  confirmAdministratorElevation: async () => {
    confirmations += 1;
  },
  sessionStorage: { getItem: () => 'opaque-test-token' },
  json: async (url, options) => {
    calls.push({ url, options });
    return {};
  },
});
vm.runInContext(`${source.slice(start, end)}\nthis.invoke = pluginOperation;`, context);

for (const plugin of ['containers.docker', 'containers.podman']) {
  for (const operation of ['set_managed_volume_compression', 'recompress_managed_volume']) {
    const before = confirmations;
    await context.invoke(plugin, operation, {
      id: 'media-app',
      volumes: [{ name: 'config', btrfs_compression: 'zstd' }],
    });
    assert.equal(confirmations, before + 1, `${plugin}/${operation} requires fresh admin elevation`);
    assert.equal(
      calls.at(-1).options.headers['x-homekhelper-host-access-token'],
      'opaque-test-token',
    );
  }
}

await context.invoke('containers.docker', 'inspect', { id: 'media-app' });
assert.equal(confirmations, 4, 'read-only inspection does not request administrator elevation');
assert.equal(calls.at(-1).options.headers['x-homekhelper-host-access-token'], undefined);
console.log('Managed-volume compression elevation tests passed.');
