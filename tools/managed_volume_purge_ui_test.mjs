#!/usr/bin/env node
// Exercise the confirmed per-volume purge recovery helper without a daemon or runtime.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const signature = 'async function purgeDeclaredManagedVolumes(';
const start = app.indexOf(signature);
assert.ok(start >= 0, 'managed-volume purge helper is present');
const open = app.indexOf('{', start + signature.length);
let depth = 0;
let end = -1;
for (let index = open; index < app.length; index += 1) {
  if (app[index] === '{') depth += 1;
  if (app[index] === '}') depth -= 1;
  if (depth === 0) {
    end = index + 1;
    break;
  }
}
assert.ok(end > start, 'managed-volume purge helper is complete');

const context = vm.createContext({
  pluginOperation: async () => assert.fail('injected helper expected'),
});
vm.runInContext(`${app.slice(start, end)}\nthis.purge = purgeDeclaredManagedVolumes;`, context);

const plan = [
  {
    id: 'media',
    volumes: [
      { name: 'library', mount_path: '/library' },
      { name: 'cache', mount_path: '/cache' },
    ],
  },
  { id: 'photos', volumes: [{ name: 'uploads', mount_path: '/uploads' }] },
];
const calls = [];
let loseCacheResponse = true;
const completed = await context.purge('docker', plan, async (plugin, operation, request) => {
  assert.equal(plugin, 'docker');
  assert.equal(operation, 'purge_managed_volumes');
  assert.equal(request.volumes.length, 1, 'each privileged call purges only one declared volume');
  calls.push(`${request.id}:${request.volumes[0].name}`);
  if (request.volumes[0].name === 'cache' && loseCacheResponse) {
    loseCacheResponse = false;
    throw new Error('helper response was lost after applying the purge');
  }
});

assert.equal(completed.join(','), 'media:library,media:cache,photos:uploads');
assert.equal(calls.join(','), 'media:library,media:cache,media:cache,photos:uploads');

const failedCalls = [];
let failedAttempts = 0;
await assert.rejects(
  context.purge('podman', plan, async (_plugin, _operation, request) => {
    const label = `${request.id}:${request.volumes[0].name}`;
    failedCalls.push(label);
    if (label === 'media:cache') {
      failedAttempts += 1;
      throw new Error('managed storage is unavailable');
    }
  }),
  (error) => {
    assert.equal(error.failedManagedVolume, 'media:cache');
    assert.equal(error.completedManagedVolumes.join(','), 'media:library');
    assert.match(error.message, /managed storage is unavailable/);
    return true;
  },
);
assert.equal(failedAttempts, 2, 'the helper retries once to resolve an ambiguous response');
assert.equal(failedCalls.join(','), 'media:library,media:cache,media:cache');
console.log('Managed-volume purge UI recovery tests passed.');
