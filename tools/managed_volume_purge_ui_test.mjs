#!/usr/bin/env node
// Exercise the confirmed per-volume purge recovery helper without a daemon or runtime.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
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
  crypto: {
    randomUUID: (() => {
      let counter = 0;
      return () => `00000000-0000-4000-8000-${String(++counter).padStart(12, '0')}`;
    })(),
  },
  localStorage: {
    values: new Map(),
    getItem(key) {
      return this.values.get(key) || null;
    },
    setItem(key, value) {
      this.values.set(key, value);
    },
    removeItem(key) {
      this.values.delete(key);
    },
  },
  pluginOperation: async () => assert.fail('injected helper expected'),
  newManagedVolumePurgeRequestId: (() => {
    let counter = 0;
    return () => `00000000-0000-4000-8000-${String(++counter).padStart(12, '0')}`;
  })(),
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
const requestIds = new Map();
let loseCacheResponse = true;
const completed = await context.purge('docker', plan, async (plugin, operation, request) => {
  assert.equal(plugin, 'docker');
  assert.equal(operation, 'purge_managed_volumes');
  assert.equal(request.volumes.length, 1, 'each privileged call purges only one declared volume');
  const label = `${request.id}:${request.volumes[0].name}`;
  assert.match(request.request_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
  if (requestIds.has(label)) assert.equal(request.request_id, requestIds.get(label));
  else requestIds.set(label, request.request_id);
  calls.push(label);
  if (request.volumes[0].name === 'cache' && loseCacheResponse) {
    loseCacheResponse = false;
    throw new Error('helper response was lost after applying the purge');
  }
  return { receipt: { request_id: request.request_id } };
});

assert.equal(completed.join(','), 'media:library,media:cache,photos:uploads');
assert.equal(calls.join(','), 'media:library,media:cache,media:cache,photos:uploads');
assert.equal(context.localStorage.values.size, 0, 'successful purges clear their persistent retry records');

const failedCalls = [];
const failedRequestIds = new Map();
let failedAttempts = 0;
const failedStorage = {
  values: new Map(),
  getItem(key) {
    return this.values.get(key) || null;
  },
  setItem(key, value) {
    this.values.set(key, value);
  },
  removeItem(key) {
    this.values.delete(key);
  },
};
await assert.rejects(
  context.purge('podman', plan, async (_plugin, _operation, request) => {
    const label = `${request.id}:${request.volumes[0].name}`;
    failedCalls.push(label);
    if (failedRequestIds.has(label)) assert.equal(request.request_id, failedRequestIds.get(label));
    else failedRequestIds.set(label, request.request_id);
    if (label === 'media:library') return { receipt: { request_id: request.request_id } };
    if (label === 'media:cache') {
      failedAttempts += 1;
      throw new Error('managed storage is unavailable');
    }
  }, failedStorage),
  (error) => {
    assert.equal(error.failedManagedVolume, 'media:cache');
    assert.equal(error.completedManagedVolumes.join(','), 'media:library');
    assert.match(error.message, /managed storage is unavailable/);
    return true;
  },
);
assert.equal(failedAttempts, 2, 'the helper retries once to resolve an ambiguous response');
assert.equal(failedCalls.join(','), 'media:library,media:cache,media:cache');
assert.equal(failedStorage.values.size, 1, 'uncertain volume keeps its request ID for a later retry');
const pendingRetry = JSON.parse([...failedStorage.values.values()][0]);
let recoveredRequestId;
await context.purge('podman', [plan[0]], async (_plugin, _operation, request) => {
  if (request.volumes[0].name === 'library') {
    return { receipt: { request_id: request.request_id } };
  }
  recoveredRequestId = request.request_id;
  return { receipt: { request_id: request.request_id } };
}, failedStorage);
assert.equal(
  recoveredRequestId,
  pendingRetry.request_id,
  'a later invocation reuses the saved ID after a response-loss failure',
);
assert.equal(failedStorage.values.size, 0, 'recovered purges clear their retry records');
console.log('Managed-volume purge UI recovery tests passed.');
