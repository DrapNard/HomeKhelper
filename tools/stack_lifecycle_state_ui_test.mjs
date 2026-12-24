#!/usr/bin/env node
// Verify that restarting an installed stack preserves workloads that were already stopped.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function runStackLifecycle(');
const end = source.indexOf('\nfunction buildInstalledStackComposeDocument(', start);
assert.ok(start >= 0 && end > start, 'installed stack lifecycle UI is present');

const events = [];
const states = new Map([
  ['media-db', 'running'],
  ['media-api', 'running'],
  ['media-paused', 'stopped'],
]);
const stack = {
  id: 'media',
  name: 'Media',
  runtime: 'podman',
  network: 'media-net',
  app_ids: ['media-db', 'media-api', 'media-paused'],
};
const catalog = stack.app_ids.map((id) => ({
  id,
  runtime: 'podman',
  package: { deployment: { depends_on: [] } },
}));
const context = vm.createContext({
  runtimePluginId: (runtime) => runtime,
  composeDependencyDefinitions: (deployment) => deployment.depends_on || [],
  orderComposeItemsByDependencies: (items) => items,
  parseRuntimeContainerNames: (inventory) => inventory.map((record) => record.id),
  parseRuntimeContainerState: (inventory, id) =>
    inventory.find((record) => record.id === id)?.state || 'missing',
  toast: (message) => events.push(['toast', message]),
  errorMessage: (error) => error.message,
});
vm.runInContext(source.slice(start, end), context);

const inventory = () => [...states].map(([id, state]) => ({ id, state }));
const invoke = async (plugin, operation, input) => {
  if (plugin === 'apps.core' && operation === 'list_catalog') return catalog;
  if (plugin === 'apps.core' && operation === 'list_stacks') return [stack];
  if (plugin === 'podman' && operation === 'list') return inventory();
  if (plugin === 'podman' && ['stop', 'start'].includes(operation)) {
    events.push([operation, input.id]);
    states.set(input.id, operation === 'start' ? 'running' : 'stopped');
    return {};
  }
  throw new Error(`Unexpected operation ${plugin}/${operation}`);
};
const trigger = { disabled: false };
await context.runStackLifecycle(null, stack, 'restart', trigger, invoke, async () => {});

assert.deepEqual(
  events.filter(([action]) => ['stop', 'start'].includes(action)),
  [
    ['stop', 'media-api'],
    ['stop', 'media-db'],
    ['start', 'media-db'],
    ['start', 'media-api'],
  ],
  'restart stops and starts only workloads that were running before the action',
);
assert.equal(states.get('media-paused'), 'stopped', 'pre-stopped workload remains stopped');
assert.equal(trigger.disabled, false, 'lifecycle control is restored after completion');
assert.ok(
  events.some(([kind, message]) => kind === 'toast' && message.includes('restart completed')),
);

console.log('Installed stack lifecycle state preservation checks passed.');
