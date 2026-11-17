#!/usr/bin/env node
// Verify the Compose stack removal path authorizes every target before its first mutation.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const selectionStart = source.indexOf('function syncVisibleStackSelection(');
const selectionEnd = source.indexOf('\nfunction renderStackEditor(', selectionStart);
assert.ok(
  selectionStart >= 0 && selectionEnd > selectionStart,
  'stack selection helper is present',
);
const selectionContext = vm.createContext({});
vm.runInContext(source.slice(selectionStart, selectionEnd), selectionContext);
const selectedApps = new Set(['visible-app', 'hidden-app']);
selectionContext.syncVisibleStackSelection(selectedApps, new Set(['visible-app']), ['visible-app']);
assert.deepEqual(
  [...selectedApps].sort(),
  ['hidden-app', 'visible-app'],
  'editing a visible selection preserves members hidden by a changing filter',
);
selectionContext.syncVisibleStackSelection(selectedApps, new Set(['visible-app']), []);
assert.deepEqual(
  [...selectedApps],
  ['hidden-app'],
  'deselecting an app removes it from retained selection state',
);
selectionContext.syncVisibleStackSelection(selectedApps, new Set(['hidden-app']), ['hidden-app']);
assert.deepEqual(
  [...selectedApps],
  ['hidden-app'],
  'a selection is restored when the app becomes visible again',
);
const stackEditorStart = source.indexOf('function renderStackEditor(');
const stackEditorEnd = source.indexOf('\nfunction managerHeading(', stackEditorStart);
const stackEditor = source.slice(stackEditorStart, stackEditorEnd);
assert.ok(stackEditor.includes('const selectedAppIds = new Set(existingStack?.app_ids || []);'));
assert.ok(stackEditor.includes('appIds.onchange = () =>'));
assert.ok(stackEditor.includes('option.selected = selectedAppIds.has(entry.id);'));

const preflightStart = source.indexOf('async function preflightStackDecommission(');
const preflightEnd = source.indexOf('\nfunction planStackManagedVolumePurge(', preflightStart);
assert.ok(preflightStart >= 0 && preflightEnd > preflightStart, 'preflight helper is present');

const context = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
  pluginOperation: async () => {
    throw new Error('default invocation must not be used in this test');
  },
});
vm.runInContext(source.slice(preflightStart, preflightEnd), context);

const stack = {
  id: 'media',
  runtime: 'docker',
  network: 'media-private',
  app_ids: ['media-web', 'media-db'],
};
const catalog = [
  { id: 'media-web', runtime: 'docker', package: { image: 'registry.example/web@sha256:abc' } },
  { id: 'media-db', runtime: 'docker', package: { image: 'registry.example/db@sha256:def' } },
];
const plan = { containersToRemove: ['media-web'], containersAlreadyAbsent: ['media-db'] };
const purgePlan = [{ id: 'media-web', volumes: [{ name: 'web-data', mount_path: '/data' }] }];

const events = [];
await context.preflightStackDecommission(
  stack,
  catalog,
  plan,
  purgePlan,
  async (plugin, operation, input) => {
    events.push({ plugin, operation, input });
    return { authorized: true };
  },
);
assert.deepEqual(
  events.map(({ plugin, operation, input }) => `${plugin}/${operation}:${input.id}`),
  [
    'containers.docker/preflight_network:media-private',
    'containers.docker/preflight_create:media-web',
    'apps.core/preflight_workload:media-web',
    'apps.core/preflight_catalog:media-web',
    'apps.core/preflight_workload:media-db',
    'apps.core/preflight_catalog:media-db',
    'apps.core/preflight_stack:media',
  ],
  'network, runtime targets, workload/catalog metadata, and stack are preflighted first',
);

const deniedEvents = [];
await assert.rejects(
  context.preflightStackDecommission(
    stack,
    catalog,
    plan,
    purgePlan,
    async (plugin, operation, input) => {
      deniedEvents.push({ plugin, operation, input });
      if (plugin === 'apps.core' && operation === 'preflight_catalog' && input.id === 'media-db') {
        throw new Error('catalog mutation denied');
      }
      return { authorized: true };
    },
  ),
  /catalog mutation denied/,
);
assert.ok(deniedEvents.every(({ operation }) => operation.startsWith('preflight_')));

const removeHandlerStart = source.indexOf(
  'remove.onclick = async () => {',
  source.indexOf('function renderStackManagementEditor('),
);
const removeHandlerEnd = source.indexOf('\n  };\n  decommission.append(', removeHandlerStart);
assert.ok(removeHandlerStart >= 0 && removeHandlerEnd > removeHandlerStart);
const handler = source.slice(removeHandlerStart, removeHandlerEnd);
const preflightIndex = handler.indexOf('await preflightStackDecommission(');
const freshInventoryIndex = handler.indexOf('const [freshContainers');
const firstStopIndex = handler.indexOf("pluginOperation(runtimePlugin, 'stop'");
assert.ok(preflightIndex >= 0 && preflightIndex < freshInventoryIndex);
assert.ok(
  freshInventoryIndex < firstStopIndex,
  'fresh targets are rechecked before stop/remove mutations',
);
assert.ok(handler.indexOf("pluginOperation(runtimePlugin, 'remove_network'") > freshInventoryIndex);
assert.ok(handler.indexOf("pluginOperation('apps.core', 'remove_stack'") > freshInventoryIndex);

assert.ok(source.includes('REMOVE NETWORK ${stack.network}'));
assert.ok(source.includes('Declared data targets:'));
console.log('Compose stack removal preflight and target confirmation checks passed.');
