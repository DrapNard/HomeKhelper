#!/usr/bin/env node
// Verify the Compose stack removal path authorizes every target before its first mutation.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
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

const identityStart = source.indexOf('function parseRuntimeJsonRecords(');
const identityEnd = source.indexOf('\nfunction planStackManagedVolumePurge(', identityStart);
assert.ok(
  identityStart >= 0 && identityEnd > identityStart,
  'identity planning helpers are present',
);
const identityContext = vm.createContext({});
vm.runInContext(source.slice(identityStart, identityEnd), identityContext);

const dockerId = 'a'.repeat(64);
const podmanId = 'b'.repeat(64);
const dockerAndPodmanInventory = {
  output: JSON.stringify([
    { ID: dockerId, Names: ['/media-web'], State: 'running' },
    { Id: podmanId, Names: ['media-db'], Status: 'Exited (0)' },
  ]),
};
const identityInventory =
  identityContext.parseRuntimeContainerIdentityRecords(dockerAndPodmanInventory);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      identityContext.planStackDecommission(
        ['media-web', 'media-db'],
        ['media-private'],
        identityInventory,
        new Set(['media-private']),
      ),
    ),
  ),
  {
    containersToRemove: [
      { id: 'media-web', expected_runtime_id: dockerId, runtimeState: 'running' },
      { id: 'media-db', expected_runtime_id: podmanId, runtimeState: 'stopped' },
    ],
    containersAlreadyAbsent: [],
    networksToRemove: ['media-private'],
  },
  'Docker and Podman inventories preserve one full immutable ID and state per workload',
);
assert.throws(
  () =>
    identityContext.parseRuntimeContainerIdentityRecords({
      output: JSON.stringify([{ ID: 'short-id', Names: ['media-web'], State: 'running' }]),
    }),
  /full runtime ID/,
  'short IDs cannot authorize a destructive stack plan',
);
assert.throws(
  () =>
    identityContext.planStackDecommission(
      ['media-web'],
      ['media-private'],
      identityContext.parseRuntimeContainerIdentityRecords({
        output: JSON.stringify([
          { ID: dockerId, Names: ['media-web'], State: 'running' },
          { ID: 'c'.repeat(64), Names: ['media-web'], State: 'running' },
        ]),
      }),
      new Set(['media-private']),
    ),
  /exactly one runtime identity/,
  'ambiguous names are refused before any mutation',
);
const originalPlan = identityContext.planStackDecommission(
  ['media-web'],
  ['media-private'],
  identityContext.parseRuntimeContainerIdentityRecords({
    output: JSON.stringify([{ ID: dockerId, Names: ['media-web'], State: 'running' }]),
  }),
  new Set(['media-private']),
);
const replacedPlan = identityContext.planStackDecommission(
  ['media-web'],
  ['media-private'],
  identityContext.parseRuntimeContainerIdentityRecords({
    output: JSON.stringify([{ ID: 'd'.repeat(64), Names: ['media-web'], State: 'running' }]),
  }),
  new Set(['media-private']),
);
assert.notDeepEqual(
  JSON.parse(JSON.stringify(replacedPlan)),
  JSON.parse(JSON.stringify(originalPlan)),
  'a same-name, same-state replacement invalidates the post-preflight plan',
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      identityContext.planStackDecommission(
        ['media-web'],
        ['media-private', 'media-back'],
        identityContext.parseRuntimeContainerIdentityRecords({ output: '' }),
        new Set(['media-private', 'media-back']),
        new Set(['media-back']),
      ),
    ),
  ).networksToRemove,
  ['media-private'],
  'decommission leaves a network attached to another retained stack',
);

const stack = {
  id: 'media',
  runtime: 'docker',
  networks: ['media-private'],
  app_ids: ['media-web', 'media-db'],
};
const catalog = [
  { id: 'media-web', runtime: 'docker', package: { image: 'registry.example/web@sha256:abc' } },
  { id: 'media-db', runtime: 'docker', package: { image: 'registry.example/db@sha256:def' } },
];
const plan = {
  containersToRemove: [{ id: 'media-web', expected_runtime_id: dockerId, runtimeState: 'running' }],
  containersAlreadyAbsent: ['media-db'],
  networksToRemove: ['media-private'],
};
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
assert.match(
  handler,
  /pluginOperation\(runtimePlugin, 'stop', \{ id: workload\.id, expected_runtime_id \}\)/,
  'the exact preflight identity is passed to the stop request',
);
assert.match(
  handler,
  /pluginOperation\(runtimePlugin, 'remove', \{ id: workload\.id, expected_runtime_id \}\)/,
  'the same exact preflight identity is passed to the remove request',
);

assert.ok(source.includes('REMOVE NETWORKS ${networkIds.join'));
assert.ok(source.includes('Declared data targets:'));
console.log('Compose stack removal preflight and target confirmation checks passed.');
