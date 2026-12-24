#!/usr/bin/env node
// Verify Compose runtime capabilities and installed-stack operation discovery.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const helperStart = source.indexOf('const COMPOSE_RECONCILIATION_RUNTIME_OPERATIONS =');
const helperEnd = source.indexOf('\nasync function reconcileStackMembership(', helperStart);
assert.ok(helperStart >= 0 && helperEnd > helperStart, 'Compose runtime capability helper exists');

const context = vm.createContext({
  runtimeSupports: (runtimeOperations, runtime, ...operations) => {
    const available = runtimeOperations.get(runtime);
    return Boolean(available) && operations.every((operation) => available.has(operation));
  },
});
vm.runInContext(source.slice(helperStart, helperEnd), context);

const requiredOperations = [
  'list',
  'list_networks',
  'ensure_network',
  'remove_network',
  'pull_image',
  'preflight_pull',
  'preflight_create',
  'create',
  'connect_network',
  'start',
  'stop',
  'restart',
  'rename',
  'remove',
];
const complete = new Set(requiredOperations);
assert.equal(
  context.runtimeSupportsComposeReconciliation(new Map([['podman', complete]]), 'podman'),
  true,
  'Podman remains available when it exposes the full Compose lifecycle',
);
assert.equal(
  context.runtimeSupportsComposeReconciliation(new Map([['docker', complete]]), 'docker'),
  true,
  'Docker remains available when it exposes the full Compose lifecycle',
);
for (const missing of requiredOperations) {
  const partial = new Set(requiredOperations.filter((operation) => operation !== missing));
  assert.equal(
    context.runtimeSupportsComposeReconciliation(new Map([['podman', partial]]), 'podman'),
    false,
    `Podman is hidden when its ${missing} operation is unavailable`,
  );
}
assert.equal(
  context.runtimeSupportsComposeReconciliation(new Map([['apple_container', complete]]), 'apple_container'),
  false,
  'Compose reconciliation does not offer runtimes outside the supported Docker/Podman contract',
);

const runtimeIdStart = source.indexOf('function runtimePluginId(');
const runtimeIdEnd = source.indexOf(
  '\nfunction unsupportedContainerDeviceRequest(',
  runtimeIdStart,
);
const runtimeDiscoveryStart = source.indexOf('function runtimePluginAvailable(', runtimeIdEnd);
const runtimeDiscoveryEnd = source.indexOf('\nfunction runtimeSupportsStack(', runtimeDiscoveryStart);
assert.ok(runtimeIdStart >= 0 && runtimeIdEnd > runtimeIdStart);
assert.ok(runtimeDiscoveryStart >= 0 && runtimeDiscoveryEnd > runtimeDiscoveryStart);
const requests = [];
const inventoryContext = vm.createContext({
  // Apps may render before bootstrap has populated the plugin inventory.
  visiblePluginIds: null,
  json: async (url) => {
    requests.push(url);
    if (url === '/api/v1/plugins/containers.podman/operations') {
      return [{ id: 'list' }, { id: 'list_networks' }];
    }
    const error = new Error('optional provider is not installed');
    error.status = 404;
    throw error;
  },
});
vm.runInContext(
  source.slice(runtimeIdStart, runtimeIdEnd) +
    '\n' +
    source.slice(runtimeDiscoveryStart, runtimeDiscoveryEnd),
  inventoryContext,
);
const installedRuntimeOperations = await inventoryContext.loadRuntimeOperationSets();
assert.ok(
  requests.includes('/api/v1/plugins/containers.podman/operations'),
  'runtime operation discovery queries Podman even before plugin inventory bootstrap completes',
);
assert.equal(
  inventoryContext.canEditInstalledComposeStack(installedRuntimeOperations, 'podman'),
  true,
  'installed Podman inventory enables Compose editing before plugin inventory bootstrap completes',
);
assert.equal(
  inventoryContext.canEditInstalledComposeStack(installedRuntimeOperations, 'apple_container'),
  false,
  'Apple Container does not expose the Docker/Podman Compose editor',
);

const editorStart = source.indexOf('function renderComposeImportEditor(');
const editorEnd = source.indexOf('\nfunction renderCatalogImportEditor(', editorStart);
const editor = source.slice(editorStart, editorEnd);
assert.ok(editor.includes("submit.disabled = runtime.options.length === 0;"));
assert.ok(editor.includes('previewButton.disabled = runtime.options.length === 0;'));
assert.ok(editor.includes('No installed Docker or Podman runtime exposes every operation required'));

console.log('Compose runtime capability filtering passed.');
