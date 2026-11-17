#!/usr/bin/env node
// Cover the installed Compose edit round-trip, confirmation ordering, and final-state check.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const context = vm.createContext({});
const documentStart = source.indexOf('function buildInstalledStackComposeDocument(');
const documentEnd = source.indexOf('\n// Stack metadata is intentionally separate', documentStart);
assert.ok(documentStart >= 0 && documentEnd > documentStart, 'installed Compose serializer exists');
vm.runInContext(source.slice(documentStart, documentEnd), context);

const stack = {
  id: 'media',
  name: 'Media',
  runtime: 'docker',
  network: 'media-private',
  app_ids: ['media-web'],
};
const catalog = [
  {
    id: 'media-web',
    runtime: 'docker',
    package: {
      image: `example.invalid/web@sha256:${'a'.repeat(64)}`,
      deployment: {
        networks: [{ name: 'media-private' }],
        ports: [{ host_port: 8080, container_port: 80, protocol: 'tcp' }],
        volumes: [
          {
            name: 'web-data',
            mount_path: '/data',
            storage_root: '/srv/apps/media',
            btrfs_compression: 'zstd',
          },
        ],
        secret_environment: [{ environment: 'API_KEY', secret_ref: 'secret:media-api' }],
      },
    },
  },
];
const generated = JSON.parse(context.buildInstalledStackComposeDocument(stack, catalog));
assert.equal(generated.services.web.image, catalog[0].package.image);
assert.deepEqual(Array.from(generated.services.web.ports), ['8080:80']);
assert.deepEqual(Array.from(generated.services.web.networks), ['private']);
assert.equal(generated.volumes['web-data']['x-homekhelper'].btrfs_compression, 'zstd');
assert.equal(
  generated.services.web['x-homekhelper'].secret_environment.API_KEY,
  'secret:media-api',
);
assert.throws(
  () =>
    context.buildInstalledStackComposeDocument(stack, [
      { ...catalog[0], package: { image: 'example.invalid/web:latest' } },
    ]),
  /digest-pinned/,
  'unsafe mutable image references are refused',
);
assert.throws(
  () => context.buildInstalledStackComposeDocument({ ...stack, runtime: 'native' }, catalog),
  /Docker and Podman/,
  'unsupported runtimes are refused',
);

const downloadStart = source.indexOf('function downloadTextFile(');
const downloadEnd = source.indexOf('\nfunction uploadManagedFiles(', downloadStart);
assert.ok(downloadStart >= 0 && downloadEnd > downloadStart, 'text-file download helper exists');
const downloads = [];
const revokedUrls = [];
const downloadContext = vm.createContext({
  Blob: class TestBlob {
    constructor(parts, options) {
      this.parts = parts;
      this.type = options.type;
    }
  },
  URL: {
    createObjectURL(blob) {
      downloads.push({ blob });
      return 'blob:compose-test';
    },
    revokeObjectURL(url) {
      revokedUrls.push(url);
    },
  },
  document: {
    createElement(tag) {
      assert.equal(tag, 'a');
      return {
        click() {
          downloads.at(-1).clicked = true;
          downloads.at(-1).href = this.href;
          downloads.at(-1).filename = this.download;
        },
      };
    },
  },
  window: {
    setTimeout(callback, delay) {
      assert.equal(delay, 30_000);
      callback();
    },
  },
});
vm.runInContext(source.slice(downloadStart, downloadEnd), downloadContext);
const exportText = context.buildInstalledStackComposeDocument(stack, catalog);
downloadContext.downloadTextFile('media.compose.yaml', exportText, 'application/yaml');
assert.equal(downloads[0].blob.parts[0], exportText);
assert.equal(downloads[0].blob.type, 'application/yaml');
assert.equal(downloads[0].filename, 'media.compose.yaml');
assert.equal(downloads[0].href, 'blob:compose-test');
assert.equal(downloads[0].clicked, true);
assert.deepEqual(revokedUrls, ['blob:compose-test']);

const stackCardStart = source.indexOf("const exportCompose = document.createElement('button');");
const stackCardEnd = source.indexOf(
  'controls.append(manage, composeEdit, exportCompose, edit, remove);',
  stackCardStart,
);
assert.ok(stackCardStart >= 0 && stackCardEnd > stackCardStart);
assert.ok(
  source.slice(stackCardStart, stackCardEnd).includes('buildInstalledStackComposeDocument'),
);
assert.ok(source.slice(stackCardStart, stackCardEnd).includes('downloadTextFile'));

const recordsStart = source.indexOf('function parseRuntimeJsonRecords(');
const recordsEnd = source.indexOf(
  '\nasync function removeRuntimeWorkloadWithCompensation(',
  recordsStart,
);
const networkStart = source.indexOf('function parseRuntimeNetworkNamesStrict(');
const networkEnd = source.indexOf('\nfunction planStackDecommission(', networkStart);
const matchesStart = source.indexOf('function stackMatches(');
const matchesEnd = source.indexOf('\nfunction ', matchesStart + 1);
assert.ok(recordsStart >= 0 && recordsEnd > recordsStart);
assert.ok(networkStart >= 0 && networkEnd > networkStart);
assert.ok(matchesStart >= 0 && matchesEnd > matchesStart);
const postCheckStart = source.indexOf('async function verifyComposeReconciliationApplied(');
const postCheckEnd = source.indexOf(
  '\nasync function renderInstalledStackComposeEditor(',
  postCheckStart,
);
assert.ok(postCheckStart >= 0 && postCheckEnd > postCheckStart);
const runtimeContext = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
});
vm.runInContext(
  source.slice(recordsStart, recordsEnd) +
    '\n' +
    source.slice(networkStart, networkEnd) +
    '\n' +
    source.slice(matchesStart, matchesEnd) +
    '\n' +
    source.slice(postCheckStart, postCheckEnd),
  runtimeContext,
);

const workloadStatusStart = source.indexOf('function stackWorkloadRuntimeStatus(');
const workloadStatusEnd = source.indexOf(
  '\n// Stack metadata is intentionally separate',
  workloadStatusStart,
);
assert.ok(workloadStatusStart >= 0 && workloadStatusEnd > workloadStatusStart);
vm.runInContext(source.slice(workloadStatusStart, workloadStatusEnd), runtimeContext);
assert.equal(
  runtimeContext.stackWorkloadRuntimeStatus(
    { output: JSON.stringify([{ Names: ['/media-web'], State: 'running' }]) },
    'media-web',
  ),
  'running',
);
assert.equal(
  runtimeContext.stackWorkloadRuntimeStatus(
    { output: JSON.stringify([{ Names: ['media-web'], Status: 'Exited (0) 2 minutes ago' }]) },
    'media-web',
  ),
  'stopped',
);
assert.equal(runtimeContext.stackWorkloadRuntimeStatus({ output: '[]' }, 'media-web'), 'missing');
assert.throws(
  () =>
    runtimeContext.stackWorkloadRuntimeStatus(
      { output: JSON.stringify([{ Names: ['media-web'], State: 'restarting' }]) },
      'media-web',
    ),
  /not safely understood/,
  'unrecognized runtime states stay unavailable rather than enabling lifecycle actions',
);
const stackManagementStart = source.indexOf('async function renderStackManagementEditor(');
const stackManagementEnd = source.indexOf(
  '\nfunction renderStackWorkloadRemovalEditor(',
  stackManagementStart,
);
assert.ok(stackManagementStart >= 0 && stackManagementEnd > stackManagementStart);
const stackManagement = source.slice(stackManagementStart, stackManagementEnd);
assert.ok(stackManagement.includes("pluginOperation(runtimePlugin, 'list', {})"));
assert.ok(stackManagement.includes('stackWorkloadRuntimeStatus(inventory, id)'));
assert.ok(stackManagement.includes('Repair from Compose'));
assert.ok(stackManagement.includes("runtimeStatus === 'missing'"));
assert.ok(stackManagement.includes('inventoryError !== null'));

const item = {
  id: 'media-web',
  action: 'update',
  runtimeState: 'running',
  next: catalog[0],
};
const routePublication = {
  id: 'media-web-vpn',
  app_id: 'media-web',
  provider_id: 'vpn.reverse-proxy.caddy',
  hostname: 'media.example.test',
  bind_address: '100.64.0.2',
  upstream_port: 8080,
  mode: 'vpn_only',
};
item.proxyCreatePlan = [routePublication];
const nextStack = { ...stack, manifest_version: 1, enabled: true, app_ids: ['media-web'] };
const plan = { runtime: 'docker', actions: [item], nextStack };
const inventories = {
  'apps.core/list_catalog': catalog,
  'apps.core/list': [{ id: 'media-web' }],
  'apps.core/list_stacks': [nextStack],
  'containers.docker/list': {
    output: JSON.stringify([{ Names: ['media-web'], State: 'running' }]),
  },
  'containers.docker/list_networks': { output: JSON.stringify([{ Name: 'media-private' }]) },
  'vpn.reverse-proxy/list': [routePublication],
};
const invoke = async (plugin, operation) => inventories[`${plugin}/${operation}`];
await runtimeContext.verifyComposeReconciliationApplied(plan, invoke);
await assert.rejects(
  runtimeContext.verifyComposeReconciliationApplied(plan, async (plugin, operation) => {
    if (plugin === 'apps.core' && operation === 'list') return [];
    return invoke(plugin, operation);
  }),
  /could not find the launcher/,
  'post-check reports a missing launcher instead of silently accepting an incomplete apply',
);

const retiredRoute = {
  id: 'media-old-vpn',
  app_id: 'media-old',
  provider_id: 'vpn.reverse-proxy.caddy',
};
const removalPlan = {
  ...plan,
  nextStack: { ...nextStack, app_ids: ['media-web', 'media-old'] },
  removalCandidates: [
    {
      id: 'media-old',
      runtimePresent: true,
      proxyPlan: [{ previous: retiredRoute, next: null }],
    },
  ],
};
await runtimeContext.verifyComposeReconciliationApplied(
  removalPlan,
  async (plugin, operation) => {
    if (plugin === 'apps.core' && operation === 'list_stacks') return [nextStack];
    return invoke(plugin, operation);
  },
  new Set(['media-old']),
);
await assert.rejects(
  runtimeContext.verifyComposeReconciliationApplied(
    removalPlan,
    async (plugin, operation) => {
      if (plugin === 'apps.core' && operation === 'list_stacks') return [nextStack];
      if (plugin === 'containers.docker' && operation === 'list') {
        return {
          output: JSON.stringify([
            { Names: ['media-web'], State: 'running' },
            { Names: ['media-old'], State: 'stopped' },
          ]),
        };
      }
      return invoke(plugin, operation);
    },
    new Set(['media-old']),
  ),
  /found removed runtime workload media-old/,
  'post-check refuses a requested removal that did not actually retire the runtime workload',
);

const retirementStart = source.indexOf('async function retireComposeWorkload(');
const retirementEnd = source.indexOf(
  '\nfunction composeRetirementMetadataIsAbsent(',
  retirementStart,
);
assert.ok(retirementStart >= 0 && retirementEnd > retirementStart);
const retirementEvents = [];
const retirementContext = vm.createContext({
  pluginOperation: async (plugin, operation) => {
    retirementEvents.push(`${plugin}/${operation}`);
    if (plugin === 'apps.core' && operation === 'list_catalog') return [retiringWorkload.previous];
    throw new Error(`Unexpected retirement operation ${plugin}/${operation}`);
  },
  removeAppProxyRoutePlan: async () => {
    retirementEvents.push('remove-routes');
    throw new Error('route removal and its internal rollback both failed');
  },
  restoreAppProxyRoutePlan: async (routes) => {
    retirementEvents.push(`outer-route-restore:${routes.length}`);
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(source.slice(retirementStart, retirementEnd), retirementContext);
const retiringWorkload = {
  id: 'media-old',
  previous: { id: 'media-old', package: { image: 'example.invalid/old@sha256:abc' } },
  proxyPlan: [{ previous: retiredRoute, providerId: 'vpn.reverse-proxy.caddy' }],
  runtimePresent: false,
  state: null,
  app: null,
  memberships: [],
};
await assert.rejects(
  retirementContext.retireComposeWorkload(retiringWorkload, 'containers.docker'),
  /route removal and its internal rollback both failed/,
);
assert.deepEqual(retirementEvents, [
  'remove-routes',
  'apps.core/list_catalog',
  'outer-route-restore:1',
]);

const editorStart = source.indexOf('async function renderInstalledStackComposeEditor(');
const editorEnd = source.indexOf('\nfunction renderComposeImportEditor(', editorStart);
const editor = source.slice(editorStart, editorEnd);
assert.ok(editor.includes('await preflightComposeReconciliation(reconciliationPlan, new Set())'));
assert.ok(!editor.includes('This editor only updates the installed service set'));
assert.ok(editor.includes('Services omitted from this definition'));
assert.ok(editor.includes('REMOVE COMPOSE WORKLOADS ${stack.id}'));
assert.ok(editor.includes('pendingLauncherInputs'));
assert.ok(
  editor.includes('{ ...reconciliationPlan.nextStack, app_ids: stack.app_ids }'),
  'adding a service preserves the installed stack identity while membership is reconciled',
);
assert.ok(
  editor.indexOf('confirmed?.checked') < editor.indexOf('await reconcileComposeWorkloads('),
  'the explicit confirmation gates all workload mutation',
);
assert.ok(
  editor.includes('await reconcileComposeWorkloads('),
  'the confirmed editor applies changes through the shared Compose reconciliation path',
);
const reconcileStart = source.indexOf('async function reconcileComposeWorkloads(');
const reconcileEnd = source.indexOf('\nfunction ', reconcileStart + 1);
assert.ok(reconcileStart >= 0 && reconcileEnd > reconcileStart);
const reconcile = source.slice(reconcileStart, reconcileEnd);
assert.ok(
  reconcile.indexOf('await verifyComposeLauncherUpdates(plan)') <
    reconcile.indexOf(
      'await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals)',
    ),
  'runtime and provider state is verified after launcher and stack changes have been applied',
);
assert.ok(
  reconcile.indexOf(
    'await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals)',
  ) < reconcile.indexOf('return {'),
  'the shared reconciliation path returns success only after runtime and provider verification',
);
assert.ok(editor.includes('This editor never purges volume data'));
assert.ok(editor.includes('Omitted managed volumes are retained'));
assert.ok(editor.includes('renderComposeProxyFields(item)'));
assert.ok(editor.includes('currentRoutes.length'));
assert.ok(editor.includes('pendingDefinitionChanges === 0'));
const preflightStart = source.indexOf('async function preflightComposeReconciliation(');
const preflightEnd = source.indexOf(
  '\nasync function verifyComposeReconciliationApplied(',
  preflightStart,
);
const preflight = source.slice(preflightStart, preflightEnd);
assert.ok(preflight.includes('proxyConfigurations.get(item.id)'));
assert.ok(preflight.includes('publication?.app_id === item.id'));
assert.ok(preflight.includes("'preflight_upsert', publication"));
assert.ok(preflight.includes("'preflight_apply', {}"));

const applyProxyStart = source.indexOf('async function applyComposeProxyPlan(');
const applyProxyEnd = source.indexOf('\nasync function createComposeWorkload(', applyProxyStart);
assert.ok(applyProxyStart >= 0 && applyProxyEnd > applyProxyStart);
const proxyEvents = [];
const proxyContext = vm.createContext({
  pluginOperation: async (plugin, operation, input) => {
    proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
    return {};
  },
  removeComposeProxyPublications: async () => proxyEvents.push('rollback'),
  errorMessage: (error) => error.message,
});
vm.runInContext(source.slice(applyProxyStart, applyProxyEnd), proxyContext);
await proxyContext.applyComposeProxyPlan([routePublication], []);
assert.deepEqual(proxyEvents, [
  'vpn.reverse-proxy/upsert:media-web-vpn',
  'vpn.reverse-proxy.caddy/apply:',
]);
proxyEvents.length = 0;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (operation === 'apply') throw new Error('provider unavailable');
  return {};
};
await assert.rejects(
  proxyContext.applyComposeProxyPlan([routePublication], []),
  /provider unavailable/,
);
assert.deepEqual(proxyEvents, [
  'vpn.reverse-proxy/upsert:media-web-vpn',
  'vpn.reverse-proxy.caddy/apply:',
  'rollback',
]);

console.log('Installed Compose edit, confirmation, preflight, and post-check tests passed.');
