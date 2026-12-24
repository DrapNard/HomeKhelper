#!/usr/bin/env node
// Exercise the real UI operation gateway without network or disk mutations.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const jsonClient = source.slice(
  source.indexOf('async function json('),
  source.indexOf('async function optionalJson('),
);
const runtimeParsers = source.slice(
  source.indexOf('function parseRuntimeNetworkNames('),
  source.indexOf('function runtimePluginAvailable('),
);
const gateway = source.slice(
  source.indexOf('async function pluginOperation('),
  source.indexOf('function runtimePluginId('),
);
const imageUpdate = source.slice(
  source.indexOf('function managedVolumeRootMigrations('),
  source.indexOf('function renderComposeImportEditor('),
);
const composeReconciliation = source.slice(
  source.indexOf('function composeReconciliationEntry('),
  source.indexOf('function renderComposeImportEditor('),
);
const catalogPublishedPortsSource = source.slice(
  source.indexOf('function catalogPublishedPorts('),
  source.indexOf('async function applyCatalogProxyRoutePlan('),
);
const catalogProxyRouteSyncSource = source.slice(
  source.indexOf('async function planCatalogProxyRouteSync('),
  source.indexOf('function catalogPublishedPorts('),
);
const catalogProxyApplySource = source.slice(
  source.indexOf('async function applyCatalogProxyRoutePlan('),
  source.indexOf('async function planAppProxyRouteRemoval('),
);
const stackMatchSource = source.slice(
  source.indexOf('function stackMatches('),
  source.indexOf('function mergeVisibleStackMembership('),
);
const catalogDeploymentProxyHelpers = source.slice(
  source.indexOf('function catalogDeploymentProxyPlan('),
  source.indexOf('function renderCatalogDeploymentEditor('),
);
const catalogDeploymentPreflightSource = source.slice(
  source.indexOf('async function preflightCatalogWorkload('),
  source.indexOf('function renderCatalogDeploymentEditor('),
);
const catalogDeploymentUi = source.slice(
  source.indexOf('function renderCatalogDeploymentEditor('),
  source.indexOf('function deploymentEditorControl('),
);
const composeProxyCleanup = source.slice(
  source.indexOf('async function removeComposeProxyPublications('),
  source.indexOf('async function createComposeWorkload('),
);
const composeWorkloadHelpers = source.slice(
  source.indexOf('async function createCatalogWorkload('),
  source.indexOf('function composeReconciliationEntry('),
);
const composeDependencyOrder = source.slice(
  source.indexOf('function orderComposeItemsByDependencies('),
  source.indexOf('function stackWorkloadRuntimeStatus('),
);
const composeDependencyDefinitionsSource = source.slice(
  source.indexOf('function composeDependencyDefinitions('),
  source.indexOf('function parseRuntimeInspection('),
);
const download = source.slice(
  source.indexOf('async function downloadManagedFile('),
  source.indexOf('function uploadManagedFiles('),
);
const managedMedia = source.slice(
  source.indexOf('function managedMediaDescriptor('),
  source.indexOf('async function renderManagedMediaPreview('),
);
const csvPreview = source.slice(
  source.indexOf('function parseCsvPreview('),
  source.indexOf('function managedMediaDescriptor('),
);
const strictRuntimeParsers = source.slice(
  source.indexOf('function parseRuntimeJsonRecords('),
  source.indexOf('function planStackDecommission('),
);
const runtimeIdentityParsers = source.slice(
  source.indexOf('function parseRuntimeContainerIdentityRecords('),
  source.indexOf('function parseRuntimeContainerState('),
);
const composeSharedVolumePlanning = source.slice(
  source.indexOf('function managedVolumeRootMigrations('),
  source.indexOf('async function updateCatalogWorkloadWithRollback('),
);
const managedFileOpenerUi = source.slice(
  source.indexOf('async function openManagedFileWith('),
  source.indexOf('function openFileContextMenu('),
);
const hostFileOpenerUi = source.slice(
  source.indexOf('async function renderHostFileBrowser('),
  source.indexOf('function hostTextFileCreationForm('),
);
const hostFileOpenerRenderer = source.slice(
  source.indexOf('async function openHostFileWith('),
  source.indexOf('function saveOpenVsCodeSessionState('),
);
const mediaPreviewRenderer = source.slice(
  source.indexOf('async function renderManagedMediaPreview('),
  source.indexOf('async function renderFileBrowser('),
);
const fileAcl = source.slice(
  source.indexOf('function policyPatternMatches('),
  source.indexOf('async function openFileProperties('),
);
const s3RestoreDestination = source.slice(
  source.indexOf('function validS3RestoreDestination('),
  source.indexOf('async function renderS3BackupDestinations('),
);
const s3BackupUi = source.slice(
  source.indexOf('async function renderS3BackupDestinations('),
  source.indexOf('async function backupVersionsEditor('),
);
const s3DestinationUi = source.slice(
  source.indexOf('function s3DestinationEditor('),
  source.indexOf('async function renderS3BackupDestinations('),
);
const pluginBuilderUi = source.slice(
  source.indexOf('function renderPluginBuilderInstall('),
  source.indexOf('async function renderServerApps('),
);
const pluginComponentTree = source.slice(
  source.indexOf('function sanitizePluginComponentTree('),
  source.indexOf('function renderPluginComponentTree('),
);
const pluginComponentRenderer = source.slice(
  source.indexOf('function renderPluginComponentTree('),
  source.indexOf('function appendOperationResult('),
);
const pluginResultRenderer = source.slice(
  source.indexOf('function appendOperationResult('),
  source.indexOf('function renderCleanOperationEditor('),
);
const generationJobUi = source.slice(
  source.indexOf('function pendingPluginInstallJobs('),
  source.indexOf('function renderGenerationJobs('),
);
const generationManagementUi = source.slice(
  source.indexOf('function renderGenerationJobs('),
  source.indexOf('function settingsLaunchButton('),
);
const generationSubmissionRefreshUi = source.slice(
  source.indexOf('async function refreshGenerationJobsAfterSubmission('),
  source.indexOf('function renderGenerationJobs('),
);
const shareUi = source.slice(
  source.indexOf('function shareEditor('),
  source.indexOf('function backupEditor('),
);
const stackMembership = source.slice(
  source.indexOf('async function reconcileStackMembership('),
  source.indexOf('function renderStackEditor('),
);
const stackDecommissionUi = source.slice(
  source.indexOf('function renderStackManagementEditor('),
  source.indexOf('function renderContainerLogs('),
);
const workloadRemovalUi = source.slice(
  source.indexOf('function renderStackWorkloadRemovalEditor('),
  source.indexOf('function renderContainerLogs('),
);
const composeImportUi = source.slice(
  source.indexOf('function renderComposeImportEditor('),
  source.indexOf('function renderCatalogImportEditor('),
);
const managedVolumePurgeUi = source.slice(
  source.indexOf('async function purgeDeclaredManagedVolumes('),
  source.indexOf('function renderStackWorkloadRemovalEditor('),
);
assert.ok(gateway.includes('async function confirmAdministratorElevation('));
let requestOptions;
const apiErrorContext = vm.createContext({
  Headers,
  csrfKey: 'csrf',
  sessionStorage: { getItem: () => 'fixture-csrf-token' },
  fetch: async (_url, options) => {
    requestOptions = options;
    return {
      status: 403,
      ok: false,
      text: async () => JSON.stringify({ error: 'Access denied by policy.' }),
    };
  },
});
vm.runInContext(`${jsonClient}\nthis.requestJson = json`, apiErrorContext);
await assert.rejects(apiErrorContext.requestJson('/api/v1/users'), (error) => {
  assert.equal(error.message, 'Access denied by policy.');
  assert.equal(error.status, 403);
  return true;
});
assert.equal(requestOptions.credentials, 'same-origin');
assert.equal(requestOptions.headers.get('x-csrf-token'), 'fixture-csrf-token');
apiErrorContext.fetch = async () => ({
  status: 502,
  ok: false,
  text: async () => 'upstream text error',
});
await assert.rejects(apiErrorContext.requestJson('/api/v1/plugins/apps.core/operations/list'), {
  message: 'upstream text error',
  status: 502,
});
assert.ok(pluginComponentTree.includes("case 'form':"));
assert.ok(pluginComponentTree.includes("case 'tabs':"));
assert.ok(pluginComponentRenderer.includes('document.createElement'));
assert.ok(pluginComponentRenderer.includes('element.textContent = node.text'));
assert.ok(!pluginComponentRenderer.includes('.innerHTML'));
assert.ok(
  pluginResultRenderer.includes('renderPluginComponentTree(result.component_tree, pluginId)'),
);
assert.ok(imageUpdate.includes('async function updateCatalogWorkloadWithRollback('));
assert.ok(
  imageUpdate.includes('planCatalogProxyRouteSync') &&
    imageUpdate.includes('applyCatalogProxyRoutePlan') &&
    imageUpdate.includes("pluginOperation('vpn.reverse-proxy', 'replace_if_unchanged'") &&
    imageUpdate.includes("invoke('vpn.reverse-proxy', 'preflight_replace_if_unchanged'") &&
    imageUpdate.includes('upstream_port: nextPort.host_port') &&
    imageUpdate.includes('catalogPublishedPorts(previousDeployment)'),
  'workload edits must update only proxy routes tied to changed, managed published ports',
);
assert.ok(
  workloadRemovalUi.includes('planAppProxyRouteRemoval(workloadId)') &&
    workloadRemovalUi.includes('removeAppProxyRoutePlan(proxyRemovalPlan)') &&
    workloadRemovalUi.includes('restoreAppProxyRoutePlan(proxyRemovalPlan)') &&
    workloadRemovalUi.includes('!workloadRemoved'),
  'workload removal must retire app routes first and restore them if the container stays present',
);
assert.ok(
  workloadRemovalUi.indexOf('removeAppProxyRoutePlan(proxyRemovalPlan)') <
    workloadRemovalUi.indexOf('removeRuntimeWorkloadWithCompensation('),
  'proxy routes must be removed before the workload is stopped',
);
assert.ok(
  composeImportUi.includes("pluginOperation('vpn.reverse-proxy', 'list', {})") &&
    composeImportUi.includes("if (item.action === 'create' && !item.app)") &&
    composeImportUi.includes('const currentRoutes = (proxyRoutes || []).filter') &&
    composeImportUi.includes('const proxyEditor = renderComposeProxyFields(item)') &&
    composeImportUi.includes(
      'if (proxyEditor) proxyConfigurations.set(item.id, proxyEditor.read())',
    ),
  'Compose reconciliation preview must let existing services without routes create an authorized route, while retaining existing routes',
);
assert.ok(
  catalogDeploymentUi.includes("typeof entry.description === 'string'") &&
    catalogDeploymentUi.includes('description.textContent = entry.description') &&
    !catalogDeploymentUi.includes('description.innerHTML'),
  'deployment review must show the Compose service description as safe text',
);
assert.ok(download.includes("fileOperation('read_chunk'"));
assert.ok(managedMedia.includes("fileOperation('read_chunk'"));
assert.ok(
  managedFileOpenerUi.includes('appendOperationResult(output, result, openerPlugin)'),
  'file openers must render declarative component trees through the safe shared renderer',
);
assert.ok(!managedFileOpenerUi.includes('.innerHTML'));
assert.ok(hostFileOpenerUi.includes('hostFileOpeners(entry.name)'));
assert.ok(hostFileOpenerUi.includes('openHostFileWith(entry.path, entry.name'));
assert.ok(
  hostFileOpenerRenderer.includes("'x-homekhelper-host-access-token'") &&
    hostFileOpenerRenderer.includes('hostFilesystemElevationActive()') &&
    hostFileOpenerRenderer.includes('appendOperationResult(output, result, openerPlugin)'),
  'host file previews must send fresh elevation and render only through the safe component-tree renderer',
);
assert.ok(!hostFileOpenerRenderer.includes('.innerHTML'));
assert.ok(fileAcl.includes('function filePolicyRuleApplies('));
assert.ok(s3RestoreDestination.includes('function validS3RestoreDestination('));
for (const operation of [
  'list',
  'run',
  'versions',
  'verify',
  'restore',
  'staging_status',
  'discard_staging',
]) {
  assert.ok(
    s3BackupUi.includes(`pluginOperation('backup.s3', '${operation}'`),
    `S3 backup workspace must expose the ${operation} operation`,
  );
}
for (const operation of ['upsert']) {
  assert.ok(
    s3DestinationUi.includes(`pluginOperation('backup.s3', '${operation}'`),
    `S3 destination editor must expose the ${operation} operation`,
  );
}
assert.ok(
  s3BackupUi.includes("pluginOperation('backup.s3', 'remove'"),
  'S3 destination card must expose the remove operation',
);
assert.ok(
  s3DestinationUi.includes("'keep_versions'"),
  'S3 destination editor must configure retention',
);
assert.ok(
  pluginBuilderUi.includes("json('/api/v1/generations/plugin-builder')") &&
    pluginBuilderUi.includes("json('/api/v1/generations/plugins/install'") &&
    pluginBuilderUi.includes("json('/api/v1/plugins/external')") &&
    pluginBuilderUi.includes('job_id: jobId') &&
    pluginBuilderUi.includes('rememberPendingPluginInstall(installRequest)') &&
    pluginBuilderUi.includes('plugin_id: selected.id') &&
    pluginBuilderUi.includes('version_requirement: `=${selected.version}`') &&
    pluginBuilderUi.includes('pluginId.readOnly = true') &&
    pluginBuilderUi.includes('version.readOnly = true'),
  'plugin installation UI must send only the selected verified catalog ID and exact version to the builder API',
);
assert.ok(
  pluginBuilderUi.includes("const installedPlugins = await json('/api/v1/plugins/external');") &&
    pluginBuilderUi.includes('if (!Array.isArray(installedPlugins))') &&
    !pluginBuilderUi.includes("json('/api/v1/plugins/external').catch(() => [])"),
  'plugin installation must stop when its installed-plugin inventory is unavailable instead of misclassifying updates as installs',
);
assert.ok(
  pluginBuilderUi.includes('Build plugin update') &&
    pluginBuilderUi.includes('syncActionLabel()') &&
    pluginBuilderUi.includes('installedPluginIds.has(plugin.id)') &&
    pluginBuilderUi.includes('installedPluginIds.has(installRequest.plugin_id)'),
  'the verified catalog UI must label installed packages as updates and submit the selected update request',
);
assert.ok(
  pluginBuilderUi.includes('Remove an installed plugin') &&
    pluginBuilderUi.includes("json('/api/v1/generations/plugins/remove'") &&
    pluginBuilderUi.includes('rememberPendingPluginInstall({') &&
    pluginBuilderUi.includes('REMOVE PLUGIN ${pluginIdToRemove}') &&
    pluginBuilderUi.includes('candidate.dependencies.includes(plugin.id)') &&
    pluginBuilderUi.includes('The active and previous generations remain available for rollback.'),
  'plugin removal UI must require confirmation, respect dependencies and preserve rollback generations',
);
assert.ok(
  !pluginBuilderUi.includes('private_key') && !pluginBuilderUi.includes('signing_key'),
  'plugin installation UI must never collect private or generation-signing material',
);
assert.ok(
  pluginBuilderUi.includes('pinned public GitHub source and Release asset digest') &&
    pluginBuilderUi.includes('GitHub-verified local plugin build service') &&
    !pluginBuilderUi.includes('renderPluginBuilderTrust') &&
    !pluginBuilderUi.includes('/api/v1/generations/plugin-builder/trust'),
  'plugin installation UI must describe GitHub digest verification without a separate signing-key authority',
);
assert.ok(
  generationJobUi.includes("json('/api/v1/generations/jobs')") &&
    generationJobUi.includes('window.setTimeout(poll, delayMs)') &&
    generationJobUi.includes('if (!notice.isConnected) return;') &&
    generationJobUi.includes('if (notice.isConnected) window.setTimeout(poll, delayMs);'),
  'plugin installation status must poll only while its settings view remains open',
);
assert.ok(
  generationJobUi.includes('function isActiveGenerationJob(') &&
    generationManagementUi.includes('watchGenerationJobStatus(root, progress, job.id)') &&
    generationManagementUi.includes("started.state === 'completed'") &&
    generationManagementUi.includes('checking its health status.'),
  'manual generation deployments must report pending health checks and refresh while the settings view is open',
);
assert.ok(
  generationManagementUi.includes('refreshGenerationJobsAfterSubmission(') &&
    pluginBuilderUi.includes('refreshGenerationJobsAfterSubmission('),
  'accepted system and plugin requests must refresh status outside the mutation failure path',
);
assert.ok(
  stackDecommissionUi.includes("'purge_managed_volumes'") &&
    stackDecommissionUi.includes('PURGE STACK DATA ${stack.id}') &&
    stackDecommissionUi.includes('PURGE MANAGED VOLUMES ${workload.id}') &&
    stackDecommissionUi.indexOf("'purge_managed_volumes'") <
      stackDecommissionUi.lastIndexOf("'remove_stack'"),
  'stack decommission must offer a separately confirmed managed-volume purge before removing retry metadata',
);
assert.ok(
  workloadRemovalUi.includes("purge.name = 'purge-managed-data'") &&
    workloadRemovalUi.includes("target.name = 'purge-volume'") &&
    workloadRemovalUi.includes('Default: retain') &&
    workloadRemovalUi.includes('Each volume is kept by default') &&
    workloadRemovalUi.includes('volumeReview.append(purgeConfirmationHint, purgeConfirmation)') &&
    !workloadRemovalUi.includes('    volumeReview,\n    purgeConfirmation,') &&
    workloadRemovalUi.includes('${volume.name} · ${volume.mount_path}') &&
    workloadRemovalUi.includes('selectedPurgeVolumes.has(volume.name)') &&
    workloadRemovalUi.includes('purgeDeclaredManagedVolumes(runtimePlugin, selectedPlan)') &&
    managedVolumePurgeUi.includes("invoke(runtimePlugin, 'purge_managed_volumes', request)") &&
    workloadRemovalUi.includes("pluginOperation('apps.core', 'retire_workload'") &&
    workloadRemovalUi.includes('REMOVE APPLICATION ${workloadId}') &&
    workloadRemovalUi.includes(
      "PURGE VOLUMES ${selectedVolumeNames().join(', ')} FOR ${workloadId}",
    ) &&
    workloadRemovalUi.includes('selectedVolumeNames().length === 0') &&
    workloadRemovalUi.includes(
      'Confirm with REMOVE APPLICATION ${workloadId} and ${expectedPurgeConfirmation()}',
    ) &&
    workloadRemovalUi.includes('managed data retained'),
  'single workload removal must retain by default, require a volume-specific confirmation, reject empty purge selections, and purge only the selected declared volumes',
);
const stackPurgeContext = vm.createContext({});
vm.runInContext(runtimeParsers, stackPurgeContext);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      stackPurgeContext.planStackManagedVolumePurge(['media', 'metadata'], 'docker', [
        {
          id: 'media',
          runtime: 'docker',
          package: {
            deployment: {
              volumes: [{ name: 'library', mount_path: '/library', storage_root: 'archive' }],
            },
          },
        },
        { id: 'metadata', runtime: 'docker', package: { deployment: { volumes: [] } } },
      ]),
    ),
  ),
  [
    {
      id: 'media',
      volumes: [{ name: 'library', mount_path: '/library', storage_root: 'archive' }],
    },
  ],
  'stack volume purge plan must include only declared workload volumes and preserve root IDs',
);

const sharedPurgeCatalog = [
  {
    id: 'media-web',
    runtime: 'docker',
    package: {
      deployment: {
        volumes: [
          {
            name: 'database',
            mount_path: '/var/lib/database',
            shared_scope: 'media',
            storage_root: 'fast',
          },
        ],
      },
    },
  },
  {
    id: 'media-db',
    runtime: 'docker',
    package: {
      deployment: {
        volumes: [
          {
            name: 'database',
            mount_path: '/var/lib/database',
            shared_scope: 'media',
            storage_root: 'fast',
          },
        ],
      },
    },
  },
];
const sharedStackPurge = stackPurgeContext.planStackManagedVolumePurge(
  ['media-web', 'media-db'],
  'docker',
  sharedPurgeCatalog,
  'media',
);
assert.equal(sharedStackPurge.length, 1, 'one stack volume is purged only once');
assert.equal(sharedStackPurge[0].stack_id, 'media');
assert.equal(sharedStackPurge[0].volumes[0].shared_scope, 'media');
assert.throws(
  () => stackPurgeContext.planStackManagedVolumePurge(['media-web'], 'docker', sharedPurgeCatalog),
  /complete owning stack/,
  'a single-workload removal cannot purge shared stack data',
);

for (const invalid of [
  {
    appIds: ['media', 'media'],
    runtime: 'docker',
    catalog: [{ id: 'media', runtime: 'docker' }],
  },
  { appIds: ['missing'], runtime: 'docker', catalog: [] },
  {
    appIds: ['media'],
    runtime: 'docker',
    catalog: [
      {
        id: 'media',
        runtime: 'docker',
        package: { deployment: { volumes: [{ name: 'data', mount_path: '/data', apfs: {} }] } },
      },
    ],
  },
]) {
  assert.throws(
    () =>
      stackPurgeContext.planStackManagedVolumePurge(
        invalid.appIds,
        invalid.runtime,
        invalid.catalog,
      ),
    'stack volume purge must fail closed for duplicate, missing, or unsupported declarations',
  );
}
const generationJobContext = vm.createContext({});
vm.runInContext(generationJobUi, generationJobContext);
const generationSubmissionRefreshEffects = { rendered: false, toasts: [] };
const generationSubmissionRefreshContext = vm.createContext({
  json: async () => {
    throw new Error('job list unavailable');
  },
  errorMessage: (error, fallback) => error?.message || fallback,
  toast: (message) => generationSubmissionRefreshEffects.toasts.push(message),
  renderGenerationJobs: () => {
    generationSubmissionRefreshEffects.rendered = true;
  },
});
vm.runInContext(generationSubmissionRefreshUi, generationSubmissionRefreshContext);
assert.equal(
  await generationSubmissionRefreshContext.refreshGenerationJobsAfterSubmission(
    {},
    'The deployment was accepted, but its status could not be refreshed.',
  ),
  false,
);
assert.equal(generationSubmissionRefreshEffects.rendered, false);
assert.match(generationSubmissionRefreshEffects.toasts[0], /deployment was accepted/);
assert.match(generationSubmissionRefreshEffects.toasts[0], /job list unavailable/);
assert(
  pluginBuilderUi.includes('handlePluginSubmissionFailure(root, jobId, error'),
  'plugin install and removal errors reconcile the durable server job before changing pending browser state',
);
const rejectedPluginSubmission = {
  forgotten: [],
  rendered: [],
  toasts: [],
};
const rejectedPluginSubmissionContext = vm.createContext({
  json: async () => [],
  forgetPendingPluginInstall: (id) => rejectedPluginSubmission.forgotten.push(id),
  renderGenerationJobs: (_root, jobs) => rejectedPluginSubmission.rendered.push(jobs),
  toast: (message) => rejectedPluginSubmission.toasts.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(generationSubmissionRefreshUi, rejectedPluginSubmissionContext);
await rejectedPluginSubmissionContext.handlePluginSubmissionFailure(
  {},
  'rejected-job',
  Object.assign(new Error('request is invalid'), { status: 422 }),
  'install failed',
);
assert.deepEqual(rejectedPluginSubmission.forgotten, ['rejected-job']);
assert.deepEqual(rejectedPluginSubmission.rendered, [[]]);
assert.match(rejectedPluginSubmission.toasts[0], /request is invalid/);

const recoveredPluginSubmission = { forgotten: [], rendered: [], toasts: [] };
const recoveredPluginSubmissionContext = vm.createContext({
  json: async () => [{ id: 'accepted-despite-lost-response', state: 'installing' }],
  forgetPendingPluginInstall: (id) => recoveredPluginSubmission.forgotten.push(id),
  renderGenerationJobs: (_root, jobs) => recoveredPluginSubmission.rendered.push(jobs),
  toast: (message) => recoveredPluginSubmission.toasts.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(generationSubmissionRefreshUi, recoveredPluginSubmissionContext);
await recoveredPluginSubmissionContext.handlePluginSubmissionFailure(
  {},
  'accepted-despite-lost-response',
  new Error('connection reset'),
  'install failed',
);
assert.deepEqual(
  recoveredPluginSubmission.forgotten,
  [],
  'a lost response must preserve a job already recorded by the daemon',
);
assert.equal(recoveredPluginSubmission.rendered[0][0].state, 'installing');

const delayedPluginSubmission = { forgotten: [], rendered: [], toasts: [] };
const delayedPluginSubmissionContext = vm.createContext({
  json: async () => [],
  forgetPendingPluginInstall: (id) => delayedPluginSubmission.forgotten.push(id),
  renderGenerationJobs: (_root, jobs) => delayedPluginSubmission.rendered.push(jobs),
  toast: (message) => delayedPluginSubmission.toasts.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(generationSubmissionRefreshUi, delayedPluginSubmissionContext);
await delayedPluginSubmissionContext.handlePluginSubmissionFailure(
  {},
  'possibly-still-processing',
  Object.assign(new Error('upstream timeout'), { status: 502 }),
  'install failed',
);
assert.deepEqual(
  delayedPluginSubmission.forgotten,
  [],
  'a proxy 5xx may arrive while the daemon is still processing the request',
);
assert.deepEqual(delayedPluginSubmission.rendered, [[]]);

const unreconciledPluginSubmission = { forgotten: [], rendered: [], toasts: [] };
const unreconciledPluginSubmissionContext = vm.createContext({
  json: async () => {
    throw new Error('status endpoint unavailable');
  },
  forgetPendingPluginInstall: (id) => unreconciledPluginSubmission.forgotten.push(id),
  renderGenerationJobs: (_root, jobs) => unreconciledPluginSubmission.rendered.push(jobs),
  toast: (message) => unreconciledPluginSubmission.toasts.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(generationSubmissionRefreshUi, unreconciledPluginSubmissionContext);
await unreconciledPluginSubmissionContext.handlePluginSubmissionFailure(
  {},
  'unknown-outcome',
  Object.assign(new Error('builder returned an error'), { status: 502 }),
  'install failed',
);
assert.deepEqual(
  unreconciledPluginSubmission.forgotten,
  [],
  'keep a rejected job ID if the daemon job list cannot be reconciled',
);
assert.deepEqual(unreconciledPluginSubmission.rendered, []);
assert.equal(generationJobContext.isTerminalGenerationJob({ state: 'completed' }), true);
assert.equal(generationJobContext.isTerminalGenerationJob({ state: 'failed' }), true);
assert.equal(generationJobContext.isTerminalGenerationJob({ state: 'building' }), false);
assert.equal(generationJobContext.isTerminalGenerationJob(undefined), false);
const generationPollTimers = [];
const generationPollDialog = { open: true };
const generationPollNotice = { isConnected: true, textContent: '' };
const generationPollStorage = new Map([
  [
    'homekhelper.pendingPluginInstall',
    JSON.stringify([
      { id: 'job-1', plugin_id: 'example.notify' },
      { id: 'job-2', plugin_id: 'example.storage' },
    ]),
  ],
]);
const generationPollEffects = { requests: 0, rendered: false };
const generationPollContext = vm.createContext({
  document: { querySelector: () => generationPollDialog },
  window: { setTimeout: (callback) => generationPollTimers.push(callback) },
  json: async () => {
    generationPollEffects.requests += 1;
    return [{ id: 'job-1', plugin_id: 'example.notify', state: 'completed' }];
  },
  sessionStorage: {
    getItem: (key) => generationPollStorage.get(key) || null,
    setItem: (key, value) => generationPollStorage.set(key, value),
    removeItem: (key) => {
      assert.equal(key, 'homekhelper.pendingPluginInstall');
      generationPollStorage.delete(key);
    },
  },
  renderGenerationJobs: () => {
    generationPollEffects.rendered = true;
  },
  errorMessage: () => 'status unavailable',
});
vm.runInContext(generationJobUi, generationPollContext);
generationPollContext.watchPluginInstallStatus({}, generationPollNotice, 'job-1');
assert.equal(generationPollTimers.length, 1, 'plugin status polling starts with one timer');
await generationPollTimers.shift()();
assert.equal(generationPollEffects.requests, 1);
assert.equal(generationPollEffects.rendered, true);
assert.deepEqual(
  JSON.parse(generationPollStorage.get('homekhelper.pendingPluginInstall')),
  [{ id: 'job-2', plugin_id: 'example.storage' }],
  'completing one plugin job must preserve other pending jobs',
);
assert.equal(generationPollTimers.length, 0, 'terminal job status stops future polling');
assert.equal(
  generationPollContext.isActiveGenerationJob({ state: 'installing' }),
  true,
  'installing generation jobs are monitored',
);
assert.equal(
  generationPollContext.isActiveGenerationJob({ state: 'completed' }),
  false,
  'completed generation jobs do not start polling',
);
const systemDeploymentTimers = [];
const systemDeploymentNotice = { isConnected: true, textContent: '' };
const systemDeploymentEffects = { requests: 0, rendered: false };
let systemDeploymentState = 'installing';
const systemDeploymentContext = vm.createContext({
  document: { querySelector: () => generationPollDialog },
  window: { setTimeout: (callback) => systemDeploymentTimers.push(callback) },
  json: async () => {
    systemDeploymentEffects.requests += 1;
    return [{ id: 'system-job', state: systemDeploymentState }];
  },
  renderGenerationJobs: () => {
    systemDeploymentEffects.rendered = true;
  },
  errorMessage: () => 'status unavailable',
});
vm.runInContext(generationJobUi, systemDeploymentContext);
systemDeploymentContext.watchGenerationJobStatus({}, systemDeploymentNotice, 'system-job');
assert.equal(systemDeploymentTimers.length, 1, 'system deployment status starts on demand');
await systemDeploymentTimers.shift()();
assert.match(systemDeploymentNotice.textContent, /is installing/);
assert.equal(systemDeploymentTimers.length, 1, 'active deployment gets one next status check');
systemDeploymentState = 'completed';
await systemDeploymentTimers.shift()();
assert.equal(systemDeploymentEffects.requests, 2);
assert.equal(systemDeploymentEffects.rendered, true, 'completion refreshes the deployment list');
assert.equal(systemDeploymentTimers.length, 0, 'completed deployment stops polling');
generationPollContext.rememberPendingPluginInstall({ id: 'job-3', plugin_id: 'example.backup' });
assert.deepEqual(
  JSON.parse(generationPollStorage.get('homekhelper.pendingPluginInstall')).map((job) => job.id),
  ['job-2', 'job-3'],
  'new plugin jobs must append without overwriting recovered jobs',
);
generationPollContext.forgetPendingPluginInstall('job-2');
assert.deepEqual(
  JSON.parse(generationPollStorage.get('homekhelper.pendingPluginInstall')).map((job) => job.id),
  ['job-3'],
);
generationPollContext.sessionStorage.setItem(
  'homekhelper.pendingPluginInstall',
  JSON.stringify({ id: 'legacy-job', plugin_id: 'example.legacy' }),
);
assert.deepEqual(
  JSON.parse(JSON.stringify(generationPollContext.pendingPluginInstallJobs())),
  [{ id: 'legacy-job', plugin_id: 'example.legacy' }],
  'existing single-job session data remains recoverable after the storage format changes',
);
generationPollEffects.requests = 0;
generationPollDialog.open = false;
generationPollNotice.isConnected = false;
generationPollContext.watchPluginInstallStatus({}, generationPollNotice, 'job-1');
await generationPollTimers.shift()();
assert.equal(generationPollEffects.requests, 0, 'closed management view does not poll');

const blockedGenerationStorageContext = vm.createContext({
  sessionStorage: {
    getItem: () => {
      throw new Error('storage disabled');
    },
    setItem: () => {
      throw new Error('storage disabled');
    },
    removeItem: () => {
      throw new Error('storage disabled');
    },
  },
});
vm.runInContext(generationJobUi, blockedGenerationStorageContext);
assert.deepEqual(
  JSON.parse(JSON.stringify(blockedGenerationStorageContext.pendingPluginInstallJobs())),
  [],
  'disabled browser storage leaves generation status to the daemon',
);
assert.equal(
  blockedGenerationStorageContext.rememberPendingPluginInstall({
    id: 'job-storage-disabled',
    plugin_id: 'example.notify',
  }),
  false,
  'disabled browser storage must not make plugin installation unavailable',
);
assert.doesNotThrow(
  () => blockedGenerationStorageContext.forgetPendingPluginInstall('job-storage-disabled'),
  'plugin completion must not fail while cleaning up disabled browser storage',
);
class TestElement {
  constructor(tagName = 'section') {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.listeners = new Map();
    this.value = '';
    this.textContent = '';
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return this.attributes[name] ?? null;
  }

  removeAttribute(name) {
    delete this.attributes[name];
  }

  focus() {
    this.focused = true;
  }

  addEventListener(name, callback) {
    this.listeners.set(name, callback);
  }

  remove() {
    this.removed = true;
  }
}

const pluginBuilderRequests = [];
const pluginBuilderPosts = [];
const pluginBuilderEffects = { pending: [], toasts: [], refreshes: [] };
const pluginBuilderRoot = new TestElement();
const pluginBuilderContext = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  ui: { card: () => new TestElement('article') },
  json: async (path, options = {}) => {
    pluginBuilderRequests.push(path);
    if (path.endsWith('/plugin-builder')) return { configured: true };
    if (path.endsWith('/plugins/external')) {
      return [{ id: 'example.notify', name: 'Notifications', version: '1.0.0' }];
    }
    if (path.endsWith('/plugins/catalog')) {
      return {
        sha256: 'a'.repeat(64),
        expires_at_unix: 1_900_000_000,
        packages: [
          {
            id: 'example.notify',
            version: '1.2.3',
            source_repository: 'homekhelper/example-notify',
            source_commit: 'b'.repeat(40),
            source_release_tag: 'v1.2.3',
            source_release_asset: 'example-notify.wasm',
            payload_sha256: 'c'.repeat(64),
            payload_size_bytes: 4096,
          },
        ],
      };
    }
    if (path.endsWith('/generations/plugins/install')) {
      pluginBuilderPosts.push(JSON.parse(options.body || '{}'));
      return { state: 'queued', generation_id: 'generation-42' };
    }
    throw new Error(`unexpected request: ${path}`);
  },
  crypto: { randomUUID: () => 'install-job-42' },
  rememberPendingPluginInstall: (request) => pluginBuilderEffects.pending.push(request),
  refreshGenerationJobsAfterSubmission: async (root, message) => {
    pluginBuilderEffects.refreshes.push({ root, message });
    return true;
  },
  toast: (message) => pluginBuilderEffects.toasts.push(message),
  settingsLaunchButton: (label) => {
    const button = new TestElement('button');
    button.textContent = label;
    return button;
  },
  errorMessage: () => 'builder unavailable',
});
vm.runInContext(pluginBuilderUi, pluginBuilderContext);
pluginBuilderContext.renderPluginBuilderInstall(pluginBuilderRoot);
await new Promise((resolve) => setTimeout(resolve, 0));
const pluginBuilderElements = [];
const collectPluginBuilderElements = (element) => {
  pluginBuilderElements.push(element);
  for (const child of element.children) {
    if (child instanceof TestElement) collectPluginBuilderElements(child);
  }
};
collectPluginBuilderElements(pluginBuilderRoot);
const pluginUpdateSelect = pluginBuilderElements.find((element) => element.tagName === 'SELECT');
const pluginIdInput = pluginBuilderElements.find(
  (element) => element.tagName === 'INPUT' && element.readOnly === true,
);
const pluginBuildButton = pluginBuilderElements.find(
  (element) => element.tagName === 'BUTTON' && element.type === 'submit',
);
assert.ok(pluginUpdateSelect && pluginIdInput && pluginBuildButton);
assert.deepEqual(pluginBuilderRequests, [
  '/api/v1/generations/plugin-builder',
  '/api/v1/plugins/external',
  '/api/v1/generations/plugins/catalog',
]);
assert.equal(pluginUpdateSelect.children.length, 2, 'installed plugin appears as an update option');
pluginUpdateSelect.value = '0';
pluginUpdateSelect.listeners.get('change')();
assert.equal(pluginIdInput.value, 'example.notify');
assert.equal(pluginBuildButton.textContent, 'Build plugin update');
const pluginInstallForm = pluginBuilderElements.find((element) => element.tagName === 'FORM');
const pluginVersionInput = pluginBuilderElements.find(
  (element) => element.tagName === 'INPUT' && element.readOnly === true && element !== pluginIdInput,
);
assert.ok(pluginInstallForm && pluginVersionInput, 'plugin install form exposes a verified version');
pluginInstallForm.reportValidity = () => true;
assert.equal(pluginVersionInput.value, '=1.2.3');
let pluginSubmitPrevented = false;
await pluginInstallForm.listeners.get('submit')({
  preventDefault() {
    pluginSubmitPrevented = true;
  },
});
assert.equal(pluginSubmitPrevented, true, 'plugin install stays within the settings UI');
assert.deepEqual(pluginBuilderPosts, [
  {
    job_id: 'install-job-42',
    plugin_id: 'example.notify',
    version_requirement: '=1.2.3',
  },
]);
assert.deepEqual(pluginBuilderRequests, [
  '/api/v1/generations/plugin-builder',
  '/api/v1/plugins/external',
  '/api/v1/generations/plugins/catalog',
  '/api/v1/generations/plugins/install',
]);
assert.deepEqual(JSON.parse(JSON.stringify(pluginBuilderEffects.pending)), [
  { id: 'install-job-42', plugin_id: 'example.notify', version_requirement: '=1.2.3' },
]);
assert.equal(
  pluginBuilderEffects.refreshes.length,
  1,
  'accepted plugin job refreshes visible status',
);
assert.match(pluginBuilderEffects.toasts[0], /Plugin update queued: generation-42/);

const failedPluginInventoryRoot = new TestElement();
const failedPluginInventoryContext = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  ui: { card: () => new TestElement('article') },
  json: async (path) => {
    if (path.endsWith('/plugin-builder')) return { configured: true };
    if (path.endsWith('/plugins/external')) throw new Error('plugin inventory unavailable');
    throw new Error(`unexpected request: ${path}`);
  },
  settingsLaunchButton: (label) => {
    const button = new TestElement('button');
    button.textContent = label;
    return button;
  },
  errorMessage: (error) => error.message,
});
vm.runInContext(pluginBuilderUi, failedPluginInventoryContext);
failedPluginInventoryContext.renderPluginBuilderInstall(failedPluginInventoryRoot);
await new Promise((resolve) => setTimeout(resolve, 0));
const failedPluginInventoryElements = [];
const collectFailedPluginInventoryElements = (element) => {
  failedPluginInventoryElements.push(element);
  for (const child of element.children) {
    if (child instanceof TestElement) collectFailedPluginInventoryElements(child);
  }
};
collectFailedPluginInventoryElements(failedPluginInventoryRoot);
assert.ok(
  failedPluginInventoryElements.some((element) =>
    element.textContent.includes('plugin inventory unavailable'),
  ),
  'the plugin builder UI must report an unavailable installed-plugin inventory',
);
assert.ok(
  !failedPluginInventoryElements.some((element) => element.tagName === 'FORM'),
  'the UI must not offer install/update/removal while installed plugin state is unknown',
);

const missingVerifiedCatalogRoot = new TestElement();
const missingVerifiedCatalogRequests = [];
const missingVerifiedCatalogContext = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  ui: { card: () => new TestElement('article') },
  json: async (path) => {
    missingVerifiedCatalogRequests.push(path);
    if (path.endsWith('/plugin-builder')) return { configured: true };
    if (path.endsWith('/plugins/external')) {
      return [{ id: 'example.notify', name: 'Notifications', version: '1.0.0' }];
    }
    if (path.endsWith('/plugins/catalog')) {
      throw new Error('verified GitHub catalog is unavailable');
    }
    throw new Error(`unexpected request: ${path}`);
  },
  settingsLaunchButton: (label) => {
    const button = new TestElement('button');
    button.textContent = label;
    return button;
  },
  errorMessage: (error) => error.message,
});
vm.runInContext(pluginBuilderUi, missingVerifiedCatalogContext);
missingVerifiedCatalogContext.renderPluginBuilderInstall(missingVerifiedCatalogRoot);
await new Promise((resolve) => setTimeout(resolve, 0));
const missingVerifiedCatalogElements = [];
const collectMissingVerifiedCatalogElements = (element) => {
  missingVerifiedCatalogElements.push(element);
  for (const child of element.children) {
    if (child instanceof TestElement) collectMissingVerifiedCatalogElements(child);
  }
};
collectMissingVerifiedCatalogElements(missingVerifiedCatalogRoot);
assert.deepEqual(missingVerifiedCatalogRequests, [
  '/api/v1/generations/plugin-builder',
  '/api/v1/plugins/external',
  '/api/v1/generations/plugins/catalog',
]);
assert.ok(
  missingVerifiedCatalogElements.some((element) =>
    element.textContent.includes('verified GitHub catalog is unavailable'),
  ),
  'the UI must explain when the GitHub-verified plugin catalog is unavailable',
);
assert.ok(
  !missingVerifiedCatalogElements.some((element) => element.tagName === 'FORM'),
  'the UI must refuse install and update while the verified GitHub catalog is unavailable',
);
assert.ok(
  s3DestinationUi.includes('Older remote backup data will be deleted'),
  'enabling S3 retention must warn about remote version deletion',
);
assert.ok(
  s3DestinationUi.includes("'access_key_secret_key'") &&
    s3DestinationUi.includes("'secret_key_secret_key'"),
  'S3 destination editor must store SecretStore references, not credential values',
);
for (const operation of [
  'list_samba_accounts',
  'upsert_samba_account',
  'provision_samba_account',
  'remove_samba_account',
]) {
  assert.ok(
    shareUi.includes(`pluginOperation('shares.core', '${operation}'`),
    `Shares workspace must expose the ${operation} operation`,
  );
}
assert.ok(
  shareUi.includes("allowed_users: fields.get('protocol') === 'smb' ? allowedSambaUsers : []"),
  'editing a share must preserve SMB account restrictions',
);
assert.ok(
  shareUi.includes("managerTextField('SecretStore key', 'password_secret_key'"),
  'the Samba account UI must accept a SecretStore reference',
);
assert.ok(
  !shareUi.includes("type: 'password'") && !shareUi.includes('password: fields.get('),
  'the Samba account UI must not collect plaintext password values',
);

const parserContext = vm.createContext({});
vm.runInContext(runtimeParsers, parserContext);
assert.deepEqual(
  Array.from(
    parserContext.parseRuntimeContainerNames({
      output: '{"Names":"/media-api,media-alias"}\n{"Name":"media-db"}',
    }),
  ),
  ['media-api', 'media-alias', 'media-db'],
);
assert.deepEqual(
  Array.from(
    parserContext.parseRuntimeNetworkNamesStrict({
      output: '[{"Name":"media-private"},{"name":"media-egress"}]',
    }),
  ),
  ['media-private', 'media-egress'],
);
assert.deepEqual(Array.from(parserContext.parseRuntimeContainerNames({ output: '' })), []);
assert.equal(
  parserContext.parseRuntimeContainerState(
    { output: '{"Names":"/media-api","State":"running"}' },
    'media-api',
  ),
  'running',
);
assert.equal(
  parserContext.parseRuntimeContainerState(
    { output: '{"Name":"media-api","Status":"Exited (0)"}' },
    'media-api',
  ),
  'stopped',
);
assert.throws(
  () =>
    parserContext.parseRuntimeContainerState(
      { output: '{"Names":"/media-api","Status":"Restarting"}' },
      'media-api',
    ),
  /not safely understood/,
);
assert.throws(
  () => parserContext.parseRuntimeContainerNames({ output: '{malformed' }),
  /malformed container inventory/,
);
assert.throws(
  () => parserContext.parseRuntimeNetworkNamesStrict({ output: '{"Id":"abc"}' }),
  /without a usable name/,
);

const fileAclContext = vm.createContext({});
vm.runInContext(fileAcl, fileAclContext);
assert.equal(
  fileAclContext.filePolicyRuleApplies(
    { resource: 'file:/photos/*' },
    'file:/photos/family/photo.jpg',
    false,
  ),
  true,
  "a parent wildcard must appear in an item's properties",
);
assert.equal(
  fileAclContext.filePolicyRuleApplies(
    { resource: 'file:/photos/family/cover.jpg' },
    'file:/photos/family',
    true,
  ),
  true,
  "a child-specific rule must appear in the containing folder's properties",
);
assert.equal(
  fileAclContext.filePolicyRuleApplies(
    { resource: 'file:/photos/family/*' },
    'file:/documents',
    true,
  ),
  false,
  'unrelated file rules must remain hidden from folder properties',
);
const s3RestoreContext = vm.createContext({});
vm.runInContext(s3RestoreDestination, s3RestoreContext);
assert.equal(s3RestoreContext.validS3RestoreDestination('restore-2026-10-27'), true);
assert.equal(s3RestoreContext.validS3RestoreDestination('..'), false);
assert.equal(s3RestoreContext.validS3RestoreDestination('nested/restore'), false);
assert.equal(s3RestoreContext.validS3RestoreDestination('bad\nname'), false);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      parserContext.planStackDecommission(
        ['media-api', 'media-db', 'media-cache'],
        ['media-private'],
        parserContext.parseRuntimeContainerIdentityRecords({
          output: JSON.stringify([
            { ID: 'a'.repeat(64), Names: ['/media-api'], State: 'running' },
            { Id: 'b'.repeat(64), Names: ['media-db'], Status: 'Exited (0)' },
          ]),
        }),
        new Set(['media-private']),
      ),
    ),
  ),
  {
    containersToRemove: [
      { id: 'media-api', expected_runtime_id: 'a'.repeat(64), runtimeState: 'running' },
      { id: 'media-db', expected_runtime_id: 'b'.repeat(64), runtimeState: 'stopped' },
    ],
    containersAlreadyAbsent: ['media-cache'],
    networksToRemove: ['media-private'],
  },
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      parserContext.planStackDecommission(
        ['media-api', 'media-db'],
        ['media-private'],
        parserContext.parseRuntimeContainerIdentityRecords({ output: '' }),
        new Set(),
      ),
    ),
  ),
  {
    containersToRemove: [],
    containersAlreadyAbsent: ['media-api', 'media-db'],
    networksToRemove: [],
  },
);

function stackMembershipFixture({
  failRollback = false,
  creating = false,
  loseUpsertResponse = false,
  failUpsertBeforeCommit = false,
  loseDetachResponse = true,
} = {}) {
  const initial = {
    manifest_version: 1,
    id: 'media',
    name: 'Media',
    runtime: 'docker',
    app_ids: ['media-api', 'media-db'],
    network: 'media-old',
    enabled: true,
  };
  const existing = creating ? null : initial;
  const updated = {
    ...initial,
    name: 'Family media',
    app_ids: ['media-api', 'media-cache'],
    network: 'media-new',
  };
  const attachments = new Set(existing ? ['media-api:media-old', 'media-db:media-old'] : []);
  const events = [];
  let catalog = existing;
  let lostDetachResponse = loseDetachResponse;
  let loseUpsertResponsePending = loseUpsertResponse;
  let failUpsertBeforeCommitPending = failUpsertBeforeCommit;
  const operation = async (plugin, name, input) => {
    events.push({ plugin, name, input: structuredClone(input) });
    if (plugin === 'apps.core' && name === 'upsert_stack') {
      if (failUpsertBeforeCommitPending) {
        failUpsertBeforeCommitPending = false;
        throw new Error('stack metadata write denied');
      }
      catalog = structuredClone(input);
      if (loseUpsertResponsePending) {
        loseUpsertResponsePending = false;
        throw new Error('stack metadata response lost after commit');
      }
      return input;
    }
    if (plugin === 'apps.core' && name === 'list_stacks') return catalog ? [catalog] : [];
    if (plugin === 'apps.core' && name === 'remove_stack') {
      catalog = null;
      return { removed: input.id };
    }
    if (name === 'connect_network') {
      if (failRollback && input.id === 'media-db' && input.network === 'media-old') {
        throw new Error('network reattach denied');
      }
      attachments.add(`${input.id}:${input.network}`);
      return {};
    }
    if (name === 'disconnect_network') {
      attachments.delete(`${input.id}:${input.network}`);
      if (input.id === 'media-db' && input.network === 'media-old' && lostDetachResponse) {
        lostDetachResponse = false;
        throw new Error('detach response lost after runtime mutation');
      }
      return {};
    }
    return {};
  };
  const context = vm.createContext({ runtimePluginId: (runtime) => `containers.${runtime}` });
  vm.runInContext(stackMembership, context);
  return { context, existing, updated, attachments, catalog: () => catalog, events, operation };
}

const stackRecovery = stackMembershipFixture();
await assert.rejects(
  stackRecovery.context.reconcileStackMembership(
    stackRecovery.updated,
    stackRecovery.existing,
    stackRecovery.operation,
  ),
  /detach response lost after runtime mutation/,
);
assert.equal(stackRecovery.catalog().network, 'media-old');
assert.deepEqual(
  Array.from(stackRecovery.attachments).sort(),
  ['media-api:media-old', 'media-db:media-old'],
  'a lost response after detaching must restore the original runtime attachments',
);
const isolatedMembershipStack = {
  manifest_version: 1,
  id: 'media',
  name: 'Media',
  runtime: 'docker',
  app_ids: ['media-api', 'media-db'],
  networks: ['media-back', 'media-front'],
  enabled: true,
};
const isolatedMembershipCatalog = [
  {
    id: 'media-api',
    package: { deployment: { networks: [{ name: 'media-front' }] } },
  },
  {
    id: 'media-db',
    package: { deployment: { networks: [{ name: 'media-back' }] } },
  },
];
const isolatedMembershipContext = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
});
vm.runInContext(stackMembership, isolatedMembershipContext);
const isolatedMembershipEvents = [];
await isolatedMembershipContext
  .reconcileStackMembership(
    isolatedMembershipStack,
    null,
    async (plugin, name, input) => {
      isolatedMembershipEvents.push({ plugin, name, input });
      if (plugin === 'apps.core' && name === 'upsert_stack') {
        throw new Error('simulated metadata rejection');
      }
      if (plugin === 'apps.core' && name === 'list_stacks') return [];
      return {};
    },
    isolatedMembershipCatalog,
  )
  .then(
    () => assert.fail('rejected multi-network stack metadata must be compensated'),
    (error) => assert.match(error.message, /simulated metadata rejection/),
  );
assert.deepEqual(
  isolatedMembershipEvents
    .filter((event) => event.name === 'connect_network')
    .map(({ input }) => `${input.id}:${input.network}`)
    .sort(),
  ['media-api:media-front', 'media-db:media-back'],
  'multi-network stack attaches each workload only to its declared networks',
);
assert.deepEqual(
  isolatedMembershipEvents
    .filter((event) => event.name === 'disconnect_network')
    .map(({ input }) => `${input.id}:${input.network}`)
    .sort(),
  ['media-api:media-front', 'media-db:media-back'],
  'failed multi-network stack creation rolls back each exact workload/network pair',
);

const stackRollbackFailure = stackMembershipFixture({ failRollback: true });
await assert.rejects(
  stackRollbackFailure.context.reconcileStackMembership(
    stackRollbackFailure.updated,
    stackRollbackFailure.existing,
    stackRollbackFailure.operation,
  ),
  /Rollback was incomplete: network reattach denied/,
);

const stackSuccess = stackMembershipFixture({ loseDetachResponse: false });
await stackSuccess.context.reconcileStackMembership(
  stackSuccess.updated,
  stackSuccess.existing,
  stackSuccess.operation,
);
assert.equal(stackSuccess.catalog().network, 'media-new');
assert.deepEqual(
  Array.from(stackSuccess.attachments).sort(),
  ['media-api:media-new', 'media-cache:media-new'],
  'a successful stack edit must move every selected workload to the new network',
);

assert.deepEqual(
  Array.from(
    stackSuccess.context.mergeVisibleStackMembership(
      { ...stackSuccess.existing, app_ids: ['media-api', 'restricted-app'] },
      ['media-api', 'media-cache'],
      ['media-api', 'media-cache'],
    ),
  ),
  ['media-api', 'restricted-app', 'media-cache'],
  'saving a stack cannot silently detach members hidden by app ACL or deployment filtering',
);
assert.deepEqual(
  Array.from(
    stackSuccess.context.mergeVisibleStackMembership(
      { ...stackSuccess.existing, app_ids: ['media-api', 'restricted-app'] },
      [],
      ['media-api'],
    ),
  ),
  ['restricted-app'],
  'a visible member can be removed while a hidden member remains attached',
);

const stackCreateLostResponse = stackMembershipFixture({
  creating: true,
  loseUpsertResponse: true,
});
await stackCreateLostResponse.context.reconcileStackMembership(
  stackCreateLostResponse.updated,
  null,
  stackCreateLostResponse.operation,
);
assert.equal(stackCreateLostResponse.catalog()?.id, 'media');
assert.deepEqual(
  Array.from(stackCreateLostResponse.attachments).sort(),
  ['media-api:media-new', 'media-cache:media-new'],
  'a committed stack whose response was lost must be recognized as success',
);

const stackCreateFailure = stackMembershipFixture({ creating: true, failUpsertBeforeCommit: true });
await assert.rejects(
  stackCreateFailure.context.reconcileStackMembership(
    stackCreateFailure.updated,
    null,
    stackCreateFailure.operation,
  ),
  /stack metadata write denied/,
);
assert.equal(stackCreateFailure.catalog(), null);
assert.deepEqual(Array.from(stackCreateFailure.attachments), []);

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
  [
    'containers.docker',
    'purge_managed_volumes',
    {
      id: 'media-app',
      volumes: [{ name: 'config', mount_path: '/config' }],
      confirmation: 'PURGE MANAGED VOLUMES media-app',
    },
  ],
  [
    'containers.podman',
    'purge_managed_volumes',
    {
      id: 'media-app',
      volumes: [{ name: 'config', mount_path: '/config' }],
      confirmation: 'PURGE MANAGED VOLUMES media-app',
    },
  ],
  [
    'containers.docker',
    'set_managed_volume_compression',
    { id: 'media-app', volumes: [{ name: 'config', btrfs_compression: 'zstd' }] },
  ],
  [
    'containers.docker',
    'recompress_managed_volume',
    { id: 'media-app', volumes: [{ name: 'config', btrfs_compression: 'zstd' }] },
  ],
  [
    'containers.podman',
    'set_managed_volume_compression',
    { id: 'media-app', volumes: [{ name: 'config', btrfs_compression: 'zstd' }] },
  ],
  [
    'containers.podman',
    'recompress_managed_volume',
    { id: 'media-app', volumes: [{ name: 'config', btrfs_compression: 'zstd' }] },
  ],
  ['storage.format', 'format', { device: 'test-only' }],
]) {
  const protectedOperation = fixture();
  await protectedOperation.context.pluginOperation(plugin, operation, input);
  assert.equal(protectedOperation.confirmations(), 1);
  assert.equal(
    protectedOperation.calls[0].options.headers['x-homekhelper-host-access-token'],
    'opaque-test-token',
  );
}

const deviceStepUp = fixture();
await deviceStepUp.context.pluginOperation(
  'containers.podman',
  'create',
  { id: 'camera-app', devices: [{ host_path: '/dev/video0', read_only: true }] },
  { deviceGrant: 'opaque-device-scoped-token' },
);
assert.equal(deviceStepUp.confirmations(), 0, 'device access uses its separate scoped modal');
assert.equal(
  deviceStepUp.calls[0].options.headers['x-homekhelper-container-device-grant'],
  'opaque-device-scoped-token',
);
assert.equal(
  deviceStepUp.calls[0].options.headers['x-homekhelper-host-access-token'],
  undefined,
  'global host elevation must never authorize device access',
);

for (const operation of [
  'apply_nat',
  'apply_firewall',
  'rollback_firewall',
  'apply',
  'preflight_apply',
  'disable',
]) {
  const protectedOperation = fixture();
  await protectedOperation.context.pluginOperation('network.external-exposure', operation, {});
  assert.equal(protectedOperation.confirmations(), 1);
  assert.equal(
    protectedOperation.calls[0].options.headers['x-homekhelper-host-access-token'],
    'opaque-test-token',
    `${operation} must carry administrator elevation`,
  );
}
const exposurePlan = fixture();
await exposurePlan.context.pluginOperation('network.external-exposure', 'plan', {});
assert.equal(exposurePlan.confirmations(), 0);
assert.equal(
  exposurePlan.calls[0].options.headers['x-homekhelper-host-access-token'],
  undefined,
  'reviewing an exposure plan must remain read-only',
);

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

function imageUpdateFixture({
  failCandidateStart = false,
  malformedInventory = false,
  failCatalogBeforeCommit = false,
  failCatalogAfterCommit = false,
  initiallyRunning = true,
  unknownState = false,
  failStop = false,
  failRemove = false,
  failVolumeCopy = false,
  failVolumeCopyAfterCommit = false,
  initiallyExists = true,
  runtimeNameCollisionOnCreate = false,
  replaceAfterCreateBeforeInventory = false,
  loseCreateResponse = false,
  replaceCandidateBeforeStart = false,
  proxyPublications = [],
  failProxyApply = false,
} = {}) {
  const events = [];
  const digest = (value) => `registry.example/media@sha256:${value.repeat(64)}`;
  const entry = {
    manifest_version: 1,
    id: 'media-app',
    name: 'Media app',
    runtime: 'docker',
    description: 'Fixture workload',
    package: {
      format_version: 1,
      image: digest('a'),
      deployment: {
        ports: [{ host_port: 8096, container_port: 8096, protocol: 'tcp' }],
        volumes: [
          {
            name: 'config',
            mount_path: '/config',
            read_only: false,
            storage_root: 'fast-btrfs',
            btrfs_compression: 'zstd',
          },
        ],
        networks: [{ name: 'media-private', exposure: 'internal' }],
      },
    },
  };
  const initialPorts = entry.package.deployment.ports
    .filter((port) => port.host_port)
    .map((port) => ({ ...port }));
  const containers = new Map();
  if (initiallyExists) {
    containers.set(entry.id, {
      runtimeId: 'a'.repeat(64),
      image: entry.package.image,
      ports: initialPorts,
      running: initiallyRunning,
      writableLayer: 'original-writable-layer',
    });
  }
  const state = {};
  for (const property of ['image', 'ports', 'running', 'writableLayer', 'runtimeId']) {
    Object.defineProperty(state, property, {
      get: () => containers.get(entry.id)?.[property],
    });
  }
  Object.defineProperty(state, 'exists', { get: () => containers.has(entry.id) });
  let transactionId = 0;
  let catalogEntry = JSON.parse(JSON.stringify(entry));
  let candidateStartFailurePending = failCandidateStart;
  let replaceCreatedRuntimeBeforeInventory = false;
  let catalogFailurePending = failCatalogBeforeCommit || failCatalogAfterCommit;
  let proxyFailurePending = failProxyApply;
  const currentProxyPublications = JSON.parse(JSON.stringify(proxyPublications));
  const committedVolumeCopies = [];
  const context = vm.createContext({
    URL,
    crypto: {
      randomUUID: () => `00000000-0000-4000-8000-${String(++transactionId).padStart(12, '0')}`,
    },
    parseRuntimeContainerNames: parserContext.parseRuntimeContainerNames,
    parseRuntimeContainerState: parserContext.parseRuntimeContainerState,
    parseRuntimeNetworkNamesStrict: parserContext.parseRuntimeNetworkNamesStrict,
    runtimeNameForDeployment: (deployment) =>
      typeof deployment?.runtime_name === 'string' && deployment.runtime_name.trim()
        ? deployment.runtime_name.trim()
        : null,
    runtimeTargetInput: (workloadId, runtimeName = null) => ({
      id: workloadId,
      ...(runtimeName ? { runtime_name: runtimeName } : {}),
    }),
    runtimeTargetInputForEntry: (entry) => ({
      id: entry?.id,
      ...(entry?.package?.deployment?.runtime_name
        ? { runtime_name: entry.package.deployment.runtime_name }
        : {}),
    }),
    runtimeContainerIdentityForWorkload: (result, workloadId, runtimeName = null) => {
      const targetName = runtimeName || workloadId;
      let inventory;
      try {
        inventory = JSON.parse(result.output || '[]');
      } catch {
        throw new Error('Runtime returned malformed container inventory.');
      }
      const records = inventory.filter((record) =>
        (Array.isArray(record.Names) ? record.Names : [record.Names]).some(
          (name) => String(name).replaceAll('/', '') === targetName,
        ),
      );
      if (records.length > 1) throw new Error(`duplicate runtime identity for ${targetName}`);
      return records.length
        ? { expected_runtime_id: records[0].ID, runtimeState: records[0].State }
        : null;
    },
    visiblePluginIds: new Set([
      'storage.core',
      ...(proxyPublications.length ? ['vpn.reverse-proxy', 'vpn.reverse-proxy.caddy'] : []),
    ]),
    confirmAdministratorElevation: async () => {},
    errorMessage: (error, fallback) => error?.message || fallback,
    pluginOperation: async (plugin, operation, input) => {
      events.push({ plugin, operation, input });
      if (plugin === 'vpn.reverse-proxy' && operation === 'list') {
        return JSON.parse(JSON.stringify(currentProxyPublications));
      }
      if (plugin === 'vpn.reverse-proxy' && operation === 'upsert') {
        const index = currentProxyPublications.findIndex(
          (publication) => publication.id === input.id,
        );
        if (index < 0) currentProxyPublications.push(JSON.parse(JSON.stringify(input)));
        else currentProxyPublications[index] = JSON.parse(JSON.stringify(input));
        return input;
      }
      if (plugin === 'vpn.reverse-proxy.caddy' && operation === 'apply') {
        if (proxyFailurePending) {
          proxyFailurePending = false;
          throw new Error('injected Caddy apply failure');
        }
        return { applied: true };
      }
      if (plugin === 'storage.core' && operation === 'copy_managed_volume') {
        if (failVolumeCopy) throw new Error('volume copy failed');
        if (failVolumeCopyAfterCommit) {
          committedVolumeCopies.push(JSON.parse(JSON.stringify(input)));
          throw new Error('copy response lost after commit');
        }
        return {
          ...input,
          target_subvolume_uuid: '123e4567-e89b-42d3-a456-426614174000',
          source_retained: true,
        };
      }
      if (plugin === 'storage.core' && operation === 'rollback_managed_volume_copy') {
        if (containers.has(input.container)) {
          throw new Error('remove the workload before rolling back its managed volume copy');
        }
        return { already_rolled_back: false, source_retained: true };
      }
      if (plugin === 'storage.core' && operation === 'recover_managed_volume_copies') {
        if (containers.has(input.container)) {
          throw new Error(
            'remove the workload before recovering interrupted managed-volume copies',
          );
        }
        return { recovered: 0 };
      }
      if (plugin === 'apps.core' && operation === 'list_catalog') return [catalogEntry];
      if (plugin === 'apps.core' && operation === 'upsert_catalog') {
        if (catalogFailurePending && failCatalogBeforeCommit) {
          catalogFailurePending = false;
          throw new Error('catalog write denied');
        }
        catalogEntry = JSON.parse(JSON.stringify(input));
        if (catalogFailurePending && failCatalogAfterCommit) {
          catalogFailurePending = false;
          throw new Error('catalog response lost after commit');
        }
        return input;
      }
      if (operation === 'list') {
        if (replaceCreatedRuntimeBeforeInventory && containers.has(entry.id)) {
          containers.get(entry.id).runtimeId = 'c'.repeat(64);
          replaceCreatedRuntimeBeforeInventory = false;
        }
        const records = [...containers.entries()].map(([id, container]) => ({
          ID: container.runtimeId,
          Names: `/${id}`,
          State: container.running ? 'running' : 'created',
        }));
        return {
          output: malformedInventory
            ? '{broken'
            : JSON.stringify(
                unknownState && containers.has(entry.id)
                  ? records.map((record) =>
                      record.Names === `/${entry.id}` ? { ...record, State: 'restarting' } : record,
                    )
                  : records,
              ),
        };
      }
      if (operation === 'list_networks') return { output: '[{"Name":"media-private"}]' };
      const runtimeTarget = input.runtime_name || input.id;
      if (operation === 'start' && replaceCandidateBeforeStart && containers.has(runtimeTarget)) {
        containers.get(runtimeTarget).runtimeId = 'c'.repeat(64);
        replaceCandidateBeforeStart = false;
      }
      if (
        ['start', 'stop', 'remove', 'rename', 'connect_network', 'disconnect_network'].includes(
          operation,
        ) &&
        input.expected_runtime_id
      ) {
        const container = containers.get(runtimeTarget);
        if (!container || container.runtimeId !== input.expected_runtime_id) {
          throw new Error('runtime identity changed before mutation');
        }
        if (
          input.expected_runtime_state &&
          (container.running ? 'running' : 'stopped') !== input.expected_runtime_state
        ) {
          throw new Error('runtime state changed before mutation');
        }
      }
      if (operation === 'stop') {
        const container = containers.get(runtimeTarget);
        if (!container) throw new Error('container missing');
        if (failStop) {
          failStop = false;
          throw new Error('stop response failed');
        }
        container.running = false;
        return {};
      }
      if (operation === 'remove') {
        if (!containers.has(runtimeTarget)) throw new Error('container missing');
        if (failRemove) {
          failRemove = false;
          throw new Error('remove response failed');
        }
        containers.delete(runtimeTarget);
        return {};
      }
      if (operation === 'rename') {
        const container = containers.get(runtimeTarget);
        if (!container || containers.has(input.new_id))
          throw new Error('container rename rejected');
        containers.delete(runtimeTarget);
        containers.set(input.new_id, container);
        return {};
      }
      if (operation === 'create') {
        if (runtimeNameCollisionOnCreate && !containers.has(runtimeTarget)) {
          containers.set(runtimeTarget, {
            runtimeId: 'c'.repeat(64),
            image: input.image,
            ports: input.ports,
            running: true,
            writableLayer: 'concurrent-workload-layer',
          });
        }
        if (containers.has(runtimeTarget)) throw new Error('container name is already taken');
        containers.set(runtimeTarget, {
          runtimeId: 'b'.repeat(64),
          image: input.image,
          ports: input.ports,
          running: false,
          writableLayer: 'candidate-writable-layer',
        });
        replaceCreatedRuntimeBeforeInventory = replaceAfterCreateBeforeInventory;
        events.at(-1).volumes = input.volumes;
        if (loseCreateResponse) throw new Error('create response lost after runtime mutation');
        return { output: 'b'.repeat(64) };
      }
      if (operation === 'start') {
        const container = containers.get(runtimeTarget);
        if (!container) throw new Error('container missing');
        if (
          candidateStartFailurePending &&
          (container.image !== entry.package.image ||
            JSON.stringify(container.ports) !== JSON.stringify(initialPorts))
        ) {
          candidateStartFailurePending = false;
          throw new Error('candidate health startup failed');
        }
        container.running = true;
        return {};
      }
      if (operation === 'restart') {
        const container = containers.get(runtimeTarget);
        if (!container) throw new Error('container missing');
        container.running = true;
        return {};
      }
      return {};
    },
  });
  vm.runInContext(imageUpdate, context);
  return {
    context,
    digest,
    entry,
    withImage: (image) => {
      const updated = JSON.parse(JSON.stringify(entry));
      updated.package.image = image;
      return updated;
    },
    events,
    committedVolumeCopies,
    state,
    proxyPublications: () => JSON.parse(JSON.stringify(currentProxyPublications)),
    catalog: () => catalogEntry,
  };
}

const imageSuccess = imageUpdateFixture();
const updated = await imageSuccess.context.updateCatalogWorkloadWithRollback(
  imageSuccess.entry,
  imageSuccess.withImage(imageSuccess.digest('b')),
  'containers.docker',
);
assert.equal(imageSuccess.state.exists, true);
assert.equal(imageSuccess.state.running, true);
assert.equal(imageSuccess.state.image, imageSuccess.digest('b'));
assert.equal(imageSuccess.state.writableLayer, 'candidate-writable-layer');
assert.equal(updated.package.image, imageSuccess.digest('b'));
const oldRuntimeMutations = imageSuccess.events.filter((event) =>
  ['stop', 'rename', 'remove'].includes(event.operation),
);
assert.deepEqual(
  oldRuntimeMutations.map((event) => event.input.expected_runtime_id),
  ['a'.repeat(64), 'a'.repeat(64), 'a'.repeat(64)],
  'stop, rename, and removal of the previous runtime instance are pinned to its captured full ID',
);
assert.deepEqual(
  oldRuntimeMutations.map((event) => event.input.expected_runtime_state),
  ['running', 'stopped', 'stopped'],
  'each old-instance mutation is pinned to the lifecycle state expected immediately before it',
);
const successRename = imageSuccess.events.find((event) => event.operation === 'rename');
const successCreate = imageSuccess.events.find((event) => event.operation === 'create');
const successStart = imageSuccess.events.find((event) => event.operation === 'start');
const successRemove = imageSuccess.events.find((event) => event.operation === 'remove');
assert.ok(successRename && successCreate && successStart && successRemove);
assert.ok(
  imageSuccess.events.indexOf(successRename) < imageSuccess.events.indexOf(successCreate) &&
    imageSuccess.events.indexOf(successCreate) < imageSuccess.events.indexOf(successStart) &&
    imageSuccess.events.indexOf(successStart) < imageSuccess.events.indexOf(successRemove),
  'the old container is retained until the candidate starts successfully',
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(imageSuccess.events.find((event) => event.operation === 'create').input.volumes),
  ),
  imageSuccess.entry.package.deployment.volumes,
);
const appleInput = imageSuccess.context.catalogWorkloadCreateInput(
  {
    ...imageSuccess.entry,
    runtime: 'apple_container',
    package: {
      ...imageSuccess.entry.package,
      deployment: {
        ...imageSuccess.entry.package.deployment,
        secret_environment: [{ environment: 'API_TOKEN', secret_ref: 'editor-token' }],
        ports: [
          { host_port: null, container_port: 3000, protocol: 'tcp' },
          { host_port: 8443, container_port: 443, protocol: 'tcp' },
        ],
        networks: [
          { name: 'frontend-private', exposure: 'internal' },
          { name: 'backend-private', exposure: 'internal' },
        ],
      },
    },
  },
  imageSuccess.digest('c'),
);
assert.deepEqual(JSON.parse(JSON.stringify(appleInput)), {
  id: 'media-app',
  image: imageSuccess.digest('c'),
  ports: [{ host_port: 8443, container_port: 443, protocol: 'tcp' }],
  volumes: imageSuccess.entry.package.deployment.volumes,
  devices: [],
  secret_environment: [{ environment: 'API_TOKEN', secret_ref: 'editor-token' }],
  command: [],
  networks: ['frontend-private', 'backend-private'],
});
const successCatalogWrite = imageSuccess.events.findIndex(
  (event) => event.operation === 'upsert_catalog',
);
assert.ok(
  successCatalogWrite > imageSuccess.events.indexOf(successStart) &&
    successCatalogWrite < imageSuccess.events.indexOf(successRemove),
  'the catalog advances after the replacement starts and before the old container is discarded',
);

const deploymentEdit = imageUpdateFixture();
const revisedDefinition = deploymentEdit.withImage(deploymentEdit.entry.package.image);
revisedDefinition.package.deployment.ports[0].host_port = 8097;
revisedDefinition.package.deployment.volumes[0].read_only = true;
await deploymentEdit.context.updateCatalogWorkloadWithRollback(
  deploymentEdit.entry,
  revisedDefinition,
  'containers.docker',
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(deploymentEdit.events.find((event) => event.operation === 'create').input.ports),
  ),
  [{ host_port: 8097, container_port: 8096, protocol: 'tcp' }],
  'deployment edits recreate the container with the revised published ports',
);
assert.equal(
  deploymentEdit.catalog().package.deployment.volumes[0].read_only,
  true,
  'deployment edits persist the updated catalog definition after replacement',
);

const storageRootEdit = imageUpdateFixture();
const movedDefinition = storageRootEdit.withImage(storageRootEdit.entry.package.image);
movedDefinition.package.deployment.volumes[0].storage_root = 'archive-btrfs';
await storageRootEdit.context.updateCatalogWorkloadWithRollback(
  storageRootEdit.entry,
  movedDefinition,
  'containers.docker',
);
const copyEvent = storageRootEdit.events.find((event) => event.operation === 'copy_managed_volume');
assert.equal(copyEvent.plugin, 'storage.core');
assert.equal(copyEvent.input.source_root, 'fast-btrfs');
assert.equal(copyEvent.input.target_root, 'archive-btrfs');
const backupRenameEvent = storageRootEdit.events.find((event) => event.operation === 'rename');
assert.ok(backupRenameEvent, 'the old workload is renamed before its source volume is copied');
assert.equal(
  copyEvent.input.stopped_container,
  backupRenameEvent.input.new_id,
  'the volume copy is bound to the stopped rollback container holding the source mount',
);
assert.equal(
  copyEvent.input.confirmation,
  `COPY MANAGED VOLUME media-app/config FROM fast-btrfs TO archive-btrfs WITH STOPPED CONTAINER ${backupRenameEvent.input.new_id}`,
  'the explicit copy confirmation includes the rollback container protected by the helper lock',
);
assert.ok(
  storageRootEdit.events.indexOf(backupRenameEvent) < storageRootEdit.events.indexOf(copyEvent),
  'the rollback container must be renamed before the copy request names it',
);
assert.equal(
  storageRootEdit.events.some((event) => event.operation === 'rollback_managed_volume_copy'),
  false,
  'a successful workload replacement retains the copied destination and does not invoke rollback',
);
assert.ok(
  storageRootEdit.events.indexOf(copyEvent) <
    storageRootEdit.events.findIndex((event) => event.operation === 'create'),
  'the app must be copied before it is recreated against the new storage root',
);

const compressionEdit = imageUpdateFixture({ failCandidateStart: true });
const defaultCompressionDefinition = compressionEdit.withImage(compressionEdit.digest('b'));
delete defaultCompressionDefinition.package.deployment.volumes[0].btrfs_compression;
await assert.rejects(
  compressionEdit.context.updateCatalogWorkloadWithRollback(
    compressionEdit.entry,
    defaultCompressionDefinition,
    'containers.docker',
  ),
  /candidate health startup failed.*previous workload.*restored/,
  'a failed replacement restores the old per-volume compression policy',
);
const compressionEvents = compressionEdit.events.filter(
  (event) => event.operation === 'set_managed_volume_compression',
);
assert.deepEqual(
  compressionEvents.map((event) => event.input.volumes[0].btrfs_compression ?? null),
  [null, 'zstd'],
  'clearing a Compose compression choice applies the root default, then restores zstd on rollback',
);
assert.equal(
  compressionEvents[0].input.confirmation,
  'SET MANAGED VOLUME COMPRESSION media-app/config default',
  'resetting a volume compression policy uses an explicit default confirmation',
);
assert.ok(
  compressionEdit.events.findIndex((event) => event.operation === 'rename') <
    compressionEdit.events.indexOf(compressionEvents[0]),
  'the old workload is stopped and renamed before changing its mounted volume policy',
);

const failedAfterVolumeCopy = imageUpdateFixture({ failCandidateStart: true });
const copyThenStartFailure = failedAfterVolumeCopy.withImage(failedAfterVolumeCopy.digest('b'));
copyThenStartFailure.package.deployment.volumes[0].storage_root = 'archive-btrfs';
await assert.rejects(
  failedAfterVolumeCopy.context.updateCatalogWorkloadWithRollback(
    failedAfterVolumeCopy.entry,
    copyThenStartFailure,
    'containers.docker',
  ),
  /candidate health startup failed.*previous workload.*restored/,
  'a replacement startup failure rolls back the receipt-backed destination before restoring the old workload',
);
const volumeRollbackEvent = failedAfterVolumeCopy.events.find(
  (event) => event.operation === 'rollback_managed_volume_copy',
);
assert.deepEqual(JSON.parse(JSON.stringify(volumeRollbackEvent.input)), {
  runtime: 'docker',
  container: 'media-app',
  volume: 'config',
  source_root: 'fast-btrfs',
  target_root: 'archive-btrfs',
  target_subvolume_uuid: '123e4567-e89b-42d3-a456-426614174000',
  confirmation:
    'ROLL BACK MANAGED VOLUME COPY media-app/config FROM fast-btrfs TO archive-btrfs UUID 123e4567-e89b-42d3-a456-426614174000',
});
assert.ok(
  failedAfterVolumeCopy.events.findIndex((event) => event.operation === 'remove') <
    failedAfterVolumeCopy.events.indexOf(volumeRollbackEvent),
  'the candidate is removed before reverting the copied data receipt',
);
const restoreOriginalEventIndex = failedAfterVolumeCopy.events.findIndex(
  (event) => event.operation === 'rename' && event.input.runtime_name?.startsWith('hk-rb-'),
);
const restoreOriginalStartIndex = failedAfterVolumeCopy.events.findIndex(
  (event, index) =>
    index > restoreOriginalEventIndex &&
    event.operation === 'start' &&
    event.input.id === 'media-app',
);
assert.ok(restoreOriginalEventIndex >= 0 && restoreOriginalStartIndex > restoreOriginalEventIndex);
assert.ok(
  failedAfterVolumeCopy.events.indexOf(volumeRollbackEvent) < restoreOriginalEventIndex &&
    restoreOriginalEventIndex < restoreOriginalStartIndex,
  'receipt-backed data rollback runs while the workload ID is absent, before restoring and starting the prior container',
);
assert.equal(failedAfterVolumeCopy.state.image, failedAfterVolumeCopy.digest('a'));
assert.equal(failedAfterVolumeCopy.state.running, true);
assert.equal(failedAfterVolumeCopy.state.writableLayer, 'original-writable-layer');

const failedStorageRootEdit = imageUpdateFixture({ failVolumeCopy: true });
const unavailableTarget = failedStorageRootEdit.withImage(
  failedStorageRootEdit.entry.package.image,
);
unavailableTarget.package.deployment.volumes[0].storage_root = 'archive-btrfs';
await assert.rejects(
  failedStorageRootEdit.context.updateCatalogWorkloadWithRollback(
    failedStorageRootEdit.entry,
    unavailableTarget,
    'containers.docker',
  ),
  /volume copy failed.*previous workload.*restored/,
);
assert.equal(failedStorageRootEdit.state.running, true);
assert.equal(
  failedStorageRootEdit.state.writableLayer,
  'original-writable-layer',
  'a failed storage copy restores the exact original container and writable layer',
);
assert.equal(
  failedStorageRootEdit.events.some((event) => event.operation === 'create'),
  false,
  'a failed storage copy never recreates the old container',
);
assert.ok(
  failedStorageRootEdit.events.some((event) => event.operation === 'recover_managed_volume_copies'),
  'a failed migration asks storage.core to remove only interrupted-copy staging before restoring the app',
);
assert.ok(
  failedStorageRootEdit.events.findIndex(
    (event) => event.operation === 'recover_managed_volume_copies',
  ) <
    failedStorageRootEdit.events.findIndex(
      (event) => event.operation === 'rename' && event.input.runtime_name?.startsWith('hk-rb-'),
    ),
  'interrupted-copy staging recovery runs before the old workload is restored',
);
assert.equal(
  failedStorageRootEdit.events.some((event) => event.operation === 'rollback_managed_volume_copy'),
  false,
  'a failed copy without a returned receipt is never treated as a completed destination eligible for deletion',
);

const lostVolumeCopyResponse = imageUpdateFixture({ failVolumeCopyAfterCommit: true });
const copyResponseLostDefinition = lostVolumeCopyResponse.withImage(
  lostVolumeCopyResponse.digest('b'),
);
copyResponseLostDefinition.package.deployment.volumes[0].storage_root = 'archive-btrfs';
await assert.rejects(
  lostVolumeCopyResponse.context.updateCatalogWorkloadWithRollback(
    lostVolumeCopyResponse.entry,
    copyResponseLostDefinition,
    'containers.docker',
  ),
  /copy response lost after commit.*previous workload.*restored/,
  'a lost copy response restores the original workload without guessing the destination receipt',
);
assert.equal(lostVolumeCopyResponse.state.running, true);
assert.equal(lostVolumeCopyResponse.state.writableLayer, 'original-writable-layer');
assert.equal(lostVolumeCopyResponse.committedVolumeCopies.length, 1);
assert.ok(
  lostVolumeCopyResponse.events.some(
    (event) => event.operation === 'recover_managed_volume_copies',
  ),
  'a response-lost copy runs the helper cleanup for interrupted staging before workload recovery',
);
assert.equal(
  lostVolumeCopyResponse.events.some((event) => event.operation === 'rollback_managed_volume_copy'),
  false,
  'without the returned UUID receipt the app layer must not request deletion of a potentially committed destination',
);

const cancelledBeforeCopy = imageUpdateFixture({ failStop: true });
const cancelledMigration = cancelledBeforeCopy.withImage(cancelledBeforeCopy.entry.package.image);
cancelledMigration.package.deployment.volumes[0].storage_root = 'archive-btrfs';
await assert.rejects(
  cancelledBeforeCopy.context.updateCatalogWorkloadWithRollback(
    cancelledBeforeCopy.entry,
    cancelledMigration,
    'containers.docker',
  ),
  /stop response failed/,
  'a replacement cancelled before data copy does not issue a copy rollback',
);
assert.equal(
  cancelledBeforeCopy.events.some((event) =>
    ['copy_managed_volume', 'rollback_managed_volume_copy'].includes(event.operation),
  ),
  false,
  'no receipt means no destination deletion when replacement stops before the copy phase',
);

const removedManagedVolume = imageUpdateFixture();
const detachedVolume = removedManagedVolume.withImage(removedManagedVolume.entry.package.image);
detachedVolume.package.deployment.volumes = [];
await assert.rejects(
  removedManagedVolume.context.updateCatalogWorkloadWithRollback(
    removedManagedVolume.entry,
    detachedVolume,
    'containers.docker',
  ),
  /cannot be detached/,
);
assert.equal(
  removedManagedVolume.events.some((event) =>
    ['stop', 'remove', 'rename', 'create'].includes(event.operation),
  ),
  false,
  'an installed managed volume cannot be silently detached by editing its app',
);

const deploymentRollback = imageUpdateFixture({ failCandidateStart: true });
const brokenDefinition = deploymentRollback.withImage(deploymentRollback.entry.package.image);
brokenDefinition.package.deployment.ports[0].host_port = 8097;
await assert.rejects(
  deploymentRollback.context.updateCatalogWorkloadWithRollback(
    deploymentRollback.entry,
    brokenDefinition,
    'containers.docker',
  ),
  /previous workload.*restored/,
);
assert.deepEqual(JSON.parse(JSON.stringify(deploymentRollback.state.ports)), [
  { host_port: 8096, container_port: 8096, protocol: 'tcp' },
]);
assert.equal(
  deploymentRollback.catalog().package.deployment.ports[0].host_port,
  8096,
  'a failed deployment edit restores the prior runtime and catalog configuration',
);

const imageRollback = imageUpdateFixture({ failCandidateStart: true });
await assert.rejects(
  imageRollback.context.updateCatalogWorkloadWithRollback(
    imageRollback.entry,
    imageRollback.withImage(imageRollback.digest('b')),
    'containers.docker',
  ),
  /previous workload.*restored/,
);
assert.equal(imageRollback.state.exists, true);
assert.equal(imageRollback.state.running, true);
assert.equal(imageRollback.state.image, imageRollback.digest('a'));
assert.equal(imageRollback.state.writableLayer, 'original-writable-layer');
assert.equal(
  imageRollback.events.some((event) => event.operation === 'upsert_catalog'),
  false,
  'a failed replacement never advances the catalog image',
);

const unsafeInventory = imageUpdateFixture({ malformedInventory: true });
await assert.rejects(
  unsafeInventory.context.updateCatalogWorkloadWithRollback(
    unsafeInventory.entry,
    unsafeInventory.withImage(unsafeInventory.digest('b')),
    'containers.docker',
  ),
  /malformed container inventory/,
);
assert.equal(
  unsafeInventory.events.some((event) =>
    ['stop', 'remove', 'rename', 'create'].includes(event.operation),
  ),
  false,
  'malformed inventory fails closed before replacing a workload',
);

const unknownState = imageUpdateFixture({ unknownState: true });
await assert.rejects(
  unknownState.context.updateCatalogWorkloadWithRollback(
    unknownState.entry,
    unknownState.withImage(unknownState.digest('b')),
    'containers.docker',
  ),
  /not safely understood/,
);
assert.equal(
  unknownState.events.some((event) =>
    ['pull_image', 'stop', 'remove', 'rename'].includes(event.operation),
  ),
  false,
  'an unsupported runtime state is rejected before pulling or mutating',
);

const catalogFailure = imageUpdateFixture({ failCatalogBeforeCommit: true });
await assert.rejects(
  catalogFailure.context.updateCatalogWorkloadWithRollback(
    catalogFailure.entry,
    catalogFailure.withImage(catalogFailure.digest('b')),
    'containers.docker',
  ),
  /catalog write denied.*previous workload.*restored/,
);
assert.equal(catalogFailure.state.image, catalogFailure.digest('a'));
assert.equal(catalogFailure.state.running, true);
assert.equal(catalogFailure.state.writableLayer, 'original-writable-layer');
assert.equal(catalogFailure.catalog().package.image, catalogFailure.digest('a'));

const lostCatalogResponse = imageUpdateFixture({ failCatalogAfterCommit: true });
await assert.rejects(
  lostCatalogResponse.context.updateCatalogWorkloadWithRollback(
    lostCatalogResponse.entry,
    lostCatalogResponse.withImage(lostCatalogResponse.digest('b')),
    'containers.docker',
  ),
  /catalog response lost after commit.*previous workload.*restored/,
);
assert.equal(lostCatalogResponse.state.image, lostCatalogResponse.digest('a'));
assert.equal(lostCatalogResponse.state.running, true);
assert.equal(lostCatalogResponse.state.writableLayer, 'original-writable-layer');
assert.equal(lostCatalogResponse.catalog().package.image, lostCatalogResponse.digest('a'));

const stopFailure = imageUpdateFixture({ failStop: true });
await assert.rejects(
  stopFailure.context.updateCatalogWorkloadWithRollback(
    stopFailure.entry,
    stopFailure.withImage(stopFailure.digest('b')),
    'containers.docker',
  ),
  /stop response failed.*previous workload.*restored/,
);
assert.equal(stopFailure.state.image, stopFailure.digest('a'));
assert.equal(stopFailure.state.running, true);

const removeFailure = imageUpdateFixture({ failRemove: true });
await assert.rejects(
  removeFailure.context.updateCatalogWorkloadWithRollback(
    removeFailure.entry,
    removeFailure.withImage(removeFailure.digest('b')),
    'containers.docker',
  ),
  /remove response failed.*previous workload.*restored/,
);
assert.equal(removeFailure.state.exists, true);
assert.equal(removeFailure.state.image, removeFailure.digest('a'));
assert.equal(removeFailure.state.running, true);
assert.equal(removeFailure.state.writableLayer, 'original-writable-layer');
assert.equal(
  removeFailure.events.filter((event) => event.operation === 'remove').length,
  2,
  'a refused backup cleanup removes the candidate and restores the original container',
);
assert.equal(
  removeFailure.events.filter((event) => event.operation === 'create').length,
  1,
  'the candidate is created once; the old workload is restored by rename',
);

const stoppedWorkload = imageUpdateFixture({ initiallyRunning: false });
await stoppedWorkload.context.updateCatalogWorkloadWithRollback(
  stoppedWorkload.entry,
  stoppedWorkload.withImage(stoppedWorkload.digest('b')),
  'containers.docker',
);
assert.equal(stoppedWorkload.state.image, stoppedWorkload.digest('b'));
assert.equal(stoppedWorkload.state.running, false);
assert.equal(stoppedWorkload.state.writableLayer, 'candidate-writable-layer');
assert.equal(
  stoppedWorkload.events.some((event) => event.operation === 'start' || event.operation === 'stop'),
  false,
  'a deliberately stopped workload remains stopped after an update',
);

const downloadCalls = [];
let downloadedBlob;
let clickedLink;
let revokedUrl;
const downloadSize = 2 * 1024 * 1024 + 37;
const downloadContext = vm.createContext({
  atob,
  Blob: class {
    constructor(parts) {
      this.parts = parts;
    }
  },
  URL: {
    createObjectURL(blob) {
      downloadedBlob = blob;
      return 'blob:test-download';
    },
    revokeObjectURL(url) {
      revokedUrl = url;
    },
  },
  document: {
    createElement(tag) {
      assert.equal(tag, 'a');
      clickedLink = { click() {} };
      return clickedLink;
    },
  },
  window: {
    setTimeout(callback) {
      callback();
    },
  },
  toast() {},
  fileOperation: async (_operation, input) => {
    downloadCalls.push(input);
    const count = Math.min(1024 * 1024, downloadSize - input.offset);
    return {
      base64: Buffer.alloc(count, input.offset / (1024 * 1024)).toString('base64'),
      size: downloadSize,
      next_offset: input.offset + count,
    };
  },
});
vm.runInContext(download, downloadContext);
await downloadContext.downloadManagedFile('exports/photos.zip', 'photos.zip');
assert.deepEqual(
  downloadCalls.map(({ offset, limit }) => [offset, limit]),
  [
    [0, 1024 * 1024],
    [1024 * 1024, 1024 * 1024],
    [2 * 1024 * 1024, 1024 * 1024],
  ],
);
assert.deepEqual(
  Array.from(downloadedBlob.parts, (chunk) => chunk.length),
  [1024 * 1024, 1024 * 1024, 37],
);
assert.equal(clickedLink.download, 'photos.zip');
assert.equal(clickedLink.href, 'blob:test-download');
assert.equal(revokedUrl, 'blob:test-download');

const mediaCalls = [];
const mediaContext = vm.createContext({
  Blob,
  Uint8Array,
  atob,
  fileOperation: async (_operation, input) => {
    mediaCalls.push(input);
    const data = Buffer.from('media-preview');
    return {
      base64: data.toString('base64'),
      size: data.length,
      next_offset: input.offset + data.length,
    };
  },
});
vm.runInContext(managedMedia, mediaContext);
assert.equal(mediaContext.managedMediaDescriptor('Holiday.PNG').kind, 'image');
assert.equal(mediaContext.managedMediaDescriptor('Holiday.PNG').mime, 'image/png');
assert.equal(mediaContext.managedMediaDescriptor('clip.webm').kind, 'video');
assert.equal(mediaContext.managedMediaDescriptor('clip.webm').mime, 'video/webm');
assert.equal(mediaContext.managedMediaDescriptor('voice.ogg').kind, 'audio');
assert.equal(mediaContext.managedMediaDescriptor('voice.ogg').mime, 'audio/ogg');
assert.equal(mediaContext.managedMediaDescriptor('manual.PDF').kind, 'pdf');
assert.equal(mediaContext.managedMediaDescriptor('manual.PDF').mime, 'application/pdf');
assert.equal(mediaContext.managedMediaDescriptor('unsafe.svg'), null);
const mediaBlob = await mediaContext.readManagedMediaBlob('media/clip.webm', {
  kind: 'video',
  mime: 'video/webm',
});
assert.equal(mediaBlob.type, 'video/webm');
assert.equal(mediaBlob.size, Buffer.byteLength('media-preview'));
await assert.rejects(
  mediaContext.readManagedMediaBlob('documents/not-a-pdf.pdf', {
    kind: 'pdf',
    mime: 'application/pdf',
  }),
  /valid PDF header/,
  'a renamed HTML or text file must not be sent to the PDF renderer',
);
assert.deepEqual(
  mediaCalls.map(({ offset, limit }) => [offset, limit]),
  [
    [0, 1024 * 1024],
    [0, 1024 * 1024],
  ],
);
const pdfElements = [];
const makePdfElement = (tagName) => {
  const element = {
    tagName,
    children: [],
    attributes: {},
    setAttribute(name, value) {
      this.attributes[name] = String(value);
    },
    append(...children) {
      this.children.push(...children);
    },
    replaceChildren(...children) {
      this.children = [...children];
    },
    addEventListener() {},
  };
  pdfElements.push(element);
  return element;
};
const pdfPreviewContext = vm.createContext({
  Blob,
  Uint8Array,
  atob,
  URL: { createObjectURL: () => 'blob:pdf-preview', revokeObjectURL() {} },
  document: { createElement: makePdfElement },
  displayBytes: (size) => `${size} B`,
  errorMessage: (_error, fallback) => fallback,
  fileOperation: async (_operation, input) => ({
    base64: Buffer.from('%PDF-fixture').toString('base64'),
    size: Buffer.byteLength('%PDF-fixture'),
    next_offset: input.offset + Buffer.byteLength('%PDF-fixture'),
  }),
});
vm.runInContext(managedMedia, pdfPreviewContext);
vm.runInContext(mediaPreviewRenderer, pdfPreviewContext);
const validPdfBlob = await pdfPreviewContext.readManagedMediaBlob('documents/manual.pdf', {
  kind: 'pdf',
  mime: 'application/pdf',
});
assert.equal(validPdfBlob.type, 'application/pdf');
const pdfDialog = {
  open: false,
  children: [],
  attributes: {},
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  },
  replaceChildren(...children) {
    this.children = [...children];
  },
  showModal() {
    this.open = true;
  },
  append(...children) {
    this.children.push(...children);
  },
  addEventListener() {},
};
await pdfPreviewContext.renderManagedMediaPreview(pdfDialog, 'documents/manual.pdf', 'manual.pdf', {
  kind: 'pdf',
  mime: 'application/pdf',
});
const pdfObject = pdfElements.find((element) => element.tagName === 'object');
assert.ok(pdfObject, 'PDF preview must use a browser document object, not executable HTML');
assert.equal(pdfObject.type, 'application/pdf');
assert.equal(pdfObject.data, 'blob:pdf-preview');
assert.equal(pdfObject.children[0].download, 'manual.pdf');
assert.equal(pdfDialog.attributes['aria-labelledby'], 'file-editor-title');
assert.equal(
  pdfDialog.children.find((element) => element.tagName === 'p').attributes['aria-live'],
  'polite',
);
const csvContext = vm.createContext({
  TextDecoder,
  Uint8Array,
  atob,
  fileOperation: async (_operation, input) => {
    const content = 'Name,Note\r\nAda,"first line\nand ""quoted"""\r\nGrace,Compiler\r\n';
    const bytes = Buffer.from(content);
    const chunk = bytes.subarray(input.offset, input.offset + input.limit);
    return {
      base64: chunk.toString('base64'),
      size: bytes.length,
      next_offset: input.offset + chunk.length,
    };
  },
});
vm.runInContext(csvPreview, csvContext);
const csvText = await csvContext.readManagedCsvText('reports/people.csv');
const csvTable = csvContext.parseCsvPreview(csvText);
assert.deepEqual(JSON.parse(JSON.stringify(csvTable.rows)), [
  ['Name', 'Note'],
  ['Ada', 'first line\nand "quoted"'],
  ['Grace', 'Compiler'],
]);
assert.equal(csvTable.truncated, false);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(csvContext.parseCsvPreview('Name\tRole\nAda\tEngineer\n', 1000, 100, '\t').rows),
  ),
  [
    ['Name', 'Role'],
    ['Ada', 'Engineer'],
  ],
);
assert.equal(csvContext.parseCsvPreview('A,B\n1,2\n', 1).truncated, true);
assert.throws(() => csvContext.parseCsvPreview('Name,Note\n"unfinished'), /unclosed quoted field/);
assert.throws(() => csvContext.parseCsvPreview('a,b,c', 10, 2), /up to 2 columns/);
const oversizedMediaContext = vm.createContext({
  Blob,
  Uint8Array,
  atob,
  fileOperation: async () => ({ size: 64 * 1024 * 1024 + 1, base64: '', next_offset: 0 }),
});
vm.runInContext(managedMedia, oversizedMediaContext);
await assert.rejects(
  oversizedMediaContext.readManagedMediaBlob('media/huge.mp4', {
    kind: 'video',
    mime: 'video/mp4',
  }),
  /limited to 64 MiB/,
);
const malformedMediaContext = vm.createContext({
  Blob,
  Uint8Array,
  atob,
  fileOperation: async () => ({
    size: 1,
    base64: Buffer.from('too long').toString('base64'),
    next_offset: 8,
  }),
});
vm.runInContext(managedMedia, malformedMediaContext);
await assert.rejects(
  malformedMediaContext.readManagedMediaBlob('media/bad.png', {
    kind: 'image',
    mime: 'image/png',
  }),
  /invalid preview chunk/,
);
const treeContext = vm.createContext({
  humanizeField: (value) => value.replaceAll('_', ' '),
  simpleOperationExample: (value) =>
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.values(value).every(
      (item) => item === null || ['string', 'number', 'boolean'].includes(typeof item),
    ),
});
vm.runInContext(pluginComponentTree, treeContext);
const sanitizedTree = treeContext.sanitizePluginComponentTree({
  type: 'card',
  title: 'Storage status',
  style: 'position:fixed',
  children: [
    { type: 'text', text: '<img src=x onerror=alert(1)>', html: true },
    {
      type: 'form',
      title: 'Refresh',
      operation: 'refresh',
      submit_label: 'Check now',
      fields: [
        {
          name: 'root',
          type: 'select',
          value: 'main',
          options: [{ label: 'Main', value: 'main' }],
        },
        { name: 'deep_scan', type: 'checkbox', value: true },
      ],
    },
    { type: 'tabs', items: [{ label: 'Details', children: [{ type: 'badge', text: 'Ready' }] }] },
  ],
});
assert.equal(sanitizedTree.title, 'Storage status');
assert.equal('style' in sanitizedTree, false);
assert.equal(sanitizedTree.children[0].text, '<img src=x onerror=alert(1)>');
assert.equal('html' in sanitizedTree.children[0], false);
assert.equal(sanitizedTree.children[1].fields[1].value, true);
assert.throws(
  () =>
    treeContext.sanitizePluginComponentTree({ type: 'raw_html', html: '<script>bad()</script>' }),
  /type is not supported/,
);
assert.throws(
  () =>
    treeContext.sanitizePluginComponentTree({
      type: 'button',
      label: 'Run',
      operation: '../remove',
    }),
  /invalid operation identifier/,
);
let deepTree = { type: 'text', text: 'deep' };
for (let depth = 0; depth < 12; depth += 1) deepTree = { type: 'stack', children: [deepTree] };
assert.throws(() => treeContext.sanitizePluginComponentTree(deepTree), /nesting limit/);
const pluginCalls = [];
const rendererContext = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  errorMessage: (_error, fallback) => fallback,
  humanizeField: (value) => value.replaceAll('_', ' '),
  pluginOperation: async (pluginId, operation, input) => {
    pluginCalls.push([pluginId, operation, input]);
    return { completed: true };
  },
  simpleOperationExample: treeContext.simpleOperationExample,
});
vm.runInContext(
  `${pluginComponentTree}\n${pluginComponentRenderer}\n${pluginResultRenderer}`,
  rendererContext,
);
const renderedTree = rendererContext.renderPluginComponentTree(
  {
    type: 'stack',
    children: [
      { type: 'text', text: '<script>must stay text</script>' },
      {
        type: 'button',
        label: 'Refresh',
        operation: 'refresh',
        input: { root: 'main' },
        onclick: 'alert(1)',
      },
    ],
  },
  'example.plugin',
);
assert.equal(renderedTree.tagName, 'SECTION');
assert.equal(renderedTree.children[0].textContent, '<script>must stay text</script>');
const actionButton = renderedTree.children[1].children[0];
assert.equal(actionButton.textContent, 'Refresh');
await actionButton.onclick();
assert.equal(pluginCalls.length, 1);
assert.deepEqual(JSON.parse(JSON.stringify(pluginCalls[0])), [
  'example.plugin',
  'refresh',
  { root: 'main' },
]);
const renderedForm = rendererContext.renderPluginComponentTree(
  {
    type: 'form',
    operation: 'set_policy',
    submit_label: 'Apply',
    fields: [
      { name: 'quota', label: 'Quota', type: 'number', value: 3 },
      { name: 'enabled', label: 'Enabled', type: 'checkbox', value: false },
    ],
  },
  'example.plugin',
);
const formInputs = renderedForm.children
  .filter((child) => child.tagName === 'LABEL')
  .map((label) => label.children[0]);
const formFeedback = renderedForm.children.at(-1).children[1];
formInputs[0].value = '';
await renderedForm.onsubmit({ preventDefault() {} });
assert.equal(formFeedback.textContent, 'Enter a number for Quota.');
assert.equal(pluginCalls.length, 1, 'an empty numeric field does not invoke the plugin');
assert.equal(formInputs[0].getAttribute('aria-invalid'), 'true');
assert.equal(formInputs[0].getAttribute('aria-describedby'), formFeedback.id);
assert.equal(formInputs[0].focused, true, 'the invalid field receives focus');
formInputs[0].value = '8';
formInputs[1].checked = true;
await renderedForm.onsubmit({ preventDefault() {} });
assert.equal(formInputs[0].getAttribute('aria-invalid'), null);
assert.equal(formInputs[0].getAttribute('aria-describedby'), null);
assert.deepEqual(JSON.parse(JSON.stringify(pluginCalls.at(-1))), [
  'example.plugin',
  'set_policy',
  { quota: 8, enabled: true },
]);
const renderedTabs = rendererContext.renderPluginComponentTree(
  {
    type: 'tabs',
    items: [
      { label: 'Status', children: [{ type: 'text', text: 'Healthy' }] },
      { label: 'Details', children: [{ type: 'text', text: 'Two volumes' }] },
    ],
  },
  'example.plugin',
);
const tabButtons = renderedTabs.children[0];
const tabPanel = renderedTabs.children[1];
assert.equal(tabPanel.children[0].textContent, 'Healthy');
tabButtons.children[1].onclick();
assert.equal(tabButtons.children[0].attributes['aria-selected'], 'false');
assert.equal(tabButtons.children[1].attributes['aria-selected'], 'true');
assert.equal(tabPanel.children[0].textContent, 'Two volumes');

const proxyRoute = {
  id: 'media-external',
  app_id: 'media',
  hostname: 'media.example.test',
  bind_address: '0.0.0.0',
  upstream_port: 8096,
  mode: 'external_tls',
};
const proxyContext = vm.createContext({
  visiblePluginIds: new Set(['vpn.reverse-proxy', 'vpn.reverse-proxy.caddy']),
  pluginOperation: async (plugin, operation, input) => {
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return [proxyRoute];
    if (plugin === 'vpn.reverse-proxy' && operation === 'preflight_replace_if_unchanged') {
      return { ready: true };
    }
    if (plugin === 'vpn.reverse-proxy' && operation === 'upsert') return input;
    if (plugin === 'vpn.reverse-proxy.caddy' && operation === 'apply') return { applied: true };
    throw new Error(`Unexpected proxy operation: ${plugin}/${operation}`);
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(imageUpdate, proxyContext);
const previousDeployment = {
  ports: [
    { host_port: 8096, container_port: 8096, protocol: 'tcp' },
    { host_port: 8123, container_port: 8123, protocol: 'tcp' },
  ],
};
const proxyOperationWithoutRoutes = proxyContext.pluginOperation;
proxyContext.pluginOperation = async (plugin, operation, input) =>
  plugin === 'vpn.reverse-proxy' && operation === 'list'
    ? []
    : proxyOperationWithoutRoutes(plugin, operation, input);
assert.equal(
  (
    await proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
      ports: [{ host_port: 18096, container_port: 8096, protocol: 'tcp' }],
    })
  ).length,
  0,
  'a workload with no existing proxy publication does not synthesize a route',
);
proxyContext.pluginOperation = proxyOperationWithoutRoutes;
const proxyPlan = await proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
  ports: [
    { host_port: 18096, container_port: 8096, protocol: 'tcp' },
    { host_port: 8123, container_port: 8123, protocol: 'tcp' },
  ],
});
assert.deepEqual(JSON.parse(JSON.stringify(proxyPlan)), [
  {
    previous: proxyRoute,
    next: { ...proxyRoute, provider_id: 'vpn.reverse-proxy.caddy', upstream_port: 18096 },
    providerId: 'vpn.reverse-proxy.caddy',
  },
]);
const injectedProxyPreflightEvents = [];
await proxyContext.planCatalogProxyRouteSync(
  'media',
  previousDeployment,
  { ports: [{ host_port: 18096, container_port: 8096, protocol: 'tcp' }] },
  async (plugin, operation, input) => {
    injectedProxyPreflightEvents.push(`${plugin}/${operation}`);
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return [proxyRoute];
    if (plugin === 'vpn.reverse-proxy' && operation === 'preflight_replace_if_unchanged') {
      assert.deepEqual(input.expected, proxyRoute);
      assert.equal(input.next.upstream_port, 18096);
      return { ready: true };
    }
    throw new Error(`Unexpected injected proxy preflight ${plugin}/${operation}`);
  },
);
assert.deepEqual(injectedProxyPreflightEvents, [
  'vpn.reverse-proxy/list',
  'vpn.reverse-proxy/preflight_replace_if_unchanged',
]);
await assert.rejects(
  proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
    ports: [{ host_port: 8123, container_port: 8123, protocol: 'tcp' }],
  }),
  /published port that was removed or made ambiguous/,
  'removing the specific port targeted by a proxy route must fail closed',
);
await assert.rejects(
  proxyContext.planCatalogProxyRouteSync(
    'media',
    {
      ports: [
        { host_port: 8096, container_port: 8096, protocol: 'tcp' },
        { host_port: 8096, container_port: 80, protocol: 'tcp' },
      ],
    },
    { ports: [{ host_port: 8096, container_port: 8096, protocol: 'tcp' }] },
  ),
  /published more than once/,
  'a route already pointing at an ambiguous prior host port must fail closed',
);
await assert.rejects(
  proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
    ports: [
      { host_port: 8096, container_port: 8096, protocol: 'tcp' },
      { host_port: 8096, container_port: 80, protocol: 'tcp' },
    ],
  }),
  /published more than once/,
  'a workload edit must reject a newly ambiguous host port before runtime mutation',
);
const listedProxyOperation = proxyContext.pluginOperation;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') {
    return [{ ...proxyRoute, upstream_port: 8123, provider_id: 'vpn.reverse-proxy.caddy' }];
  }
  return listedProxyOperation(plugin, operation, input);
};
assert.equal(
  (
    await proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
      ports: [
        { host_port: 18096, container_port: 8096, protocol: 'tcp' },
        { host_port: 8123, container_port: 8123, protocol: 'tcp' },
      ],
    })
  ).length,
  0,
  'changing another port must not move a route targeting a different published port',
);
proxyContext.pluginOperation = listedProxyOperation;
proxyContext.visiblePluginIds.add('vpn.reverse-proxy.traefik');
await assert.rejects(
  proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
    ports: [{ host_port: 18096, container_port: 8096, protocol: 'tcp' }],
  }),
  /no recorded provider/,
  'legacy route provider must not be guessed when more than one adapter is installed',
);

const currentPublication = { ...proxyRoute };
let failProxyApplyOnce = true;
const proxyEffects = { applies: 0 };
proxyContext.visiblePluginIds.delete('vpn.reverse-proxy.traefik');
proxyContext.pluginOperation = async (plugin, operation, input) => {
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') return [{ ...currentPublication }];
  if (plugin === 'vpn.reverse-proxy' && operation === 'preflight_replace_if_unchanged') {
    const current = JSON.stringify(currentPublication);
    if (current !== JSON.stringify(input.expected) && current !== JSON.stringify(input.next)) {
      throw new Error('proxy publication changed since the Compose plan');
    }
    return { ready: true };
  }
  if (plugin === 'vpn.reverse-proxy' && operation === 'replace_if_unchanged') {
    const current = JSON.stringify(currentPublication);
    if (current === JSON.stringify(input.next)) return { applied: false };
    if (current !== JSON.stringify(input.expected)) {
      throw new Error('proxy publication changed since the Compose plan');
    }
    Object.keys(currentPublication).forEach((key) => delete currentPublication[key]);
    Object.assign(currentPublication, input.next);
    return { applied: true };
  }
  if (plugin === 'vpn.reverse-proxy.caddy' && operation === 'apply') {
    proxyEffects.applies += 1;
    if (failProxyApplyOnce) {
      failProxyApplyOnce = false;
      throw new Error('provider reload failed');
    }
    return { applied: true };
  }
  throw new Error(`Unexpected proxy operation: ${plugin}/${operation}`);
};
const retryPlan = await proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
  ports: [{ host_port: 18096, container_port: 8096, protocol: 'tcp' }],
});
await assert.rejects(
  proxyContext.applyCatalogProxyRoutePlan(retryPlan),
  /provider reload failed/,
  'a provider failure must be reported after the route is restored',
);
assert.deepEqual(currentPublication, proxyRoute, 'failed apply restores persisted route fields');
assert.equal(
  proxyEffects.applies,
  2,
  'the provider is reapplied to restore its prior configuration',
);
const settledProxyOperation = proxyContext.pluginOperation;
let loseProxyWriteResponseOnce = true;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  if (
    plugin === 'vpn.reverse-proxy' &&
    operation === 'replace_if_unchanged' &&
    input.next.upstream_port === 18096 &&
    loseProxyWriteResponseOnce
  ) {
    loseProxyWriteResponseOnce = false;
    await settledProxyOperation(plugin, operation, input);
    throw new Error('route write response was lost');
  }
  return settledProxyOperation(plugin, operation, input);
};
const lostResponsePlan = await proxyContext.planCatalogProxyRouteSync('media', previousDeployment, {
  ports: [{ host_port: 18096, container_port: 8096, protocol: 'tcp' }],
});
await assert.rejects(
  proxyContext.applyCatalogProxyRoutePlan(lostResponsePlan),
  /route write response was lost/,
  'a lost success response must trigger route restoration as well',
);
assert.deepEqual(
  currentPublication,
  proxyRoute,
  'a committed proxy write with a lost response is restored to its previous value',
);

const composeRouteBefore = [
  {
    id: 'media-app-published',
    app_id: 'media-app',
    hostname: 'media.example.test',
    provider_id: 'vpn.reverse-proxy.caddy',
    upstream_port: 8096,
  },
  {
    id: 'media-app-manual',
    app_id: 'media-app',
    hostname: 'manual-sidecar.example.test',
    provider_id: 'vpn.reverse-proxy.caddy',
    upstream_port: 9443,
  },
  {
    id: 'other-app-route',
    app_id: 'other-app',
    hostname: 'other.example.test',
    provider_id: 'vpn.reverse-proxy.caddy',
    upstream_port: 8096,
  },
];
const composeRouteRollback = imageUpdateFixture({
  proxyPublications: composeRouteBefore,
  failProxyApply: true,
});
const composeRouteUpdate = composeRouteRollback.withImage(composeRouteRollback.entry.package.image);
composeRouteUpdate.package.deployment.ports[0].host_port = 18096;
await assert.rejects(
  composeRouteRollback.context.updateCatalogWorkloadWithRollback(
    composeRouteRollback.entry,
    composeRouteUpdate,
    'containers.docker',
  ),
  /injected Caddy apply failure/,
  'a provider failure aborts a Compose workload update after compensating routes',
);
assert.deepEqual(
  composeRouteRollback.proxyPublications(),
  composeRouteBefore,
  'rollback restores the affected publication and leaves unrelated and manually configured routes intact',
);
assert.equal(composeRouteRollback.state.exists, true);
assert.equal(composeRouteRollback.state.running, true);
assert.deepEqual(
  JSON.parse(JSON.stringify(composeRouteRollback.state.ports)),
  previousDeployment.ports.slice(0, 1),
);
assert.equal(
  composeRouteRollback.catalog().package.deployment.ports[0].host_port,
  8096,
  'proxy failure restores the previous persisted Compose port declaration',
);

const proxyRemovalSource = imageUpdate.slice(
  imageUpdate.indexOf('async function planAppProxyRouteRemoval('),
  imageUpdate.indexOf('async function createCatalogWorkload('),
);
const removalRoutes = [
  { ...proxyRoute, id: 'media-caddy', provider_id: 'vpn.reverse-proxy.caddy' },
  {
    ...proxyRoute,
    id: 'media-traefik',
    provider_id: 'vpn.reverse-proxy.traefik',
    upstream_port: 8097,
  },
  { ...proxyRoute, id: 'other-app-route', app_id: 'other' },
];
const routeRemovalCalls = [];
let failRemovalProviderApply = true;
const routeRemovalContext = vm.createContext({
  visiblePluginIds: new Set([
    'vpn.reverse-proxy',
    'vpn.reverse-proxy.caddy',
    'vpn.reverse-proxy.traefik',
    'network.external-exposure',
  ]),
  pluginOperation: async (plugin, operation, input) => {
    routeRemovalCalls.push([plugin, operation, input]);
    if (plugin === 'network.external-exposure' && operation === 'list') return [];
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return removalRoutes;
    if (plugin === 'vpn.reverse-proxy' && operation === 'remove') {
      const index = removalRoutes.findIndex((item) => item.id === input.id);
      if (index !== -1) removalRoutes.splice(index, 1);
      return { removed: input.id };
    }
    if (plugin === 'vpn.reverse-proxy' && operation === 'upsert') {
      const index = removalRoutes.findIndex((item) => item.id === input.id);
      if (index === -1) removalRoutes.push(input);
      else removalRoutes[index] = input;
      return input;
    }
    if (operation === 'apply') {
      if (failRemovalProviderApply) {
        failRemovalProviderApply = false;
        throw new Error('proxy reload failed');
      }
      return { applied: true };
    }
    throw new Error(`Unexpected proxy removal operation: ${plugin}/${operation}`);
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(proxyRemovalSource, routeRemovalContext);
const appRouteRemovalPlan = await routeRemovalContext.planAppProxyRouteRemoval('media');
assert.equal(appRouteRemovalPlan.length, 2, 'only the removed app’s proxy routes are selected');
assert.deepEqual(
  JSON.parse(JSON.stringify(appRouteRemovalPlan))
    .map((item) => item.providerId)
    .sort(),
  ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'],
  'each route retains its explicitly configured provider',
);
await assert.rejects(
  routeRemovalContext.removeAppProxyRoutePlan(appRouteRemovalPlan),
  /proxy reload failed/,
  'provider reload failure is reported after rollback',
);
assert.deepEqual(
  removalRoutes.map((item) => item.id).sort(),
  ['media-caddy', 'media-traefik', 'other-app-route'],
  'provider reload failure restores all removed app routes and preserves unrelated routes',
);
assert.equal(
  routeRemovalCalls.filter(
    ([plugin, operation]) => plugin === 'vpn.reverse-proxy' && operation === 'remove',
  ).length,
  2,
  'both route rows are removed before provider application',
);
assert.equal(
  routeRemovalCalls.filter(
    ([plugin, operation]) => plugin === 'vpn.reverse-proxy' && operation === 'upsert',
  ).length,
  2,
  'route restoration compensates each route deletion',
);
routeRemovalCalls.length = 0;
await routeRemovalContext.removeAppProxyRoutePlan(appRouteRemovalPlan);
assert.deepEqual(
  removalRoutes.map((item) => item.id),
  ['other-app-route'],
  'successful workload retirement removes its routes and leaves unrelated app routes intact',
);
assert.deepEqual(
  routeRemovalCalls
    .filter(([plugin, operation]) => operation === 'apply')
    .map(([plugin]) => plugin)
    .sort(),
  ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'],
  'each configured proxy provider is applied after route removal',
);

function composeExternalRouteEditFixture() {
  const digest = (value) => `registry.example/web@sha256:${value.repeat(64)}`;
  const previous = {
    manifest_version: 1,
    id: 'demo-web',
    name: 'Web',
    runtime: 'docker',
    description: 'Compose service',
    package: {
      format_version: 1,
      image: digest('a'),
      deployment: {
        ports: [{ host_port: 8080, container_port: 80, protocol: 'tcp' }],
        volumes: [],
        networks: [{ name: 'demo-private', exposure: 'internal' }],
      },
    },
  };
  const next = structuredClone(previous);
  next.package.deployment.ports[0].host_port = 18080;
  const app = {
    id: 'demo-web',
    name: 'Web',
    url: 'https://web.example.test',
    embed_url: null,
    icon: null,
    enabled: true,
  };
  const originalPublications = [
    {
      id: 'demo-web-external',
      app_id: 'demo-web',
      provider_id: 'vpn.reverse-proxy.traefik',
      hostname: 'web.example.test',
      bind_address: '0.0.0.0',
      upstream_port: 8080,
      mode: 'external_tls',
    },
    {
      id: 'manual-other-app',
      app_id: 'other-app',
      provider_id: 'vpn.reverse-proxy.traefik',
      hostname: 'other.example.test',
      bind_address: '100.64.0.2',
      upstream_port: 9443,
      mode: 'vpn_only',
    },
  ];
  let publications = structuredClone(originalPublications);
  let catalog = [structuredClone(previous)];
  let apps = [structuredClone(app)];
  const networkNames = ['demo-private'];
  const containers = new Map([
    [
      previous.id,
      {
        runtimeId: 'a'.repeat(64),
        workloadId: previous.id,
        exists: true,
        running: true,
        image: previous.package.image,
        ports: structuredClone(previous.package.deployment.ports),
        writableLayer: 'compose-original-layer',
      },
    ],
  ]);
  const state = {};
  for (const property of ['exists', 'running', 'image', 'ports', 'writableLayer']) {
    Object.defineProperty(state, property, {
      get: () => containers.get(previous.id)?.[property],
    });
  }
  const events = [];
  let failProviderApply = true;
  let proxyListCalls = 0;
  let editProxyDuringPreflight = false;
  let addProxyDuringPreflight = false;
  const operation = async (plugin, name, input) => {
    events.push({ plugin, operation: name, input: structuredClone(input) });
    const runtimeTarget = input.runtime_name || input.id;
    if (plugin === 'apps.core') {
      if (name === 'list_catalog') return structuredClone(catalog);
      if (name === 'list') return structuredClone(apps);
      if (name === 'list_stacks') return [];
      if (name.startsWith('preflight_')) return { authorized: true };
      if (name === 'upsert_catalog') {
        const index = catalog.findIndex((entry) => entry.id === input.id);
        if (index < 0) catalog.push(structuredClone(input));
        else catalog[index] = structuredClone(input);
        return input;
      }
      return {};
    }
    if (plugin === 'vpn.reverse-proxy') {
      if (name === 'list') {
        proxyListCalls += 1;
        if (editProxyDuringPreflight && proxyListCalls === 2) {
          publications[0].hostname = 'changed-by-another-admin.example.test';
        }
        if (addProxyDuringPreflight && proxyListCalls === 2) {
          publications.push({
            id: 'demo-web-manual',
            app_id: 'demo-web',
            provider_id: 'vpn.reverse-proxy.traefik',
            hostname: 'manual.example.test',
            bind_address: '100.64.0.4',
            upstream_port: 9443,
            mode: 'vpn_only',
          });
        }
        return structuredClone(publications);
      }
      if (name === 'preflight_upsert') return { authorized: true };
      if (name === 'upsert') {
        const index = publications.findIndex((route) => route.id === input.id);
        if (index < 0) publications.push(structuredClone(input));
        else publications[index] = structuredClone(input);
        return input;
      }
      return {};
    }
    if (plugin === 'vpn.reverse-proxy.traefik') {
      if (name === 'preflight_apply') return { authorized: true };
      if (name === 'apply' && failProviderApply) {
        failProviderApply = false;
        throw new Error('injected Traefik apply failure');
      }
      return { applied: true };
    }
    if (plugin === 'containers.docker') {
      if (name === 'list') {
        return {
          output: JSON.stringify(
            [...containers.entries()].map(([id, container]) => ({
              ID: container.runtimeId,
              Names: [id],
              Labels: { 'io.homekhelper.workload-id': container.workloadId },
              State: container.running ? 'running' : 'created',
            })),
          ),
        };
      }
      if (name === 'list_networks') {
        return { output: JSON.stringify(networkNames.map((Name) => ({ Name }))) };
      }
      if (name.startsWith('preflight_')) return { authorized: true };
      if (name === 'stop' || name === 'restart' || name === 'start') {
        const container = containers.get(runtimeTarget);
        if (!container) throw new Error('container missing');
        container.running = name !== 'stop';
        return {};
      }
      if (name === 'remove') {
        containers.delete(runtimeTarget);
        return {};
      }
      if (name === 'rename') {
        const container = containers.get(runtimeTarget);
        if (!container || containers.has(input.new_id)) throw new Error('rename rejected');
        containers.delete(runtimeTarget);
        containers.set(input.new_id, container);
        return {};
      }
      if (name === 'create') {
        containers.set(runtimeTarget, {
          runtimeId: 'b'.repeat(64),
          workloadId: input.id,
          exists: true,
          running: false,
          image: input.image,
          ports: structuredClone(input.ports),
          writableLayer: 'compose-candidate-layer',
        });
        return { output: 'b'.repeat(64) };
      }
      return {};
    }
    throw new Error(`Unexpected Compose edit operation: ${plugin}/${name}`);
  };
  const context = vm.createContext({
    URL,
    AbortController,
    setTimeout,
    clearTimeout,
    crypto: { randomUUID: () => '00000000-0000-4000-8000-000000000001' },
    visiblePluginIds: new Set(['vpn.reverse-proxy', 'vpn.reverse-proxy.traefik', 'storage.core']),
    runtimePluginId: (runtime) => `containers.${runtime}`,
    parseRuntimeContainerNames: parserContext.parseRuntimeContainerNames,
    parseRuntimeContainerState: parserContext.parseRuntimeContainerState,
    parseRuntimeNetworkNamesStrict: parserContext.parseRuntimeNetworkNamesStrict,
    parseRuntimeJsonRecords: parserContext.parseRuntimeJsonRecords,
    errorMessage: (error, fallback) => error?.message || fallback,
    pluginOperation: operation,
  });
  vm.runInContext(
    `${composeDependencyDefinitionsSource}\n${runtimeIdentityParsers}\n${imageUpdate}`,
    context,
  );
  const plan = {
    runtime: 'docker',
    prefix: 'demo',
    actions: [
      {
        id: 'demo-web',
        action: 'update',
        app,
        runtimePresent: true,
        expectedRuntimeId: 'a'.repeat(64),
        runtimeState: 'running',
        previous,
        next,
      },
    ],
    removalCandidates: [],
    previousStack: null,
    nextStack: null,
    catalogSnapshot: [structuredClone(previous)],
    appsSnapshot: [structuredClone(app)],
    stacksSnapshot: [],
    inventorySnapshot: {
      output: JSON.stringify([{ ID: 'a'.repeat(64), Names: ['demo-web'], State: 'running' }]),
    },
    networkSnapshot: ['demo-private'],
  };
  return {
    context,
    plan,
    app,
    previous,
    next,
    state,
    events,
    publications: () => publications,
    simulateConcurrentProxyEdit: () => {
      editProxyDuringPreflight = true;
    },
    simulateConcurrentProxyAddition: () => {
      addProxyDuringPreflight = true;
    },
    originalPublications,
  };
}

const composeRouteEdit = composeExternalRouteEditFixture();
await assert.rejects(
  composeRouteEdit.context.reconcileComposeWorkloads(
    composeRouteEdit.plan,
    new Map(),
    new Set(),
    '',
    new Map(),
  ),
  /injected Traefik apply failure/,
  'a Traefik failure during Compose reconciliation must roll back the edit',
);
assert.deepEqual(
  composeRouteEdit.publications(),
  composeRouteEdit.originalPublications,
  'Compose rollback restores the prior external route and preserves unrelated Traefik routes',
);
assert.equal(composeRouteEdit.state.exists, true);
assert.equal(composeRouteEdit.state.running, true);
assert.deepEqual(
  JSON.parse(JSON.stringify(composeRouteEdit.state.ports)),
  composeRouteEdit.previous.package.deployment.ports,
  'Compose rollback restores the previous published host port',
);
assert.equal(composeRouteEdit.state.writableLayer, 'compose-original-layer');
assert.equal(
  composeRouteEdit.events.some((event) => event.operation === 'create'),
  true,
  'Compose attempted the candidate workload before proxy application failed',
);
assert.equal(
  composeRouteEdit.events.filter(
    (event) => event.plugin === 'vpn.reverse-proxy.traefik' && event.operation === 'apply',
  ).length,
  2,
  'the selected Traefik provider is reapplied after its failed update to restore the prior route',
);

const concurrentComposeRouteEdit = composeExternalRouteEditFixture();
concurrentComposeRouteEdit.simulateConcurrentProxyEdit();
await assert.rejects(
  concurrentComposeRouteEdit.context.reconcileComposeWorkloads(
    concurrentComposeRouteEdit.plan,
    new Map(),
    new Set(),
    '',
    new Map(),
  ),
  /Reverse-proxy route demo-web-external changed during preflight/,
  'Compose rejects a stale proxy route before mutating the workload',
);
assert.equal(
  concurrentComposeRouteEdit.state.image,
  concurrentComposeRouteEdit.previous.package.image,
  'a concurrent proxy edit is detected before replacing the running workload',
);
assert.equal(
  concurrentComposeRouteEdit.publications()[0].hostname,
  'changed-by-another-admin.example.test',
  'Compose leaves the concurrent administrator proxy edit untouched',
);

const concurrentComposeRouteAddition = composeExternalRouteEditFixture();
concurrentComposeRouteAddition.simulateConcurrentProxyAddition();
await assert.rejects(
  concurrentComposeRouteAddition.context.reconcileComposeWorkloads(
    concurrentComposeRouteAddition.plan,
    new Map(),
    new Set(),
    '',
    new Map(),
  ),
  /Reverse-proxy route demo-web-manual changed during preflight/,
  'Compose detects a newly added route for the same app before replacing its workload',
);
assert.equal(
  concurrentComposeRouteAddition.state.image,
  concurrentComposeRouteAddition.previous.package.image,
  'a route-set change aborts workload mutation',
);
assert.ok(
  concurrentComposeRouteAddition.publications().some((route) => route.id === 'demo-web-manual'),
  'Compose leaves the concurrent route untouched for the administrator to review',
);
assert.ok(
  composeRouteEdit.events.findIndex(
    (event) => event.plugin === 'vpn.reverse-proxy' && event.operation === 'preflight_upsert',
  ) < composeRouteEdit.events.findIndex((event) => event.operation === 'stop'),
  'proxy permission and route validation happen before the running workload is stopped',
);

const composePlanContext = vm.createContext({});
composePlanContext.AbortController = AbortController;
composePlanContext.setTimeout = setTimeout;
composePlanContext.clearTimeout = clearTimeout;
vm.runInContext(
  `${catalogProxyRouteSyncSource}\n${catalogPublishedPortsSource}\n${catalogProxyApplySource}\n${stackMatchSource}\n${strictRuntimeParsers}\n${runtimeIdentityParsers}\n${composeSharedVolumePlanning}\n${composeDependencyOrder}\n${composeDependencyDefinitionsSource}\n${composeWorkloadHelpers}\n${composeReconciliation}`,
  composePlanContext,
);
composePlanContext.visiblePluginIds = new Set([
  'vpn.reverse-proxy',
  'vpn.reverse-proxy.caddy',
  'vpn.reverse-proxy.traefik',
]);
composePlanContext.URL = URL;
composePlanContext.errorMessage = (error, fallback) => error?.message || fallback;
const catalogConfirmPrevious = { id: 'media-web', name: 'Old definition' };
const catalogConfirmNext = { id: 'media-web', name: 'New definition' };
let catalogConfirmState = structuredClone(catalogConfirmPrevious);
const catalogConfirmEvents = [];
let loseCatalogWriteResponse = true;
const catalogConfirmInvoke = async (_plugin, operation, input) => {
  catalogConfirmEvents.push(operation);
  if (operation === 'upsert_catalog') {
    if (loseCatalogWriteResponse) {
      loseCatalogWriteResponse = false;
      catalogConfirmState = structuredClone(input);
      throw new Error('catalog write response was lost');
    }
    throw new Error('catalog write did not commit');
  }
  if (operation === 'list_catalog') return [structuredClone(catalogConfirmState)];
  throw new Error(`unexpected catalog confirmation operation ${operation}`);
};
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      await composePlanContext.upsertComposeCatalogAndConfirm(
        catalogConfirmNext,
        catalogConfirmInvoke,
      ),
    ),
  ),
  catalogConfirmNext,
  'a lost catalog write response is accepted only after exact state confirmation',
);
assert.deepEqual(catalogConfirmEvents, ['upsert_catalog', 'list_catalog']);
catalogConfirmEvents.length = 0;
await assert.rejects(
  composePlanContext.upsertComposeCatalogAndConfirm(
    { id: 'media-web', name: 'Uncommitted definition' },
    catalogConfirmInvoke,
  ),
  /catalog write did not commit/,
  'catalog reconciliation keeps reporting a write failure when read-back does not match',
);
assert.deepEqual(catalogConfirmEvents, ['upsert_catalog', 'list_catalog']);
assert.equal(
  composePlanContext.validateComposeLauncherUrl(' https://media.example.test/watch ', 'media-web'),
  'https://media.example.test/watch',
);
assert.throws(
  () =>
    composePlanContext.validateComposeLauncherUrl(
      'https://alice:secret@media.example.test',
      'media-web',
    ),
  /without credentials/,
  'Compose launcher metadata rejects embedded credentials before creating a workload',
);
const composePrevious = {
  manifest_version: 1,
  id: 'media-web',
  name: 'Web',
  runtime: 'docker',
  description: 'old',
  package: {
    format_version: 1,
    image:
      'registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    deployment: {
      volumes: [
        {
          name: 'web-state',
          container_path: '/data',
          storage_root: 'fast',
          btrfs_compression: 'zstd',
        },
      ],
      networks: [],
    },
  },
};
const composeDesired = {
  ...composePrevious,
  description: 'new',
  package: {
    ...composePrevious.package,
    deployment: { volumes: [], networks: [] },
  },
};
const composePlan = composePlanContext.planComposeWorkloadChanges(
  [composeDesired],
  'docker',
  [composePrevious],
  [{ id: 'media-web', name: 'Web', url: 'https://web.example', enabled: true }],
  {
    output: JSON.stringify([{ ID: 'c'.repeat(64), Names: ['media-web'], State: 'running' }]),
  },
  [],
  'media',
  { output: '[]' },
);
assert.equal(
  composePlan.actions[0].action,
  'update',
  'manifest changes are classified in the preview',
);
assert.equal(
  composePlan.actions[0].next.package.deployment.volumes[0].name,
  'web-state',
  'omitted managed volumes are retained',
);
assert.equal(
  composePlan.removalCandidates.length,
  0,
  'no undeclared workloads are removed by the plan',
);
const missingRuntimePlan = composePlanContext.planComposeWorkloadChanges(
  [composeDesired],
  'docker',
  [composePrevious],
  [{ id: 'media-web', name: 'Custom Web', url: 'https://custom.example', enabled: true }],
  { output: '[]' },
  [],
  'media',
  { output: '[]' },
);
assert.equal(missingRuntimePlan.actions[0].action, 'create');
assert.equal(missingRuntimePlan.actions[0].runtimePresent, false);
assert.equal(
  missingRuntimePlan.actions[0].app.url,
  'https://custom.example',
  'a known launcher whose runtime container is missing is planned for repair without replacing its saved URL',
);

const staleRuntimePlan = composePlanContext.planComposeWorkloadChanges(
  [composePrevious],
  'docker',
  [composePrevious, { ...composePrevious, id: 'media-old', name: 'Old service' }],
  [
    { id: 'media-web', name: 'Web', url: 'https://web.example', enabled: true },
    { id: 'media-old', name: 'Old service', url: 'https://old.example', enabled: true },
  ],
  {
    output: JSON.stringify([{ ID: 'd'.repeat(64), Names: ['media-web'], State: 'running' }]),
  },
  [],
  'media',
  { output: '[]' },
);
assert.equal(staleRuntimePlan.removalCandidates[0].id, 'media-old');
assert.equal(staleRuntimePlan.removalCandidates[0].runtimePresent, false);
assert.equal(
  staleRuntimePlan.removalCandidates[0].orphan,
  true,
  'a stale launcher/catalog record is an explicit removal candidate when its container is absent',
);
assert.equal(
  composePlanContext.composeRetirementMetadataIsAbsent(
    [],
    [{ id: 'media', app_ids: ['another-app'] }],
    'media-old',
  ),
  true,
  'a lost retirement response is accepted when both launcher and stack metadata are absent',
);
assert.equal(
  composePlanContext.composeRetirementMetadataIsAbsent(
    [],
    [{ id: 'media', app_ids: ['media-old'] }],
    'media-old',
  ),
  false,
  'a lost retirement response is not accepted while stale stack membership remains',
);
assert.equal(
  composePlanContext.composeRetirementMetadataIsAbsent([], null, 'media-old'),
  false,
  'a malformed stack inventory cannot confirm a successful retirement',
);

const runtimeRemovalContext = vm.createContext({
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(strictRuntimeParsers, runtimeRemovalContext);
const failedRemovalState = { state: 'running', present: true };
const failedRemovalEvents = [];
runtimeRemovalContext.pluginOperation = async (_plugin, operation, input) => {
  failedRemovalEvents.push(operation);
  if (operation === 'list') {
    return {
      output: failedRemovalState.present
        ? JSON.stringify([
            { ID: 'd'.repeat(64), Names: ['media-web'], State: failedRemovalState.state },
          ])
        : '[]',
    };
  }
  if (operation === 'stop') {
    failedRemovalState.state = 'stopped';
    return {};
  }
  if (operation === 'remove') throw new Error('runtime remove failed');
  if (operation === 'start') {
    failedRemovalState.state = 'running';
    return {};
  }
  throw new Error(`unexpected runtime operation ${operation} ${JSON.stringify(input)}`);
};
await assert.rejects(
  runtimeRemovalContext.removeRuntimeWorkloadWithCompensation('containers.docker', 'media-web'),
  /runtime remove failed/,
);
assert.equal(failedRemovalState.state, 'running');
assert.deepEqual(
  failedRemovalEvents,
  ['list', 'stop', 'remove', 'list', 'start'],
  'failed runtime removal restarts a workload that was running before removal',
);

const lostRemovalState = { present: true };
runtimeRemovalContext.pluginOperation = async (_plugin, operation) => {
  if (operation === 'list') {
    return {
      output: lostRemovalState.present
        ? JSON.stringify([{ ID: 'd'.repeat(64), Names: ['media-web'], State: 'running' }])
        : '[]',
    };
  }
  if (operation === 'stop') return {};
  if (operation === 'remove') {
    lostRemovalState.present = false;
    throw new Error('response lost after remove');
  }
  throw new Error(`unexpected runtime operation ${operation}`);
};
assert.equal(
  (
    await runtimeRemovalContext.removeRuntimeWorkloadWithCompensation(
      'containers.docker',
      'media-web',
    )
  ).responseLost,
  true,
  'a lost removal response is confirmed from a fresh runtime inventory',
);

const stoppedRemovalEvents = [];
runtimeRemovalContext.pluginOperation = async (_plugin, operation) => {
  stoppedRemovalEvents.push(operation);
  if (operation === 'list') {
    return {
      output: JSON.stringify([{ ID: 'd'.repeat(64), Names: ['media-web'], State: 'stopped' }]),
    };
  }
  if (operation === 'remove') throw new Error('stopped workload removal failed');
  throw new Error(`unexpected runtime operation ${operation}`);
};
await assert.rejects(
  runtimeRemovalContext.removeRuntimeWorkloadWithCompensation('containers.docker', 'media-web'),
  /stopped workload removal failed/,
);
assert.deepEqual(stoppedRemovalEvents, ['list', 'remove', 'list']);

const repairEvents = [];
const repairState = {
  app: { id: 'media-web', name: 'Custom Web', url: 'https://custom.example', enabled: true },
  catalog: structuredClone(composePrevious),
  container: null,
  routes: [],
  stacks: [],
  networks: [],
  failStart: false,
  failStackWriteOnce: false,
  mutateCatalogDuringPreflight: false,
};
composePlanContext.runtimePluginId = (runtime) => `containers.${runtime}`;
composePlanContext.errorMessage = (error, fallback) => error?.message || fallback;
composePlanContext.pluginOperation = async (plugin, operation, input) => {
  repairEvents.push({ plugin, operation, input: structuredClone(input) });
  if (plugin === 'apps.core') {
    if (operation === 'list_catalog') return [structuredClone(repairState.catalog)];
    if (operation === 'list') return [structuredClone(repairState.app)];
    if (operation === 'list_stacks') return structuredClone(repairState.stacks);
    if (operation.startsWith('preflight_')) return { authorized: true };
    if (operation === 'upsert_catalog') {
      repairState.catalog = structuredClone(input);
      return input;
    }
    if (operation === 'upsert') {
      repairState.app = structuredClone(input);
      return input;
    }
    if (operation === 'upsert_stack') {
      if (repairState.failStackWriteOnce) {
        repairState.failStackWriteOnce = false;
        throw new Error('injected stack metadata failure');
      }
      repairState.stacks = [structuredClone(input)];
      return input;
    }
    return {};
  }
  if (plugin === 'vpn.reverse-proxy') {
    if (operation === 'list') return structuredClone(repairState.routes);
    if (operation === 'upsert') {
      const index = repairState.routes.findIndex((route) => route.id === input.id);
      if (index < 0) repairState.routes.push(structuredClone(input));
      else repairState.routes[index] = structuredClone(input);
      return input;
    }
    return { authorized: true };
  }
  if (plugin === 'vpn.reverse-proxy.caddy') return { applied: true, authorized: true };
  if (plugin === 'containers.docker') {
    if (operation === 'list') {
      return {
        output: JSON.stringify(
          repairState.container
            ? [
                {
                  ID: repairState.container.runtimeId || 'e'.repeat(64),
                  Names: ['media-web'],
                  State: repairState.container.running ? 'running' : 'created',
                },
              ]
            : [],
        ),
      };
    }
    if (operation === 'list_networks') {
      return { output: JSON.stringify(repairState.networks.map((Name) => ({ Name }))) };
    }
    if (operation.startsWith('preflight_')) {
      if (operation === 'preflight_create' && repairState.mutateCatalogDuringPreflight) {
        repairState.mutateCatalogDuringPreflight = false;
        repairState.catalog = {
          ...structuredClone(composePrevious),
          description: 'changed by a concurrent administrator',
        };
      }
      return { authorized: true };
    }
    if (operation === 'pull_image') return {};
    if (operation === 'create') {
      repairState.container = { runtimeId: 'f'.repeat(64), running: false };
      return { output: 'f'.repeat(64) };
    }
    if (operation === 'start') {
      if (repairState.failStart) throw new Error('injected repair start failure');
      repairState.container.running = true;
      return {};
    }
    if (operation === 'stop') {
      if (repairState.container) repairState.container.running = false;
      return {};
    }
    if (operation === 'remove') {
      repairState.container = null;
      return {};
    }
    if (operation === 'ensure_network') {
      if (!repairState.networks.includes(input.id)) repairState.networks.push(input.id);
      return {};
    }
    if (operation === 'remove_network') {
      repairState.networks = repairState.networks.filter((network) => network !== input.id);
      return {};
    }
    return {};
  }
  throw new Error(`Unexpected Compose repair operation: ${plugin}/${operation}`);
};
repairState.container = { running: false };
const runtimeStatePlan = composePlanContext.planComposeWorkloadChanges(
  [composeDesired],
  'docker',
  [composePrevious],
  [repairState.app],
  {
    output: JSON.stringify([{ ID: 'e'.repeat(64), Names: ['media-web'], State: 'running' }]),
  },
  [],
  'media',
  { output: '[]' },
);
const beforeRuntimeStatePreflight = repairEvents.length;
await assert.rejects(
  composePlanContext.reconcileComposeWorkloads(runtimeStatePlan, new Map()),
  /Running state for media-web changed after preview \(planned running, currently stopped\)/,
  'Compose refuses to apply a stale plan after a workload changes running state',
);
assert.equal(repairState.container.running, false);
assert.equal(
  repairEvents
    .slice(beforeRuntimeStatePreflight)
    .some((event) => event.operation.startsWith('preflight_')),
  false,
  'a stale workload state is rejected before mutation preflights or runtime actions',
);
repairState.container = null;
repairState.catalog = structuredClone(composePrevious);
repairState.app = {
  id: 'media-web',
  name: 'Custom Web',
  url: 'https://custom.example',
  enabled: true,
};
repairState.networks = [];
repairState.mutateCatalogDuringPreflight = true;
await assert.rejects(
  composePlanContext.reconcileComposeWorkloads(missingRuntimePlan, new Map()),
  /changed during preflight/,
  'a catalog edit made while runtime preflights are in flight invalidates the reconciliation before side effects',
);
assert.equal(repairState.container, null);
assert.deepEqual(repairState.networks, []);
repairState.catalog = structuredClone(composePrevious);
await composePlanContext.reconcileComposeWorkloads(missingRuntimePlan, new Map());
assert.equal(repairState.container?.running, true);
assert.equal(repairState.app.url, 'https://custom.example');
assert.equal(
  repairEvents.some((event) => event.plugin === 'apps.core' && event.operation === 'remove'),
  false,
  'successful runtime repair preserves the pre-existing launcher',
);

repairState.container = null;
repairState.catalog = structuredClone(composePrevious);
repairState.app = {
  id: 'media-web',
  name: 'Custom Web',
  url: 'https://custom.example',
  enabled: true,
};
repairState.failStart = true;
const previousApp = structuredClone(repairState.app);
await assert.rejects(
  composePlanContext.reconcileComposeWorkloads(missingRuntimePlan, new Map()),
  /injected repair start failure/,
  'a failed runtime repair returns the catalog and launcher to their saved definitions',
);
assert.equal(repairState.container, null);
assert.deepEqual(JSON.parse(JSON.stringify(repairState.app)), previousApp);
assert.deepEqual(JSON.parse(JSON.stringify(repairState.catalog)), composePrevious);

repairState.failStart = false;
const routeRepairPrevious = structuredClone(composePrevious);
routeRepairPrevious.package.deployment.ports = [
  { host_port: 8080, container_port: 80, protocol: 'tcp' },
];
const routeRepairDesired = structuredClone(routeRepairPrevious);
routeRepairDesired.package.deployment.ports[0].host_port = 18080;
const routeRepairApp = structuredClone(repairState.app);
const routeRepairRoute = {
  id: 'media-web-vpn',
  app_id: 'media-web',
  provider_id: 'vpn.reverse-proxy.caddy',
  hostname: 'media.example.home',
  bind_address: '100.64.0.1',
  upstream_port: 8080,
  mode: 'vpn_only',
};
const routeRepairStack = {
  manifest_version: 1,
  id: 'media',
  name: 'Media',
  runtime: 'docker',
  network: 'media-private',
  enabled: true,
  app_ids: [],
};
repairState.catalog = structuredClone(routeRepairPrevious);
repairState.app = routeRepairApp;
repairState.container = null;
repairState.routes = [structuredClone(routeRepairRoute)];
repairState.stacks = [structuredClone(routeRepairStack)];
repairState.networks = ['media-private'];
repairState.failStackWriteOnce = true;
const routeRepairPlan = composePlanContext.planComposeWorkloadChanges(
  [routeRepairDesired],
  'docker',
  [routeRepairPrevious],
  [routeRepairApp],
  { output: '[]' },
  [routeRepairStack],
  'media',
  { output: JSON.stringify([{ Name: 'media-private' }]) },
);
assert.equal(routeRepairPlan.actions[0].action, 'create');
assert.equal(routeRepairPlan.actions[0].runtimePresent, false);
assert.deepEqual(JSON.parse(JSON.stringify(routeRepairPlan.nextStack.app_ids)), ['media-web']);
await assert.rejects(
  composePlanContext.reconcileComposeWorkloads(routeRepairPlan, new Map()),
  /injected stack metadata failure/,
  'a stack metadata failure after workload repair triggers workload and proxy compensation',
);
assert.deepEqual(
  JSON.parse(JSON.stringify(repairState.routes)),
  [routeRepairRoute],
  'a repaired workload route is restored when a later stack write fails',
);
assert.equal(repairState.container, null);
assert.deepEqual(JSON.parse(JSON.stringify(repairState.catalog)), routeRepairPrevious);
assert.deepEqual(JSON.parse(JSON.stringify(repairState.app)), routeRepairApp);
assert.deepEqual(JSON.parse(JSON.stringify(repairState.stacks)), [routeRepairStack]);

const podmanPrevious = { ...composePrevious, runtime: 'podman' };
const podmanDesired = { ...composeDesired, runtime: 'podman' };
const podmanComposePlan = composePlanContext.planComposeWorkloadChanges(
  [podmanDesired],
  'podman',
  [podmanPrevious],
  [{ id: 'media-web', name: 'Web', url: 'https://web.example', enabled: true }],
  {
    output: JSON.stringify([{ ID: '1'.repeat(64), Names: ['media-web'], State: 'running' }]),
  },
  [],
  'media',
  { output: '[]' },
);
assert.equal(
  podmanComposePlan.actions[0].next.package.deployment.volumes[0].storage_root,
  'fast',
  'Podman reconciliation also retains the existing managed volume root omitted from YAML',
);
const composeProxyItem = {
  id: 'media-web',
  next: {
    package: {
      deployment: {
        ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
      },
    },
  },
};
const composeVpnRoute = composePlanContext.composeProxyPublicationInputs(composeProxyItem, {
  enabled: true,
  providerId: 'vpn.reverse-proxy.caddy',
  exposure: 'vpn',
  hostname: 'web.example.home',
  vpnBind: '100.64.0.10',
});
assert.deepEqual(JSON.parse(JSON.stringify(composeVpnRoute)), [
  {
    id: 'media-web-vpn',
    app_id: 'media-web',
    provider_id: 'vpn.reverse-proxy.caddy',
    hostname: 'web.example.home',
    bind_address: '100.64.0.10',
    upstream_port: 18080,
    mode: 'vpn_only',
  },
]);
const composeExternalRoute = composePlanContext.composeProxyPublicationInputs(composeProxyItem, {
  enabled: true,
  providerId: 'vpn.reverse-proxy.traefik',
  exposure: 'external',
  hostname: 'web.example.net',
  externalBind: '192.168.1.10',
  publicAddress: '203.0.113.42',
});
assert.equal(composeExternalRoute[0].mode, 'vpn_only');
assert.equal(composeExternalRoute[0].provider_id, 'vpn.reverse-proxy.traefik');
assert.equal(composeExternalRoute[0].upstream_port, 18080);
assert.equal(
  composeProxyItem.proxyExposurePlan[0].public_address,
  '203.0.113.42',
  'external publications carry the exact DNS address into the exposure transaction',
);
assert.equal(
  composePlanContext.composeProxyPublicationInputs(composeProxyItem, {
    enabled: true,
    providerId: 'vpn.reverse-proxy.caddy',
    exposure: 'both',
    hostname: 'web.example.home',
    vpnBind: '100.64.0.10',
    externalBind: '192.168.1.10',
    publicAddress: '203.0.113.42',
  }).length,
  2,
  'both exposure modes create separate internal and external routes',
);
const deploymentProxyEvents = [];
const deploymentProxyState = { routes: [], loseRouteWriteResponse: false };
const deploymentProxyContext = vm.createContext({
  visiblePluginIds: new Set([
    'vpn.reverse-proxy',
    'vpn.reverse-proxy.caddy',
    'vpn.reverse-proxy.traefik',
    'network.external-exposure',
  ]),
  errorMessage: (error, fallback) => error?.message || fallback,
  pluginOperation: async (plugin, operation, input) => {
    deploymentProxyEvents.push({ plugin, operation, input: structuredClone(input) });
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') {
      return structuredClone(deploymentProxyState.routes);
    }
    if (plugin === 'network.external-exposure' && operation === 'list') {
      return structuredClone(deploymentProxyState.exposures || []);
    }
    if (plugin === 'network.external-exposure' && operation === 'list_compose_recoveries') {
      return { pending: Boolean(deploymentProxyState.pendingRecovery) };
    }
    if (
      ['vpn.reverse-proxy', 'network.external-exposure'].includes(plugin) &&
      ['preflight_upsert', 'preflight_apply'].includes(operation)
    ) {
      return { authorized: true };
    }
    if (plugin === 'network.external-exposure' && operation === 'replace_compose_state') {
      if (deploymentProxyState.pendingRecovery) {
        throw new Error('external provider operation is blocked pending recovery');
      }
      deploymentProxyState.routes = structuredClone(input.publications);
      deploymentProxyState.exposures = structuredClone(input.exposures);
      if (deploymentProxyState.loseRouteWriteResponse) {
        deploymentProxyState.loseRouteWriteResponse = false;
        throw new Error('coordinator response was lost');
      }
      return { applied: true };
    }
    if (
      ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].includes(plugin) &&
      ['preflight_apply', 'apply'].includes(operation)
    ) {
      return { applied: true };
    }
    throw new Error(`Unexpected deployment proxy operation: ${plugin}/${operation}`);
  },
});
vm.runInContext(
  `${catalogPublishedPortsSource}\n${catalogDeploymentProxyHelpers}\n${composeProxyCleanup}`,
  deploymentProxyContext,
);
const deploymentProxyEntry = {
  id: 'demo-media',
  package: {
    deployment: {
      ports: [
        { host_port: 5353, container_port: 53, protocol: 'udp' },
        { host_port: 18080, container_port: 8080, protocol: 'tcp' },
      ],
    },
  },
};
const catalogDeploymentPreflightEvents = [];
const catalogDeploymentPreflightContext = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
});
vm.runInContext(catalogDeploymentPreflightSource, catalogDeploymentPreflightContext);
const podmanCatalogDeployment = {
  id: 'demo-media',
  runtime: 'podman',
  package: {
    image: 'registry.example/media@sha256:' + 'a'.repeat(64),
    deployment: { networks: [{ name: 'media-back' }] },
  },
};
const podmanCatalogCreateInput = {
  id: podmanCatalogDeployment.id,
  image: podmanCatalogDeployment.package.image,
  ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
  volumes: [
    { name: 'config', mount_path: '/config', storage_root: 'fast', btrfs_compression: 'zstd' },
  ],
  secret_environment: [{ name: 'MEDIA_TOKEN', secret_ref: 'media-token' }],
  devices: [],
  network: 'media-back',
};
await catalogDeploymentPreflightContext.preflightCatalogWorkload(
  podmanCatalogDeployment,
  podmanCatalogCreateInput,
  async (...event) => catalogDeploymentPreflightEvents.push(event),
);
assert.deepEqual(
  JSON.parse(JSON.stringify(catalogDeploymentPreflightEvents)),
  [
    ['apps.core', 'preflight_workload', { id: 'demo-media' }],
    ['containers.podman', 'preflight_pull', { image: podmanCatalogDeployment.package.image }],
    ['containers.podman', 'preflight_create', podmanCatalogCreateInput],
    ['containers.podman', 'preflight_network', { id: 'media-back' }],
  ],
  'Podman catalog deployment authorizes the app, pinned image, full managed-volume/secret create input, and each network before effects',
);
const appleCatalogPreflightEvents = [];
await catalogDeploymentPreflightContext.preflightCatalogWorkload(
  { ...podmanCatalogDeployment, runtime: 'apple_container' },
  podmanCatalogCreateInput,
  async (...event) => appleCatalogPreflightEvents.push(event),
);
assert.deepEqual(
  JSON.parse(JSON.stringify(appleCatalogPreflightEvents)),
  [['apps.core', 'preflight_workload', { id: 'demo-media' }]],
  'catalog deployment preserves Apple Container compatibility where the runtime has no typed preflight operations',
);
const deploymentPlan = deploymentProxyContext.catalogDeploymentProxyPlan(deploymentProxyEntry, {
  enabled: true,
  providerId: 'vpn.reverse-proxy.caddy',
  exposure: 'both',
  hostname: 'media.example.test',
  vpnBind: '100.64.0.10',
  externalBind: '192.168.1.10',
  publicAddress: '203.0.113.10',
});
assert.deepEqual(
  JSON.parse(JSON.stringify(deploymentPlan.publications)).map((route) => route.upstream_port),
  [18080, 18080],
);
assert.deepEqual(
  JSON.parse(JSON.stringify(deploymentPlan.publications)).map((route) => route.mode),
  ['vpn_only', 'vpn_only'],
  'external route remains staged as private until the exposure coordinator applies it',
);
assert.deepEqual(
  JSON.parse(JSON.stringify(deploymentPlan.exposures)),
  [
    {
      id: 'demo-media-external',
      publication_id: 'demo-media-external',
      hostname: 'media.example.test',
      public_address: '203.0.113.10',
      proxy_address: '192.168.1.10',
      external_port: 443,
      proxy_port: 443,
      protocol: 'tcp',
    },
  ],
  'public catalog deployments carry the DNS/firewall intent bound to the exact proxy route',
);
await deploymentProxyContext.preflightCatalogDeploymentProxy(deploymentPlan);
assert.equal(
  deploymentProxyEvents.filter((event) => event.operation === 'preflight_upsert').length,
  3,
  'both routes and the external exposure are validated before image pull or container creation',
);
assert.equal(
  deploymentProxyEvents.filter((event) => event.operation === 'preflight_apply').length,
  2,
  'proxy and external DNS/firewall providers are checked before app deployment',
);
deploymentProxyState.loseRouteWriteResponse = true;
await deploymentProxyContext.applyCatalogDeploymentProxy(deploymentPlan);
assert.deepEqual(
  JSON.parse(JSON.stringify(deploymentProxyState.routes)),
  JSON.parse(JSON.stringify(deploymentPlan.publications)),
);
assert.deepEqual(
  JSON.parse(JSON.stringify(deploymentProxyState.exposures)),
  JSON.parse(JSON.stringify(deploymentPlan.exposures)),
);
assert.ok(
  deploymentProxyEvents.some(
    (event) =>
      event.plugin === 'network.external-exposure' && event.operation === 'replace_compose_state',
  ),
  'public catalog deployment applies DNS, proxy and firewall state through the coordinated transaction',
);
deploymentProxyState.pendingRecovery = true;
let uncertainPlanError;
try {
  await deploymentProxyContext.applyCatalogDeploymentProxy(deploymentPlan);
  assert.fail('pending external recovery must reject catalog proxy application');
} catch (error) {
  uncertainPlanError = error;
  assert.match(error.message, /recovery/);
}
assert.ok(uncertainPlanError?.composeProxyReconciliationUncertain);
deploymentProxyState.pendingRecovery = false;
deploymentProxyState.routes = [];
deploymentProxyState.exposures = [];
const vpnDeploymentPlan = deploymentProxyContext.catalogDeploymentProxyPlan(deploymentProxyEntry, {
  enabled: true,
  providerId: 'vpn.reverse-proxy.traefik',
  exposure: 'vpn',
  hostname: 'media.example.test',
  vpnBind: '100.64.0.10',
});
await deploymentProxyContext.preflightCatalogDeploymentProxy(vpnDeploymentPlan);
await deploymentProxyContext.applyCatalogDeploymentProxy(vpnDeploymentPlan);
assert.equal(
  deploymentProxyState.routes[0].provider_id,
  'vpn.reverse-proxy.traefik',
  'the same app deployment path supports an installed Traefik provider',
);
assert.ok(
  deploymentProxyEvents.some(
    (event) =>
      event.plugin === 'vpn.reverse-proxy.traefik' && event.operation === 'preflight_apply',
  ) &&
    deploymentProxyEvents.some(
      (event) =>
        event.plugin === 'network.external-exposure' &&
        event.operation === 'replace_compose_state' &&
        event.input.publications?.[0]?.provider_id === 'vpn.reverse-proxy.traefik',
    ),
  'Traefik permission is preflighted and its route is committed through the provider coordinator',
);
assert.throws(
  () =>
    deploymentProxyContext.catalogDeploymentProxyPlan(
      {
        ...deploymentProxyEntry,
        package: {
          deployment: {
            ports: [{ host_port: 5353, container_port: 53, protocol: 'udp' }],
          },
        },
      },
      {
        enabled: true,
        providerId: 'vpn.reverse-proxy.caddy',
        exposure: 'vpn',
        hostname: 'media.example.test',
        vpnBind: '100.64.0.10',
      },
    ),
  /no published TCP port/,
  'UDP-only apps cannot be published through an HTTP reverse proxy',
);
assert.throws(
  () =>
    deploymentProxyContext.catalogDeploymentProxyPlan(deploymentProxyEntry, {
      enabled: true,
      providerId: 'vpn.reverse-proxy.caddy',
      exposure: 'external',
      hostname: 'media.example.test',
      externalBind: '0.0.0.0',
      publicAddress: '203.0.113.10',
    }),
  /private LAN IPv4/,
  'public proxy routes refuse bind-all and require a private LAN proxy address',
);
const catalogDeployEditorSource = source.slice(
  source.indexOf('function renderCatalogDeploymentEditor('),
  source.indexOf('function deploymentEditorControl('),
);
assert.ok(catalogDeployEditorSource.includes('proxy_public_address'));
assert.ok(catalogDeployEditorSource.includes('error?.composeProxyReconciliationUncertain'));
assert.ok(
  /entry\.runtime === 'docker' \|\| entry\.runtime === 'podman'[\s\S]{0,100}'preflight_pull', 'preflight_create'/.test(
    source,
  ) &&
    /entry\.runtime === 'docker' \|\| entry\.runtime === 'podman'[\s\S]{0,160}'preflight_network'/.test(
      source,
    ),
  'Docker and Podman catalog deployment is unavailable unless typed image, create, and optional network preflights are installed',
);
assert.ok(
  catalogDeployEditorSource.indexOf('await preflightCatalogWorkload(entry, createInput)') <
    catalogDeployEditorSource.indexOf('window.confirm(') &&
    catalogDeployEditorSource.indexOf('window.confirm(') <
      catalogDeployEditorSource.indexOf("pluginOperation(runtimePlugin, 'pull_image'") &&
    catalogDeployEditorSource.indexOf('window.confirm(') <
      catalogDeployEditorSource.indexOf("pluginOperation(runtimePlugin, 'ensure_network'"),
  'catalog deployment completes runtime authorization preflight before confirmation, image pulls, or network creation',
);
assert.ok(
  catalogDeployEditorSource.indexOf('error?.composeProxyReconciliationUncertain') <
    catalogDeployEditorSource.indexOf("pluginOperation('apps.core', 'remove'"),
  'catalog deployment leaves the workload available for operator recovery when external state is uncertain',
);
assert.throws(
  () =>
    composePlanContext.composeProxyPublicationInputs(
      {
        ...composeProxyItem,
        next: {
          package: {
            deployment: { ports: [{ host_port: 53, container_port: 53, protocol: 'udp' }] },
          },
        },
      },
      {
        enabled: true,
        providerId: 'vpn.reverse-proxy.caddy',
        exposure: 'vpn',
        hostname: 'web.example.home',
        vpnBind: '100.64.0.10',
      },
    ),
  /no published host port/,
  'UDP-only Compose services cannot be mapped to an HTTP proxy route',
);
const composeCreateFixture = imageUpdateFixture({
  initiallyExists: false,
  proxyPublications: [
    { id: 'other-route', app_id: 'other-app', hostname: 'other.example', upstream_port: 9000 },
  ],
});
const composeCreateItem = {
  id: composeCreateFixture.entry.id,
  next: composeCreateFixture.entry,
};
const composeCreateRoutes = composeCreateFixture.context.composeProxyPublicationInputs(
  composeCreateItem,
  {
    enabled: true,
    providerId: 'vpn.reverse-proxy.caddy',
    exposure: 'vpn',
    hostname: 'media.example.home',
    vpnBind: '100.64.0.10',
  },
);
await composeCreateFixture.context.createComposeWorkload(
  composeCreateItem,
  'containers.docker',
  'https://media.example.home',
  composeCreateRoutes,
);
assert.equal(
  composeCreateFixture.events.find(
    (event) => event.plugin === 'apps.core' && event.operation === 'upsert',
  ).input.url,
  'https://media.example.home',
  'new Compose service metadata stores the explicitly entered launcher URL',
);
assert.deepEqual(
  composeCreateFixture
    .proxyPublications()
    .map((publication) => publication.id)
    .sort(),
  ['media-app-vpn', 'other-route'],
  'the selected internal route is applied while unrelated publications remain intact',
);

const createCollision = imageUpdateFixture({
  initiallyExists: false,
  runtimeNameCollisionOnCreate: true,
});
const collisionItem = { id: createCollision.entry.id, next: createCollision.entry };
await assert.rejects(
  createCollision.context.createComposeWorkload(
    collisionItem,
    'containers.docker',
    'https://media.example.home',
  ),
  /identity created for media-app.*leaving the runtime instance untouched/,
  'a container that claims the name after preflight is not mistaken for the failed Compose create',
);
assert.equal(createCollision.state.runtimeId, 'c'.repeat(64));
assert.equal(
  createCollision.events.some((event) => ['stop', 'remove'].includes(event.operation)),
  false,
  'failed Compose create never stops or removes the colliding runtime instance',
);

const createReplacement = imageUpdateFixture({
  initiallyExists: false,
  replaceCandidateBeforeStart: true,
});
const replacementItem = { id: createReplacement.entry.id, next: createReplacement.entry };
await assert.rejects(
  createReplacement.context.createComposeWorkload(
    replacementItem,
    'containers.docker',
    'https://media.example.home',
  ),
  /identity for media-app changed during rollback.*leaving the replacement untouched/,
  'replacement after create is refused before start and preserved by rollback',
);
assert.equal(replacementItem.createdRuntimeId, 'b'.repeat(64));
assert.equal(createReplacement.state.runtimeId, 'c'.repeat(64));
assert.equal(
  createReplacement.events.some((event) => ['stop', 'remove'].includes(event.operation)),
  false,
  'rollback does not act by name after the created runtime identity has been replaced',
);

const createInventoryReplacement = imageUpdateFixture({
  initiallyExists: false,
  replaceAfterCreateBeforeInventory: true,
});
const inventoryReplacementItem = {
  id: createInventoryReplacement.entry.id,
  next: createInventoryReplacement.entry,
};
await assert.rejects(
  createInventoryReplacement.context.createComposeWorkload(
    inventoryReplacementItem,
    'containers.docker',
    'https://media.example.home',
  ),
  /identity for newly created workload media-app changed before it could be attached/,
  'inventory replacement after create is rejected before network attachment or start',
);
assert.equal(inventoryReplacementItem.createdRuntimeId, 'b'.repeat(64));
assert.equal(createInventoryReplacement.state.runtimeId, 'c'.repeat(64));
assert.equal(
  createInventoryReplacement.events.some((event) =>
    ['connect_network', 'start', 'stop', 'remove'].includes(event.operation),
  ),
  false,
  'an inventory replacement remains untouched when create returned a different full runtime ID',
);

const lostCreateResponse = imageUpdateFixture({
  initiallyExists: false,
  loseCreateResponse: true,
});
const lostCreateItem = { id: lostCreateResponse.entry.id, next: lostCreateResponse.entry };
await assert.rejects(
  lostCreateResponse.context.createComposeWorkload(
    lostCreateItem,
    'containers.docker',
    'https://media.example.home',
  ),
  /Cleanup failed: runtime: Could not establish the identity created for media-app; leaving the runtime instance untouched/,
  'a lost create response never adopts the same-name inventory identity for cleanup',
);
assert.equal(lostCreateItem.createdRuntimeId, undefined);
assert.equal(lostCreateResponse.state.runtimeId, 'b'.repeat(64));
assert.equal(
  lostCreateResponse.events.some((event) => ['stop', 'remove'].includes(event.operation)),
  false,
  'the runtime instance left by an ambiguous create response is preserved',
);

const updateReplacement = imageUpdateFixture({ replaceCandidateBeforeStart: true });
await assert.rejects(
  updateReplacement.context.updateCatalogWorkloadWithRollback(
    updateReplacement.entry,
    updateReplacement.withImage(updateReplacement.digest('b')),
    'containers.docker',
    () => {},
    {
      expectedRuntimeId: 'a'.repeat(64),
      expectedRuntimeState: 'running',
    },
  ),
  /identity for rollback candidate media-app changed; leaving it untouched/,
  'a same-name runtime replacement during update cannot be started or removed by the updater',
);
assert.equal(updateReplacement.state.runtimeId, 'c'.repeat(64));
assert.equal(
  updateReplacement.events.some(
    (event) => event.operation === 'remove' && event.input.id === 'media-app',
  ),
  false,
  'update rollback leaves a replacement instance untouched',
);

const secondaryNetworkUpdate = imageUpdateFixture();
const withSecondaryNetwork = secondaryNetworkUpdate.withImage(
  secondaryNetworkUpdate.entry.package.image,
);
withSecondaryNetwork.package.deployment.networks.push({
  name: 'media-secondary',
  exposure: 'internal',
});
await secondaryNetworkUpdate.context.updateCatalogWorkloadWithRollback(
  secondaryNetworkUpdate.entry,
  withSecondaryNetwork,
  'containers.docker',
  () => {},
  {
    expectedRuntimeId: 'a'.repeat(64),
    expectedRuntimeState: 'running',
  },
);
const secondaryNetworkConnect = secondaryNetworkUpdate.events.find(
  (event) => event.operation === 'connect_network',
);
assert.equal(secondaryNetworkConnect.input.id, 'media-app');
assert.equal(secondaryNetworkConnect.input.network, 'media-secondary');
assert.equal(secondaryNetworkConnect.input.expected_runtime_id, 'b'.repeat(64));

const externalComposeEvents = [];
const externalCatalog = [];
const externalApps = [];
const externalRoutes = [{ id: 'unrelated-route', provider_id: 'vpn.reverse-proxy.caddy' }];
const externalIntents = [];
const externalRuntime = { exists: false, running: false, ports: [], runtimeId: '9'.repeat(64) };
let failExternalSaga = true;
const externalOperation = async (plugin, operation, input) => {
  externalComposeEvents.push({ plugin, operation, input: structuredClone(input) });
  if (plugin === 'apps.core') {
    if (operation === 'list_catalog') return structuredClone(externalCatalog);
    if (operation === 'list') return structuredClone(externalApps);
    if (operation === 'list_stacks') return [];
    if (operation.startsWith('preflight_')) return { ready: true };
    if (operation === 'upsert') externalApps.push(structuredClone(input));
    if (operation === 'remove') externalApps.splice(0, externalApps.length);
    if (operation === 'upsert_catalog') externalCatalog.push(structuredClone(input));
    if (operation === 'remove_catalog') externalCatalog.splice(0, externalCatalog.length);
    return {};
  }
  if (plugin === 'vpn.reverse-proxy') {
    if (operation === 'list') return structuredClone(externalRoutes);
    if (operation === 'upsert') externalRoutes.push(structuredClone(input));
    if (operation === 'remove') {
      const index = externalRoutes.findIndex((route) => route.id === input.id);
      if (index >= 0) externalRoutes.splice(index, 1);
    }
    return { ready: true };
  }
  if (plugin === 'vpn.reverse-proxy.caddy') return { ready: true, applied: true };
  if (plugin === 'network.external-exposure') {
    if (operation === 'list') return structuredClone(externalIntents);
    if (operation === 'upsert') externalIntents.push(structuredClone(input));
    if (operation === 'replace_compose_state' && failExternalSaga) {
      failExternalSaga = false;
      throw new Error('injected external DNS/proxy saga failure');
    }
    if (operation === 'remove') externalIntents.splice(0, externalIntents.length);
    return { ready: true };
  }
  if (plugin === 'containers.docker') {
    if (operation === 'list')
      return {
        output: externalRuntime.exists
          ? JSON.stringify([
              {
                ID: externalRuntime.runtimeId,
                Names: ['/public-web'],
                State: externalRuntime.running ? 'running' : 'created',
              },
            ])
          : '',
      };
    if (operation === 'list_networks') return { output: '[]' };
    if (operation.startsWith('preflight_') || operation === 'pull_image') return {};
    if (operation === 'create') {
      externalRuntime.exists = true;
      externalRuntime.ports = structuredClone(input.ports);
      return { output: externalRuntime.runtimeId };
    }
    if (operation === 'start') externalRuntime.running = true;
    if (operation === 'stop') externalRuntime.running = false;
    if (operation === 'remove') {
      externalRuntime.exists = false;
      externalRuntime.running = false;
      externalRuntime.ports = [];
    }
    return {};
  }
  throw new Error(`Unexpected external Compose operation: ${plugin}/${operation}`);
};
const externalContext = vm.createContext({
  URL,
  AbortController,
  setTimeout,
  clearTimeout,
  visiblePluginIds: new Set([
    'vpn.reverse-proxy',
    'vpn.reverse-proxy.caddy',
    'network.external-exposure',
  ]),
  runtimePluginId: (runtime) => `containers.${runtime}`,
  parseRuntimeContainerNames: parserContext.parseRuntimeContainerNames,
  parseRuntimeContainerState: parserContext.parseRuntimeContainerState,
  parseRuntimeNetworkNamesStrict: parserContext.parseRuntimeNetworkNamesStrict,
  parseRuntimeJsonRecords: parserContext.parseRuntimeJsonRecords,
  errorMessage: (error, fallback) => error?.message || fallback,
  pluginOperation: externalOperation,
});
vm.runInContext(
  `${catalogPublishedPortsSource}\n${composeDependencyOrder}\n${composeDependencyDefinitionsSource}\n${composeWorkloadHelpers}\n${strictRuntimeParsers}\n${runtimeIdentityParsers}\n${composeSharedVolumePlanning}\n${composeReconciliation}`,
  externalContext,
);
const externalEntry = {
  manifest_version: 1,
  id: 'public-web',
  name: 'Public web',
  runtime: 'docker',
  description: 'External Compose fixture',
  package: {
    format_version: 1,
    image:
      'registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    deployment: {
      ports: [{ host_port: 18080, container_port: 8080, protocol: 'tcp' }],
      volumes: [],
      networks: [],
    },
  },
};
const externalPlan = {
  runtime: 'docker',
  prefix: 'public',
  actions: [
    { id: 'public-web', action: 'create', app: null, runtimePresent: false, next: externalEntry },
  ],
  removalCandidates: [],
  previousStack: null,
  nextStack: null,
  catalogSnapshot: [],
  appsSnapshot: [],
  stacksSnapshot: [],
  networkSnapshot: [],
};
await assert.rejects(
  externalContext.reconcileComposeWorkloads(
    externalPlan,
    new Map([['public-web', 'https://public.example.test']]),
    new Set(),
    '',
    new Map([
      [
        'public-web',
        {
          enabled: true,
          providerId: 'vpn.reverse-proxy.caddy',
          exposure: 'external',
          hostname: 'public.example.test',
          externalBind: '192.168.1.10',
          publicAddress: '203.0.113.42',
        },
      ],
    ]),
  ),
  /injected external DNS\/proxy saga failure/,
  'a failed external saga rolls back a new Compose workload',
);
const externalPreflightIndex = externalComposeEvents.findIndex(
  (event) => event.plugin === 'network.external-exposure' && event.operation === 'preflight_apply',
);
const externalCreateIndex = externalComposeEvents.findIndex(
  (event) => event.plugin === 'containers.docker' && event.operation === 'create',
);
const externalApplyIndex = externalComposeEvents.findIndex(
  (event) =>
    event.plugin === 'network.external-exposure' && event.operation === 'replace_compose_state',
);
assert.ok(
  externalPreflightIndex >= 0 && externalPreflightIndex < externalCreateIndex,
  'external provider preflight precedes Compose workload mutation',
);
assert.ok(
  externalCreateIndex < externalApplyIndex,
  'external publication applies after the upstream runtime exists',
);
assert.equal(externalRuntime.exists, false, 'failure removes the new workload');
assert.deepEqual(externalRuntime.ports, [], 'failure removes its host port');
assert.deepEqual(externalApps, [], 'failure removes launcher state');
assert.deepEqual(externalCatalog, [], 'failure removes catalog state');
assert.deepEqual(externalIntents, [], 'failure removes the external exposure intent');
assert.deepEqual(
  externalRoutes.map((route) => route.id),
  ['unrelated-route'],
  'failure removes only the new proxy route',
);
assert.throws(
  () =>
    composePlanContext.planComposeWorkloadChanges(
      [composeDesired],
      'docker',
      [composePrevious],
      [{ id: 'media-web', name: 'Web', url: 'https://web.example', enabled: true }],
      {
        output: JSON.stringify([
          { Names: ['media-web'], State: 'running' },
          { Names: ['media-web'], State: 'running' },
        ]),
      },
      [],
      'media',
      { output: '[]' },
    ),
  /multiple workloads named media-web/,
  'duplicate runtime records are rejected as ambiguous',
);
console.log(
  'UI checks: elevation, stack rollback, image/deployment rollback, bounded media previews, safe plugin UI trees, and chunked downloads passed.',
);
