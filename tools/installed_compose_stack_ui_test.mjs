#!/usr/bin/env node
// Cover the installed Compose edit round-trip, confirmation ordering, and final-state check.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const reconciliationStart = source.indexOf('async function reconcileComposeWorkloads(');
const reconciliationEnd = source.indexOf(
  '\nasync function removeComposeProxyPublications(',
  reconciliationStart,
);
assert.ok(
  reconciliationStart >= 0 && reconciliationEnd > reconciliationStart,
  'Compose reconciliation exists',
);
const reconciliationSource = source.slice(reconciliationStart, reconciliationEnd);
const beginJournal = reconciliationSource.indexOf("'begin_compose_migration'");
const firstMutation = reconciliationSource.indexOf("pluginOperation(runtimePlugin, 'stop'");
assert.ok(
  beginJournal >= 0 && firstMutation > beginJournal,
  'migration journal begins before runtime mutation',
);
const applyingCheckpoint = reconciliationSource.indexOf("await checkpointMigration('applying');");
const firstNetworkMutation = reconciliationSource.indexOf(
  "pluginOperation(runtimePlugin, 'ensure_network'",
);
assert.ok(
  applyingCheckpoint >= 0 && firstNetworkMutation > applyingCheckpoint,
  'applying is durably checkpointed before network creation',
);
assert.equal(
  reconciliationSource.match(/await checkpointMigration\('applying'\);/g)?.length,
  1,
  'one applying checkpoint covers all subsequent runtime mutations',
);
assert.ok(
  reconciliationSource.includes(
    "await checkpointMigration('staging');\n        await pluginOperation(runtimePlugin, 'stop'",
  ),
  'shared consumer identity is journaled before stop',
);
assert.ok(
  reconciliationSource.includes("await checkpointMigration('committed');"),
  'verified migration is marked committed',
);
const installedEditorStart = source.indexOf('async function renderInstalledStackComposeEditor(');
const installedEditorEnd = source.indexOf(
  '\nfunction renderComposeImportEditor(',
  installedEditorStart,
);
assert.ok(
  installedEditorStart >= 0 && installedEditorEnd > installedEditorStart,
  'installed stack editor exists',
);
const installedEditorSource = source.slice(installedEditorStart, installedEditorEnd);
const applyHandlerStart = installedEditorSource.indexOf('apply.onclick = async () => {');
assert.ok(applyHandlerStart > 0, 'installed stack apply handler exists');
assert.ok(
  installedEditorSource.indexOf('let migrationStatus = null;') < applyHandlerStart &&
    installedEditorSource.indexOf("migrationStatus = document.createElement('p');") <
      applyHandlerStart,
  'migration progress is owned by the editor closure and exists when Apply runs',
);
assert.ok(
  installedEditorSource.slice(applyHandlerStart).includes('if (!migrationStatus) return;'),
  'migration progress updates tolerate an invalidated preview',
);
const recoveryStart = source.indexOf('async function recoverComposeMigrationJournal(');
const recoveryEnd = source.indexOf(
  '\nasync function renderComposeMigrationRecovery(',
  recoveryStart,
);
assert.ok(recoveryStart >= 0 && recoveryEnd > recoveryStart, 'Compose recovery UI action exists');
const recoverySource = source.slice(recoveryStart, recoveryEnd);
assert.ok(
  recoverySource.indexOf("'list_managed_volume_copies'") <
    recoverySource.indexOf('rollbackComposePrivateVolumeMigrations'),
  'recovery resolves lost responses to exact durable storage receipts before rollback',
);
assert.ok(
  recoverySource.includes("'rollback_managed_volume_copy'"),
  'shared copies use receipt-bound rollback',
);
assert.ok(
  recoverySource.includes('composeMigrationRecoveryWithObservedBackups('),
  'recovery checkpoints observed private-backup state instead of stale journal flags',
);
assert.ok(!source.includes('async function resumeComposeApplyingJournal('));
assert.ok(!source.includes('Rebuild plan and resume'));
const recoverySectionSource = source.slice(
  recoveryEnd,
  source.indexOf('\nasync function renderAppsManager(', recoveryEnd),
);
assert.ok(
  !recoverySectionSource.includes('resumeComposeApplyingJournal'),
  'the Apps UI never executes a client-supplied Compose recovery target',
);

const recoveryContext = vm.createContext({
  confirmAdministratorElevation: async () => {},
  errorMessage: (error) => String(error),
  managedVolumeCopyReceiptsForIntent: () => [],
  managedVolumeCopyRollbackInput: () => ({}),
  runtimePluginId: () => 'containers.podman',
  structuredClone: globalThis.structuredClone,
});
const runtimeIdentityStart = source.indexOf('function parseRuntimeJsonRecords(');
const runtimeIdentityEnd = source.indexOf(
  '\nasync function removeRuntimeWorkloadWithCompensation(',
  runtimeIdentityStart,
);
assert.ok(
  runtimeIdentityStart >= 0 && runtimeIdentityEnd > runtimeIdentityStart,
  'runtime identity verification helpers exist',
);
vm.runInContext(source.slice(runtimeIdentityStart, runtimeIdentityEnd), recoveryContext);
const privateRollbackStart = source.indexOf(
  'async function rollbackComposePrivateVolumeMigrations(',
);
const privateRollbackEnd = source.indexOf(
  '\nasync function reconcileComposeWorkloads(',
  privateRollbackStart,
);
assert.ok(
  privateRollbackStart >= 0 && privateRollbackEnd > privateRollbackStart,
  'private-volume recovery helper exists',
);
vm.runInContext(
  `${source.slice(privateRollbackStart, privateRollbackEnd)}; globalThis.rollbackComposePrivateVolumeMigrations = rollbackComposePrivateVolumeMigrations;`,
  recoveryContext,
);
const observedRecoveryStart = source.indexOf(
  'function composeMigrationRecoveryWithObservedBackups(',
);
const observedRecoveryEnd = source.indexOf(
  '\nasync function retryComposeMigrationBackupCleanup(',
  observedRecoveryStart,
);
assert.ok(
  observedRecoveryStart >= 0 && observedRecoveryEnd > observedRecoveryStart,
  'recovery checkpoint serializer exists',
);
vm.runInContext(
  `${source.slice(observedRecoveryStart, observedRecoveryEnd)}; globalThis.composeMigrationRecoveryWithObservedBackups = composeMigrationRecoveryWithObservedBackups;`,
  recoveryContext,
);
const serializedBackup = recoveryContext.composeMigrationRecoveryWithObservedBackups(
  {},
  new Map([
    [
      'media-web',
      {
        backupId: 'hk-rb-123456789012345678901234',
        runtimeName: 'web-service',
        runtimeId: 'a'.repeat(64),
        wasRunning: true,
        renamed: true,
      },
    ],
  ]),
);
assert.equal(serializedBackup.private_backups[0].id, 'media-web');
assert.equal(serializedBackup.private_backups[0].runtime_name, 'web-service');
assert.equal(serializedBackup.private_backups[0].backup_id, 'hk-rb-123456789012345678901234');
const originalRuntimeId = 'a'.repeat(64);
let restoredState = 'stopped';
const recoveryCheckpoints = [];
recoveryContext.pluginOperation = async (plugin, operation, input) => {
  if (plugin === 'containers.podman' && operation === 'list') {
    return {
      output: JSON.stringify([
        { Names: ['media-web'], ID: originalRuntimeId, State: restoredState },
      ]),
    };
  }
  if (plugin === 'containers.podman' && operation === 'start') {
    restoredState = 'running';
    return { output: '' };
  }
  if (plugin === 'apps.core' && operation === 'checkpoint_compose_migration') {
    recoveryCheckpoints.push(input);
    return { phase: input.phase, recovery: input.recovery };
  }
  throw new Error(`unexpected recovery operation ${plugin}/${operation}`);
};
const recoverStart = source.indexOf('async function recoverComposeMigrationJournal(');
const recoverEnd = source.indexOf(
  '\nasync function retryComposeMigrationBackupCleanup(',
  recoverStart,
);
assert.ok(recoverStart >= 0 && recoverEnd > recoverStart, 'Compose journal recovery exists');
vm.runInContext(
  `${source.slice(recoverStart, recoverEnd)}; globalThis.recoverComposeMigrationJournal = recoverComposeMigrationJournal;`,
  recoveryContext,
);
const staleRenameJournal = {
  id: '10000000-0000-4000-8000-000000000003',
  runtime: 'podman',
  phase: 'needs_attention',
  revision: 13,
  recovery: {
    private_backups: [
      {
        id: 'media-web',
        backup_id: 'hk-rb-123456789012345678901234',
        runtime_id: originalRuntimeId,
        was_running: true,
        stopped: true,
        renamed: true,
      },
    ],
    private_copy_attempts: [],
    private_copy_receipts: [],
    shared_copy_attempts: [],
    shared_copy_receipts: [],
    stopped_consumers: [],
  },
};
const recoveredJournal = await recoveryContext.recoverComposeMigrationJournal(staleRenameJournal);
assert.equal(recoveredJournal.phase, 'rolled_back');
assert.equal(restoredState, 'running', 'the original runtime identity is restarted');
assert.equal(recoveryCheckpoints.length, 1);
assert.equal(recoveryCheckpoints[0].phase, 'rolled_back');
assert.equal(
  recoveryCheckpoints[0].recovery.private_backups[0].renamed,
  false,
  'the terminal checkpoint records the verified restored identity rather than the stale rename flag',
);
const uiElement = (tagName) => ({
  tagName,
  children: [],
  append(...children) {
    this.children.push(...children);
  },
  setAttribute() {},
});
const unreplayableJournal = {
  version: 1,
  id: '10000000-0000-4000-8000-000000000002',
  stack_id: 'proxy-media',
  runtime: 'podman',
  phase: 'applying',
  revision: 7,
  recovery: {
    private_copy_attempts: [
      { container: 'media-web', volume: 'web-data' },
      { container: 'media-db', volume: 'db-data' },
    ],
    shared_copy_attempts: [],
  },
  review_state: {},
  resume: {
    entries: [{ id: 'media-web' }, { id: 'media-db' }],
    selected_removals: [],
    launcher_urls: {},
    display_names: {},
  },
};
const reviewPromptAnswers = [
  'ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION proxy-media',
  'Inspected workloads, volumes, and proxy routes; no rollback was performed.',
];
let reviewStepUpCount = 0;
let reviewOperationInput = null;
let reviewRefreshCount = 0;
const reviewUiContext = vm.createContext({
  document: { createElement: uiElement },
  window: { prompt: () => reviewPromptAnswers.shift() },
  pluginOperation: async (plugin, operation, input) => {
    assert.equal(plugin, 'apps.core');
    if (operation === 'list_compose_migrations') return [unreplayableJournal];
    assert.equal(operation, 'resolve_compose_migration_review');
    reviewOperationInput = input;
    return { phase: 'reviewed' };
  },
  confirmAdministratorElevation: async () => {
    reviewStepUpCount += 1;
  },
  toast: () => {},
  renderAppsManager: async () => {
    reviewRefreshCount += 1;
  },
  errorMessage: () => 'review failed',
});
const manualReviewStart = source.indexOf('async function closeUnreplayableComposeReview(');
const manualReviewEnd = source.indexOf('\nasync function renderAppsManager(', manualReviewStart);
assert.ok(
  manualReviewStart >= 0 && manualReviewEnd > manualReviewStart,
  'unreplayable Compose review UI exists',
);
vm.runInContext(
  `${source.slice(manualReviewStart, manualReviewEnd)}; globalThis.renderComposeMigrationRecovery = renderComposeMigrationRecovery;`,
  reviewUiContext,
);
const reviewShell = uiElement('main');
await reviewUiContext.renderComposeMigrationRecovery(reviewShell);
const reviewRow = reviewShell.children[0]?.children[1];
const reviewButton = reviewRow?.children.find((child) => child.tagName === 'button');
assert.ok(reviewButton, 'unreplayable applying journals offer a manual review action');
assert.ok(
  reviewRow.children.some((child) => /no rollback/i.test(child.textContent || '')),
  'manual review copy clearly says it will not run rollback',
);
assert.ok(reviewRow.children.some((child) => child.tagName === 'details'));
await reviewButton.onclick();
assert.equal(reviewStepUpCount, 1, 'manual review requires fresh administrator elevation');
assert.equal(reviewOperationInput.id, unreplayableJournal.id);
assert.equal(
  reviewOperationInput.confirmation,
  'ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION proxy-media',
);
assert.equal(reviewOperationInput.expected_revision, unreplayableJournal.revision);
assert.equal(
  reviewOperationInput.note,
  'Inspected workloads, volumes, and proxy routes; no rollback was performed.',
);
assert.equal(reviewRefreshCount, 1);
const beginStart = source.indexOf(
  "pluginOperation('apps.core', 'begin_compose_migration'",
  source.indexOf('async function reconcileComposeWorkloads('),
);
assert.ok(beginStart >= 0);
const beginEnd = source.indexOf('\n    });', beginStart);
const beginRequest = source.slice(beginStart, beginEnd);
assert.ok(
  beginRequest.includes('document: composeDocument || undefined'),
  'the validated source document is recorded for recovery review',
);
assert.ok(!beginRequest.includes('resume_of'), 'new operations cannot request automatic replay');
assert.ok(beginRequest.includes('has_proxy_configurations:'));
const recoveryUiStart = recoveryEnd;
const recoveryUiEnd = source.indexOf('\nasync function renderAppsManager(', recoveryUiStart);
const recoveryUiSource = source.slice(recoveryUiStart, recoveryUiEnd);
assert.ok(
  recoveryUiSource.includes("['preparing', 'staging', 'needs_attention']"),
  'only pre-apply states offer compensation',
);
assert.ok(
  recoveryUiSource.includes('automatic storage-only compensation is disabled for this phase'),
  'applying state remains review-only',
);
assert.ok(
  source.includes('await renderComposeMigrationRecovery(applicationsView);'),
  'Apps manager displays interrupted migrations',
);
const context = vm.createContext({});
const stackNetworkStart = source.indexOf('function stackNetworkIds(');
const stackNetworkEnd = source.indexOf('\nfunction ', stackNetworkStart + 1);
assert.ok(
  stackNetworkStart >= 0 && stackNetworkEnd > stackNetworkStart,
  'stack network helper exists',
);
vm.runInContext(source.slice(stackNetworkStart, stackNetworkEnd), context);
const documentStart = source.indexOf('function buildInstalledStackComposeDocument(');
const documentEnd = source.indexOf('\n// Stack metadata is intentionally separate', documentStart);
assert.ok(documentStart >= 0 && documentEnd > documentStart, 'installed Compose serializer exists');
vm.runInContext(source.slice(documentStart, documentEnd), context);
const changeSummaryStart = source.indexOf('function installedStackComposeChangeSummary(');
const changeSummaryEnd = source.indexOf(
  '\nasync function renderInstalledStackComposeEditor(',
  changeSummaryStart,
);
assert.ok(
  changeSummaryStart >= 0 && changeSummaryEnd > changeSummaryStart,
  'installed Compose change summary exists',
);
vm.runInContext(source.slice(changeSummaryStart, changeSummaryEnd), context);
const orderingStart = source.indexOf('function orderComposeItemsByDependencies(');
const orderingEnd = source.indexOf('\n// Stack metadata is intentionally separate', orderingStart);
assert.ok(orderingStart >= 0 && orderingEnd > orderingStart, 'dependency ordering helper exists');
vm.runInContext(source.slice(orderingStart, orderingEnd), context);

const stack = {
  id: 'media',
  name: 'Media',
  runtime: 'docker',
  networks: ['media-private'],
  app_ids: ['media-web', 'media-db'],
};
const catalog = [
  {
    id: 'media-web',
    description: 'Family media server',
    runtime: 'docker',
    package: {
      image: `example.invalid/web@sha256:${'a'.repeat(64)}`,
      deployment: {
        networks: [{ name: 'media-private' }],
        depends_on: ['media-db'],
        ports: [{ host_port: 8080, container_port: 80, protocol: 'tcp' }],
        volumes: [
          {
            name: 'web-data',
            mount_path: '/data',
            storage_root: '/srv/apps/media',
            btrfs_compression: 'zstd',
            owner_uid: 1000,
            owner_gid: 1000,
          },
        ],
        secret_environment: [{ environment: 'API_KEY', secret_ref: 'secret:media-api' }],
        devices: [
          { host_path: '/dev/dri/renderD128', read_only: true },
          { host_path: '/dev/video0', read_only: false },
        ],
      },
    },
  },
  {
    id: 'media-db',
    runtime: 'docker',
    package: {
      image: `example.invalid/database@sha256:${'b'.repeat(64)}`,
      deployment: { networks: [{ name: 'media-private' }], volumes: [] },
    },
  },
];
const generated = JSON.parse(context.buildInstalledStackComposeDocument(stack, catalog));
assert.equal(generated.services.web.image, catalog[0].package.image);
assert.deepEqual(Array.from(generated.services.web.depends_on), ['db']);
const conditionalGenerated = JSON.parse(
  context.buildInstalledStackComposeDocument(stack, [
    {
      ...catalog[0],
      package: {
        ...catalog[0].package,
        deployment: {
          ...catalog[0].package.deployment,
          dependency_conditions: [{ service: 'media-db', condition: 'service_healthy' }],
        },
      },
    },
    catalog[1],
  ]),
);
assert.deepEqual(
  JSON.parse(JSON.stringify(conditionalGenerated.services.web.depends_on)),
  { db: { condition: 'service_healthy' } },
  'Compose export preserves non-default dependency readiness conditions',
);
assert.deepEqual(Array.from(generated.services.web.ports), ['8080:80']);
assert.deepEqual(Array.from(generated.services.web.networks), ['private']);
assert.equal(generated.volumes['web-data']['x-homekhelper'].btrfs_compression, 'zstd');
assert.equal(generated.volumes['web-data']['x-homekhelper'].owner_uid, 1000);
assert.equal(generated.volumes['web-data']['x-homekhelper'].owner_gid, 1000);
assert.equal(
  generated.services.web['x-homekhelper'].secret_environment.API_KEY,
  'secret:media-api',
);
assert.equal(generated.services.web['x-homekhelper'].description, 'Family media server');
assert.deepEqual(
  JSON.parse(JSON.stringify(generated.services.web['x-homekhelper'].devices)),
  [
    { host_path: '/dev/dri/renderD128', read_only: true },
    { host_path: '/dev/video0', read_only: false },
  ],
  'Compose export preserves exact per-device access instead of silently dropping it',
);
const deviceAndDescriptionChanges = context.installedStackComposeChangeSummary({
  previous: {
    description: 'Old description',
    package: {
      deployment: { devices: [{ host_path: '/dev/dri/renderD128', read_only: true }] },
    },
  },
  next: {
    description: 'New description',
    package: {
      deployment: { devices: [{ host_path: '/dev/video0', read_only: false }] },
    },
  },
});
assert.ok(deviceAndDescriptionChanges.some((change) => change.includes('Description:')));
assert.ok(deviceAndDescriptionChanges.some((change) => change.includes('Requested host devices:')));
const isolatedNetworkDocument = JSON.parse(
  context.buildInstalledStackComposeDocument(
    { ...stack, networks: ['media-back', 'media-front'] },
    [
      {
        id: 'media-web',
        runtime: 'docker',
        package: {
          image: `example.invalid/web@sha256:${'c'.repeat(64)}`,
          deployment: { networks: [{ name: 'media-front' }], volumes: [] },
        },
      },
      {
        id: 'media-db',
        runtime: 'docker',
        package: {
          image: `example.invalid/database@sha256:${'d'.repeat(64)}`,
          deployment: { networks: [{ name: 'media-back' }], volumes: [] },
        },
      },
    ],
  ),
);
assert.deepEqual(
  Array.from(isolatedNetworkDocument.services.web.networks),
  ['front'],
  'installed Compose export keeps the web service on its declared front network only',
);
assert.deepEqual(
  Array.from(isolatedNetworkDocument.services.db.networks),
  ['back'],
  'installed Compose export keeps the database on its declared back network only',
);
assert.deepEqual(
  Object.keys(isolatedNetworkDocument.networks).sort(),
  ['back', 'front'],
  'installed Compose export declares both stack networks without bridging services',
);
assert.throws(
  () =>
    context.buildInstalledStackComposeDocument(stack, [
      { ...catalog[0], package: { image: 'example.invalid/web:latest' } },
    ]),
  /digest-pinned/,
  'unsafe mutable image references are refused',
);

const sharedCatalog = [
  {
    ...catalog[0],
    package: {
      ...catalog[0].package,
      deployment: {
        ...catalog[0].package.deployment,
        volumes: [
          {
            name: 'database',
            mount_path: '/var/lib/database',
            shared_scope: 'media',
            storage_root: 'fast',
            btrfs_compression: 'zstd',
          },
        ],
      },
    },
  },
  {
    ...catalog[1],
    package: {
      ...catalog[1].package,
      deployment: {
        ...catalog[1].package.deployment,
        volumes: [
          {
            name: 'database',
            mount_path: '/var/lib/database',
            shared_scope: 'media',
            storage_root: 'fast',
            btrfs_compression: 'zstd',
          },
        ],
      },
    },
  },
];
const sharedDocument = JSON.parse(context.buildInstalledStackComposeDocument(stack, sharedCatalog));
assert.deepEqual(Array.from(sharedDocument.services.web.volumes), ['database:/var/lib/database']);
assert.deepEqual(Array.from(sharedDocument.services.db.volumes), ['database:/var/lib/database']);
assert.equal(
  sharedDocument.volumes.database['x-homekhelper'].shared_scope,
  'media',
  'Compose export retains the stack volume identity when the definition is edited or re-imported',
);
const podmanStackDocument = JSON.parse(
  context.buildInstalledStackComposeDocument(
    { ...stack, runtime: 'podman' },
    sharedCatalog.map((entry) => ({ ...entry, runtime: 'podman' })),
  ),
);
assert.equal(
  podmanStackDocument.volumes.database['x-homekhelper'].shared_scope,
  'media',
  'the safe shared-volume export path is available to Podman stacks as well as Docker stacks',
);
const privateThenSharedCatalog = [
  {
    ...catalog[0],
    package: {
      ...catalog[0].package,
      deployment: {
        ...catalog[0].package.deployment,
        volumes: [{ name: 'database', mount_path: '/var/lib/database' }],
      },
    },
  },
  sharedCatalog[1],
];
assert.throws(
  () => context.buildInstalledStackComposeDocument(stack, privateThenSharedCatalog),
  /inconsistent shared-volume identity/,
  'export refuses a private first declaration that would otherwise become a shared Compose volume',
);
const conflictingSharedCatalog = [
  sharedCatalog[0],
  {
    ...sharedCatalog[1],
    package: {
      ...sharedCatalog[1].package,
      deployment: {
        ...sharedCatalog[1].package.deployment,
        volumes: [
          {
            ...sharedCatalog[1].package.deployment.volumes[0],
            storage_root: 'slow',
            btrfs_compression: 'zlib',
          },
        ],
      },
    },
  },
];
assert.throws(
  () => context.buildInstalledStackComposeDocument(stack, conflictingSharedCatalog),
  /inconsistent shared-volume identity or creation options/,
  'export refuses conflicting Btrfs root or compression settings for one shared volume',
);
assert.throws(
  () => context.buildInstalledStackComposeDocument({ ...stack, runtime: 'native' }, catalog),
  /Docker and Podman/,
  'unsupported runtimes are refused',
);
const dependencyOrder = context.orderComposeItemsByDependencies(
  [
    { id: 'web', dependencies: ['db'] },
    { id: 'db', dependencies: [] },
  ],
  (item) => item.dependencies,
);
assert.deepEqual(
  Array.from(dependencyOrder, (item) => item.id),
  ['db', 'web'],
);
const removalOrder = context.orderComposeItemsByDependencies(
  [
    { id: 'web', dependencies: ['db'] },
    { id: 'db', dependencies: [] },
  ],
  (item) => item.dependencies,
  true,
);
assert.deepEqual(
  Array.from(removalOrder, (item) => item.id),
  ['web', 'db'],
);
assert.throws(
  () =>
    context.orderComposeItemsByDependencies(
      [
        { id: 'web', dependencies: ['db'] },
        { id: 'db', dependencies: ['web'] },
      ],
      (item) => item.dependencies,
    ),
  /cycle/,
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
const stackNetworkHelperStart = source.indexOf('function stackNetworkIds(');
const stackNetworkHelperEnd = source.indexOf('\nfunction ', stackNetworkHelperStart + 1);
const matchesStart = source.indexOf('function stackMatches(');
const matchesEnd = source.indexOf('\nfunction ', matchesStart + 1);
const dependenciesStart = source.indexOf('function composeDependencyDefinitions(');
const dependenciesEnd = source.indexOf('\nfunction parseRuntimeInspection(', dependenciesStart);
const readinessStart = dependenciesEnd + 1;
const readinessEnd = source.indexOf('\nasync function waitForComposeDependency(', readinessStart);
assert.ok(recordsStart >= 0 && recordsEnd > recordsStart);
assert.ok(networkStart >= 0 && networkEnd > networkStart);
assert.ok(stackNetworkHelperStart >= 0 && stackNetworkHelperEnd > stackNetworkHelperStart);
assert.ok(matchesStart >= 0 && matchesEnd > matchesStart);
assert.ok(dependenciesStart >= 0 && dependenciesEnd > dependenciesStart);
assert.ok(readinessStart > dependenciesEnd && readinessEnd > readinessStart);
const postCheckStart = source.indexOf('async function verifyComposeReconciliationApplied(');
const postCheckEnd = source.indexOf(
  '\nasync function renderInstalledStackComposeEditor(',
  postCheckStart,
);
const proxySnapshotStart = source.indexOf('function composeProxyRouteSnapshot(');
const proxySnapshotEnd = source.indexOf(
  '\nasync function createComposeWorkload(',
  proxySnapshotStart,
);
assert.ok(postCheckStart >= 0 && postCheckEnd > postCheckStart);
assert.ok(proxySnapshotStart >= 0 && proxySnapshotEnd > proxySnapshotStart);
const runtimeContext = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
  AbortController,
  setTimeout,
  clearTimeout,
});
vm.runInContext(
  source.slice(recordsStart, recordsEnd) +
    '\n' +
    source.slice(networkStart, networkEnd) +
    '\n' +
    source.slice(stackNetworkHelperStart, stackNetworkHelperEnd) +
    '\n' +
    source.slice(matchesStart, matchesEnd) +
    '\n' +
    source.slice(dependenciesStart, dependenciesEnd) +
    '\n' +
    source.slice(dependenciesEnd + 1, readinessEnd) +
    '\n' +
    source.slice(proxySnapshotStart, proxySnapshotEnd) +
    '\n' +
    source.slice(postCheckStart, postCheckEnd),
  runtimeContext,
);
const dependencyWaitPolicyStart = source.indexOf('function composeShouldWaitForDependencies(');
const dependencyWaitPolicyEnd = source.indexOf('\nfunction ', dependencyWaitPolicyStart + 1);
assert.ok(dependencyWaitPolicyStart >= 0 && dependencyWaitPolicyEnd > dependencyWaitPolicyStart);
vm.runInContext(source.slice(dependencyWaitPolicyStart, dependencyWaitPolicyEnd), runtimeContext);
assert.equal(
  runtimeContext.composeShouldWaitForDependencies({ action: 'update', runtimeState: 'stopped' }),
  false,
  'a stopped workload does not wait for its dependencies during reconciliation',
);
assert.equal(
  runtimeContext.composeShouldWaitForDependencies({ action: 'update', runtimeState: 'running' }),
  true,
  'a running workload still waits for its dependencies',
);
assert.equal(
  runtimeContext.composeShouldWaitForDependencies({ action: 'unchanged', runtimeState: 'stopped' }),
  false,
  'a stopped unchanged workload is not awaited as though reconciliation will start it',
);
assert.equal(
  runtimeContext.composeShouldWaitForDependencies({ action: 'catalog', runtimeState: 'stopped' }),
  false,
  'a stopped catalog-only workload is not awaited as though reconciliation will start it',
);
assert.equal(
  runtimeContext.composeShouldWaitForDependencies({ action: 'create', runtimeState: null }),
  true,
  'a new workload still waits for its dependencies',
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
assert.ok(
  stackManagement.includes('runtimeNameForDeployment(packageById.get(id)?.deployment)'),
  'stack status resolves an optional runtime alias from catalog deployment metadata',
);
assert.ok(stackManagement.includes('runtimeTargetInput(id, runtimeName)'));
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
const oneShotEntries = [
  {
    id: 'jobs-migrate',
    runtime: 'docker',
    package: {
      image: `example.invalid/migrate@sha256:${'c'.repeat(64)}`,
      deployment: { depends_on: [], dependency_conditions: [] },
    },
  },
  {
    id: 'jobs-worker',
    runtime: 'docker',
    package: {
      image: `example.invalid/worker@sha256:${'d'.repeat(64)}`,
      deployment: {
        depends_on: ['jobs-migrate'],
        dependency_conditions: [
          { service: 'jobs-migrate', condition: 'service_completed_successfully' },
        ],
      },
    },
  },
];
const oneShotStack = {
  manifest_version: 1,
  id: 'jobs',
  name: 'Jobs',
  runtime: 'docker',
  networks: ['jobs-net'],
  app_ids: oneShotEntries.map((entry) => entry.id),
  enabled: true,
};
const oneShotPlan = {
  runtime: 'docker',
  actions: oneShotEntries.map((entry) => ({ id: entry.id, action: 'create', next: entry })),
  nextStack: oneShotStack,
};
const oneShotInvoke = (migrationState, exitCode) => async (plugin, operation) => {
  if (plugin === 'apps.core' && operation === 'list_catalog') return oneShotEntries;
  if (plugin === 'apps.core' && operation === 'list') {
    return oneShotEntries.map((entry) => ({ id: entry.id }));
  }
  if (plugin === 'apps.core' && operation === 'list_stacks') return [oneShotStack];
  if (plugin === 'containers.docker' && operation === 'list') {
    return {
      output: JSON.stringify([
        { Names: ['jobs-migrate'], State: migrationState },
        { Names: ['jobs-worker'], State: 'running' },
      ]),
    };
  }
  if (plugin === 'containers.docker' && operation === 'list_networks') {
    return { output: '[]' };
  }
  if (plugin === 'containers.docker' && operation === 'inspect') {
    return {
      output: JSON.stringify({
        state: migrationState,
        exit_code: exitCode,
        has_healthcheck: false,
        health_status: null,
      }),
    };
  }
  throw new Error(`Unexpected one-shot post-check operation ${plugin}/${operation}`);
};
await runtimeContext.verifyComposeReconciliationApplied(oneShotPlan, oneShotInvoke('exited', 0));
await assert.rejects(
  runtimeContext.verifyComposeReconciliationApplied(oneShotPlan, oneShotInvoke('exited', 17)),
  /without successful one-shot completion.*exit code 17/,
  'a failed exited dependency is rejected even though the runtime lists it as stopped',
);
const ordinaryExitedPlan = {
  ...oneShotPlan,
  actions: [
    {
      ...oneShotPlan.actions[0],
      next: {
        ...oneShotEntries[0],
        package: {
          ...oneShotEntries[0].package,
          deployment: { depends_on: [], dependency_conditions: [] },
        },
      },
    },
  ],
  nextStack: { ...oneShotStack, app_ids: ['jobs-migrate'] },
};
await assert.rejects(
  runtimeContext.verifyComposeReconciliationApplied(ordinaryExitedPlan, oneShotInvoke('exited', 0)),
  /unexpected lifecycle state/,
  'an ordinary created service is still required to be running even when it exited with code zero',
);
const reorderedRoutePublication = {
  mode: 'vpn_only',
  upstream_port: 8080,
  provider_id: 'vpn.reverse-proxy.caddy',
  id: 'media-web-vpn',
  hostname: 'media.example.test',
  app_id: 'media-web',
  bind_address: '100.64.0.2',
};
await runtimeContext.verifyComposeReconciliationApplied(plan, async (plugin, operation) => {
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') {
    return [reorderedRoutePublication];
  }
  return invoke(plugin, operation);
});
await assert.rejects(
  runtimeContext.verifyComposeReconciliationApplied(plan, async (plugin, operation) => {
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') {
      return [{ ...reorderedRoutePublication, provider_id: 'vpn.reverse-proxy.traefik' }];
    }
    return invoke(plugin, operation);
  }),
  /unexpected proxy route/,
  'route verification accepts object key order changes while still checking provider ownership',
);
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

const removeRoutesStart = source.indexOf('async function removeAppProxyRoutePlan(');
const restoreRoutesEnd = source.indexOf(
  '\nasync function createCatalogWorkload(',
  removeRoutesStart,
);
assert.ok(removeRoutesStart >= 0 && restoreRoutesEnd > removeRoutesStart);
const proxyRetirementStart = source.indexOf('async function retireComposeWorkload(');
const proxyRetirementEnd = source.indexOf(
  '\nfunction composeRetirementMetadataIsAbsent(',
  proxyRetirementStart,
);
const proxyRetirementEvents = [];
const initialAppRoute = {
  id: 'media-old-vpn',
  app_id: 'media-old',
  provider_id: 'vpn.reverse-proxy.caddy',
  hostname: 'old.example.test',
  upstream_port: 8080,
  mode: 'vpn_only',
};
let appRoutes = [initialAppRoute];
let providerApplyAttempts = 0;
let runtimeRemoveAttempts = 0;
const retainedVolumeData = new Map([['media-old/web-data', 'user-data-sentinel']]);
const proxyRetirementContext = vm.createContext({
  pluginOperation: async (plugin, operation, input) => {
    proxyRetirementEvents.push(`${plugin}/${operation}`);
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return appRoutes;
    if (plugin === 'vpn.reverse-proxy' && operation === 'remove') {
      appRoutes = appRoutes.filter((route) => route.id !== input.id);
      return {};
    }
    if (plugin === 'vpn.reverse-proxy' && operation === 'upsert') {
      appRoutes = [...appRoutes.filter((route) => route.id !== input.id), input];
      return input;
    }
    if (plugin === 'vpn.reverse-proxy.caddy' && operation === 'apply') {
      providerApplyAttempts += 1;
      if (providerApplyAttempts === 1) throw new Error('provider reload failed');
      return {};
    }
    if (plugin === 'containers.docker' && operation === 'list') {
      return { output: JSON.stringify([{ Names: ['media-old'], State: 'running' }]) };
    }
    if (plugin === 'containers.docker' && operation === 'remove') {
      runtimeRemoveAttempts += 1;
      return {};
    }
    if (plugin === 'apps.core' && operation === 'list_catalog') {
      return [proxyRetiringWorkload.previous];
    }
    throw new Error(`Unexpected proxy-retirement operation ${plugin}/${operation}`);
  },
  removeRuntimeWorkloadWithCompensation: async () => {
    runtimeRemoveAttempts += 1;
    throw new Error('runtime removal must not run when proxy apply fails');
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  source.slice(removeRoutesStart, restoreRoutesEnd) +
    '\n' +
    source.slice(proxyRetirementStart, proxyRetirementEnd),
  proxyRetirementContext,
);
const proxyRetiringVolume = {
  name: 'web-data',
  mount_path: '/data',
  storage_root: '/srv/apps/media-old',
};
const proxyRetiringWorkload = {
  id: 'media-old',
  previous: {
    id: 'media-old',
    runtime: 'docker',
    package: {
      image: 'example.invalid/old@sha256:abc',
      deployment: { volumes: [proxyRetiringVolume] },
    },
  },
  proxyPlan: [{ previous: initialAppRoute, providerId: initialAppRoute.provider_id }],
  runtimePresent: true,
  state: 'running',
  app: null,
  memberships: [],
};
await assert.rejects(
  proxyRetirementContext.retireComposeWorkload(proxyRetiringWorkload, 'containers.docker'),
  /provider reload failed/,
  'a provider reload failure aborts app removal after route compensation',
);
assert.deepEqual(appRoutes, [initialAppRoute], 'the app proxy route is restored');
assert.equal(providerApplyAttempts, 3, 'the helper and enclosing transaction both reapply Caddy');
assert.equal(runtimeRemoveAttempts, 0, 'the runtime workload is retained after the proxy failure');
assert.equal(
  retainedVolumeData.get('media-old/web-data'),
  'user-data-sentinel',
  'managed volume data remains untouched when app removal aborts',
);
assert.ok(
  !proxyRetirementEvents.some((event) => event.includes('retire_managed_volume')),
  'app removal never invokes managed-volume retirement',
);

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
assert.ok(
  reconcile.indexOf("pluginOperation('apps.core', 'upsert_stack', nextStack)") <
    reconcile.indexOf(
      'await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals)',
    ),
  'the first Compose deploy persists its stack metadata before final-state verification',
);
assert.ok(
  reconcile.includes('expected_runtime_id: consumerAction.expectedRuntimeId') &&
    reconcile.includes("expected_runtime_state: 'running'"),
  'shared-volume quiescing stops each original consumer by its planned runtime identity and state',
);
assert.ok(
  reconcile.includes("expected_runtime_state: 'stopped'") &&
    reconcile.includes('stoppedSharedConsumers.set(item.id, runtimeId)'),
  'shared-volume migration keeps replacements stopped and starts their latest full runtime IDs only after the stack update',
);
assert.ok(editor.includes('This editor never purges volume data'));
assert.ok(editor.includes('Omitted managed volumes are retained'));
assert.ok(source.includes("deploymentEditorControl('Owner UID (new volume)'"));
assert.ok(source.includes("deploymentEditorControl('Owner GID (new volume)'"));
assert.ok(source.includes('Owner UID and GID must be provided together.'));
assert.ok(editor.includes('renderComposeProxyFields(item)'));
assert.ok(editor.includes('currentRoutes.length'));
assert.ok(editor.includes('pendingDefinitionChanges === 0'));
assert.ok(editor.includes("composeInput.addEventListener('input', invalidateComposePreview)"));
assert.ok(editor.includes('requestRevision !== previewRevision'));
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
const composeReconcileStart = source.indexOf('async function reconcileComposeWorkloads(');
const composeReconcileEnd = source.indexOf(
  '\nasync function removeComposeProxyPublications(',
  composeReconcileStart,
);
const composeReconcile = source.slice(composeReconcileStart, composeReconcileEnd);
assert.ok(composeReconcile.includes('await compensateComposeStackWrite(plan, pluginOperation)'));
assert.equal(
  (composeReconcile.match(/composeShouldWaitForDependencies\(item\)/g) || []).length,
  2,
  'both pre-update and post-commit dependency waits respect stopped workload state',
);
const composeImportStart = source.indexOf('function renderComposeImportEditor(');
const composeImportEnd = source.indexOf(
  '\nfunction renderCatalogImportEditor(',
  composeImportStart,
);
const composeImport = source.slice(composeImportStart, composeImportEnd);
assert.ok(composeImport.includes("const preview = document.createElement('section')"));
assert.ok(
  composeImport.includes('runtimeSupportsComposeReconciliation(runtimeOperations, runtime)'),
  'Compose reconciliation offers only runtimes with the complete operation set',
);
assert.ok(
  !composeImport.includes("['docker', 'podman', 'apple_container']"),
  'Apple Container is not offered through Compose until its reconciliation path is complete',
);
assert.ok(
  composeImport.includes('No installed Docker or Podman runtime exposes every operation required'),
  'Compose import reports when no complete runtime is available',
);
assert.ok(
  composeImport.includes('let reconciliationPlan = null;'),
  'Compose import owns a local reconciliation plan instead of assigning an undeclared module binding',
);
assert.ok(composeImport.includes('reconcileComposeWorkloads(\n            planToApply'));
assert.ok(composeImport.includes("chooser.addEventListener('change', invalidateComposePreview)"));
assert.ok(composeImport.includes("runtime.addEventListener('change', invalidateComposePreview)"));
assert.ok(
  composeImport.includes("prefixInput.addEventListener('input', invalidateComposePreview)"),
);
assert.ok(composeImport.includes('requestRevision !== previewRevision'));
assert.ok(composeImport.includes('will create the managed stack'));
assert.ok(composeImport.includes('do not share one declared network'));

const applyProxyStart = source.indexOf('function composeProxyRouteSnapshot(');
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
proxyContext.visiblePluginIds = new Set(['network.external-exposure']);
let vpnOnlyReplacementInput;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (operation === 'replace_compose_state') vpnOnlyReplacementInput = input;
  return {};
};
await proxyContext.applyComposeProxyPlan([routePublication], []);
assert.deepEqual(proxyEvents, ['network.external-exposure/replace_compose_state:']);
assert.equal(vpnOnlyReplacementInput.expected_publications.length, 0);
assert.equal(vpnOnlyReplacementInput.expected_exposures.length, 0);
assert.deepEqual(vpnOnlyReplacementInput.exposures, []);
assert.deepEqual(vpnOnlyReplacementInput.publications, [routePublication]);

proxyEvents.length = 0;
proxyContext.visiblePluginIds = new Set();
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

proxyEvents.length = 0;
const coordinatedExposure = {
  id: 'media-external',
  publication_id: 'media-web-external',
  hostname: 'media.example.test',
  public_address: '203.0.113.10',
  proxy_address: '192.168.1.10',
  external_port: 443,
  proxy_port: 443,
  protocol: 'tcp',
};
const externalRoutePublication = {
  ...routePublication,
  id: 'media-web-external',
  bind_address: '192.168.1.10',
};
let stateReplacementInput;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (operation === 'replace_compose_state') stateReplacementInput = input;
  return {};
};
await proxyContext.applyComposeProxyPlan([externalRoutePublication], [coordinatedExposure]);
assert.deepEqual(proxyEvents, ['network.external-exposure/replace_compose_state:']);
assert.equal(stateReplacementInput.expected_publications.length, 0);
assert.equal(stateReplacementInput.expected_exposures.length, 0);
assert.equal(
  JSON.stringify(stateReplacementInput.publications),
  JSON.stringify([externalRoutePublication]),
);
assert.equal(
  JSON.stringify(stateReplacementInput.exposures),
  JSON.stringify([coordinatedExposure]),
);

proxyEvents.length = 0;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (plugin === 'network.external-exposure' && operation === 'replace_compose_state') {
    throw new Error('provider apply failed and coordinator compensation was incomplete');
  }
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') return [];
  if (plugin === 'network.external-exposure' && operation === 'list') return [];
  if (plugin === 'network.external-exposure' && operation === 'list_compose_recoveries') {
    return { pending: null };
  }
  return {};
};
await assert.rejects(
  proxyContext.applyComposeProxyPlan([externalRoutePublication], [coordinatedExposure]),
  /coordinator compensation was incomplete/,
);
assert.deepEqual(proxyEvents, [
  'network.external-exposure/replace_compose_state:',
  'vpn.reverse-proxy/list:',
  'network.external-exposure/list:',
  'network.external-exposure/list_compose_recoveries:',
]);

proxyEvents.length = 0;
let committedRoutes = [];
let committedExposures = [];
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (plugin === 'network.external-exposure' && operation === 'replace_compose_state') {
    committedRoutes = input.publications;
    committedExposures = input.exposures;
    throw new Error('connection lost after server commit');
  }
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') return committedRoutes;
  if (plugin === 'network.external-exposure' && operation === 'list') return committedExposures;
  if (plugin === 'network.external-exposure' && operation === 'list_compose_recoveries') {
    return { pending: null };
  }
  throw new Error(`Unexpected reconciliation operation ${plugin}/${operation}`);
};
await proxyContext.applyComposeProxyPlan([externalRoutePublication], [coordinatedExposure]);
assert.deepEqual(proxyEvents, [
  'network.external-exposure/replace_compose_state:',
  'vpn.reverse-proxy/list:',
  'network.external-exposure/list:',
  'network.external-exposure/list_compose_recoveries:',
]);

proxyEvents.length = 0;
proxyContext.pluginOperation = async (plugin, operation, input) => {
  proxyEvents.push(`${plugin}/${operation}:${input?.id || ''}`);
  if (plugin === 'network.external-exposure' && operation === 'replace_compose_state') {
    throw new Error('connection lost while provider outcome is unknown');
  }
  if (plugin === 'vpn.reverse-proxy' && operation === 'list') return [externalRoutePublication];
  if (plugin === 'network.external-exposure' && operation === 'list') return [coordinatedExposure];
  if (plugin === 'network.external-exposure' && operation === 'list_compose_recoveries') {
    return { pending: { phase: 'needs_recovery' } };
  }
  throw new Error(`Unexpected pending-recovery operation ${plugin}/${operation}`);
};
await assert.rejects(
  proxyContext.applyComposeProxyPlan([externalRoutePublication], [coordinatedExposure]),
  (error) => error.composeProxyReconciliationUncertain === true,
);
assert.deepEqual(proxyEvents, [
  'network.external-exposure/replace_compose_state:',
  'vpn.reverse-proxy/list:',
  'network.external-exposure/list:',
  'network.external-exposure/list_compose_recoveries:',
]);

const composeEntryStart = source.indexOf('function composeReconciliationEntry(');
const composeEntryEnd = source.indexOf('\nfunction composeLauncherUpdate(', composeEntryStart);
assert.ok(composeEntryStart >= 0 && composeEntryEnd > composeEntryStart);
const proxySyncStart = source.indexOf('async function planCatalogProxyRouteSync(');
const publishedPortsStart = source.indexOf('function catalogPublishedPorts(', proxySyncStart);
const applyCatalogProxyStart = source.indexOf(
  'async function applyCatalogProxyRoutePlan(',
  publishedPortsStart,
);
const proxyRemovalStart = source.indexOf(
  'async function planAppProxyRouteRemoval(',
  applyCatalogProxyStart,
);
assert.ok(
  proxySyncStart >= 0 &&
    publishedPortsStart > proxySyncStart &&
    applyCatalogProxyStart > publishedPortsStart &&
    proxyRemovalStart > applyCatalogProxyStart,
);
const updateProxyEvents = [];
const unrelatedProxyRoute = {
  ...routePublication,
  id: 'other-app-route',
  app_id: 'other-app',
  upstream_port: 8080,
};
const sidecarProxyRoute = {
  ...routePublication,
  id: 'media-web-sidecar',
  upstream_port: 9090,
};
const originalUpdateRoutes = [
  { ...routePublication, upstream_port: 8080 },
  unrelatedProxyRoute,
  sidecarProxyRoute,
];
let updateRoutes = structuredClone(originalUpdateRoutes);
let appliedProxyState = updateRoutes;
let updateProviderApplies = 0;
const updateProxyContext = vm.createContext({
  visiblePluginIds: new Set([
    'vpn.reverse-proxy',
    'vpn.reverse-proxy.caddy',
    'network.external-exposure',
  ]),
  pluginOperation: async (plugin, operation, input) => {
    updateProxyEvents.push(`${plugin}/${operation}`);
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return updateRoutes;
    if (plugin === 'vpn.reverse-proxy' && operation === 'preflight_replace_if_unchanged') {
      const current = updateRoutes.find((route) => route.id === input.expected.id) || null;
      if (
        JSON.stringify(current) !== JSON.stringify(input.expected) &&
        JSON.stringify(current) !== JSON.stringify(input.next)
      ) {
        throw new Error('proxy publication changed since the Compose plan');
      }
      return { ready: true };
    }
    if (plugin === 'vpn.reverse-proxy' && operation === 'replace_if_unchanged') {
      const routeId = input.next?.id || input.expected?.id;
      const current = updateRoutes.find((route) => route.id === routeId) || null;
      if (JSON.stringify(current) === JSON.stringify(input.next)) return { applied: false };
      if (JSON.stringify(current) !== JSON.stringify(input.expected)) {
        throw new Error('proxy publication changed since the Compose plan');
      }
      updateRoutes = [
        ...updateRoutes.filter((route) => route.id !== routeId),
        ...(input.next ? [input.next] : []),
      ];
      return input;
    }
    if (plugin === 'vpn.reverse-proxy.caddy' && operation === 'apply') {
      updateProviderApplies += 1;
      appliedProxyState = JSON.parse(JSON.stringify(updateRoutes));
      if (updateProviderApplies === 1) throw new Error('Caddy reload failed during update');
      return {};
    }
    throw new Error(`Unexpected Compose update operation ${plugin}/${operation}`);
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  source.slice(composeEntryStart, composeEntryEnd) +
    '\n' +
    source.slice(proxySyncStart, publishedPortsStart) +
    source.slice(publishedPortsStart, applyCatalogProxyStart) +
    source.slice(applyCatalogProxyStart, proxyRemovalStart),
  updateProxyContext,
);
const retainedComposeVolume = {
  name: 'web-data',
  mount_path: '/data',
  storage_root: '/srv/apps/media',
  btrfs_compression: 'zstd',
};
const previousComposeEntry = {
  id: 'media-web',
  runtime: 'docker',
  package: {
    image: `example.invalid/web@sha256:${'a'.repeat(64)}`,
    deployment: {
      ports: [{ host_port: 8080, container_port: 80, protocol: 'tcp' }],
      volumes: [retainedComposeVolume],
    },
  },
};
const desiredComposeEntry = {
  ...previousComposeEntry,
  package: {
    ...previousComposeEntry.package,
    deployment: { ports: [{ host_port: 8181, container_port: 80, protocol: 'tcp' }] },
  },
};
const mergedComposeEntry = updateProxyContext.composeReconciliationEntry(
  previousComposeEntry,
  desiredComposeEntry,
  [],
);
assert.deepEqual(
  JSON.parse(JSON.stringify(mergedComposeEntry.package.deployment.volumes)),
  [retainedComposeVolume],
  'an installed-stack edit that omits managed volume metadata retains its mount and storage policy',
);
const routeUpdate = await updateProxyContext.planCatalogProxyRouteSync(
  'media-web',
  previousComposeEntry.package.deployment,
  mergedComposeEntry.package.deployment,
);
assert.equal(routeUpdate.length, 1);
assert.equal(routeUpdate[0].next.upstream_port, 8181);
assert.equal(
  routeUpdate[0].previous.id,
  'media-web-vpn',
  'Compose port synchronization selects only proxy routes owned by the edited app',
);
assert.deepEqual(
  JSON.parse(JSON.stringify(routeUpdate.map(({ previous }) => previous))),
  [{ ...routePublication, upstream_port: 8080 }],
  'routes belonging to other apps and manually targeted sidecars are not included in the edit',
);
const proxyPreflightEvents = [];
await updateProxyContext.planCatalogProxyRouteSync(
  'media-web',
  previousComposeEntry.package.deployment,
  mergedComposeEntry.package.deployment,
  async (plugin, operation, input) => {
    proxyPreflightEvents.push(`${plugin}/${operation}`);
    if (plugin === 'vpn.reverse-proxy' && operation === 'list') return updateRoutes;
    if (plugin === 'vpn.reverse-proxy' && operation === 'preflight_replace_if_unchanged') {
      assert.deepEqual(
        input.expected,
        updateRoutes.find((route) => route.id === 'media-web-vpn'),
      );
      assert.equal(input.next.upstream_port, 8181);
      return { ready: true };
    }
    throw new Error(`Unexpected injected proxy preflight ${plugin}/${operation}`);
  },
);
assert.deepEqual(
  proxyPreflightEvents,
  ['vpn.reverse-proxy/list', 'vpn.reverse-proxy/preflight_replace_if_unchanged'],
  'route synchronization does not require access to the optional external-exposure provider',
);
await assert.rejects(
  updateProxyContext.applyCatalogProxyRoutePlan(routeUpdate),
  /Caddy reload failed during update/,
  'a failed provider reload aborts the Compose update after restoring its route',
);
const byRouteId = (routes) => routes.slice().sort((left, right) => left.id.localeCompare(right.id));
assert.deepEqual(byRouteId(updateRoutes), byRouteId(originalUpdateRoutes));
assert.deepEqual(
  byRouteId(appliedProxyState),
  byRouteId(originalUpdateRoutes),
  'Caddy is reloaded with the previous route while unrelated app and sidecar routes stay unchanged',
);
assert.equal(updateProviderApplies, 2);
assert.ok(!updateProxyEvents.some((event) => event.startsWith('storage.core/')));

const composePlanStart = source.indexOf('function planComposeWorkloadChanges(');
const composePlanEnd = source.indexOf(
  '\nasync function preflightComposeReconciliation(',
  composePlanStart,
);
const composeManifestStart = source.indexOf('function composeStackManifest(');
const composeManifestEnd = source.indexOf(
  '\nasync function reconcileComposeWorkloads(',
  composeManifestStart,
);
const composeOrderingStart = source.indexOf('function orderComposeItemsByDependencies(');
const composeOrderingEnd = source.indexOf(
  '\n// Stack metadata is intentionally separate',
  composeOrderingStart,
);
assert.ok(
  composePlanStart >= 0 &&
    composePlanEnd > composePlanStart &&
    composeManifestStart >= 0 &&
    composeManifestEnd > composeManifestStart &&
    composeEntryStart >= 0 &&
    composeEntryEnd > composeEntryStart &&
    composeOrderingStart >= 0 &&
    composeOrderingEnd > composeOrderingStart,
);
vm.runInContext(
  source.slice(composeOrderingStart, composeOrderingEnd) +
    '\n' +
    source.slice(composeEntryStart, composeEntryEnd) +
    '\n' +
    source.slice(composeManifestStart, composeManifestEnd) +
    '\n' +
    source.slice(composePlanStart, composePlanEnd),
  runtimeContext,
);
const sharedComposeNetwork = { name: 'media-default', exposure: 'internal' };
const firstDeployEntries = ['media-web', 'media-db'].map((id) => ({
  manifest_version: 1,
  id,
  name: id,
  runtime: 'docker',
  package: {
    image: `example.invalid/${id}@sha256:${'b'.repeat(64)}`,
    deployment: {
      networks: [sharedComposeNetwork],
      volumes: [],
      depends_on: id === 'media-web' ? ['media-db'] : [],
    },
  },
}));
const firstDeployPlan = runtimeContext.planComposeWorkloadChanges(
  firstDeployEntries,
  'docker',
  [],
  [],
  { output: '[]' },
  [],
  'media',
  { output: JSON.stringify([{ Name: 'media-default' }]) },
);
assert.deepEqual(
  Array.from(firstDeployPlan.actions, (item) => item.id),
  ['media-db', 'media-web'],
  'Compose action order follows service dependencies instead of YAML alphabetical order',
);
const stoppedDependencyEntry = {
  manifest_version: 1,
  id: 'media-db',
  name: 'media-db',
  runtime: 'docker',
  package: {
    image: `example.invalid/media-db@sha256:${'e'.repeat(64)}`,
    deployment: { networks: [sharedComposeNetwork], volumes: [] },
  },
};
const changedStoppedDependency = {
  ...stoppedDependencyEntry,
  package: {
    ...stoppedDependencyEntry.package,
    image: `example.invalid/media-db@sha256:${'f'.repeat(64)}`,
  },
};
const activeConsumerOfStoppedUpdate = {
  manifest_version: 1,
  id: 'media-web',
  name: 'media-web',
  runtime: 'docker',
  package: {
    image: `example.invalid/media-web@sha256:${'a'.repeat(64)}`,
    deployment: {
      networks: [sharedComposeNetwork],
      volumes: [],
      depends_on: ['media-db'],
    },
  },
};
assert.throws(
  () =>
    runtimeContext.planComposeWorkloadChanges(
      [changedStoppedDependency, activeConsumerOfStoppedUpdate],
      'docker',
      [stoppedDependencyEntry],
      [{ id: 'media-db' }],
      {
        output: JSON.stringify([
          {
            Names: ['media-db'],
            ID: 'a'.repeat(64),
            State: 'stopped',
          },
        ]),
      },
      [],
      'media',
      { output: JSON.stringify([{ Name: 'media-default' }]) },
    ),
  /media-web depends on media-db, which will remain stopped/,
  'a new running consumer is rejected before mutation when its updated dependency is stopped',
);
assert.throws(
  () =>
    runtimeContext.planComposeWorkloadChanges(
      firstDeployEntries,
      'docker',
      firstDeployEntries.map((entry) =>
        runtimeContext.composeReconciliationEntry(entry, entry, [firstDeployPlan.nextStack]),
      ),
      firstDeployEntries.map((entry) => ({ id: entry.id })),
      {
        output: JSON.stringify([
          { ID: 'a'.repeat(64), Names: ['media-web'], State: 'running' },
          { ID: 'b'.repeat(64), Names: ['media-db'], State: 'exited' },
        ]),
      },
      [firstDeployPlan.nextStack],
      'media',
      { output: JSON.stringify([{ Name: 'media-default' }]) },
    ),
  /depends on media-db, which will remain stopped/,
  'Compose refuses to start a dependent when an unchanged dependency is stopped',
);
assert.deepEqual(
  JSON.parse(JSON.stringify(firstDeployPlan.nextStack)),
  {
    manifest_version: 1,
    id: 'media',
    name: 'media',
    runtime: 'docker',
    app_ids: ['media-web', 'media-db'],
    networks: ['media-default'],
    enabled: true,
  },
  'first Compose deployment creates managed stack metadata when all services already share a network',
);

const composePreflightStart = source.indexOf('async function preflightComposeReconciliation(');
const composePreflightEnd = source.indexOf(
  '\nasync function verifyComposeReconciliationApplied(',
  composePreflightStart,
);
assert.ok(composePreflightStart >= 0 && composePreflightEnd > composePreflightStart);
vm.runInContext(source.slice(composePreflightStart, composePreflightEnd), runtimeContext);
runtimeContext.prepareSharedStackVolumeMigrations = () => [];
runtimeContext.visiblePluginIds = new Set();
const identityCatalog = firstDeployEntries.map((entry) =>
  runtimeContext.composeReconciliationEntry(entry, entry, [firstDeployPlan.nextStack]),
);
const identityApps = firstDeployEntries.map((entry) => ({ id: entry.id }));
const originalRuntimeIds = ['c'.repeat(64), 'd'.repeat(64)];
const identityInventory = {
  output: JSON.stringify([
    { ID: originalRuntimeIds[0], Names: ['media-web'], State: 'running' },
    { ID: originalRuntimeIds[1], Names: ['media-db'], State: 'running' },
  ]),
};
const identityNetworkInventory = { output: JSON.stringify([{ Name: 'media-default' }]) };
const identityPlan = runtimeContext.planComposeWorkloadChanges(
  firstDeployEntries,
  'docker',
  identityCatalog,
  identityApps,
  identityInventory,
  [firstDeployPlan.nextStack],
  'media',
  identityNetworkInventory,
);
assert.equal(identityPlan.actions[0].expectedRuntimeId, originalRuntimeIds[1]);
const preflightOperations = [];
runtimeContext.pluginOperation = async (plugin, operation) => {
  preflightOperations.push(`${plugin}/${operation}`);
  if (plugin === 'apps.core' && operation === 'list_catalog') return identityCatalog;
  if (plugin === 'apps.core' && operation === 'list') return identityApps;
  if (plugin === 'apps.core' && operation === 'list_stacks') return [firstDeployPlan.nextStack];
  if (plugin === 'containers.docker' && operation === 'list') {
    return {
      output: JSON.stringify([
        { ID: originalRuntimeIds[0], Names: ['media-web'], State: 'running' },
        { ID: 'e'.repeat(64), Names: ['media-db'], State: 'running' },
      ]),
    };
  }
  if (plugin === 'containers.docker' && operation === 'list_networks') {
    return identityNetworkInventory;
  }
  if (operation.startsWith('preflight_')) return { authorized: true };
  throw new Error(`Unexpected stale-identity preflight operation ${plugin}/${operation}`);
};
await assert.rejects(
  runtimeContext.preflightComposeReconciliation(identityPlan, new Set()),
  /Runtime identity for media-db changed after preview/,
  'Compose refuses a same-name, same-state replacement before runtime mutation preflights',
);
assert.equal(
  preflightOperations.some((operation) => operation.includes('preflight_')),
  false,
  'an identity replacement is refused before mutation authorization preflights',
);
const hangingPreflightContext = vm.createContext({
  runtimePluginId: (runtime) => `containers.${runtime}`,
  prepareSharedStackVolumeMigrations: () => [],
  visiblePluginIds: new Set(['vpn.reverse-proxy']),
  AbortController,
  setTimeout,
  clearTimeout,
});
vm.runInContext(source.slice(composePreflightStart, composePreflightEnd), hangingPreflightContext);
let hungRequestSignal;
hangingPreflightContext.pluginOperation = async (_plugin, _operation, _input, options) => {
  hungRequestSignal = options.signal;
  return new Promise(() => {});
};
const preflightProgress = [];
await assert.rejects(
  hangingPreflightContext.preflightComposeReconciliation(
    { runtime: 'docker', actions: [{ id: 'media-web' }], removalCandidates: [] },
    new Set(),
    new Map(),
    (message) => preflightProgress.push(message),
    5,
  ),
  /timed out while waiting for vpn\.reverse-proxy list/,
  'a stuck read-only provider request fails visibly instead of leaving Apply pending forever',
);
assert.equal(hungRequestSignal.aborted, true, 'the timed-out browser request is aborted');
assert.ok(
  preflightProgress.some((message) => message.includes('Checking vpn.reverse-proxy list')),
  'the in-progress provider operation is surfaced to the user',
);
const makeBrowserOperationContext = (fetch) => {
  const browserContext = vm.createContext({
    AbortController,
    Headers,
    setTimeout,
    clearTimeout,
    sessionStorage: { getItem: () => null },
    csrfKey: 'csrf',
    fetch,
  });
  vm.runInContext(
    source.slice(
      source.indexOf('async function json('),
      source.indexOf('\nasync function optionalJson('),
    ),
    browserContext,
  );
  const operationStart = source.indexOf('async function pluginOperation(');
  const operationEnd = source.indexOf(
    '\nasync function confirmAdministratorElevation(',
    operationStart,
  );
  vm.runInContext(source.slice(operationStart, operationEnd), browserContext);
  browserContext.runtimePluginId = (runtime) => `containers.${runtime}`;
  browserContext.prepareSharedStackVolumeMigrations = () => [];
  browserContext.visiblePluginIds = new Set(['vpn.reverse-proxy']);
  vm.runInContext(source.slice(composePreflightStart, composePreflightEnd), browserContext);
  return browserContext;
};
for (const [name, fetch, expectedProgress] of [
  [
    'fetch',
    (_url, options) =>
      new Promise((_, reject) =>
        options.signal.addEventListener('abort', () => reject(new Error('fetch aborted')), {
          once: true,
        }),
      ),
    [],
  ],
  [
    'JSON body decode',
    async () => ({ status: 200, ok: true, json: () => new Promise(() => {}) }),
    ['HTTP 200 response received'],
  ],
]) {
  const browserContext = makeBrowserOperationContext(fetch);
  const stages = [];
  await assert.rejects(
    browserContext.preflightComposeReconciliation(
      { runtime: 'docker', actions: [{ id: 'media-web' }], removalCandidates: [] },
      new Set(),
      new Map(),
      (message) => stages.push(message),
      5,
    ),
    /fetch aborted|timed out/,
    `the browser operation reports a stalled ${name} request`,
  );
  for (const stage of expectedProgress) {
    assert.ok(
      stages.some((message) => message.includes(stage)),
      `the ${name} stall reports stage: ${stage}`,
    );
  }
}
const separatedNetworkPlan = runtimeContext.planComposeWorkloadChanges(
  firstDeployEntries.map((entry, index) => ({
    ...entry,
    package: {
      ...entry.package,
      deployment: { networks: [{ name: index === 0 ? 'media-db-only' : 'media-web-only' }] },
    },
  })),
  'docker',
  [],
  [],
  { output: '[]' },
  [],
  'media',
  { output: '[]' },
);
assert.deepEqual(
  Array.from(separatedNetworkPlan.nextStack.networks).sort(),
  ['media-db-only', 'media-web-only'],
  'Compose import retains every network even when no network is shared by all services',
);

const stackCompensationStart = source.indexOf('async function compensateComposeStackWrite(');
const stackCompensationEnd = source.indexOf(
  '\nasync function reconcileComposeWorkloads(',
  stackCompensationStart,
);
assert.ok(stackCompensationStart >= 0 && stackCompensationEnd > stackCompensationStart);
const stacksAfterCompose = [firstDeployPlan.nextStack];
const stackCompensationEvents = [];
const stackCompensationContext = vm.createContext({
  pluginOperation: async () => {
    throw new Error('default plugin operation must not be used');
  },
  stackMatches: runtimeContext.stackMatches,
});
vm.runInContext(
  source.slice(stackCompensationStart, stackCompensationEnd),
  stackCompensationContext,
);
await stackCompensationContext.compensateComposeStackWrite(
  firstDeployPlan,
  async (plugin, operation, input) => {
    stackCompensationEvents.push(`${plugin}/${operation}`);
    if (plugin === 'apps.core' && operation === 'list_stacks') return stacksAfterCompose;
    if (plugin === 'apps.core' && operation === 'remove_stack') {
      for (let index = stacksAfterCompose.length - 1; index >= 0; index -= 1) {
        if (stacksAfterCompose[index].id === input.id) stacksAfterCompose.splice(index, 1);
      }
      throw new Error('stack delete response lost after commit');
    }
    throw new Error(`Unexpected stack compensation operation ${plugin}/${operation}`);
  },
);
assert.deepEqual(stackCompensationEvents, [
  'apps.core/list_stacks',
  'apps.core/remove_stack',
  'apps.core/list_stacks',
]);
assert.deepEqual(
  stacksAfterCompose,
  [],
  'rollback confirms a lost stack-removal response by reading state back',
);

const composeRollbackReconcileStart = source.indexOf('async function reconcileComposeWorkloads(');
const composeRollbackReconcileEnd = source.indexOf(
  '\nasync function removeComposeProxyPublications(',
  composeRollbackReconcileStart,
);
assert.ok(
  composeRollbackReconcileStart >= 0 && composeRollbackReconcileEnd > composeRollbackReconcileStart,
);
const composeRollbackEvents = [];
let composeWorkloadDefinition = 'previous';
let composeRoutePort = 8080;
const previousComposeStack = {
  manifest_version: 1,
  id: 'media',
  name: 'Media',
  runtime: 'docker',
  app_ids: ['media-web'],
  networks: ['media-default'],
  enabled: true,
};
const nextComposeStack = { ...previousComposeStack, name: 'Updated media' };
const composeRollbackContext = vm.createContext({
  runtimePluginId: () => 'containers.docker',
  composeProxySnapshot: (items, project) => items.map(project),
  composeProxyRouteSnapshot: (route) => route,
  composeExposureSnapshot: (exposure) => exposure,
  composeShouldWaitForDependencies: () => true,
  managedVolumeRootMigrations: () => [],
  preflightComposeReconciliation: async () => ({
    existingNetworks: [],
    missingNetworks: [],
    sharedMigrations: [],
  }),
  composeStackAfterSelectedRemovals: (stack) => stack,
  composeDependencyDefinitions: () => [],
  waitForComposeDependency: async () => {},
  updateCatalogWorkloadWithRollback: async (previous, next) => {
    composeWorkloadDefinition = next === previousComposeWorkload ? 'previous' : 'next';
    composeRollbackEvents.push(`workload:${composeWorkloadDefinition}`);
  },
  applyCatalogProxyRoutePlan: async (routes) => {
    for (const route of routes) {
      composeRoutePort = route.next.upstream_port;
      composeRollbackEvents.push(`proxy:${composeRoutePort}`);
    }
  },
  applyComposeLauncherUpdate: async () => {},
  verifyComposeLauncherUpdates: async () => {},
  verifyComposeReconciliationApplied: async () => {},
  restoreComposeLauncherUpdate: async () => {},
  compensateComposeStackWrite: async () => {},
  rollbackComposePrivateVolumeMigrations: async () => [],
  stackMatches: (left, right) => JSON.stringify(left) === JSON.stringify(right),
  pluginOperation: async (plugin, operation) => {
    composeRollbackEvents.push(`${plugin}/${operation}`);
    if (plugin === 'apps.core' && operation === 'upsert_stack') {
      throw new Error('stack metadata write failed after workload and proxy update');
    }
    return {};
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  source.slice(composeRollbackReconcileStart, composeRollbackReconcileEnd),
  composeRollbackContext,
);
const previousComposeWorkload = { id: 'media-web', package: { deployment: { ports: [] } } };
const nextComposeWorkload = { ...previousComposeWorkload, package: { deployment: { ports: [] } } };
await assert.rejects(
  composeRollbackContext.reconcileComposeWorkloads(
    {
      runtime: 'docker',
      actions: [
        {
          action: 'update',
          id: 'media-web',
          previous: previousComposeWorkload,
          next: nextComposeWorkload,
          runtimeState: 'running',
          proxyPlan: [
            {
              previous: { id: 'media-web', upstream_port: 8080 },
              next: { id: 'media-web', upstream_port: 8181 },
              providerId: 'vpn.reverse-proxy.caddy',
            },
          ],
        },
      ],
      removalCandidates: [],
      previousStack: previousComposeStack,
      nextStack: nextComposeStack,
      networkSnapshot: [],
    },
    new Map(),
  ),
  /stack metadata write failed/,
);
assert.equal(composeWorkloadDefinition, 'previous');
assert.equal(composeRoutePort, 8080);
assert.deepEqual(
  composeRollbackEvents.filter(
    (event) => event.startsWith('proxy:') || event.startsWith('workload:'),
  ),
  ['workload:next', 'proxy:8181', 'proxy:8080', 'workload:previous'],
  'a later stack-write failure restores the reverse-proxy upstream before rolling back the workload',
);

const createStackRollbackEvents = [];
let createStackJournalInput = null;
const createStackRollbackContext = vm.createContext({
  runtimePluginId: () => 'containers.docker',
  composeProxySnapshot: (items, project) => items.map(project),
  composeProxyRouteSnapshot: (route) => route,
  composeExposureSnapshot: (exposure) => exposure,
  composeShouldWaitForDependencies: () => true,
  managedVolumeRootMigrations: () => [],
  preflightComposeReconciliation: async () => ({
    existingNetworks: [],
    missingNetworks: [],
    sharedMigrations: [],
  }),
  composeStackAfterSelectedRemovals: (stack) => stack,
  stackMatches: (left, right) => JSON.stringify(left) === JSON.stringify(right),
  composeDependencyDefinitions: () => [],
  waitForComposeDependency: async () => {},
  validateComposeLauncherUrl: (url) => url,
  createComposeWorkload: async () => createStackRollbackEvents.push('create-workload'),
  applyComposeLauncherUpdate: async () => {},
  verifyComposeLauncherUpdates: async () => {},
  verifyComposeReconciliationApplied: async () => {
    throw new Error('post-check rejected the created workload');
  },
  rollbackComposeCreateWorkload: async () => createStackRollbackEvents.push('rollback-workload'),
  restoreComposeLauncherUpdate: async () => {},
  compensateComposeStackWrite: async () => createStackRollbackEvents.push('compensate-stack'),
  rollbackComposePrivateVolumeMigrations: async () => [],
  pluginOperation: async (plugin, operation, input) => {
    createStackRollbackEvents.push(`${plugin}/${operation}`);
    if (plugin === 'apps.core' && operation === 'begin_compose_migration') {
      createStackJournalInput = input;
    }
    return {};
  },
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  source.slice(composeRollbackReconcileStart, composeRollbackReconcileEnd),
  createStackRollbackContext,
);
await assert.rejects(
  createStackRollbackContext.reconcileComposeWorkloads(
    {
      runtime: 'docker',
      actions: [
        {
          action: 'create',
          id: 'media-new',
          next: { id: 'media-new', package: { deployment: { ports: [] } } },
          previous: null,
          app: null,
        },
      ],
      removalCandidates: [],
      previousStack: null,
      nextStack: { id: 'media', app_ids: ['media-new'] },
      networkSnapshot: [],
    },
    new Map([['media-new', 'https://media.example.test/']]),
  ),
  /post-check rejected the created workload/,
);
assert.deepEqual(createStackRollbackEvents, [
  'apps.core/begin_compose_migration',
  'apps.core/checkpoint_compose_migration',
  'create-workload',
  'apps.core/upsert_stack',
  'compensate-stack',
  'rollback-workload',
  'apps.core/checkpoint_compose_migration',
]);
assert.ok(
  createStackRollbackEvents.indexOf('apps.core/begin_compose_migration') <
    createStackRollbackEvents.indexOf('create-workload'),
  'a regular first-time stack deployment persists its journal before creating a workload',
);
assert.equal(createStackJournalInput.expected_stack_checked, true);
assert.equal(createStackJournalInput.expected_stack, null);
assert.equal(createStackJournalInput.has_runtime_mutations, true);
assert.equal(createStackJournalInput.review_state.base_stack, null);
assert.equal(createStackJournalInput.review_state.target_stack.id, 'media');
assert.equal(createStackJournalInput.review_state.catalog_entries_after[0].id, 'media-new');

const readonlyComposeEvents = [];
const readonlyComposeContext = vm.createContext({
  runtimePluginId: () => 'containers.podman',
  composeProxySnapshot: (items, project) => items.map(project),
  composeProxyRouteSnapshot: (route) => route,
  composeExposureSnapshot: (exposure) => exposure,
  composeShouldWaitForDependencies: () => false,
  managedVolumeRootMigrations: () => [],
  preflightComposeReconciliation: async () => ({
    existingNetworks: ['media-default'],
    missingNetworks: [],
    sharedMigrations: [],
    proxyStateSnapshot: null,
  }),
  composeStackAfterSelectedRemovals: (stack) => stack,
  stackMatches: (left, right) => JSON.stringify(left) === JSON.stringify(right),
  verifyComposeLauncherUpdates: async () => {},
  verifyComposeReconciliationApplied: async () => {},
  pluginOperation: async (plugin, operation) =>
    readonlyComposeEvents.push(`${plugin}/${operation}`),
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(
  source.slice(composeRollbackReconcileStart, composeRollbackReconcileEnd),
  readonlyComposeContext,
);
const readonlyStack = { ...previousComposeStack };
const readonlyWorkload = {
  id: 'media-web',
  package: { deployment: { ports: [], volumes: [] } },
};
const readonlyResult = await readonlyComposeContext.reconcileComposeWorkloads(
  {
    runtime: 'podman',
    actions: [
      {
        action: 'unchanged',
        id: 'media-web',
        previous: readonlyWorkload,
        next: readonlyWorkload,
        app: { id: 'media-web' },
      },
    ],
    removalCandidates: [],
    previousStack: readonlyStack,
    nextStack: readonlyStack,
    prefix: 'media',
    networkSnapshot: ['media-default'],
  },
  new Map(),
);
assert.equal(readonlyResult.unchanged, 1);
assert.deepEqual(readonlyComposeEvents, [], 'a no-op Compose apply does not create a journal');

const managedMigrationsStart = source.indexOf('function managedVolumeRootMigrations(');
const updateWorkloadStart = source.indexOf('async function updateCatalogWorkloadWithRollback(');
const updateWorkloadEnd = source.indexOf(
  '\nasync function planCatalogProxyRouteSync(',
  updateWorkloadStart,
);
assert.ok(
  managedMigrationsStart >= 0 &&
    updateWorkloadStart > managedMigrationsStart &&
    updateWorkloadEnd > updateWorkloadStart,
);
const managedMigrationsEnd = source.indexOf(
  '\nasync function updateCatalogWorkloadWithRollback(',
  managedMigrationsStart,
);
let activeCompression = 'zstd';
let injectedCompressionError = false;
const compressionEvents = [];
let compressionElevationCount = 0;
const managedVolumeData = new Map([['media-web/web-data', 'unchanged-data-sentinel']]);
const updateWorkloadContext = vm.createContext({
  crypto: { randomUUID: () => '00000000-0000-4000-8000-000000000001' },
  runtimeNameForDeployment: (deployment) => deployment?.runtime_name || null,
  runtimeTargetInput: (id, runtimeName) => ({
    id,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  }),
  runtimeContainerIdentityForWorkload: () => null,
  visiblePluginIds: new Set(),
  managedVolumeRootMigrations: undefined,
  planCatalogProxyRouteSync: async () => [],
  parseRuntimeContainerNames: () => [],
  parseRuntimeContainerState: () => 'stopped',
  parseRuntimeNetworkNamesStrict: () => [],
  catalogWorkloadCreateInput: () => ({}),
  createCatalogWorkload: async () => {
    throw new Error('No replacement workload should be created in this recovery test.');
  },
  applyCatalogProxyRoutePlan: async () => {},
  confirmAdministratorElevation: async () => {
    compressionElevationCount += 1;
  },
  errorMessage: (error, fallback) => error?.message || fallback,
  pluginOperation: async (plugin, operation, input) => {
    compressionEvents.push(`${plugin}/${operation}`);
    if (plugin === 'containers.docker' && operation === 'list') return { output: '[]' };
    if (plugin === 'containers.docker' && operation === 'set_managed_volume_compression') {
      activeCompression = input.volumes[0].btrfs_compression || null;
      if (!injectedCompressionError) {
        injectedCompressionError = true;
        throw new Error('compression response lost after apply');
      }
      return {};
    }
    throw new Error(`Unexpected compression recovery operation ${plugin}/${operation}`);
  },
});
vm.runInContext(
  source.slice(managedMigrationsStart, managedMigrationsEnd) +
    source.slice(updateWorkloadStart, updateWorkloadEnd),
  updateWorkloadContext,
);
const compressionVolume = {
  name: 'web-data',
  mount_path: '/data',
  storage_root: '/srv/apps/media',
  btrfs_compression: 'zstd',
};
const missingRuntimeEntry = {
  id: 'media-web',
  runtime: 'docker',
  package: {
    image: `example.invalid/web@sha256:${'a'.repeat(64)}`,
    deployment: { volumes: [compressionVolume] },
  },
};
const desiredCompressionEntry = {
  ...missingRuntimeEntry,
  package: {
    ...missingRuntimeEntry.package,
    deployment: {
      volumes: [{ ...compressionVolume, btrfs_compression: 'lzo' }],
    },
  },
};
await assert.rejects(
  updateWorkloadContext.updateCatalogWorkloadWithRollback(
    missingRuntimeEntry,
    desiredCompressionEntry,
    'containers.docker',
  ),
  /previous workload and its prior state were restored/,
  'a lost compression response triggers rollback even if the runtime workload is missing',
);
assert.equal(activeCompression, 'zstd', 'the previous compression policy is restored');
assert.equal(compressionElevationCount, 1, 'compression changes require administrator elevation');
assert.equal(
  managedVolumeData.get('media-web/web-data'),
  'unchanged-data-sentinel',
  'compression rollback never alters managed volume data',
);
assert.deepEqual(compressionEvents, [
  'containers.docker/list',
  'containers.docker/set_managed_volume_compression',
  'containers.docker/list',
  'containers.docker/set_managed_volume_compression',
]);

const inspectionStart = source.indexOf('function composeFailureInspectionRows(');
const inspectionEnd = source.indexOf(
  '\n// Stack metadata is intentionally separate',
  inspectionStart,
);
assert.ok(inspectionStart >= 0 && inspectionEnd > inspectionStart);
const inspectionContext = vm.createContext({
  stackWorkloadRuntimeStatus(inventory, workloadId) {
    const workload = inventory.find((item) => item.id === workloadId);
    if (!workload) return 'missing';
    if (!['running', 'stopped'].includes(workload.status)) throw new Error('unknown runtime state');
    return workload.status;
  },
});
vm.runInContext(source.slice(inspectionStart, inspectionEnd), inspectionContext);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      inspectionContext.composeFailureInspectionRows([{ id: 'media-web' }], {
        stackId: 'media',
        catalog: { available: true, value: [{ id: 'media-web' }] },
        apps: { available: true, value: [] },
        stacks: { available: true, value: [{ id: 'media', app_ids: ['media-web'] }] },
        runtime: { available: true, value: [{ id: 'media-web', status: 'stopped' }] },
      }),
    ),
  ),
  [
    {
      id: 'media-web',
      runtime: 'stopped',
      catalog: 'present',
      launcher: 'missing',
      membership: 'member',
    },
  ],
  'post-failure inspection reports read-only runtime, catalog, launcher, and stack membership state',
);
assert.equal(
  inspectionContext.composeFailureInspectionRows([{ id: 'media-web' }], {
    stackId: 'media',
    catalog: { available: false },
    apps: { available: false },
    stacks: { available: false },
    runtime: { available: false },
  })[0].runtime,
  'unknown',
  'unavailable providers are reported as unknown, never guessed as missing',
);
const composeEditorStart = source.indexOf('async function renderInstalledStackComposeEditor(');
const composeEditorEnd = source.indexOf(
  '\nfunction renderComposeImportEditor(',
  composeEditorStart,
);
const composeEditor = source.slice(composeEditorStart, composeEditorEnd);
assert.ok(composeEditor.includes("recoveryButton.textContent = 'Inspect current state'"));
assert.ok(composeEditor.includes('recoveryButton.hidden = false'));
assert.ok(composeEditor.includes('apply.disabled = true;'));
assert.ok(
  composeEditor.includes(
    'recoveryButton.onclick = async () => {\n    recoveryButton.disabled = true;\n    recoveryPanel.hidden = false;',
  ),
  'post-failure inspection results are revealed when the user requests them',
);

const readinessResponses = [];
let expectedReadinessRuntimeName = null;
const readinessContext = vm.createContext({
  setTimeout,
  clearTimeout,
  runtimeTargetInput: (id, runtimeName) => ({
    id,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  }),
  pluginOperation: async (plugin, operation, input) => {
    assert.equal(plugin, 'containers.docker');
    assert.equal(operation, 'inspect');
    assert.equal(input.id, 'media-db');
    assert.equal(input.runtime_name || null, expectedReadinessRuntimeName);
    const response = readinessResponses.shift();
    return { output: response };
  },
});
vm.runInContext(source.slice(orderingStart, orderingEnd), readinessContext);
const inspection = (fields) => JSON.stringify(fields);
readinessResponses.push(
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: false,
    health_status: null,
  }),
);
await assert.rejects(
  readinessContext.waitForComposeDependency('containers.docker', 'media-db', 'service_healthy'),
  /no configured healthcheck/,
  'service_healthy fails closed when the image has no probe',
);
expectedReadinessRuntimeName = 'database-service';
readinessResponses.push(
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: false,
    health_status: null,
  }),
);
await assert.rejects(
  readinessContext.waitForComposeDependency(
    'containers.docker',
    'media-db',
    'service_healthy',
    undefined,
    expectedReadinessRuntimeName,
  ),
  /no configured healthcheck/,
  'dependency inspection targets the alias while retaining the stable workload ID',
);
expectedReadinessRuntimeName = null;
readinessResponses.push(
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: true,
    health_status: 'starting',
  }),
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: true,
    health_status: 'healthy',
  }),
);
await readinessContext.waitForComposeDependency('containers.docker', 'media-db', 'service_healthy');
readinessResponses.push(
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: true,
    health_status: 'unhealthy',
  }),
);
await assert.rejects(
  readinessContext.waitForComposeDependency('containers.docker', 'media-db', 'service_healthy'),
  /is unhealthy/,
);
readinessResponses.push(
  inspection({
    state: 'running',
    exit_code: 0,
    has_healthcheck: true,
    health_status: 'starting',
  }),
);
await assert.rejects(
  readinessContext.waitForComposeDependency('containers.docker', 'media-db', 'service_healthy', 5),
  /bounded wait expired/,
  'health probes that remain starting hit the configured wait deadline',
);
readinessResponses.push(
  inspection({ state: 'exited', exit_code: 0, has_healthcheck: false, health_status: null }),
);
await readinessContext.waitForComposeDependency(
  'containers.docker',
  'media-db',
  'service_completed_successfully',
);
readinessResponses.push(
  inspection({ state: 'exited', exit_code: 2, has_healthcheck: false, health_status: null }),
);
await assert.rejects(
  readinessContext.waitForComposeDependency(
    'containers.docker',
    'media-db',
    'service_completed_successfully',
  ),
  /exit code 2/,
);
readinessResponses.push('not-json');
await assert.rejects(
  readinessContext.waitForComposeDependency('containers.docker', 'media-db', 'service_started'),
  /malformed JSON/,
);

const privateMigrationStart = source.indexOf('async function stageComposePrivateVolumeMigrations(');
const privateMigrationEnd = source.indexOf(
  '\nasync function reconcileComposeWorkloads(',
  privateMigrationStart,
);
assert.ok(
  privateMigrationStart >= 0 && privateMigrationEnd > privateMigrationStart,
  'coordinated private-volume migration helpers exist',
);
const mixedReconcileSource = source.slice(
  source.indexOf('async function reconcileComposeWorkloads('),
  source.indexOf('\nasync function removeComposeProxyPublications('),
);
assert.ok(
  mixedReconcileSource.indexOf('for (const [index, copy] of sharedCopies.entries())') <
    mixedReconcileSource.indexOf('await stageComposePrivateVolumeMigrations('),
  'shared readers are stopped and shared volumes copied before private workloads are renamed',
);
assert.ok(
  mixedReconcileSource.includes('backup?.wasRunning ? item.appliedRuntimeId : null'),
  'initially stopped private workloads stay stopped after the coordinated migration',
);
const privateMigrationEvents = [];
const privateMigrationRuntime = new Map([
  ['media-web', { workloadId: 'media-web', id: 'runtime-web-old', state: 'running' }],
  ['media-db', { workloadId: 'media-db', id: 'runtime-db-old', state: 'running' }],
]);
const privateMigrationDestinations = new Set();
const privateMigrationReceipts = new Map();
let privateCopyCount = 0;
let privatePreflightFailure = null;
let simulateLostPrivateCopyResponse = false;
let hidePrivateMigrationReceipts = false;
const privateMigrationContext = vm.createContext({
  crypto: { randomUUID: () => `00000000-0000-4000-8000-${String(Math.random()).slice(2, 14)}` },
  runtimeTargetInput: (id, runtimeName) => ({
    id,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  }),
  errorMessage: (error, fallback) => error?.message || fallback,
  parseRuntimeContainerNames: () => [...privateMigrationRuntime.keys()],
  parseRuntimeContainerState: (_inventory, id) => privateMigrationRuntime.get(id)?.state || null,
  runtimeContainerIdentityForWorkload: (_inventory, id, runtimeName) => {
    const record = [...privateMigrationRuntime.entries()].find(
      ([name, entry]) => entry.workloadId === id && (!runtimeName || runtimeName === name),
    )?.[1];
    return record ? { expected_runtime_id: record.id } : null;
  },
  pluginOperation: async (plugin, operation, input) => {
    privateMigrationEvents.push({ plugin, operation, input });
    if (plugin === 'containers.podman' && operation === 'list') {
      return {
        output: JSON.stringify(
          [...privateMigrationRuntime.entries()].map(([name, record]) => ({
            Names: [name],
            ID: record.id,
            State: record.state,
          })),
        ),
      };
    }
    if (plugin === 'containers.podman' && operation === 'stop') {
      const targetName = input.runtime_name || input.id;
      const record = privateMigrationRuntime.get(targetName);
      assert.equal(record?.id, input.expected_runtime_id);
      assert.equal(record?.state, 'running');
      record.state = 'stopped';
      return {};
    }
    if (plugin === 'containers.podman' && operation === 'rename') {
      const targetName = input.runtime_name || input.id;
      const record = privateMigrationRuntime.get(targetName);
      assert.equal(record?.id, input.expected_runtime_id);
      assert.equal(record?.state, 'stopped');
      privateMigrationRuntime.delete(targetName);
      privateMigrationRuntime.set(input.new_id, record);
      return {};
    }
    if (plugin === 'containers.podman' && operation === 'start') {
      const record = privateMigrationRuntime.get(input.runtime_name || input.id);
      assert.equal(record?.id, input.expected_runtime_id);
      assert.equal(record?.state, 'stopped');
      record.state = 'running';
      return {};
    }
    if (plugin === 'storage.core' && operation === 'preflight_managed_volume_copy') {
      if (input.container === privatePreflightFailure) {
        throw new Error('injected late private-volume preflight failure');
      }
      return {};
    }
    if (plugin === 'storage.core' && operation === 'copy_managed_volume') {
      assert.ok(
        [...privateMigrationRuntime.values()].every((record) => record.state === 'stopped'),
        'all affected Podman workloads are stopped before the first private volume copy',
      );
      assert.ok(
        input.stopped_container,
        'private-volume copy is bound to its stopped backup identity',
      );
      assert.ok(
        !privateMigrationRuntime.has(input.container),
        'public workload identity is free during copy',
      );
      privateCopyCount += 1;
      if (privateCopyCount === 2) throw new Error('injected second private-volume copy failure');
      privateMigrationDestinations.add(`${input.container}/${input.volume}`);
      const result = {
        container: input.container,
        volume: input.volume,
        source_root: input.source_root,
        target_root: input.target_root,
        target_subvolume_uuid: '00000000-0000-4000-8000-000000000001',
      };
      privateMigrationReceipts.set(result.volume, result);
      if (simulateLostPrivateCopyResponse) {
        throw new Error('injected response loss after destination publication');
      }
      return result;
    }
    if (plugin === 'storage.core' && operation === 'list_managed_volume_copies') {
      return hidePrivateMigrationReceipts ? [] : [...privateMigrationReceipts.values()];
    }
    if (plugin === 'storage.core' && operation === 'recover_managed_volume_copies') return {};
    if (plugin === 'storage.core' && operation === 'rollback_managed_volume_copy') {
      privateMigrationDestinations.delete(`${input.container}/${input.volume}`);
      privateMigrationReceipts.delete(input.volume);
      return {};
    }
    throw new Error(`Unexpected private migration operation ${plugin}/${operation}`);
  },
});
const privateMigrationHelpers = source.slice(privateMigrationStart, privateMigrationEnd);
const receiptHelpersStart = source.indexOf('function managedVolumeCopyReceiptsForIntent(');
const rollbackInputStart = source.indexOf('function managedVolumeCopyRollbackInput(');
const rollbackInputEnd = source.indexOf('\nfunction renderComposeProxyFields(', rollbackInputStart);
assert.ok(
  receiptHelpersStart >= 0 &&
    rollbackInputStart > receiptHelpersStart &&
    rollbackInputEnd > rollbackInputStart,
);
vm.runInContext(
  source.slice(receiptHelpersStart, rollbackInputEnd) + privateMigrationHelpers,
  privateMigrationContext,
);
const receiptIntent = {
  runtime: 'podman',
  container: 'media-web',
  volume: 'web-data',
  source_root: 'source-a',
  target_root: 'target-a',
  shared_scope: 'media',
};
const validReceipt = {
  container: 'media-web',
  volume: 'web-data',
  source_root: 'source-a',
  target_root: 'target-a',
  shared_scope: 'media',
  target_subvolume_uuid: '123e4567-e89b-42d3-a456-426614174000',
};
assert.deepEqual(
  privateMigrationContext.managedVolumeCopyReceiptsForIntent([validReceipt], receiptIntent),
  [validReceipt],
  'recovery accepts only an exact container/volume/scope/root receipt',
);
for (const changed of [
  { ...validReceipt, container: 'media-db' },
  { ...validReceipt, shared_scope: 'other-stack' },
  { ...validReceipt, volume: 'other-volume' },
]) {
  assert.equal(
    privateMigrationContext.managedVolumeCopyReceiptsForIntent([changed], receiptIntent).length,
    0,
    'a receipt for another container or volume cannot be relabeled during rollback',
  );
}
const privateMigrationItems = ['media-web', 'media-db'].map((id) => ({
  id,
  action: 'update',
  expectedRuntimeId: id === 'media-web' ? 'runtime-web-old' : 'runtime-db-old',
  runtimeState: 'running',
}));
const privateMigrationTransaction = { backups: new Map(), copyAttempted: [], receipts: [] };
// media-web is also a reader in a shared-volume migration; the shared transaction has already
// stopped it before the private migration staging phase begins.
privateMigrationRuntime.get('media-web').state = 'stopped';
const sharedStoppedConsumers = new Map([['media-web', 'runtime-web-old']]);
privatePreflightFailure = 'media-db';
await assert.rejects(
  privateMigrationContext.stageComposePrivateVolumeMigrations(
    { runtime: 'podman', actions: privateMigrationItems },
    [
      { id: 'media-web', name: 'web-data', source_root: 'source-a', target_root: 'target-a' },
      { id: 'media-db', name: 'db-data', source_root: 'source-b', target_root: 'target-b' },
    ],
    'containers.podman',
    privateMigrationTransaction,
    () => {},
    sharedStoppedConsumers,
  ),
  /injected late private-volume preflight failure/,
);
assert.equal(
  privateMigrationTransaction.backups.size,
  0,
  'a failed late preflight creates no rollback entries or runtime mutations',
);
assert.deepEqual(
  [...privateMigrationRuntime.keys()].sort(),
  ['media-db', 'media-web'],
  'preflight failure leaves all original runtime names intact',
);
privatePreflightFailure = null;
await assert.rejects(
  privateMigrationContext.stageComposePrivateVolumeMigrations(
    {
      runtime: 'podman',
      actions: privateMigrationItems,
    },
    [
      { id: 'media-web', name: 'web-data', source_root: 'source-a', target_root: 'target-a' },
      { id: 'media-db', name: 'db-data', source_root: 'source-b', target_root: 'target-b' },
    ],
    'containers.podman',
    privateMigrationTransaction,
    () => {},
    sharedStoppedConsumers,
  ),
  /injected second private-volume copy failure/,
);
const firstPrivateCopyIndex = privateMigrationEvents.findIndex(
  (event) => event.operation === 'copy_managed_volume',
);
const lastPrivateStopIndex = privateMigrationEvents.reduce(
  (last, event, index) => (event.operation === 'stop' ? index : last),
  -1,
);
assert.ok(
  lastPrivateStopIndex < firstPrivateCopyIndex,
  'all private Compose workloads stop before any volume is copied',
);
assert.equal(
  privateMigrationDestinations.size,
  1,
  'only the first destination exists before rollback',
);
const privateRollbackErrors = await privateMigrationContext.rollbackComposePrivateVolumeMigrations(
  privateMigrationTransaction,
  'containers.podman',
);
assert.ok(
  Array.from(privateRollbackErrors).some((error) => /ambiguous result/.test(error)),
  'a second-copy error without a matching receipt is surfaced as an ambiguous rollback state',
);
assert.deepEqual(
  [...privateMigrationRuntime.entries()].sort(([left], [right]) => left.localeCompare(right)),
  [
    ['media-db', { workloadId: 'media-db', id: 'runtime-db-old', state: 'running' }],
    ['media-web', { workloadId: 'media-web', id: 'runtime-web-old', state: 'running' }],
  ],
  'both original Podman workloads return under their original identities and states',
);
assert.equal(privateMigrationDestinations.size, 0, 'first copied destination is rolled back');
assert.ok(
  [...privateMigrationRuntime.keys()].every((id) => id.startsWith('media-')),
  'no temporary rollback workload identity remains after recovery',
);
privateMigrationRuntime.delete('media-web');
privateMigrationRuntime.get('media-db').state = 'stopped';
const stoppedWorkloadTransaction = { backups: new Map(), copyAttempted: [], receipts: [] };
await privateMigrationContext.stageComposePrivateVolumeMigrations(
  {
    runtime: 'podman',
    actions: [
      {
        id: 'media-db',
        action: 'update',
        expectedRuntimeId: 'runtime-db-old',
        runtimeState: 'stopped',
      },
    ],
  },
  [{ id: 'media-db', name: 'db-data', source_root: 'source-b', target_root: 'target-b' }],
  'containers.podman',
  stoppedWorkloadTransaction,
  () => {},
);
const stoppedRollbackErrors = await privateMigrationContext.rollbackComposePrivateVolumeMigrations(
  stoppedWorkloadTransaction,
  'containers.podman',
);
assert.deepEqual(Array.from(stoppedRollbackErrors), []);
assert.equal(
  privateMigrationRuntime.get('media-db')?.state,
  'stopped',
  'a workload stopped before migration stays stopped after rollback',
);
assert.equal(
  privateMigrationDestinations.size,
  0,
  'successful staging is receipt-rolled-back in the stopped-workload fixture',
);
privateMigrationRuntime.get('media-db').state = 'running';
simulateLostPrivateCopyResponse = true;
hidePrivateMigrationReceipts = true;
const ambiguousCopyTransaction = { backups: new Map(), copyAttempted: [], receipts: [] };
await assert.rejects(
  privateMigrationContext.stageComposePrivateVolumeMigrations(
    {
      runtime: 'podman',
      actions: [
        {
          id: 'media-db',
          action: 'update',
          expectedRuntimeId: 'runtime-db-old',
          runtimeState: 'running',
        },
      ],
    },
    [{ id: 'media-db', name: 'db-data', source_root: 'source-b', target_root: 'target-b' }],
    'containers.podman',
    ambiguousCopyTransaction,
    () => {},
  ),
  /ambiguous result; no matching receipt was confirmed.*inspect storage\.core copy receipts/,
  'a lost copy response without a confirmed receipt is reported as ambiguous',
);
const ambiguousRollbackErrors =
  await privateMigrationContext.rollbackComposePrivateVolumeMigrations(
    ambiguousCopyTransaction,
    'containers.podman',
  );
assert.ok(
  Array.from(ambiguousRollbackErrors).some((error) =>
    /ambiguous result.*inspect storage\.core copy receipts/.test(error),
  ),
  'rollback reports that the destination cannot be safely removed without its UUID receipt',
);
assert.equal(
  privateMigrationDestinations.size,
  1,
  'ambiguous published data is retained instead of deleting an unverified destination',
);
privateMigrationDestinations.clear();
privateMigrationReceipts.clear();
simulateLostPrivateCopyResponse = false;
hidePrivateMigrationReceipts = false;

console.log(
  'Installed Compose edit, confirmation, preflight, post-check, and recovery inspection tests passed.',
);
