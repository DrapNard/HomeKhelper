#!/usr/bin/env node
// Exercise unified backup discovery, provider-specific validation and safe restore dispatch.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const between = (startText, endText) => {
  const start = source.indexOf(startText);
  const end = source.indexOf(endText, start);
  assert.ok(start >= 0 && end > start, `expected source section: ${startText}`);
  return source.slice(start, end);
};

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.textContent = '';
    this.className = '';
    this.value = '';
    this.disabled = false;
    this.hidden = false;
  }
  append(...children) {
    for (const child of children) {
      if (child instanceof Element) child.parent = this;
      this.children.push(child);
    }
  }
  replaceChildren(...children) {
    this.children = [];
    this.append(...children);
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
  focus() {
    this.focused = true;
  }
  requestSubmit() {
    return this.onsubmit?.({ preventDefault() {} });
  }
}

function descendants(node) {
  return [
    node,
    ...node.children.flatMap((child) => (child instanceof Element ? descendants(child) : [])),
  ];
}

const pluginIds = ['backup.core', 'backup.sftp', 'backup.smb', 'backup.s3', 'backup.removable'];
const plans = new Map(
  pluginIds.map((provider, index) => [
    provider,
    [{ id: `plan-${index}`, name: `${provider} copy`, source: 'files/photos', enabled: true }],
  ]),
);
const versionIds = new Map(
  pluginIds.map((provider, index) => [provider, `version-${index}-abc123`]),
);
const calls = [];
let confirmCount = 0;
let unavailableProvider = null;
let unavailablePlanVersionsProvider = null;
let failedRestoreProvider = null;
let failInventoryRendering = false;
let removableMountAvailable = true;
let promptResponse = null;
const selectedViews = [];
const context = vm.createContext({
  fileBrowserPath: '',
  selectView: (...args) => selectedViews.push(args),
  document: { createElement: (name) => new Element(name), createTextNode: (value) => value },
  visiblePluginIds: new Set(pluginIds),
  window: {
    confirm: () => {
      confirmCount += 1;
      return true;
    },
    prompt: () => promptResponse,
  },
  ui: {
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.disabled = Boolean(options.disabled);
      button.onclick = options.onClick;
      return button;
    },
    card(children = [], options = {}) {
      if (failInventoryRendering && options.className === 'backup-restore-provider-card') {
        throw new Error('inventory rendering failed');
      }
      const card = new Element('article');
      card.className = options.className || '';
      card.append(...children);
      return card;
    },
    emptyState(title, description) {
      const state = new Element('div');
      state.textContent = `${title} ${description}`;
      return state;
    },
    alert(message) {
      const alert = new Element('p');
      alert.textContent = String(message);
      return alert;
    },
  },
  pluginOperation: async (plugin, operation, input) => {
    calls.push({ plugin, operation, input });
    if (plugin === 'backup.core' && operation === 'list_staging') {
      return [
        { version: '00000000000000000001', verified: true },
        { version: '00000000000000000002', verified: false },
      ];
    }
    if (plugin === 'backup.core' && operation === 'recover_staging')
      return { action: input.action };
    if (plugin === 'backup.core' && operation === 'list_restore_staging') {
      return [
        {
          restore_id: '0123456789abcdef0123456789abcdef',
          version: 'version-1',
          destination: input.destination,
          staging_present: true,
          staging_verified: false,
          destination_present: false,
          destination_verified: false,
        },
      ];
    }
    if (plugin === 'backup.core' && operation === 'list_contents') {
      return {
        prefix: input.prefix,
        offset: input.offset,
        has_more: false,
        entries:
          input.prefix === ''
            ? [
                { path: 'photos', kind: 'directory' },
                { path: 'readme.txt', kind: 'file', size: 5 },
              ]
            : [],
      };
    }
    if (plugin === 'backup.core' && operation === 'recover_restore_staging') {
      return { staging_removed: true };
    }
    if (plugin === 'backup.smb' && operation === 'list_restore_staging') {
      return [
        {
          restore_id: '01234567-89ab-4def-8123-456789abcdef',
          version: '00000000000000000001',
          destination: input.destination,
          staging_present: true,
          destination_present: false,
        },
      ];
    }
    if (plugin === 'backup.smb' && operation === 'discard_restore_staging') {
      return { discarded: true, destination_preserved: true };
    }
    if (plugin === unavailableProvider && operation === 'list') {
      throw new Error('USB drive is disconnected');
    }
    const providerPlans = plans.get(plugin) || [];
    if (operation === 'list') {
      return plugin === 'backup.removable'
        ? providerPlans.map((plan) => ({ ...plan, mount_available: removableMountAvailable }))
        : providerPlans;
    }
    if (operation === 'list_versions' || operation === 'versions') {
      if (plugin === unavailablePlanVersionsProvider) {
        throw new Error('Remote plan is temporarily unavailable');
      }
      const value = versionIds.get(plugin);
      const field = plugin === 'backup.sftp' ? 'id' : 'version';
      const records = [{ [field]: value }];
      if (plugin === 'backup.core') records.push({ created_at: '2026-11-17T00:00:00Z' });
      return records;
    }
    if (operation === 'verify_manifest') return { files: 2, bytes: 2048 };
    if (operation === 'verify') return { files_verified: 3, bytes_verified: 4096 };
    if (operation === 'restore') {
      if (plugin === failedRestoreProvider) throw new Error('restore destination is unavailable');
      return { files_restored: 3 };
    }
    throw new Error(`unexpected operation ${plugin}.${operation}`);
  },
  displayBytes: (value) => `${value} bytes`,
  errorMessage: (error) => String(error?.message || error),
  renderPluginError: () => {},
  renderBackupsManager: async () => {},
});

vm.runInContext(between('const unifiedRestoreProviders = [', 'function backupEditor('), context);
vm.runInContext(
  between('function validSftpRestoreDestination(', 'async function renderSftpBackupsManager('),
  context,
);
vm.runInContext(
  between('function validS3RestoreDestination(', 'function s3DestinationEditor('),
  context,
);
vm.runInContext(
  between(
    'async function renderBackupRecoveryWorkspace(',
    'async function renderExternalExposureWorkspace(',
  ),
  context,
);
const providerDescriptors = vm.runInContext('unifiedRestoreProviders', context);

assert.equal(
  context.unifiedRestoreDestinationValid(
    vm.runInContext(
      "unifiedRestoreProviders.find((provider) => provider.id === 'backup.smb')",
      context,
    ),
    'files/restored/photos',
  ),
  true,
);
assert.equal(
  context.unifiedRestoreDestinationValid(
    vm.runInContext(
      "unifiedRestoreProviders.find((provider) => provider.id === 'backup.smb')",
      context,
    ),
    'restored/photos',
  ),
  false,
  'SMB restore is limited to the Files root',
);
assert.equal(
  context.unifiedRestoreDestinationValid(
    vm.runInContext(
      "unifiedRestoreProviders.find((provider) => provider.id === 'backup.s3')",
      context,
    ),
    'files/restored/photos',
  ),
  false,
  'S3 only accepts a single destination folder',
);

const root = new Element('main');
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const scan = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
assert.ok(scan, 'the restore center exposes an explicit inventory scan');
await scan.onclick();
for (const provider of pluginIds) {
  assert.ok(calls.some((call) => call.plugin === provider && call.operation === 'list'));
}
assert.match(
  descendants(root).find((element) => element.attributes.get('aria-live') === 'polite').textContent,
  /5 provider\(s\) checked · 5 version\(s\) available · 1 provider, plan, or version issue\(s\)/,
);
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('1 version record(s) had no valid version ID and were omitted'),
  ),
  'malformed provider version records are reported instead of silently disappearing',
);

const verifyButtons = descendants(root).filter(
  (element) => element.tagName === 'button' && element.textContent === 'Verify integrity',
);
assert.equal(verifyButtons.length, pluginIds.length);
for (const verify of verifyButtons) await verify.onclick();
for (const provider of pluginIds) {
  const descriptor = providerDescriptors.find((item) => item.id === provider);
  assert.ok(
    calls.some((call) => call.plugin === provider && call.operation === descriptor.verify),
    `${provider} uses its declared integrity verification operation`,
  );
}

const browseManifest = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Browse manifest',
);
assert.ok(browseManifest, 'local restore provides a bounded manifest browser');
await browseManifest.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.core' &&
      call.operation === 'list_contents' &&
      call.input.prefix === '' &&
      call.input.limit === 50,
  ),
  'manifest browsing uses a bounded root page',
);
assert.ok(
  descendants(root).some((element) => element.textContent.includes('Verify integrity before restoring')),
  'the UI distinguishes browsing metadata from verified content',
);
const openPhotos = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'photos',
);
assert.ok(openPhotos, 'manifest directories can be browsed');
await openPhotos.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.core' &&
      call.operation === 'list_contents' &&
      call.input.prefix === 'photos',
  ),
  'opening a folder requests only its manifest prefix',
);

const recoveryForm = descendants(root).find(
  (element) => element.tagName === 'form' && element.className === 'manager-form',
);
assert.ok(recoveryForm, 'SMB plan exposes interrupted restore recovery');
const recoveryInput = descendants(recoveryForm).find((element) => element.tagName === 'input');
recoveryInput.value = 'files/recovered-smb';
await recoveryForm.onsubmit({ preventDefault() {} });
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.smb' &&
      call.operation === 'list_restore_staging' &&
      call.input.destination === 'files/recovered-smb',
  ),
  'SMB recovery inspection is scoped to the entered Files destination',
);
const smbCleanup = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Clean up staging',
);
promptResponse =
  'DISCARD SMB RESTORE plan-2 01234567-89ab-4def-8123-456789abcdef files/recovered-smb';
await smbCleanup.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.smb' &&
      call.operation === 'discard_restore_staging' &&
      call.input.confirmation === promptResponse,
  ),
  'SMB recovery cleanup sends exact confirmation for only the recorded staging folder',
);

const restoreForms = descendants(root).filter(
  (element) => element.tagName === 'form' && element.className.includes('backup-restore-form'),
);
assert.equal(restoreForms.length, pluginIds.length);
const localDestination = descendants(restoreForms[0]).find(
  (element) => element.tagName === 'input',
);
localDestination.value = '/etc/passwd';
await restoreForms[0].onsubmit({ preventDefault() {} });
assert.equal(
  calls.some((call) => call.plugin === 'backup.core' && call.operation === 'restore'),
  false,
  'absolute host paths are rejected before invoking restore',
);

for (const [index, form] of restoreForms.entries()) {
  const provider = pluginIds[index];
  const destination = descendants(form).find((element) => element.tagName === 'input');
  destination.value =
    provider === 'backup.s3'
      ? 'restored-photos'
      : provider === 'backup.smb'
        ? 'files/restored-photos'
        : 'files/restored/photos';
  await form.onsubmit({ preventDefault() {} });
}
assert.equal(confirmCount, pluginIds.length, 'each provider restore requires confirmation');
for (const [index, provider] of pluginIds.entries()) {
  const descriptor = providerDescriptors.find((item) => item.id === provider);
  const restoreCall = calls.find(
    (call) => call.plugin === provider && call.operation === descriptor.restore,
  );
  assert.ok(restoreCall, `${provider} dispatches a restore operation`);
  assert.equal(restoreCall.input[descriptor.restoreField], versionIds.get(provider));
  assert.ok(!restoreCall.input.destination.startsWith('/'), 'restore path stays relative');
  assert.equal(Object.hasOwn(restoreCall.input, 'overwrite'), false);
  if (provider === 'backup.smb') {
    assert.ok(restoreCall.input.destination.startsWith('files/'));
  }
  if (provider === 'backup.s3') {
    assert.equal(restoreCall.input.destination.includes('/'), false);
  }
}
const localRestoreForm = restoreForms[pluginIds.indexOf('backup.core')];
const openLocalRestore = descendants(localRestoreForm).find(
  (element) => element.tagName === 'button' && element.textContent === 'Open in Files',
);
assert.equal(openLocalRestore.hidden, false, 'successful Files restore offers direct navigation');
descendants(localRestoreForm).find((element) => element.tagName === 'input').value =
  'files/another-folder';
openLocalRestore.onclick();
assert.equal(context.fileBrowserPath, 'restored/photos');
assert.deepEqual(selectedViews.at(-1), ['files', 'Files']);
const s3RestoreForm = restoreForms[pluginIds.indexOf('backup.s3')];
assert.equal(
  descendants(s3RestoreForm).find((element) => element.textContent === 'Open in Files').hidden,
  true,
  'data-root S3 restores do not link to the separate Files root',
);

const recoveryRoot = new Element('main');
await context.renderBackupRecoveryWorkspace(recoveryRoot, { id: 'local-docs', name: 'Local docs' });
const recoveryScan = descendants(recoveryRoot).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan interrupted work',
);
await recoveryScan.onclick();
assert.ok(
  calls.some((call) => call.plugin === 'backup.core' && call.operation === 'list_staging'),
  'recovery UI inventories interrupted backups on demand',
);
const publish = descendants(recoveryRoot).find(
  (element) => element.tagName === 'button' && element.textContent === 'Publish verified version',
);
assert.ok(publish, 'only a verified staging entry offers publication');
const discardButtons = descendants(recoveryRoot).filter(
  (element) => element.tagName === 'button' && element.textContent === 'Discard staged data',
);
assert.equal(discardButtons.length, 2, 'verified and partial backup staging can be discarded');
const expectedPublishConfirmation =
  'RECOVER BACKUP local-docs VERSION 00000000000000000001 ACTION PUBLISH';
promptResponse = expectedPublishConfirmation;
await publish.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.core' &&
      call.operation === 'recover_staging' &&
      call.input.confirmation === expectedPublishConfirmation &&
      call.input.action === 'publish',
  ),
  'verified backup publication sends the exact server confirmation phrase',
);

const destination = descendants(recoveryRoot).find(
  (element) => element.tagName === 'input' && element.placeholder === 'files/restored-data',
);
destination.value = 'files/restored-copy';
const restoreForm = descendants(recoveryRoot).find((element) => element.tagName === 'form');
await restoreForm.onsubmit({ preventDefault() {} });
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.core' &&
      call.operation === 'list_restore_staging' &&
      call.input.destination === 'files/restored-copy',
  ),
  'restore recovery queries only the explicitly selected managed destination',
);
const cleanup = descendants(recoveryRoot).find(
  (element) => element.tagName === 'button' && element.textContent === 'Clean up owned staging',
);
const expectedRestoreConfirmation =
  'DISCARD BACKUP RESTORE local-docs 0123456789abcdef0123456789abcdef files/restored-copy';
promptResponse = expectedRestoreConfirmation;
await cleanup.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.plugin === 'backup.core' &&
      call.operation === 'recover_restore_staging' &&
      call.input.confirmation === expectedRestoreConfirmation,
  ),
  'restore cleanup sends the exact receipt-scoped server confirmation phrase',
);
destination.value = '';
await restoreForm.onsubmit({ preventDefault() {} });
assert.equal(
  descendants(recoveryRoot).filter(
    (element) => element.tagName === 'button' && element.textContent === 'Clean up owned staging',
  ).length,
  0,
  'clearing the restore destination removes stale recovery actions',
);

failedRestoreProvider = 'backup.smb';
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const restoreFailureScan = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
await restoreFailureScan.onclick();
const smbRestoreForm = descendants(root).filter(
  (element) => element.tagName === 'form' && element.className.includes('backup-restore-form'),
)[pluginIds.indexOf('backup.smb')];
const smbRestoreDestination = descendants(smbRestoreForm).find(
  (element) => element.tagName === 'input',
);
smbRestoreDestination.value = 'files/retry-after-failure';
const smbRestoreStatus = descendants(smbRestoreForm).find(
  (element) => element.attributes.get('aria-live') === 'polite',
);
const smbRestoreButton = descendants(smbRestoreForm).find(
  (element) => element.tagName === 'button',
);
await smbRestoreForm.onsubmit({ preventDefault() {} });
assert.match(smbRestoreStatus.textContent, /restore destination is unavailable/);
assert.equal(smbRestoreButton.disabled, false, 'a failed restore can be retried');
failedRestoreProvider = null;
await smbRestoreForm.onsubmit({ preventDefault() {} });
assert.match(smbRestoreStatus.textContent, /Restored 3 file\(s\)/);

unavailableProvider = 'backup.removable';
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const refreshWithFailure = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
await refreshWithFailure.onclick();
assert.ok(
  descendants(root).some((element) => element.textContent.includes('USB drive is disconnected')),
  'a provider failure is shown by name without hiding other provider inventories',
);
assert.match(
  descendants(root).find((element) => element.attributes.get('aria-live') === 'polite').textContent,
  /2 provider, plan, or version issue\(s\) shown below/,
);

unavailableProvider = null;
unavailablePlanVersionsProvider = 'backup.sftp';
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const scanWithPlanFailure = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
await scanWithPlanFailure.onclick();
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('SFTP: Remote plan is temporarily unavailable'),
  ),
  'a per-plan versions failure is shown without hiding other provider inventories',
);

unavailablePlanVersionsProvider = null;
removableMountAvailable = false;
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const scanWithOfflineDrive = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
const offlineVersionRequestsBefore = calls.filter(
  (call) => call.plugin === 'backup.removable' && call.operation === 'list_versions',
).length;
await scanWithOfflineDrive.onclick();
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('Removable drive · drive offline · 0 version(s)'),
  ),
  'the restore center reports the removable provider as offline from its live plan status',
);
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('Reconnect the configured removable drive'),
  ),
  'the offline plan explains how to restore version discovery',
);
assert.equal(
  calls.filter((call) => call.plugin === 'backup.removable' && call.operation === 'list_versions')
    .length,
  offlineVersionRequestsBefore,
  'the restore center does not request versions from a known-offline drive',
);

removableMountAvailable = true;
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const scanAfterReconnect = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
const connectedVersionRequestsBefore = calls.filter(
  (call) => call.plugin === 'backup.removable' && call.operation === 'list_versions',
).length;
await scanAfterReconnect.onclick();
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('Removable drive · drive connected · 1 version(s)'),
  ),
  'the next explicit scan reflects a reconnected removable drive',
);
assert.equal(
  calls.filter((call) => call.plugin === 'backup.removable' && call.operation === 'list_versions')
    .length,
  connectedVersionRequestsBefore + 1,
  'version discovery resumes after the drive is available',
);

failInventoryRendering = true;
await context.renderUnifiedBackupRestoreWorkspace(root, async () => {});
const scanWithRenderFailure = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Scan available versions',
);
await scanWithRenderFailure.onclick();
assert.equal(
  scanWithRenderFailure.disabled,
  false,
  'a rendering failure leaves scanning retryable',
);
assert.equal(
  descendants(root)
    .find((element) => element.className.includes('backup-restore-inventory'))
    .attributes.get('aria-busy'),
  'false',
  'a rendering failure clears the inventory busy state',
);
assert.ok(
  descendants(root).some((element) => element.textContent.includes('inventory rendering failed')),
  'unexpected inventory rendering failures are shown in the restore center',
);

console.log('Unified backup restore workspace interaction checks passed');
