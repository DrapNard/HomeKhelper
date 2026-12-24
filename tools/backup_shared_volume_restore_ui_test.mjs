#!/usr/bin/env node
// Verify shared Compose-volume restore discovery, exact confirmation, and explicit recovery flow.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const helperStart = source.indexOf('function buildSharedComposeVolumeRestoreTargets(');
const helperEnd = source.indexOf('\nasync function backupVersionsEditor(', helperStart);
assert.ok(helperStart >= 0 && helperEnd > helperStart, 'shared volume restore helpers exist');

const context = vm.createContext({
  parseRuntimeContainerNames: (inventory) => inventory.names,
});
vm.runInContext(source.slice(helperStart, helperEnd), context);

const apps = [
  { id: 'media-stack-api', name: 'Media API' },
  { id: 'media-stack-db', name: 'Media database' },
  { id: 'missing-stack-worker', name: 'Unavailable worker' },
];
const catalog = [
  {
    id: 'media-stack-api',
    runtime: 'podman',
    package: {
      deployment: {
        volumes: [
          { name: 'database', storage_root: 'fast-btrfs', shared_scope: 'media-stack' },
          { name: 'uploads', storage_root: 'fast-btrfs', shared_scope: 'wrong-stack' },
          { name: 'cache', storage_root: 'compat', shared_scope: 'media-stack' },
        ],
      },
    },
  },
  {
    id: 'media-stack-db',
    runtime: 'podman',
    package: {
      deployment: {
        volumes: [{ name: 'database', storage_root: 'fast-btrfs', shared_scope: 'media-stack' }],
      },
    },
  },
  {
    id: 'missing-stack-worker',
    runtime: 'docker',
    package: {
      deployment: {
        volumes: [{ name: 'state', storage_root: 'fast-btrfs', shared_scope: 'missing-stack' }],
      },
    },
  },
];
const stacks = [
  {
    id: 'media-stack',
    name: 'Media stack',
    runtime: 'podman',
    app_ids: ['media-stack-api', 'media-stack-db'],
  },
  {
    id: 'missing-stack',
    name: 'Missing runtime member',
    runtime: 'docker',
    app_ids: ['missing-stack-worker'],
  },
  {
    id: 'unsupported-stack',
    runtime: 'containerd',
    app_ids: ['media-stack-api'],
  },
];
const roots = [
  { id: 'default', mount_path: '/srv/homekhelper' },
  { id: 'fast-btrfs', mount_path: '/mnt/fast' },
  { id: 'compat', mount_path: '/mnt/compat' },
];
const filesystems = [
  { mount_path: '/srv/homekhelper', filesystem_type: 'btrfs' },
  { mount_path: '/mnt/fast', filesystem_type: 'btrfs' },
  { mount_path: '/mnt/compat', filesystem_type: 'ext4' },
];
const targets = context.buildSharedComposeVolumeRestoreTargets(
  apps,
  catalog,
  stacks,
  roots,
  filesystems,
  new Map([
    ['podman', { names: ['media-stack-api', 'media-stack-db'] }],
    ['docker', { names: [] }],
  ]),
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      targets.map(({ runtime, storageRootId, container, volume, shared_scope }) => [
        runtime,
        storageRootId,
        container,
        volume,
        shared_scope,
      ]),
    ),
  ),
  [['podman', 'fast-btrfs', 'media-stack', 'database', 'media-stack']],
  'targets require installed stack members, matching runtime inventory, an exact shared scope, and a registered Btrfs root',
);

const target = targets[0];
assert.deepEqual(
  JSON.parse(
    JSON.stringify(context.sharedAppVolumeRestoreRequest('nightly', '00042', target)),
  ),
  {
    id: 'nightly',
    version: '00042',
    destination: 'volume-shared:fast-btrfs/media-stack/database',
    runtime: 'podman',
    confirmation:
      'RESTORE BACKUP nightly VERSION 00042 TO VOLUME-SHARED:fast-btrfs/media-stack/database',
  },
  'shared restore request uses the exact backend destination, runtime, and VOLUME-SHARED phrase',
);
assert.throws(
  () => context.sharedAppVolumeRestoreRequest('nightly', '1', { ...target, shared_scope: 'other' }),
  /shared Docker or Podman volume/,
  'a shared target cannot name a different stack scope',
);

const recovery = {
  restore_id: 'restore-123',
  state: 'published',
  target: {
    runtime: 'podman',
    storage_root_id: 'fast-btrfs',
    container: 'media-stack',
    volume: 'database',
    shared_scope: 'media-stack',
  },
  consumers: [
    { container_name: 'media-stack-api', was_running: true, state: 'started' },
    { container_name: 'media-stack-db', was_running: false, state: 'unchanged_stopped' },
  ],
};
assert.equal(context.canFinalizeSharedVolumeRestore(recovery), true);
assert.deepEqual(
  JSON.parse(JSON.stringify(context.sharedVolumeRestoreResumeRequest(recovery))),
  {
    destination: 'volume-shared:fast-btrfs/media-stack/database',
    runtime: 'podman',
    restore_id: 'restore-123',
  },
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(context.sharedVolumeRestoreFinalizeRequest('nightly', recovery)),
  ),
  {
    id: 'nightly',
    destination: 'volume-shared:fast-btrfs/media-stack/database',
    runtime: 'podman',
    restore_id: 'restore-123',
  },
);
assert.equal(
  context.canFinalizeSharedVolumeRestore({
    ...recovery,
    consumers: [{ container_name: 'media-stack-api', was_running: true, state: 'restart_incomplete' }],
  }),
  false,
  'finalization is unavailable until all previously running consumers have restarted',
);
assert.equal(
  context.canFinalizeSharedVolumeRestore({ ...recovery, state: 'swapping' }),
  false,
  'finalization is unavailable before publication',
);

const editorStart = source.indexOf('async function backupVersionsEditor(');
const editorEnd = source.indexOf('\nfunction escapeHtml(', editorStart);
const editor = source.slice(editorStart, editorEnd);
assert.ok(editor.includes("sharedVolumeMode.value = 'shared-volume';"));
assert.ok(editor.includes('loadSharedComposeVolumeRestoreTargets()'));
assert.ok(editor.includes("pluginOperation('backup.core', 'restore', request)"));
const recoveryUiStart = source.indexOf('async function appendSharedVolumeRestoreRecoveries(');
const recoveryUiEnd = source.indexOf('\nasync function loadPrivateAppVolumeRestoreTargets(', recoveryUiStart);
const recoveryUi = source.slice(recoveryUiStart, recoveryUiEnd);
assert.ok(recoveryUi.includes("'list_volume_restore_recoveries', {}"));
assert.ok(recoveryUi.includes("'resume_volume_restore'"));
assert.ok(recoveryUi.includes("'finalize_volume_restore'"));
assert.ok(recoveryUi.includes("resume.hidden = recovery.state === 'finalizing';"));
assert.ok(recoveryUi.includes('Permanently delete the preserved original'));
assert.ok(editor.includes('The old volume is retained until you explicitly finalize'));
assert.ok(
  !editor.includes("await pluginOperation('backup.core', 'finalize_volume_restore', sharedVolumeRestoreFinalizeRequest(recovery))"),
  'the UI does not automatically finalize after resume',
);

console.log('Shared Compose-volume backup restore UI checks passed.');
