#!/usr/bin/env node
// Verify private app-volume restore target discovery, exact backend request, and folder-mode retention.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const helperStart = source.indexOf('function buildPrivateAppVolumeRestoreTargets(');
const helperEnd = source.indexOf('\nasync function backupVersionsEditor(', helperStart);
assert.ok(helperStart >= 0 && helperEnd > helperStart, 'volume restore UI helpers exist');

const context = vm.createContext({
  parseRuntimeContainerNames: (inventory) => inventory.names,
});
vm.runInContext(source.slice(helperStart, helperEnd), context);

const apps = [
  { id: 'media-server', name: 'Media Server' },
  { id: 'missing-runtime', name: 'Missing runtime' },
  { id: 'not-installed', name: 'Catalog only' },
];
const catalog = [
  {
    id: 'media-server',
    runtime: 'podman',
    package: {
      deployment: {
        volumes: [
          { name: 'config', mount_path: '/config' },
          { name: 'cache', mount_path: '/cache', storage_root: 'fast-btrfs' },
          {
            name: 'shared-data',
            mount_path: '/shared',
            shared_scope: 'media-stack',
          },
          { name: 'unknown-root', mount_path: '/unknown', storage_root: 'offline' },
        ],
      },
    },
  },
  {
    id: 'missing-runtime',
    runtime: 'docker',
    package: { deployment: { volumes: [{ name: 'config', mount_path: '/config' }] } },
  },
  {
    id: 'not-installed',
    runtime: 'docker',
    package: { deployment: { volumes: [{ name: 'config', mount_path: '/config' }] } },
  },
];
const roots = [
  { id: 'default', mount_path: '/srv/homekhelper' },
  { id: 'fast-btrfs', mount_path: '/mnt/fast' },
  { id: 'compat-storage', mount_path: '/mnt/compat' },
];
const filesystems = [
  { mount_path: '/srv/homekhelper', filesystem_type: 'btrfs' },
  { mount_path: '/mnt/fast', filesystem_type: 'btrfs' },
  { mount_path: '/mnt/compat', filesystem_type: 'ext4' },
];
const targets = context.buildPrivateAppVolumeRestoreTargets(
  apps,
  catalog,
  roots,
  filesystems,
  new Map([['podman', { names: ['media-server'] }], ['docker', { names: [] }]]),
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      targets.map(({ runtime, storageRootId, container, volume }) => [
        runtime,
        storageRootId,
        container,
        volume,
      ]),
    ),
  ),
  [
    ['podman', 'fast-btrfs', 'media-server', 'cache'],
    ['podman', 'default', 'media-server', 'config'],
  ],
  'targets require an installed catalog workload, runtime inventory match, registered root, and private volume',
);

const request = context.appVolumeRestoreRequest('nightly', '00000000000000000042', targets[0]);
assert.deepEqual(JSON.parse(JSON.stringify(request)), {
  id: 'nightly',
  version: '00000000000000000042',
  destination: 'volume:fast-btrfs/media-server/cache',
  runtime: 'podman',
  confirmation:
    'RESTORE BACKUP nightly VERSION 00000000000000000042 TO VOLUME:fast-btrfs/media-server/cache',
});
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      context.backupVersionRestoreRequest(
        'nightly',
        '00000000000000000042',
        'folder',
        'files/restore-nightly',
        null,
      ),
    ),
  ),
  {
    id: 'nightly',
    version: '00000000000000000042',
    destination: 'files/restore-nightly',
  },
  'new-folder restores retain the existing folder request shape and do not send volume-only fields',
);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      context.backupVersionRestoreRequest('nightly', '00000000000000000042', 'volume', '', targets[0]),
    ),
  ),
  JSON.parse(JSON.stringify(request)),
  'the volume branch sends the exact selected Btrfs target, runtime, and backend phrase',
);
assert.throws(
  () =>
    context.appVolumeRestoreRequest('nightly', '42', {
      ...targets[0],
      shared_scope: 'media-stack',
    }),
  /private Docker or Podman volume/,
  'shared Compose volumes are explicitly rejected',
);

const editorStart = source.indexOf('async function backupVersionsEditor(');
const editorEnd = source.indexOf('\nfunction escapeHtml(', editorStart);
const editor = source.slice(editorStart, editorEnd);
assert.ok(editor.includes("folderMode.value = 'folder';"));
assert.ok(editor.includes("volumeMode.value = 'volume';"));
assert.ok(editor.includes("backupVersionRestoreRequest(job.id, version.version, 'folder', target, null)"));
assert.ok(editor.includes("'volume',\n            '',\n            selected,"));
assert.ok(editor.includes("pluginOperation('backup.core', 'restore', request)"));
assert.ok(editor.includes('confirmationPrompt = `Replace the existing Btrfs volume'));
assert.ok(editor.includes('request.confirmation'));
assert.ok(source.slice(helperStart, helperEnd).includes("invoke('storage.core', 'list_workload_roots', {})"));
assert.ok(source.slice(helperStart, helperEnd).includes("invoke('storage.core', 'list_filesystems', {})"));
assert.ok(source.slice(helperStart, helperEnd).includes("filesystem?.filesystem_type === 'btrfs'"));
assert.ok(editor.includes('Only installed workloads with a known private volume'));

console.log('Private app-volume backup restore UI checks passed.');
