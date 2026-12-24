#!/usr/bin/env node
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const reconcileStart = source.indexOf('async function reconcileComposeWorkloads(');
const reconcileEnd = source.indexOf(
  '\nasync function removeComposeProxyPublications(',
  reconcileStart,
);
assert.ok(reconcileStart >= 0 && reconcileEnd > reconcileStart);
const reconcileSource = source.slice(reconcileStart, reconcileEnd);
const verified = reconcileSource.indexOf('applicationVerified = true;');
const cleanupCheckpoint = reconcileSource.indexOf(
  "await checkpointMigration('applying', true);",
  verified,
);
const firstBackupRemoval = reconcileSource.indexOf(
  "pluginOperation(runtimePlugin, 'remove'",
  cleanupCheckpoint,
);
const commitCheckpoint = reconcileSource.indexOf(
  "checkpointMigration('committed')",
  firstBackupRemoval,
);
assert.ok(verified >= 0 && cleanupCheckpoint > verified);
assert.ok(firstBackupRemoval > cleanupCheckpoint);
assert.ok(commitCheckpoint > firstBackupRemoval);
assert.ok(reconcileSource.includes('renamed: Boolean(backup.renamed)'));
assert.ok(reconcileSource.includes('if (!cleanupPending.length)'));
assert.ok(
  reconcileSource.indexOf('if (applicationVerified)') <
    reconcileSource.indexOf('const rollbackErrors = []'),
  'a verified active stack is never rolled back after cleanup checkpoint failure',
);

const cleanupStart = source.indexOf('async function retryComposeMigrationBackupCleanup(');
const cleanupEnd = source.indexOf('\nasync function closeUnreplayableComposeReview(', cleanupStart);
assert.ok(cleanupStart >= 0 && cleanupEnd > cleanupStart);
const cleanupSource = source.slice(cleanupStart, cleanupEnd);
assert.ok(source.includes("journal.phase === 'applying' && journal.version >= 3"));
assert.ok(source.includes("cleanup.textContent = 'Finish rollback cleanup'"));
const calls = [];
let currentJournal;
let containers = [
  {
    Names: ['/hk-rb-media-web'],
    ID: 'a'.repeat(64),
    State: 'exited',
  },
];
const context = vm.createContext({
  structuredClone,
  confirmAdministratorElevation: async () => calls.push(['elevation']),
  window: { prompt: () => 'REMOVE COMPOSE ROLLBACK WORKLOADS media' },
  runtimePluginId: (runtime) => `containers.${runtime}`,
  runtimeNameForDeployment: (deployment) => deployment?.runtime_name || null,
  runtimeTargetInput: (id, runtimeName) => ({
    id,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  }),
  parseRuntimeContainerNames: (value) =>
    value.flatMap((item) => item.Names.map((name) => name.replace(/^\/+/, ''))),
  runtimeContainerIdentityForWorkload: (value, id, runtimeName) => {
    const item = value.find((candidate) => candidate.Names.includes(`/${runtimeName || id}`));
    return item ? { expected_runtime_id: item.ID } : null;
  },
  parseRuntimeContainerState: (value, id) => {
    const state = value.find((item) => item.Names.includes(`/${id}`))?.State;
    return ['exited', 'stopped'].includes(state) ? 'stopped' : state || 'missing';
  },
  pluginOperation: async (plugin, operation, input) => {
    calls.push([plugin, operation, input]);
    if (plugin === 'containers.podman' && operation === 'list') return containers;
    if (plugin === 'containers.podman' && operation === 'remove') {
      assert.equal(input.expected_runtime_state, 'stopped');
      containers = [];
      return { removed: input.id };
    }
    if (plugin === 'apps.core' && operation === 'checkpoint_compose_migration') {
      currentJournal = {
        ...currentJournal,
        ...input,
        version: input.cleanup_pending ? 3 : currentJournal.version,
        revision: currentJournal.revision + 1,
      };
      return currentJournal;
    }
    throw new Error(`unexpected call ${plugin}/${operation}`);
  },
});
vm.runInContext(cleanupSource, context);

currentJournal = {
  id: 'migration-1',
  stack_id: 'media',
  runtime: 'podman',
  phase: 'applying',
  version: 3,
  revision: 8,
  recovery: {
    private_backups: [
      {
        id: 'media-web',
        runtime_name: 'web-service',
        backup_id: 'hk-rb-media-web',
        runtime_id: 'a'.repeat(64),
        was_running: true,
        stopped: true,
        renamed: true,
      },
    ],
  },
};
context.currentJournal = currentJournal;
const result = await vm.runInContext('retryComposeMigrationBackupCleanup(currentJournal)', context);
assert.equal(result.phase, 'committed');
assert.equal(calls.filter((call) => call[1] === 'remove').length, 1);
assert.equal(calls.find((call) => call[1] === 'remove')[2].expected_runtime_id, 'a'.repeat(64));
assert.equal(calls.find((call) => call[1] === 'remove')[2].id, 'media-web');
assert.equal(calls.find((call) => call[1] === 'remove')[2].runtime_name, 'hk-rb-media-web');
assert.equal(
  calls.find((call) => call[1] === 'checkpoint_compose_migration')[2].recovery.private_backups[0]
    .renamed,
  false,
);

calls.length = 0;
currentJournal = {
  ...currentJournal,
  phase: 'applying',
  revision: 20,
  recovery: {
    private_backups: [
      {
        id: 'media-web',
        runtime_name: 'web-service',
        backup_id: 'hk-rb-media-web',
        runtime_id: 'a'.repeat(64),
        was_running: true,
        stopped: true,
        renamed: true,
      },
    ],
  },
};
context.currentJournal = currentJournal;
const replay = await vm.runInContext('retryComposeMigrationBackupCleanup(currentJournal)', context);
assert.equal(replay.phase, 'committed');
assert.equal(calls.filter((call) => call[1] === 'remove').length, 0);
assert.equal(
  calls.find((call) => call[1] === 'checkpoint_compose_migration')[2].recovery.private_backups[0]
    .renamed,
  false,
  'a backup already removed before a lost response is reconciled idempotently',
);

calls.length = 0;
containers = [{ Names: ['/hk-rb-media-web'], ID: 'b'.repeat(64), State: 'exited' }];
currentJournal = {
  ...currentJournal,
  phase: 'applying',
  revision: 30,
  recovery: {
    private_backups: [
      {
        id: 'media-web',
        runtime_name: 'web-service',
        backup_id: 'hk-rb-media-web',
        runtime_id: 'a'.repeat(64),
        was_running: true,
        stopped: true,
        renamed: true,
      },
    ],
  },
};
context.currentJournal = currentJournal;
await assert.rejects(
  vm.runInContext('retryComposeMigrationBackupCleanup(currentJournal)', context),
  /identity changed/,
);
assert.equal(calls.filter((call) => call[1] === 'remove').length, 0);
assert.equal(calls.filter((call) => call[1] === 'checkpoint_compose_migration').length, 0);

console.log('Compose interrupted rollback-container cleanup recovery checks passed.');
