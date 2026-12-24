#!/usr/bin/env node
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function renderComposeMigrationRecovery(shell)');
const end = source.indexOf('\nasync function renderAppsManager(', start);
assert.ok(start >= 0 && end > start, 'Compose migration recovery renderer exists');

function element(tagName) {
  return {
    tagName,
    children: [],
    append(...children) {
      this.children.push(...children);
    },
    setAttribute() {},
  };
}

const journal = {
  id: 'migration-cleanup',
  stack_id: 'media',
  runtime: 'podman',
  phase: 'applying',
  version: 3,
  revision: 4,
  recovery: { private_backups: [{ backup_id: 'hk-rb-media-web', renamed: true }] },
};
const cleanupCalls = [];
const toasts = [];
let refreshCount = 0;
const shell = element('main');
const context = vm.createContext({
  document: { createElement: element },
  pluginOperation: async (_plugin, operation) => {
    assert.equal(operation, 'list_compose_migrations');
    return [journal];
  },
  appendComposeMigrationJournalDetails: (row, value) => {
    assert.equal(value, journal);
    row.append(element('details'));
  },
  retryComposeMigrationBackupCleanup: async (value) => cleanupCalls.push(value),
  toast: (message) => toasts.push(message),
  renderAppsManager: async () => {
    refreshCount += 1;
  },
  errorMessage: (_error, fallback) => fallback,
});
vm.runInContext(
  `${source.slice(start, end)}; globalThis.renderRecovery = renderComposeMigrationRecovery;`,
  context,
);

await context.renderRecovery(shell);
const section = shell.children[0];
const row = section.children[1];
assert.ok(
  row.children.some((child) => child.textContent?.includes('active and verified')),
  'version 3 applying journal explains that the updated stack is active',
);
const action = row.children.find((child) => child.tagName === 'button');
assert.ok(action, 'version 3 cleanup journal offers an action');
assert.equal(action.textContent, 'Finish rollback cleanup');
assert.ok(
  !row.children.some((child) => child.textContent?.includes('cannot be replayed automatically')),
  'cleanup-pending journals are not mislabeled as unreplayable manual reviews',
);

await action.onclick();
assert.deepEqual(cleanupCalls, [journal]);
assert.equal(refreshCount, 1);
assert.match(toasts[0], /managed data was retained/i);

const recoveryStart = source.indexOf('async function recoverComposeMigrationJournal(journal)');
const recoveryEnd = source.indexOf(
  '\nfunction composeMigrationRecoveryWithObservedBackups(',
  recoveryStart,
);
assert.ok(recoveryStart >= 0 && recoveryEnd > recoveryStart, 'durable recovery worker exists');
const recoveredOperations = [];
const interrupted = {
  id: 'migration-after-restart',
  stack_id: 'media',
  runtime: 'podman',
  phase: 'staging',
  revision: 3,
  recovery: {
    private_backups: [],
    private_copy_attempts: [],
    private_copy_receipts: [],
    shared_copy_attempts: [
      {
        runtime: 'podman',
        container: 'media-web',
        volume: 'config',
        source_root: 'default',
        target_root: 'fast',
      },
    ],
    shared_copy_receipts: [],
    stopped_consumers: [
      { id: 'media-db', runtime_name: 'db-service', runtime_id: 'db-runtime-id' },
    ],
  },
};
const recoveryContext = vm.createContext({
  confirmAdministratorElevation: async () => recoveredOperations.push(['elevation']),
  runtimePluginId: (runtime) => `containers.${runtime}`,
  managedVolumeCopyReceiptsForIntent: (receipts) => receipts,
  managedVolumeCopyRollbackInput: (_copy, receipt) => receipt,
  rollbackComposePrivateVolumeMigrations: async () => [],
  runtimeNameForDeployment: (deployment) => deployment?.runtime_name || null,
  runtimeTargetInput: (id, runtimeName) => ({
    id,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  }),
  runtimeContainerIdentityForWorkload: (_inventory, id, runtimeName) =>
    id === 'media-db' && runtimeName === 'db-service'
      ? { expected_runtime_id: 'db-runtime-id' }
      : null,
  parseRuntimeContainerState: (_inventory, name) => (name === 'db-service' ? 'stopped' : 'missing'),
  composeMigrationRecoveryWithObservedBackups: (value) => value,
  errorMessage: (_error, fallback) => fallback,
  pluginOperation: async (plugin, operation, input) => {
    recoveredOperations.push([plugin, operation, input]);
    if (operation === 'list_managed_volume_copies') return [];
    if (operation === 'recover_managed_volume_copies') return { recovered: true };
    if (operation === 'list') return [{ id: 'media-db' }];
    if (operation === 'start') return { started: input.id };
    if (operation === 'checkpoint_compose_migration') {
      assert.equal(input.id, interrupted.id);
      assert.equal(input.expected_revision, interrupted.revision);
      return { ...interrupted, phase: input.phase, recovery: input.recovery };
    }
    throw new Error(`unexpected operation ${plugin}/${operation}`);
  },
});
vm.runInContext(
  `${source.slice(recoveryStart, recoveryEnd)}; globalThis.recover = recoverComposeMigrationJournal;`,
  recoveryContext,
);
const recovered = await recoveryContext.recover(interrupted);
assert.equal(recovered.phase, 'rolled_back');
assert.ok(
  recoveredOperations.some(
    ([plugin, operation]) =>
      plugin === 'storage.core' && operation === 'recover_managed_volume_copies',
  ),
  'recovery cleans incomplete shared-volume staging from the persisted intent',
);
assert.ok(
  recoveredOperations.some(
    ([plugin, operation, input]) =>
      plugin === 'containers.podman' &&
      operation === 'start' &&
      input.expected_runtime_id === 'db-runtime-id' &&
      input.id === 'media-db' &&
      input.runtime_name === 'db-service',
  ),
  'recovery targets the stable workload ID and recorded runtime alias',
);
assert.ok(
  recoveredOperations.some(
    ([plugin, operation, input]) =>
      plugin === 'apps.core' &&
      operation === 'checkpoint_compose_migration' &&
      input.phase === 'rolled_back',
  ),
  'recovery durably closes the journal after compensation',
);

console.log('Compose migration persistence and UI recovery checks passed.');
