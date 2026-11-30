#!/usr/bin/env node
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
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

console.log('Compose migration cleanup recovery UI checks passed.');
