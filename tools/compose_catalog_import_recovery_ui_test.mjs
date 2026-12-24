#!/usr/bin/env node
// Check the Compose catalog import's lost-response recovery without a live runtime.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function importComposeCatalogWithRecovery(');
const end = source.indexOf('\nfunction renderCatalogImportEditor(', start);
assert.ok(start >= 0 && end > start, 'Compose catalog import recovery helper exists');
const context = vm.createContext({
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(source.slice(start, end), context);

const expected = [
  {
    manifest_version: 1,
    id: 'media-server',
    name: 'server',
    runtime: 'podman',
    description: 'Imported Compose service in media',
    package: {
      format_version: 1,
      image: `registry.example/server@sha256:${'a'.repeat(64)}`,
      deployment: {
        ports: [],
        volumes: [],
        networks: [{ name: 'media-default', exposure: 'internal' }],
      },
    },
  },
];

const successfulCalls = [];
const successful = await context.importComposeCatalogWithRecovery(
  'podman',
  'media',
  'services: {}',
  async (plugin, operation, input) => {
    successfulCalls.push([plugin, operation, input]);
    return expected;
  },
);
assert.equal(successful.entries.length, 1);
assert.equal(successful.verifiedAfterUncertainResponse, false);
assert.deepEqual(
  successfulCalls.map(([, operation]) => operation),
  ['import_compose'],
  'a normal import does not need a follow-up catalog scan',
);

const appleCalls = [];
const appleImported = await context.importComposeCatalogWithRecovery(
  'apple_container',
  'media',
  'services: {}',
  async (_plugin, operation) => {
    appleCalls.push(operation);
    return expected;
  },
);
assert.equal(appleImported.entries.length, 1);
assert.equal(appleImported.verifiedAfterUncertainResponse, false);
assert.deepEqual(appleCalls, ['import_compose']);

const recoveredCalls = [];
const recovered = await context.importComposeCatalogWithRecovery(
  'podman',
  'media',
  'services: {}',
  async (_plugin, operation) => {
    recoveredCalls.push(operation);
    if (recoveredCalls.length === 1) throw new Error('response lost after commit');
    return expected;
  },
);
assert.equal(recovered.entries.length, 1);
assert.equal(recovered.verifiedAfterUncertainResponse, true);
assert.deepEqual(
  recoveredCalls,
  ['import_compose', 'import_compose'],
  'a lost import response is reconciled by repeating the idempotent import',
);

await assert.rejects(
  context.importComposeCatalogWithRecovery(
    'podman',
    'media',
    'services: {}',
    async (_plugin, operation) => {
      assert.equal(operation, 'import_compose');
      throw new Error('catalog id already exists');
    },
  ),
  /catalog id already exists; safe retry could not confirm it: catalog id already exists/,
  'a genuine conflict is not reported as a successful import',
);

await assert.rejects(
  context.importComposeCatalogWithRecovery(
    'podman',
    'media',
    'services: {}',
    async (_plugin, operation) => {
      assert.equal(operation, 'import_compose');
      throw new Error('API unavailable');
    },
  ),
  /API unavailable; safe retry could not confirm it: API unavailable.*Inspect the catalog before retrying/,
  'two unavailable responses tell the administrator to inspect before retrying',
);

console.log('Compose catalog import lost-response reconciliation passed.');
