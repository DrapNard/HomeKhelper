#!/usr/bin/env node
// Exercise launcher URL updates and compensation independently of the live API/runtime.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const validatorStart = source.indexOf('function validateComposeLauncherUrl(');
const validatorEnd = source.indexOf('\nfunction managedVolumeCopyRollbackInput(', validatorStart);
assert.ok(validatorStart >= 0 && validatorEnd > validatorStart, 'launcher URL validator exists');
const updateStart = source.indexOf('function composeLauncherUpdate(');
const updateEnd = source.indexOf('\nfunction composeProxyPublicationInputs(', updateStart);
assert.ok(updateStart >= 0 && updateEnd > updateStart, 'Compose launcher update helpers exist');

const operations = [];
let savedApp = null;
let loseNextResponse = false;
let readOverride = null;
const context = vm.createContext({
  URL,
  pluginOperation: async (plugin, operation, app) => {
    assert.equal(plugin, 'apps.core');
    if (operation === 'list') return [structuredClone(readOverride || savedApp)];
    assert.equal(operation, 'upsert');
    operations.push(structuredClone(app));
    savedApp = structuredClone(app);
    if (loseNextResponse) {
      loseNextResponse = false;
      throw new Error('response lost after save');
    }
    return app;
  },
});
vm.runInContext(source.slice(validatorStart, validatorEnd), context);
vm.runInContext(source.slice(updateStart, updateEnd), context);

const app = {
  id: 'media-web',
  name: 'Media',
  url: 'http://server.local:8080',
  embed_url: null,
  icon: 'film',
  enabled: true,
};
const item = { id: app.id, app };
item.nextApp = context.composeLauncherUpdate(item, 'https://media.example.test');
assert.equal(item.nextApp.url, 'https://media.example.test');
assert.equal(context.composeLauncherUpdate(item, app.url), null, 'unchanged URL is preserved');
assert.throws(
  () => context.composeLauncherUpdate(item, 'javascript:alert(1)'),
  /valid HTTP or HTTPS launcher URL/,
);

await context.applyComposeLauncherUpdate(item);
assert.equal(savedApp.url, item.nextApp.url);
assert.equal(item.launcherUpdateAttempted, true);
await context.verifyComposeLauncherUpdates({ actions: [item] });
await context.restoreComposeLauncherUpdate(item);
assert.equal(savedApp.url, app.url);
assert.equal(item.launcherUpdateAttempted, false);

loseNextResponse = true;
item.launcherUpdateAttempted = false;
await assert.rejects(context.applyComposeLauncherUpdate(item), /response lost after save/);
assert.equal(savedApp.url, item.nextApp.url, 'fixture simulates a committed write with a lost response');
await context.restoreComposeLauncherUpdate(item);
assert.equal(savedApp.url, app.url, 'staged recovery restores the old launcher after an ambiguous response');

await context.applyComposeLauncherUpdate(item);
readOverride = app;
await assert.rejects(
  context.verifyComposeLauncherUpdates({ actions: [item] }),
  /could not verify the updated launcher URL/,
);
readOverride = null;
await context.restoreComposeLauncherUpdate(item);
assert.equal(savedApp.url, app.url, 'a failed post-write readback is compensated');

const editorStart = source.indexOf('async function renderInstalledStackComposeEditor(');
const editorEnd = source.indexOf('\nfunction ', editorStart + 1);
const editorSource = source.slice(editorStart, editorEnd);
assert.ok(editorSource.includes("item.app && item.action !== 'unchanged'"));
assert.ok(editorSource.includes('pendingLauncherInputs.set(item.id'));
const reconciliationStart = source.indexOf('async function reconcileComposeWorkloads(');
const reconciliationEnd = source.indexOf('\nasync function removeComposeProxyPublications(', reconciliationStart);
const reconciliationSource = source.slice(reconciliationStart, reconciliationEnd);
assert.ok(reconciliationSource.includes('item.nextApp = composeLauncherUpdate'));
assert.ok(reconciliationSource.includes('await applyComposeLauncherUpdate(item)'));
assert.ok(reconciliationSource.includes('await restoreComposeLauncherUpdate(item)'));
assert.ok(reconciliationSource.includes('await verifyComposeLauncherUpdates(plan)'));
assert.ok(source.includes('currentApp.url !== item.nextApp.url'));
const preflightStart = source.indexOf('async function preflightComposeReconciliation(');
const preflightEnd = source.indexOf('\nasync function verifyComposeReconciliationApplied(', preflightStart);
assert.ok(preflightStart >= 0 && preflightEnd > preflightStart);
assert.ok(source.slice(preflightStart, preflightEnd).includes('item.action === \'create\' || item.nextApp'));

console.log('Compose launcher update and ambiguous-response recovery test passed.');
