#!/usr/bin/env node
// Render the real plugin component-tree functions in Chromium's DOM, without an API or VM.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const source = readWebSource();
const between = (startNeedle, endNeedle) => {
  const start = source.indexOf(startNeedle);
  const end = source.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `app.js contains ${startNeedle}`);
  return source.slice(start, end);
};
const chromium =
  process.env.HOMEKHELPER_CHROMIUM ||
  ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'].find(existsSync);
if (!chromium) {
  console.log('Plugin component-tree Chromium test skipped: Chromium is not installed.');
  process.exit(0);
}
const temporaryDirectory = mkdtempSync(join(tmpdir(), 'homekhelper-plugin-tree-chromium-'));

try {
  const script = [
    between('function tabDestination(', 'function menuFocusDestination('),
    between('function simpleOperationExample(', 'function sanitizePluginComponentTree('),
    between('function sanitizePluginComponentTree(', 'function renderPluginComponentTree('),
    between('function renderPluginComponentTree(', 'function appendOperationResult('),
    between('function appendOperationResult(', 'function pluginOperationSchemaFields('),
    between('function pluginOperationSchemaFields(', 'function renderCleanOperationEditor('),
    `const ui = {
       alert: (message) => { const node = document.createElement('p'); node.textContent = message; return node; },
       button: (label) => { const node = document.createElement('button'); node.textContent = label; return node; },
     };
     function toast() {}`,
    `function errorMessage(error, fallback) { return error?.message || fallback; }`,
    `window.confirm = () => true;
     window.calls = [];
     window.pluginOperation = async (...args) => {
       window.calls.push(args);
       return { component_tree: { type: 'badge', text: 'Action complete', tone: 'success' } };
     };
     const target = document.querySelector('#result');
     appendOperationResult(target, ${JSON.stringify({
       component_tree: {
         type: 'card',
         title: 'Live plugin result',
         children: [
           { type: 'text', text: '<img src=x onerror=alert(1)>' },
           { type: 'table', columns: ['State'], rows: [['Ready']] },
           {
             type: 'button',
             label: 'Refresh',
             operation: 'refresh_status',
             input: { scope: 'summary' },
           },
          {
            type: 'tabs',
            items: [
              { label: 'Overview', children: [{ type: 'text', text: 'Overview details' }] },
              { label: 'Storage', children: [{ type: 'text', text: 'Storage details' }] },
            ],
          },
         ],
       },
     })}, 'fixture.health');
     window.runFixture = async () => {
       const button = target.querySelector('button');
       await button.onclick();
       const card = target.querySelector('section.plugin-component-card');
       const unsafeText = card.querySelector('p');
       const table = card.querySelector('table');
       const feedback = target.querySelector('.plugin-component-feedback');
       const tablist = card.querySelector('[role="tablist"]');
       const tabs = [...tablist.querySelectorAll('[role="tab"]')];
       const panel = card.querySelector('[role="tabpanel"]');
       const checks = {
         title: card.querySelector('h3')?.textContent === 'Live plugin result',
         unsafeMarkupRemainsText: unsafeText?.textContent === '<img src=x onerror=alert(1)>',
         noInjectedImage: card.querySelector('img') === null,
         tableRendered: table?.tBodies[0]?.rows[0]?.cells[0]?.textContent === 'Ready',
         authorizedOperationCalled: JSON.stringify(window.calls[0]) === JSON.stringify(['fixture.health', 'refresh_status', { scope: 'summary' }]),
         actionResultRendered: feedback?.querySelector('.plugin-component-badge')?.textContent === 'Action complete',
         tabsExposeAccessibleSelection: tabs.length === 2 &&
           tabs[0].getAttribute('aria-selected') === 'true' &&
           tabs[1].getAttribute('aria-selected') === 'false' &&
           tabs[0].getAttribute('aria-controls') === panel.id &&
           panel.getAttribute('aria-labelledby') === tabs[0].id &&
           panel.textContent === 'Overview details',
       };
       tabs[0].focus();
       tabs[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
       checks.pluginTabsArrowMovesFocus = document.activeElement === tabs[1];
       checks.pluginTabsArrowUpdatesSelection =
         tabs[1].getAttribute('aria-selected') === 'true' &&
         tabs[0].getAttribute('aria-selected') === 'false';
       checks.pluginTabsArrowUpdatesPanel =
         panel.getAttribute('aria-labelledby') === tabs[1].id &&
         panel.textContent === 'Storage details';
       tabs[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
       checks.pluginTabsSupportHomeAndKeepFocusInTablist =
         document.activeElement === tabs[0] &&
         tabs[0].getAttribute('aria-selected') === 'true' &&
         panel.textContent === 'Overview details';
       const schemaOperation = {
         id: 'run_typed',
         input_example: { path: 'documents', limit: 4, tags: ['daily'], mode: 'read-only', permissions: ['view'] },
         input_schema: {
           type: 'object',
           additionalProperties: false,
           required: ['path', 'limit', 'enabled', 'tags', 'mode', 'permissions'],
           properties: {
             path: { type: 'string', description: 'Managed relative path.' },
             limit: { type: 'integer' },
             enabled: { type: 'boolean' },
             tags: { type: 'array', items: { type: 'string' } },
             mode: { type: 'string', enum: ['read-only', 'read-write'] },
             permissions: { type: 'array', items: { type: 'string', enum: ['view', 'edit'] } },
             optional: { type: 'boolean' },
           },
         },
       };
       const schemaEditor = document.createElement('section');
       const schemaForm = document.createElement('form');
       const schemaFeedback = document.createElement('div');
       const schemaSubmit = document.createElement('button');
       schemaSubmit.type = 'submit';
       renderSchemaOperationEditor('fixture.schema', schemaOperation, schemaEditor, schemaFeedback, schemaForm, schemaSubmit);
       schemaEditor.querySelector('[name="path"]').value = 'photos';
       schemaEditor.querySelector('[name="limit"]').value = '7';
       schemaEditor.querySelector('[name="enabled"]').checked = true;
       schemaEditor.querySelector('[name="tags"]').value = '["family", "shared"]';
       schemaEditor.querySelector('[name="mode"]').value = 'read-write';
       const permissionChoices = schemaEditor.querySelectorAll('[name="permissions"]');
       permissionChoices[1].checked = true;
       await schemaForm.onsubmit({ preventDefault() {} });
       const typedInput = window.calls[1]?.[2];
       checks.schemaInputsAreTyped =
         typedInput?.path === 'photos' &&
         typedInput?.limit === 7 &&
         typedInput?.enabled === true &&
         typedInput?.mode === 'read-write' &&
         JSON.stringify(typedInput?.tags) === JSON.stringify(['family', 'shared']) &&
         JSON.stringify(typedInput?.permissions) === JSON.stringify(['view', 'edit']) &&
         !Object.hasOwn(typedInput || {}, 'optional');
       checks.schemaDescriptionRendered = [...schemaEditor.querySelectorAll('.hint')].some((node) => node.textContent === 'Managed relative path.');
       checks.schemaResultRendered = schemaFeedback.querySelector('.plugin-component-badge')?.textContent === 'Action complete';
       checks.enumRenderedAsSelect = schemaEditor.querySelector('[name="mode"]')?.tagName === 'SELECT' && schemaEditor.querySelector('[name="mode"]')?.options.length === 2;
       checks.enumListRenderedAsCheckboxes = permissionChoices.length === 2 && [...permissionChoices].every((choice) => choice.type === 'checkbox') && permissionChoices[0].checked && permissionChoices[1].checked;
       schemaEditor.querySelector('[name="mode"]').value = 'invalid';
       await schemaForm.onsubmit({ preventDefault() {} });
       checks.invalidEnumRefused = window.calls.length === 2 && schemaFeedback.textContent.includes('listed options');
       schemaEditor.querySelector('[name="mode"]').value = 'read-write';
       permissionChoices[1].value = 'admin';
       await schemaForm.onsubmit({ preventDefault() {} });
       checks.invalidEnumListValueRefused = window.calls.length === 2 && schemaFeedback.textContent.includes('invalid listed option');
       const numericForm = renderPluginComponentTree({
         type: 'form',
         operation: 'set_limit',
         fields: [{ name: 'limit', label: 'Item limit', type: 'number', value: 5 }],
       }, 'fixture.schema');
       document.body.append(numericForm);
       const numericInput = numericForm.querySelector('input[type="number"]');
       const numericFeedback = numericForm.querySelector('.plugin-component-feedback');
       numericInput.value = '';
       await numericForm.onsubmit({ preventDefault() {} });
       checks.emptyNumberFocusesAndIdentifiesInvalidField =
         document.activeElement === numericInput &&
         numericInput.getAttribute('aria-invalid') === 'true' &&
         numericInput.getAttribute('aria-describedby') === numericFeedback.id &&
         numericFeedback.textContent === 'Enter a number for Item limit.';
       numericInput.value = '8';
       await numericForm.onsubmit({ preventDefault() {} });
       checks.validNumberClearsInlineError =
         !numericInput.hasAttribute('aria-invalid') &&
         !numericInput.hasAttribute('aria-describedby') &&
         window.calls.at(-1)?.[2]?.limit === 8;
       document.body.dataset.result = Object.values(checks).every(Boolean) ? 'passed' : JSON.stringify(checks);
       document.body.dataset.checks = JSON.stringify(checks);
     };
     window.runFixture();`,
  ].join('\n');
  const htmlPath = join(temporaryDirectory, 'component-tree.html');
  writeFileSync(
    htmlPath,
    `<!doctype html><html><head><meta charset="utf-8"><title>Plugin component test</title></head><body><main id="result"></main><script>${script}</script></body></html>`,
  );

  const result = spawnSync(
    chromium,
    [
      '--headless',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--virtual-time-budget=1000',
      '--dump-dom',
      pathToFileURL(htmlPath).href,
    ],
    { encoding: 'utf8', timeout: 20_000 },
  );
  assert.equal(result.status, 0, result.stderr.slice(-4000));
  assert.match(result.stdout, /data-result="passed"/, result.stdout.slice(-5000));
  console.log(
    'Chromium rendered the plugin component tree and schema-generated typed operation form.',
  );
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
