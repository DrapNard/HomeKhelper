#!/usr/bin/env node
// Exercise the allowlisted plugin component result path with a DOM-shaped local fixture.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const slice = (startNeedle, endNeedle) => {
  const start = source.indexOf(startNeedle);
  const end = source.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `source includes ${startNeedle}`);
  return source.slice(start, end);
};

class ElementFixture {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.classList = { add() {}, remove() {}, toggle() {} };
    this.disabled = false;
    this.value = '';
    this.checked = false;
    this.listeners = new Map();
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node && typeof node === 'object') node.parentNode = this;
    }
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    for (const node of nodes) {
      if (node && typeof node === 'object') node.parentNode = this;
    }
    this.children = nodes;
  }
  remove() {
    if (this.parentNode) {
      this.parentNode.children = this.parentNode.children.filter((child) => child !== this);
      this.parentNode = null;
    }
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  addEventListener(name, callback) {
    this.listeners.set(name, callback);
  }
  emit(name) {
    this.listeners.get(name)?.({ target: this });
  }
  focus() {
    this.focused = true;
  }
}

const operationCalls = [];
let rejectOperation = false;
const context = vm.createContext({
  TextEncoder,
  document: {
    createElement: (tagName) => new ElementFixture(tagName),
    createTextNode: (text) => ({
      tagName: '#TEXT',
      nodeType: 3,
      textContent: String(text),
      children: [],
    }),
  },
  window: { confirm: () => true },
  humanizeField: (value) => value.replaceAll('_', ' '),
  errorMessage: (error, fallback) => error?.message || fallback,
  ui: {
    alert: (message) => {
      const node = new ElementFixture('p');
      node.textContent = message;
      return node;
    },
  },
  toast: () => {},
  pluginOperation: async (...call) => {
    operationCalls.push(call);
    if (rejectOperation) throw new Error('Provider denied the request.');
    return {
      component_tree: {
        type: 'table',
        columns: ['State'],
        rows: [['<script>kept as text</script>']],
      },
    };
  },
});

const helpers = slice('function simpleOperationExample(', 'function sanitizePluginComponentTree(');
const sanitizer = slice(
  'function sanitizePluginComponentTree(',
  'function renderPluginComponentTree(',
);
const renderer = slice('function renderPluginComponentTree(', 'function appendOperationResult(');
const resultAppender = slice(
  'function appendOperationResult(',
  'function renderCleanOperationEditor(',
);
const schemaRenderer = slice(
  'function pluginOperationSchemaFields(',
  'function renderCleanOperationEditor(',
);
vm.runInContext(
  `${helpers}\n${sanitizer}\n${renderer}\n${resultAppender}\n${schemaRenderer}`,
  context,
);

const untrustedText = '<img src=x onerror=alert(1)>';
const tree = context.renderPluginComponentTree(
  {
    type: 'stack',
    children: [
      { type: 'text', text: untrustedText, html: true },
      {
        type: 'button',
        label: 'Refresh status',
        operation: 'refresh_status',
        input: { scope: 'summary' },
        onclick: 'alert(1)',
      },
    ],
  },
  'fixture.health',
);
assert.equal(tree.children[0].textContent, untrustedText);
assert.equal(tree.children[0].tagName, 'P');
assert.equal('innerHTML' in tree.children[0], false);
const actionHost = tree.children[1];
const button = actionHost.children[0];
const feedback = actionHost.children[1];
assert.equal(button.textContent, 'Refresh status');
assert.equal(feedback.attributes.role, 'status');
assert.equal(feedback.attributes['aria-live'], 'polite');
await button.onclick();
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls[0])), [
  'fixture.health',
  'refresh_status',
  { scope: 'summary' },
]);
assert.equal(feedback.children[0].tagName, 'TABLE');
assert.equal(feedback.children[0].children[0].children[0].children[0].textContent, 'State');
assert.equal(feedback.children[0].children[0].children[0].children[0].scope, 'col');
assert.equal(
  feedback.children[0].children[1].children[0].children[0].textContent,
  '<script>kept as text</script>',
);
assert.equal(button.disabled, false);

const failedTree = context.renderPluginComponentTree(
  { type: 'button', label: 'Run check', operation: 'fail_check', input: {} },
  'fixture.health',
);
rejectOperation = true;
await failedTree.children[0].onclick();
assert.equal(failedTree.children[1].attributes.role, 'status');
assert.equal(failedTree.children[1].textContent, 'Provider denied the request.');
assert.equal(failedTree.children[0].disabled, false);

const malformedTarget = new ElementFixture('div');
context.appendOperationResult(
  malformedTarget,
  { component_tree: { type: 'raw_html', html: '<script>bad()</script>' } },
  'fixture.health',
);
assert.equal(malformedTarget.textContent, 'Plugin UI component type is not supported.');
assert.equal(malformedTarget.children.length, 0);

const structuredInput = {
  options: { recursive: true, compression: 'zstd' },
  targets: [{ path: 'data', read_only: false }],
};
assert.equal(context.simpleOperationExample(structuredInput), true);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      context.sanitizePluginComponentTree({
        type: 'button',
        label: 'Mount',
        operation: 'storage.mount',
        input: structuredInput,
      }),
    ),
  ).input,
  structuredInput,
);
assert.equal(context.simpleOperationExample({ values: [[[1]]] }), false);
assert.equal(context.simpleOperationExample({ values: [[1, 2], [3]] }), true);
assert.equal(context.simpleOperationExample({ 'invalid name': true }), false);
let overDeepInput = true;
for (let depth = 0; depth < 5; depth += 1) overDeepInput = { nested: overDeepInput };
assert.equal(context.simpleOperationExample({ input: overDeepInput }), false);

const progress = context.renderPluginComponentTree(
  { type: 'progress', label: 'Storage scan', value: 5, max: 10 },
  'fixture.health',
);
assert.equal(progress.children[1].attributes['aria-label'], 'Storage scan');

const form = context.renderPluginComponentTree(
  {
    type: 'form',
    title: 'Check storage',
    operation: 'check_storage',
    submit_label: 'Run check',
    fields: [{ name: 'volume', label: 'Volume', type: 'text', value: 'main' }],
  },
  'fixture.health',
);
assert.equal(form.children[1].tagName, 'LABEL');
assert.equal(form.children[1].children[0].tagName, 'INPUT');
const formFeedback = form.children.at(-1).children[1];
assert.equal(formFeedback.attributes.role, 'status');
assert.equal(formFeedback.attributes['aria-live'], 'polite');

const numericForm = context.renderPluginComponentTree(
  {
    type: 'form',
    operation: 'set_limit',
    fields: [{ name: 'limit', label: 'Item limit', type: 'number', value: 5 }],
  },
  'fixture.health',
);
const numericInput = numericForm.children[0].children[0];
const numericFeedback = numericForm.children.at(-1).children[1];
numericInput.value = '';
await numericForm.onsubmit({ preventDefault() {} });
assert.equal(numericInput.attributes['aria-invalid'], 'true');
assert.equal(numericInput.attributes['aria-describedby'], numericFeedback.id);
assert.equal(numericInput.focused, true);
numericInput.value = '8';
numericInput.emit('input');
assert.equal(numericInput.attributes['aria-invalid'], undefined);
assert.equal(numericInput.attributes['aria-describedby'], undefined);
assert.equal(
  numericFeedback.textContent,
  '',
  'correcting the field clears its live validation error',
);

const enumSchemaOperation = {
  id: 'set_permissions',
  input_example: { permissions: ['read'] },
  input_schema: {
    type: 'object',
    additionalProperties: false,
    required: ['permissions'],
    properties: {
      permissions: {
        type: 'array',
        items: { type: 'string', enum: ['read', 'write', 'admin'] },
      },
    },
  },
};
const enumEditor = new ElementFixture('section');
const enumFeedback = new ElementFixture('div');
const enumForm = new ElementFixture('form');
context.renderSchemaOperationEditor(
  'fixture.permissions',
  enumSchemaOperation,
  enumEditor,
  enumFeedback,
  enumForm,
  new ElementFixture('button'),
);
const permissionSet = enumForm.children.find((node) => node.tagName === 'FIELDSET');
assert.ok(permissionSet, 'list<enum> must render as an accessible choice group');
const permissionChoices = permissionSet.children
  .filter((node) => node.tagName === 'LABEL')
  .map((label) => label.children[0]);
assert.equal(permissionChoices.length, 3);
assert.ok(permissionChoices.every((choice) => choice.type === 'checkbox'));
assert.equal(permissionChoices[0].checked, true, 'a valid enum-list example selects its option');
permissionChoices[1].checked = true;
await enumForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  permissions: ['read', 'write'],
});
const callsBeforeInvalidChoice = operationCalls.length;
permissionChoices[1].value = 'unlisted';
await enumForm.onsubmit({ preventDefault() {} });
assert.equal(operationCalls.length, callsBeforeInvalidChoice);
assert.match(enumFeedback.children[0].textContent, /invalid listed option/i);
assert.throws(
  () =>
    context.pluginOperationSchemaFields({
      type: 'object',
      additionalProperties: false,
      properties: {
        invalid: { type: 'array', items: { type: 'string', enum: ['same', 'same'] } },
      },
    }),
  /invalid array enum options/i,
);

const nestedSchema = JSON.parse(
  readFileSync(
    new URL('../crates/homekhelper-wasm-sdk/src/nested-input.schema.json', import.meta.url),
    'utf8',
  ),
);
const nestedFields = context.pluginOperationSchemaFields(nestedSchema);
assert.equal(nestedFields[0].type, 'object');
assert.equal(nestedFields[0].required, true);
assert.equal(nestedFields[0].children.find((field) => field.name === 'tls').required, false);
const nestedOperation = {
  id: 'configure_endpoint',
  input_example: { primary: { host: 'node.local', tls: { enabled: true } } },
  input_schema: nestedSchema,
};
const nestedEditor = new ElementFixture('section');
const nestedFeedback = new ElementFixture('div');
const nestedForm = new ElementFixture('form');
context.renderSchemaOperationEditor(
  'fixture.endpoint',
  nestedOperation,
  nestedEditor,
  nestedFeedback,
  nestedForm,
  new ElementFixture('button'),
);
const findByTag = (node, tagName) => {
  if (node.tagName === tagName) return node;
  for (const child of node.children || []) {
    const found = findByTag(child, tagName);
    if (found) return found;
  }
  return null;
};
const groups = [];
const collectGroups = (node) => {
  if (node.className?.split(' ').includes('ui-object-group')) groups.push(node);
  for (const child of node.children || []) collectGroups(child);
};
collectGroups(nestedForm);
assert.equal(
  groups.length,
  4,
  `required and optional nested WIT records render as grouped fields: editor=${nestedEditor.children.length}, form=${nestedForm.children.length}, alert=${nestedEditor.children[0]?.textContent}`,
);
const primaryGroup = groups.find((node) => node.children[0]?.textContent === 'Primary');
const hostInput = primaryGroup.children
  .find((node) => node.tagName === 'LABEL')
  .children.find((node) => node.tagName === 'INPUT');
assert.equal(hostInput.value, 'node.local');
const tlsGroup = primaryGroup.children.find((node) =>
  node.className?.split(' ').includes('ui-object-group'),
);
const tlsInclude = tlsGroup.children[1].children[0];
assert.equal(tlsInclude.checked, true, 'a valid object example enables an optional nested object');
const tlsEnabled = tlsGroup.children[2].children.find((node) => node.tagName === 'INPUT');
assert.equal(tlsEnabled.checked, true);
await nestedForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  primary: { host: 'node.local', tls: { enabled: true } },
});
tlsInclude.checked = false;
await nestedForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  primary: { host: 'node.local' },
});

const endpointArraySchema = {
  type: 'object',
  additionalProperties: false,
  required: ['endpoints'],
  properties: {
    endpoints: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['host', 'port'],
        properties: {
          host: { type: 'string' },
          port: { type: 'integer', format: 'uint16' },
        },
      },
    },
  },
};
const endpointDescriptors = context.pluginOperationSchemaFields(endpointArraySchema);
assert.equal(endpointDescriptors[0].itemChildren.length, 2);
const endpointForm = new ElementFixture('form');
const endpointFeedback = new ElementFixture('div');
context.renderSchemaOperationEditor(
  'fixture.nodes',
  { id: 'set_nodes', input_schema: endpointArraySchema },
  new ElementFixture('section'),
  endpointFeedback,
  endpointForm,
  new ElementFixture('button'),
);
const endpointGroup = endpointForm.children[0];
const addEndpoint = endpointGroup.children.find(
  (node) => node.tagName === 'BUTTON' && node.textContent.startsWith('Add'),
);
assert.ok(addEndpoint, 'arrays of records expose an Add action');
addEndpoint.onclick();
const endpointRow = endpointGroup.children.find(
  (node) => node.className === 'ui-object-array-items',
).children[0];
const controls = [];
const collectControls = (node) => {
  if (['INPUT', 'SELECT', 'TEXTAREA'].includes(node.tagName)) controls.push(node);
  for (const child of node.children || []) {
    if (child && typeof child === 'object') collectControls(child);
  }
};
collectControls(endpointRow);
assert.equal(controls.length, 2);
controls[0].value = 'node.local';
controls[1].value = '8443';
await endpointForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  endpoints: [{ host: 'node.local', port: 8443 }],
});

const matrixSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['matrix'],
  properties: {
    matrix: {
      type: 'array',
      items: { type: 'array', items: { type: 'integer', format: 'uint8' } },
    },
  },
};
const matrixOperation = {
  id: 'apply_matrix',
  input_example: { matrix: [[1, 2], [3]] },
  input_schema: matrixSchema,
};
const matrixEditor = new ElementFixture('section');
const matrixFeedback = new ElementFixture('div');
const matrixForm = new ElementFixture('form');
context.renderSchemaOperationEditor(
  'fixture.matrix',
  matrixOperation,
  matrixEditor,
  matrixFeedback,
  matrixForm,
  new ElementFixture('button'),
);
const matrixGroup = matrixForm.children.find((node) =>
  node.className?.split(' ').includes('ui-nested-array'),
);
assert.ok(matrixGroup, 'list<list<primitive>> gets a guided list editor');
const matrixRows = matrixGroup.children.find((node) =>
  node.className?.split(' ').includes('ui-object-array-items'),
);
assert.equal(matrixRows.children.length, 2, 'nested list examples are rendered');
const firstList = matrixRows.children[0];
const addMatrixItem = firstList.children.find(
  (node) => node.tagName === 'BUTTON' && node.textContent === 'Add item',
);
assert.ok(addMatrixItem);
assert.match(addMatrixItem.getAttribute('aria-label'), /matrix list 1/i);
addMatrixItem.onclick();
const firstListInputs = firstList.children
  .find((node) => node.className?.split(' ').includes('ui-object-array-items'))
  .children.map((row) =>
    row.children
      .find((node) => node.tagName === 'LABEL')
      .children.find((node) => node.tagName === 'INPUT'),
  );
assert.deepEqual(
  firstListInputs.map((control) => control.value),
  ['1', '2', ''],
);
firstListInputs[2].value = '4';
const removeFirstValue = firstList.children
  .find((node) => node.className?.split(' ').includes('ui-object-array-items'))
  .children[0].children.find((node) => node.tagName === 'BUTTON');
removeFirstValue.onclick();
const updatedInputs = firstList.children
  .find((node) => node.className?.split(' ').includes('ui-object-array-items'))
  .children.map((row) =>
    row.children
      .find((node) => node.tagName === 'LABEL')
      .children.find((node) => node.tagName === 'INPUT'),
  );
assert.deepEqual(
  updatedInputs.map((control) => control.value),
  ['2', '4'],
);
const addMatrixList = matrixGroup.children.find(
  (node) => node.tagName === 'BUTTON' && node.textContent === 'Add list',
);
assert.ok(addMatrixList, 'outer list can be extended with a keyboard-accessible button');
addMatrixList.onclick();
const thirdList = matrixRows.children[2];
const addToThirdList = thirdList.children.find(
  (node) => node.tagName === 'BUTTON' && node.textContent === 'Add item',
);
addToThirdList.onclick();
const thirdListInput = thirdList.children
  .find((node) => node.className?.split(' ').includes('ui-object-array-items'))
  .children[0].children.find((node) => node.tagName === 'LABEL')
  .children.find((node) => node.tagName === 'INPUT');
thirdListInput.value = '5';
await matrixForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  matrix: [[2, 4], [3], [5]],
});
const callsBeforeInvalidNestedValue = operationCalls.length;
thirdListInput.value = '256';
await matrixForm.onsubmit({ preventDefault() {} });
assert.equal(operationCalls.length, callsBeforeInvalidNestedValue);
assert.match(matrixFeedback.children[0].textContent, /invalid integer value/i);
thirdListInput.value = '5';
const removeSecondList = matrixRows.children[1].children
  .find((node) => node.tagName === 'LEGEND')
  .children.find((node) => node.tagName === 'BUTTON');
assert.match(removeSecondList.getAttribute('aria-label'), /remove matrix list 2/i);
removeSecondList.onclick();
await matrixForm.onsubmit({ preventDefault() {} });
assert.deepEqual(JSON.parse(JSON.stringify(operationCalls.at(-1)[2])), {
  matrix: [[2, 4], [5]],
});
assert.match(
  thirdList.children.find((node) => node.tagName === 'LEGEND').children[0].textContent,
  /matrix list 2/i,
  'removing a list updates the accessible labels of the remaining lists',
);
assert.throws(
  () =>
    context.pluginOperationSchemaFields({
      type: 'object',
      additionalProperties: false,
      properties: {
        invalid: {
          type: 'array',
          items: { type: 'array', items: { type: 'array', items: { type: 'string' } } },
        },
      },
    }),
  /primitive values/i,
  'a third list layer remains unsupported by the UI schema contract',
);
const charListSchema = {
  type: 'object',
  additionalProperties: false,
  properties: {
    characters: {
      type: 'array',
      items: { type: 'array', items: { type: 'string', format: 'char' } },
    },
  },
};
assert.equal(
  context.pluginOperationSchemaFields(charListSchema)[0].nestedItemFormat,
  'char',
  'WIT char lists remain supported by the schema form',
);

const objectAtDepth = (depth) =>
  depth === 0
    ? { type: 'string' }
    : {
        type: 'object',
        additionalProperties: false,
        required: ['value'],
        properties: { value: objectAtDepth(depth - 1) },
      };
assert.throws(
  () =>
    context.pluginOperationSchemaFields({
      type: 'object',
      additionalProperties: false,
      required: ['nested'],
      properties: { nested: objectAtDepth(5) },
    }),
  /nesting limit/i,
);

console.log('Plugin component tree result, safety, and announcement checks passed');
