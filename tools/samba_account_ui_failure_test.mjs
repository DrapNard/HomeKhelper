#!/usr/bin/env node
// Exercise the Samba account UI retry path without a server or filesystem changes.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const shareUi = source.slice(
  source.indexOf('function shareEditor('),
  source.indexOf('function backupEditor('),
);
assert.ok(shareUi.includes('function renderSharesManager(root)'), 'shares UI source is available');

class TestElement {
  constructor(tagName = 'section') {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.textContent = '';
    this.disabled = false;
    this.hidden = false;
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }
}

const messages = [];
const requests = [];
let failuresRemaining = 1;
const context = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  ui: {
    button(label, options = {}) {
      const button = new TestElement('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.onclick = options.onClick;
      return button;
    },
  },
  managerHeading: () => new TestElement('header'),
  managerTextField: (label, name) => {
    const field = new TestElement('label');
    field.name = name;
    field.textContent = label;
    return field;
  },
  pluginOperation: async (plugin, operation, input) => {
    requests.push({ plugin, operation, input });
    if (operation === 'list') return [];
    if (operation === 'list_samba_accounts') {
      return [{ username: 'family', password_secret_key: 'family-samba', enabled: true }];
    }
    if (operation === 'provision_samba_account' && failuresRemaining > 0) {
      failuresRemaining -= 1;
      throw new Error('privileged Samba helper is unavailable');
    }
    if (operation === 'provision_samba_account') return { applied: true };
    throw new Error(`unexpected Samba UI operation: ${operation}`);
  },
  toast: (message) => messages.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
  FormData: class {
    constructor() {}
    get() {
      return '';
    }
  },
});

vm.runInContext(shareUi, context);
const root = new TestElement();
await context.renderSharesManager(root);

const elements = [];
const collect = (element) => {
  if (!(element instanceof TestElement)) return;
  elements.push(element);
  for (const child of element.children) collect(child);
};
collect(root);
const applyButton = elements.find((element) => element.textContent === 'Create or apply password');
assert.ok(applyButton, 'configured Samba account exposes its apply action');

await applyButton.onclick();
assert.equal(applyButton.disabled, false, 'failed apply leaves the action available for retry');
assert.deepEqual(messages, ['privileged Samba helper is unavailable']);

await applyButton.onclick();
assert.equal(applyButton.disabled, false, 'successful retry also leaves the action usable');
assert.deepEqual(messages, [
  'privileged Samba helper is unavailable',
  'Samba account password applied',
]);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(
      requests.filter((request) => request.operation === 'provision_samba_account'),
    ),
  ),
  [
    {
      plugin: 'shares.core',
      operation: 'provision_samba_account',
      input: { username: 'family' },
    },
    {
      plugin: 'shares.core',
      operation: 'provision_samba_account',
      input: { username: 'family' },
    },
  ],
  'retry repeats the same account operation without exposing password material',
);

console.log('Samba account UI failure and retry flow passed.');
