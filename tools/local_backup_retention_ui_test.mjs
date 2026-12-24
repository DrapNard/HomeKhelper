#!/usr/bin/env node
// Confirm local retention changes that can prune completed backup versions.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('function backupEditor(');
const end = source.indexOf('async function renderBackupsManager(', start);
assert.ok(start >= 0 && end > start, 'backup editor source exists');

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
  }
  append(...children) {
    for (const child of children) {
      if (child instanceof Element) child.parent = this;
      this.children.push(child);
    }
  }
  replaceChildren(...children) {
    this.children = [];
    this.append(...children);
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
}

function descendants(node) {
  return [node, ...node.children.flatMap((child) => (child instanceof Element ? descendants(child) : []))];
}

class FormDataFixture {
  constructor(form) {
    this.values = new Map();
    for (const input of descendants(form).filter((child) => child.tagName === 'input')) {
      this.values.set(input.name, input.type === 'checkbox' ? (input.checked ? 'on' : null) : input.value);
    }
  }
  get(name) {
    return this.values.get(name) ?? null;
  }
}

const confirmations = [];
const apiCalls = [];
const context = vm.createContext({
  FormData: FormDataFixture,
  document: {
    createElement: (tagName) => new Element(tagName),
    createTextNode: (value) => value,
  },
  window: {
    confirm: (message) => {
      confirmations.push(message);
      return false;
    },
  },
  ui: {
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.disabled = Boolean(options.disabled);
      button.onclick = options.onClick;
      return button;
    },
  },
  managerTextField(labelText, name, value = '', options = {}) {
    const label = new Element('label');
    label.textContent = labelText;
    const input = new Element('input');
    input.name = name;
    input.value = String(value);
    input.type = options.type || 'text';
    input.checked = Boolean(options.checked);
    label.append(input);
    return label;
  },
  pluginOperation: async (plugin, operation, input) => {
    apiCalls.push({ plugin, operation, input });
  },
  applyAppsFormPrimitives: () => {},
  toast: () => {},
  errorMessage: (error) => String(error?.message || error),
  renderBackupsManager: async () => {},
  renderPluginError: () => {},
});

vm.runInContext(source.slice(start, end), context);

const existing = {
  id: 'documents',
  name: 'Documents',
  source: 'files/documents',
  destination: 'documents',
  enabled: true,
  keep_versions: 5,
};
const root = new Element('main');
context.backupEditor(root, existing);
let form = descendants(root).find((element) => element.tagName === 'form');
let retention = descendants(form).find((element) => element.name === 'keep_versions');
retention.value = '3';
await form.onsubmit({ preventDefault() {} });
assert.equal(confirmations.length, 1, 'a more destructive retention setting requires confirmation');
assert.match(confirmations[0], /newest 3 local versions/);
assert.match(confirmations[0], /No versions are deleted now/);
assert.equal(apiCalls.length, 0, 'declining the retention warning saves nothing');

context.window.confirm = (message) => {
  confirmations.push(message);
  return true;
};
await form.onsubmit({ preventDefault() {} });
assert.equal(apiCalls.length, 1);
assert.equal(apiCalls[0].plugin, 'backup.core');
assert.equal(apiCalls[0].operation, 'upsert');
assert.equal(apiCalls[0].input.keep_versions, 3);

context.backupEditor(root, existing);
form = descendants(root).find((element) => element.tagName === 'form');
retention = descendants(form).find((element) => element.name === 'keep_versions');
retention.value = '10';
await form.onsubmit({ preventDefault() {} });
assert.equal(confirmations.length, 2, 'increasing the retained history does not add a pruning prompt');
assert.equal(apiCalls.length, 2);
assert.equal(apiCalls[1].input.keep_versions, 10);

console.log('Local backup retention confirmation checks passed');
