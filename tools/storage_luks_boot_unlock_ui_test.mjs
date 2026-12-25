#!/usr/bin/env node
// Exercise the boot-unlock manager with an in-memory DOM and provider.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const validationStart = source.indexOf('function validLuksSecretReference(');
const start = source.indexOf('async function renderLuksBootUnlockManager(');
const end = source.indexOf('\nasync function renderVpnProviderSummary(', start);
assert.ok(
  validationStart >= 0 && start > validationStart && end > start,
  'boot-unlock manager exists',
);

class Element {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.dataset = {};
    this.attributes = new Map();
    this.hidden = false;
    this.disabled = false;
    this.required = false;
    this.value = '';
    this.textContent = '';
    this.className = '';
    this.parentElement = null;
  }
  append(...children) {
    for (const child of children) {
      if (child instanceof Element) child.parentElement = this;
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
  closest(selector) {
    for (let parent = this.parentElement; parent; parent = parent.parentElement) {
      if (selector === 'label' && parent.tagName === 'label') return parent;
    }
    return null;
  }
  querySelector(selector) {
    if (selector === 'input') return descendants(this).find((node) => node.tagName === 'input');
    return null;
  }
  focus() {}
  remove() {
    this.parentElement?.replaceChildren(
      ...this.parentElement.children.filter((item) => item !== this),
    );
  }
  replaceWith(replacement) {
    if (!this.parentElement) return;
    const parent = this.parentElement;
    const index = parent.children.indexOf(this);
    parent.children.splice(index, 1, replacement);
    replacement.parentElement = parent;
  }
  get options() {
    return descendants(this).filter((node) => node.tagName === 'option');
  }
  get selectedOptions() {
    return this.options.filter((option) => option.value === this.value);
  }
  dispatchEvent(event) {
    if (event.type === 'change') this.onchange?.(event);
    if (event.type === 'input') this.oninput?.(event);
  }
}

function descendants(node) {
  return node instanceof Element
    ? [node, ...node.children.flatMap((child) => descendants(child))]
    : [];
}

const calls = [];
let confirmResult = true;
const context = vm.createContext({
  document: {
    createElement: (tag) => new Element(tag),
    createTextNode: (text) => text,
  },
  window: { confirm: () => confirmResult },
  ui: {
    element(tag, className) {
      const node = new Element(tag);
      node.className = className;
      return node;
    },
    card(children = [], options = {}) {
      const card = new Element('article');
      card.className = options.className || '';
      card.append(...children);
      return card;
    },
    textField(label, name, options = {}) {
      const field = new Element('label');
      field.append(label);
      const input = new Element('input');
      input.name = name;
      input.required = Boolean(options.required);
      input.placeholder = options.placeholder || '';
      field.append(input);
      return field;
    },
    button(label) {
      const button = new Element('button');
      button.textContent = label;
      return button;
    },
    alert(message, options = {}) {
      const alert = new Element('div');
      alert.textContent = message;
      alert.className = options.variant === 'success' ? 'ui-alert--success' : '';
      return alert;
    },
    emptyState(title, detail) {
      const state = new Element('div');
      state.textContent = `${title} ${detail}`;
      return state;
    },
  },
  pluginOperation: async (_plugin, operation, input) => {
    calls.push({ operation, input });
    if (operation === 'list') return [{ id: 'vdb', identity: '253:16', size_bytes: 1024 }];
    return {};
  },
  displayBytes: (value) => `${value} bytes`,
  errorMessage: (error) => error.message,
  toast: () => {},
});
vm.runInContext(
  `${source.slice(validationStart, start)}\n${source.slice(start, end)}\nthis.renderBootUnlock = renderLuksBootUnlockManager;`,
  context,
);

const root = new Element('main');
const operations = [{ id: 'enable_boot_unlock' }, { id: 'disable_boot_unlock' }];
await context.renderBootUnlock(operations, root);
const all = descendants(root);
const section = all.find((node) => node.tagName === 'article');
assert.ok(section, 'boot-unlock section renders');
const form = descendants(section).find((node) => node.tagName === 'form');
const selects = descendants(form).filter((node) => node.tagName === 'select');
const device = selects[0];
const action = selects[1];
const managed = descendants(form).filter((node) => ['input', 'select'].includes(node.tagName));
const [, , mount, secret, fsUuid, filesystem, confirmation] = managed;
assert.deepEqual(
  device.options.map((option) => option.value),
  ['', 'vdb'],
);
const actionCallStart = calls.length;

device.value = 'vdb';
device.dispatchEvent({ type: 'change' });
action.value = 'enable_boot_unlock';
action.dispatchEvent({ type: 'change' });
mount.value = 'encrypted-media';
mount.dispatchEvent({ type: 'input' });
secret.value = 'boot-key-ref';
fsUuid.value = '00000000-0000-4000-8000-000000000001';
filesystem.value = 'btrfs';
confirmation.value = 'wrong';
assert.equal(secret.required, true);
assert.equal(
  confirmation.placeholder,
  'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media',
);

let prevented = false;
mount.value = '   ';
confirmation.value = 'ENABLE LUKS BOOT UNLOCK  ON /dev/vdb MOUNT ';
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(calls.length, actionCallStart, 'blank mount id never calls provider');
mount.value = 'encrypted-media';
mount.dispatchEvent({ type: 'input' });

fsUuid.value = '   ';
confirmation.value = 'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media';
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(calls.length, actionCallStart, 'blank filesystem UUID never calls provider');
fsUuid.value = '00000000-0000-4000-8000-000000000001';

secret.value = 'invalid reference';
confirmation.value = 'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media';
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(calls.length, actionCallStart, 'invalid SecretStore reference never calls provider');
secret.value = 'boot-key-ref';
confirmation.value = 'wrong';
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(prevented, true);
assert.equal(calls.length, actionCallStart, 'bad confirmation never calls provider');

confirmation.value = 'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media';
confirmResult = false;
await form.onsubmit({ preventDefault() {} });
assert.equal(calls.length, actionCallStart, 'cancelled confirmation never calls provider');

confirmResult = true;
await form.onsubmit({ preventDefault() {} });
assert.equal(
  JSON.stringify(calls[actionCallStart]),
  JSON.stringify({
    operation: 'enable_boot_unlock',
    input: {
      device: '/dev/vdb',
      device_identity: '253:16',
      mount_id: 'encrypted-media',
      confirmation: 'ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media',
      secret_key: 'boot-key-ref',
      filesystem_uuid: '00000000-0000-4000-8000-000000000001',
      filesystem: 'btrfs',
    },
  }),
);

action.value = 'disable_boot_unlock';
action.dispatchEvent({ type: 'change' });
assert.equal(secret.closest('label').hidden, true);
assert.equal(secret.required, false);
confirmation.value = 'DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media';
await form.onsubmit({ preventDefault() {} });
assert.equal(calls.length, actionCallStart + 2);
assert.equal(
  JSON.stringify(calls[actionCallStart + 1]),
  JSON.stringify({
    operation: 'disable_boot_unlock',
    input: {
      device: '/dev/vdb',
      device_identity: '253:16',
      mount_id: 'encrypted-media',
      confirmation: 'DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media',
    },
  }),
);
console.log('LUKS boot-unlock UI/provider mock checks passed');
