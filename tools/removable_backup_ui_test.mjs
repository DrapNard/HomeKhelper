#!/usr/bin/env node
// Exercise removable-backup plan editing and guard its operation contract without a server/device.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const between = (startText, endText) => {
  const start = source.indexOf(startText);
  const end = source.indexOf(endText, start);
  assert.ok(start >= 0 && end > start, `expected source section: ${startText}`);
  return source.slice(start, end);
};

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.value = '';
    this.textContent = '';
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.readOnly = false;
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
  querySelectorAll() {
    return [];
  }
  focus() {
    this.focused = true;
  }
}

function descendants(node) {
  return [
    node,
    ...node.children.flatMap((child) => (child instanceof Element ? descendants(child) : [])),
  ];
}

const requests = [];
let confirmResult = true;
let confirmCount = 0;
const context = vm.createContext({
  document: { createElement: (name) => new Element(name), createTextNode: (text) => text },
  window: {
    confirm: () => {
      confirmCount += 1;
      return confirmResult;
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
  FormData: class {
    constructor(form) {
      this.form = form;
    }
    get(name) {
      const field = descendants(this.form).find((element) => element.name === name);
      if (!field) return null;
      if (field.type === 'checkbox') return field.checked ? 'on' : null;
      return field.value;
    }
  },
  pluginOperation: async (...args) => {
    requests.push(args);
    return {};
  },
  applyAppsFormPrimitives(form) {
    assert.equal(form.tagName, 'form');
  },
  managerTextField(labelText, name, value = '', options = {}) {
    const label = new Element('label');
    label.className = 'field-label ui-field';
    label.textContent = labelText;
    const input = new Element(options.multiline ? 'textarea' : 'input');
    input.name = name;
    input.value = value;
    input.readOnly = Boolean(options.readOnly);
    input.required = Boolean(options.required);
    input.pattern = options.pattern;
    label.append(input);
    return label;
  },
  renderRemovableBackupsManager: async () => {},
  toast: () => {},
  errorMessage: (error) => String(error?.message || error),
});

vm.runInContext(
  between(
    'function validRemovablePlanIdentifier(',
    'async function renderRemovableBackupsManager(',
  ),
  context,
);
vm.runInContext(
  between('function removableBackupPlanEditor(', 'async function renderRemovableBackupsManager('),
  context,
);

const root = new Element('main');
context.removableBackupPlanEditor(root);
const form = descendants(root).find((element) => element.tagName === 'form');
assert.ok(form, 'plan editor renders a form');
const fields = (name) => descendants(form).find((element) => element.name === name);
fields('id').value = 'usb-documents';
fields('name').value = 'USB Documents';
fields('mount_id').value = 'usb1';
fields('source').value = '/etc';
fields('destination').value = 'backups/documents';
fields('keep_versions').value = '5';
fields('enabled').checked = true;
let prevented = false;
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(prevented, true);
assert.equal(requests.length, 0, 'absolute source paths must be rejected before the API call');
assert.match(
  descendants(form).find((element) => element.attributes.get('role') === 'alert').textContent,
  /relative managed path/i,
);

fields('source').value = 'files/documents/2026';
await form.onsubmit({ preventDefault() {} });
assert.equal(requests.length, 1, 'a valid plan is saved using the declared upsert operation');
assert.equal(
  JSON.stringify(requests[0]),
  JSON.stringify([
    'backup.removable',
    'upsert',
    {
      id: 'usb-documents',
      name: 'USB Documents',
      mount_id: 'usb1',
      source: 'files/documents/2026',
      destination: 'backups/documents',
      enabled: true,
      keep_versions: 5,
    },
  ]),
);

const existing = {
  id: 'usb-documents',
  name: 'USB Documents',
  mount_id: 'usb1',
  source: 'files/documents/2026',
  destination: 'backups/documents',
  enabled: true,
  keep_versions: null,
};
const previousConfirmResult = confirmResult;
confirmResult = false;
context.removableBackupPlanEditor(root, existing);
const editForm = descendants(root).find((element) => element.tagName === 'form');
for (const [name, value] of Object.entries({
  id: existing.id,
  name: existing.name,
  mount_id: existing.mount_id,
  source: existing.source,
  destination: existing.destination,
  keep_versions: '3',
})) {
  descendants(editForm).find((element) => element.name === name).value = value;
}
descendants(editForm).find((element) => element.name === 'enabled').checked = true;
const confirmationsBeforeRetention = confirmCount;
await editForm.onsubmit({ preventDefault() {} });
assert.equal(confirmCount, confirmationsBeforeRetention + 1, 'new retention is confirmed');
assert.equal(requests.length, 1, 'cancelled retention changes do not update the plan');
confirmResult = previousConfirmResult;

const manager = between(
  'async function renderRemovableBackupsManager(',
  'async function renderSftpBackupsManager(',
);
for (const operation of ['list', 'upsert', 'remove', 'run', 'list_versions', 'verify', 'restore']) {
  assert.ok(
    source.includes(`'backup.removable', '${operation}'`) ||
      manager.includes(`'backup.removable', '${operation}'`),
    `dedicated UI uses the declared ${operation} operation`,
  );
}
assert.ok(manager.includes('overwrite: false'));
assert.ok(manager.includes('Stored versions on the drive will remain'));
console.log('Removable backup plan editor and operation wiring checks passed');
