#!/usr/bin/env node
// Exercise the SFTP staging recovery UI with an in-memory fake provider.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const editorStart = source.indexOf('function sftpBackupDestinationEditor(');
assert.ok(editorStart >= 0, 'SFTP destination editor exists');
const editorOpen = source.indexOf('{', editorStart);
let editorDepth = 0;
let editorEnd = -1;
for (let index = editorOpen; index < source.length; index += 1) {
  if (source[index] === '{') editorDepth += 1;
  if (source[index] === '}') editorDepth -= 1;
  if (editorDepth === 0) {
    editorEnd = index + 1;
    break;
  }
}
assert.ok(editorEnd > editorStart, 'SFTP destination editor source is complete');

const start = source.indexOf('async function renderSftpBackupsManager(');
assert.ok(start >= 0, 'SFTP backup manager exists');
const open = source.indexOf('{', start);
let depth = 0;
let end = -1;
for (let index = open; index < source.length; index += 1) {
  if (source[index] === '{') depth += 1;
  if (source[index] === '}') depth -= 1;
  if (depth === 0) {
    end = index + 1;
    break;
  }
}
assert.ok(end > start, 'SFTP backup manager source is complete');

class Element {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.attributes = new Map();
    this.hidden = false;
    this.disabled = false;
    this.textContent = '';
    this.value = '';
    this.name = '';
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = [...children];
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
}

function descendants(node) {
  if (!(node instanceof Element)) return [];
  return [node, ...node.children.flatMap((child) => descendants(child))];
}

const calls = [];
let stagingPending = true;
let failRecoveryOnce = true;
let promptPhrase = null;
let savedPlans = [
  {
    id: 'offsite',
    name: 'Offsite',
    host: 'backup.invalid',
    port: 22,
    username: 'backup',
    remote_path: '/home/backups',
    host_fingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    credential_secret_key: 'offsite-key',
    enabled: true,
  },
];
const context = vm.createContext({
  document: {
    createElement: (tag) => new Element(tag),
    createTextNode: (value) => value,
  },
  window: { prompt: () => promptPhrase, confirm: () => true },
  FormData: class {
    constructor(form) {
      this.values = new Map();
      for (const element of descendants(form)) {
        if (element.name)
          this.values.set(
            element.name,
            element.type === 'checkbox' ? (element.checked ? 'on' : null) : element.value,
          );
      }
    }
    get(name) {
      return this.values.get(name) ?? null;
    }
  },
  ui: {
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.onclick = options.onClick;
      button.type = options.type || 'button';
      return button;
    },
    card(children = [], options = {}) {
      const card = new Element('article');
      card.className = options.className || '';
      card.append(...children);
      return card;
    },
    emptyState(title, description) {
      const state = new Element('div');
      state.textContent = `${title} ${description}`;
      return state;
    },
    alert(message) {
      const alert = new Element('p');
      alert.textContent = String(message);
      return alert;
    },
  },
  pluginOperation: async (plugin, operation, input) => {
    calls.push({ plugin, operation, input });
    if (operation === 'list') {
      if (plugin === 'backup.sftp') return [...savedPlans];
      return [];
    }
    if (operation === 'upsert') {
      savedPlans = [input];
      return input;
    }
    if (operation === 'remove') {
      savedPlans = [];
      return { removed: input.id };
    }
    if (operation === 'staging_status') {
      return stagingPending
        ? [
            {
              plan_id: 'offsite',
              version_id: 'version-1730000000-abc123',
              entry_count: 2,
              status: 'recovery_pending',
            },
          ]
        : [];
    }
    if (operation === 'recover_staging') {
      if (failRecoveryOnce) {
        failRecoveryOnce = false;
        throw new Error('SFTP server is temporarily unavailable');
      }
      stagingPending = false;
      return { recovered: true, version_id: input.version_id };
    }
    throw new Error(`unexpected operation ${plugin}.${operation}`);
  },
  errorMessage: (error) => error.message,
  managerTextField(labelText, name, value = '', options = {}) {
    const label = new Element('label');
    label.textContent = labelText;
    const input = new Element(options.type === 'number' ? 'input' : 'input');
    input.name = name;
    input.value = String(value ?? '');
    input.type = options.type || 'text';
    input.pattern = options.pattern;
    input.maxLength = options.maxLength;
    input.readOnly = Boolean(options.readOnly);
    label.append(input);
    return label;
  },
  applyAppsFormPrimitives: () => {},
  renderPluginError: () => {},
  renderUnifiedBackupRestoreWorkspace: async () => {},
  toast: () => {},
});
vm.runInContext(
  `${source.slice(editorStart, editorEnd)}\n${source.slice(start, end)}\nthis.render = renderSftpBackupsManager; this.edit = sftpBackupDestinationEditor;`,
  context,
);

const root = new Element('main');
await context.render(root);
const recoveryButton = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Interrupted transfers',
);
assert.ok(recoveryButton, 'each SFTP plan exposes interrupted-transfer recovery');
await recoveryButton.onclick();
assert.ok(
  calls.some((call) => call.operation === 'staging_status' && call.input.id === 'offsite'),
  'recovery loads path-free status for the selected SFTP plan',
);
assert.ok(
  descendants(root).some((element) => element.textContent.includes('2 staged item(s)')),
  'pending transfer details are presented to the user',
);

const recover = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Clean up partial transfer',
);
assert.ok(recover, 'pending staging exposes a cleanup action');
promptPhrase = 'recover-sftp-staging:version-1730000000-abc123';
await recover.onclick();
assert.equal(recover.disabled, false, 'failed cleanup remains retryable');
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('SFTP server is temporarily unavailable'),
  ),
  'a failed cleanup reports the provider error without hiding the attempt',
);
await recover.onclick();
assert.ok(
  calls.some(
    (call) =>
      call.operation === 'recover_staging' &&
      call.input.confirmation === promptPhrase &&
      call.input.id === 'offsite' &&
      call.input.version_id === 'version-1730000000-abc123',
  ),
  'cleanup sends the exact typed confirmation and plan/version identity',
);
assert.ok(
  descendants(root).some((element) =>
    element.textContent.includes('No interrupted transfer needs recovery'),
  ),
  'cleanup refreshes the status and reports that no staging remains',
);

const addDestination = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === '+ Add destination',
);
assert.ok(addDestination, 'SFTP manager exposes destination creation');
addDestination.onclick();
const createForm = descendants(root).find((element) => element.tagName === 'form');
assert.ok(createForm, 'SFTP destination editor renders a form');
const createFields = descendants(createForm).filter((element) => element.tagName === 'input');
const setField = (name, value) => {
  const field = createFields.find((element) => element.name === name);
  assert.ok(field, `SFTP editor has ${name}`);
  field.value = value;
};
setField('id', 'offsite');
setField('name', 'Offsite');
setField('host', 'backup.invalid');
setField('port', '22');
setField('username', 'backup');
setField('remote_path', '/home/backups');
setField('host_fingerprint', 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
setField('credential_secret_key', 'offsite-key');
const enabledField = createFields.find((element) => element.name === 'enabled');
enabledField.checked = true;
await createForm.onsubmit({ preventDefault() {} });
assert.deepEqual(
  JSON.parse(JSON.stringify(calls.filter((call) => call.operation === 'upsert').at(-1)?.input)),
  {
    id: 'offsite',
    name: 'Offsite',
    host: 'backup.invalid',
    port: 22,
    username: 'backup',
    remote_path: '/home/backups',
    host_fingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    credential_secret_key: 'offsite-key',
    enabled: true,
  },
);
assert.ok(
  !descendants(root).some((element) => /password|private key/i.test(element.type || '')),
  'credentials are stored by reference and never entered into the page',
);

const editDestination = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Edit',
);
assert.ok(editDestination, 'configured SFTP destinations expose editing');
editDestination.onclick();
const editForm = descendants(root).find((element) => element.tagName === 'form');
const editName = descendants(editForm).find((element) => element.name === 'name');
assert.equal(editName.value, 'Offsite', 'editing retains the configured destination details');
editName.value = 'Offsite edited';
await editForm.onsubmit({ preventDefault() {} });
assert.equal(savedPlans[0].name, 'Offsite edited', 'editing persists changed plan details');

const removeDestination = descendants(root).find(
  (element) => element.tagName === 'button' && element.textContent === 'Remove',
);
assert.ok(removeDestination, 'configured SFTP destinations expose removal');
await removeDestination.onclick();
assert.ok(
  calls.some((call) => call.operation === 'remove' && call.input.id === 'offsite'),
  'removal deletes only the saved plan through the provider operation',
);

console.log('SFTP backup staging recovery UI checks passed');
