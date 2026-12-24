#!/usr/bin/env node
// Verify the protected host text editor uses bounded read/write operations on the selected path.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const extensionsStart = source.indexOf('const hostTextFileExtensions = new Set(');
const supportedStart = source.indexOf('function hostTextFileSupported(');
const editorStart = source.indexOf('async function openHostTextFile(');
const editorEnd = source.indexOf('\nfunction hostTextFileCreationForm(', editorStart);
assert.ok(
  extensionsStart >= 0 &&
    supportedStart > extensionsStart &&
    editorStart > supportedStart &&
    editorEnd > editorStart,
);

const nodes = [];
function element(tag) {
  const node = {
    tag,
    children: [],
    attributes: {},
    disabled: false,
    value: '',
    textContent: '',
    append(...children) {
      this.children.push(...children);
    },
    replaceChildren(...children) {
      this.children = children;
    },
    setAttribute(name, value) {
      this.attributes[name] = value;
    },
    focus() {},
    showModal() {
      this.open = true;
    },
    close() {
      this.open = false;
    },
  };
  nodes.push(node);
  return node;
}

const dialog = element('dialog');
const calls = [];
const toasts = [];
let elevationRejected = false;
let fileOperation = async (operation, input) => {
  calls.push({ operation, input });
  return operation === 'read_text'
    ? { content: 'original', bytes: 8 }
    : { bytes: input.content.length };
};
let revoked = false;
let rerendered = false;
const context = vm.createContext({
  document: {
    createElement: element,
    querySelector(selector) {
      assert.equal(selector, '#file-editor-dialog');
      return dialog;
    },
  },
  ui: {
    button(label) {
      const button = element('button');
      button.textContent = label;
      return button;
    },
  },
  hostFilesystemElevationActive: () => true,
  hostFilesystemElevationRejected: () => elevationRejected,
  hostFileOperation: (...args) => fileOperation(...args),
  toast: (message) => toasts.push(message),
  errorMessage: (_, fallback) => fallback,
  clearHostFilesystemElevation: () => {
    revoked = true;
  },
  renderHostFileBrowser: async () => {
    rerendered = true;
  },
  window: { confirm: () => true },
});

vm.runInContext(
  `${source.slice(extensionsStart, editorStart)}\nthis.supportsText = hostTextFileSupported;`,
  context,
);
vm.runInContext(
  `${source.slice(editorStart, editorEnd)}\nthis.openText = openHostTextFile;`,
  context,
);

assert.equal(context.supportsText('sshd_config.conf'), true);
assert.equal(context.supportsText('.bashrc'), true);
assert.equal(context.supportsText('image.png'), false);

await context.openText({}, '/etc/hosts', 'hosts');
assert.equal(dialog.open, true);
assert.equal(calls[0].operation, 'read_text');
assert.equal(calls[0].input.path, '/etc/hosts');
const editor = nodes.find((node) => node.tag === 'textarea');
assert.equal(editor.value, 'original');
editor.value = 'updated text';
editor.oninput();
const save = nodes.find((node) => node.tag === 'button' && node.textContent === 'Save changes');
await save.onclick();
assert.equal(calls[1].operation, 'write_text');
assert.equal(calls[1].input.path, '/etc/hosts');
assert.equal(calls[1].input.content, 'updated text');
assert.equal(toasts.at(-1), 'System file saved');

elevationRejected = true;
fileOperation = async () => {
  throw new Error('elevation token expired');
};
await context.openText({}, '/etc/hosts', 'hosts');
assert.equal(dialog.open, false);
assert.equal(revoked, true);
assert.equal(rerendered, true);
assert.equal(
  toasts.at(-1),
  'Protected host access expired. Confirm your password again to continue.',
);

console.log('Protected host file text editor UI checks passed.');
