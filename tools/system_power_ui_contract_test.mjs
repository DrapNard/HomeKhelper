#!/usr/bin/env node
// Verify classic host power controls and fail-closed behavior in node-managed mode.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const nodePlugin = readFileSync(new URL('../modules/nodes/src/lib.rs', import.meta.url), 'utf8');
const signature = 'async function renderServerPower(';
const start = app.indexOf(signature);
assert.ok(start >= 0, 'server power renderer exists');
const open = app.indexOf('{', start + signature.length);
let depth = 0;
let end = -1;
for (let index = open; index < app.length; index += 1) {
  if (app[index] === '{') depth += 1;
  if (app[index] === '}') depth -= 1;
  if (depth === 0) {
    end = index + 1;
    break;
  }
}
assert.ok(end > start, 'server power renderer is complete');

class ElementStub {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.dataset = {};
  }
  append(...children) {
    this.children.push(...children);
  }
  replaceChildren(...children) {
    this.children = children;
  }
}

const descriptors = [
  { operation: { id: 'reboot', capability: 'power.reboot' } },
  { operation: { id: 'poweroff', capability: 'power.shutdown' } },
];
const classicCalls = [];
const notices = [];
let confirmPower = false;
const classic = vm.createContext({
  document: { createElement: (tag) => new ElementStub(tag) },
  visiblePluginIds: new Set(['system.core']),
  json: async (url) => {
    assert.equal(url, '/api/v1/plugins/system.core/operations');
    return descriptors;
  },
  pluginOperation: async (...args) => {
    classicCalls.push(args);
    if (args[1] === 'poweroff') throw new Error('power.shutdown denied');
  },
  window: { confirm: () => confirmPower },
  errorMessage: (error) => error.message,
  toast: (message) => notices.push(message),
});
vm.runInContext(`${app.slice(start, end)}\nthis.render = renderServerPower;`, classic);

const root = new ElementStub();
await classic.render(root);
const section = root.children[0];
const buttons = section.children.find((child) => child.className === 'ui-inline').children;
assert.deepEqual(
  buttons.map((button) => button.textContent),
  ['Restart server', 'Shut down server'],
  'the classic settings surface exposes enabled system power operations',
);
await buttons[0].onclick();
assert.equal(classicCalls.length, 0, 'cancelled confirmation does not invoke power');
confirmPower = true;
await buttons[0].onclick();
assert.deepEqual(JSON.parse(JSON.stringify(classicCalls[0])), [
  'system.core',
  'reboot',
  { confirmation: 'REBOOT THIS HOST' },
]);
await buttons[1].onclick();
assert.equal(buttons[1].disabled, false, 'an ACL denial leaves a denied action retryable');
assert.deepEqual(notices, ['Server restart scheduled', 'power.shutdown denied']);

const nodeModeCalls = [];
const nodeMode = vm.createContext({
  document: { createElement: (tag) => new ElementStub(tag) },
  visiblePluginIds: new Set(['system.core', 'nodes.core']),
  json: async () => {
    throw new Error('node mode must not discover local power operations');
  },
  pluginOperation: async (...args) => nodeModeCalls.push(args),
  window: { confirm: () => true },
  errorMessage: (error) => error.message,
  toast() {},
});
vm.runInContext(`${app.slice(start, end)}\nthis.render = renderServerPower;`, nodeMode);
const nodeRoot = new ElementStub();
await nodeMode.render(nodeRoot);
assert.match(nodeRoot.children[0].children[2].textContent, /node-targeted power control/);
assert.equal(
  nodeRoot.children[0].children.some((child) => child.className === 'ui-inline'),
  false,
  'node mode does not accidentally power off the UI host as if it were a selected peer',
);
assert.deepEqual(nodeModeCalls, []);
assert.doesNotMatch(
  nodePlugin,
  /\bpoweroff\b|power\.shutdown|power\.reboot/,
  'the current nodes contract has no remote or local power operation to target',
);

console.log('Classic power ACL invocation and node-mode fail-closed UI contract passed.');
