#!/usr/bin/env node
// Verify classic host controls and target-bound node power handoff behavior.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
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
  setAttribute(name, value) {
    this[name] = value;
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
const classicPrompts = ['incorrect', 'REBOOT THIS HOST', 'POWER OFF THIS HOST'];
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
  window: { prompt: () => classicPrompts.shift() },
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
assert.equal(classicCalls.length, 0, 'non-exact confirmation does not invoke power');
await buttons[0].onclick();
assert.deepEqual(JSON.parse(JSON.stringify(classicCalls[0])), [
  'system.core',
  'reboot',
  { confirmation: 'REBOOT THIS HOST' },
]);
await buttons[1].onclick();
assert.equal(buttons[1].disabled, false, 'an ACL denial leaves a denied action retryable');
assert.deepEqual(notices, [
  'Confirmation did not match; no action was sent.',
  'Server restart scheduled',
  'power.shutdown denied',
]);

const nodeModeCalls = [];
const prompts = ['REBOOT node-b', 'REBOOT NODE node-b', 'SHUT DOWN NODE node-b'];
let requestCounter = 0;
const nodeMode = vm.createContext({
  document: { createElement: (tag) => new ElementStub(tag) },
  visiblePluginIds: new Set(['system.core', 'nodes.core']),
  pluginOperation: async (...args) => {
    nodeModeCalls.push(args);
    if (args[1] === 'status') {
      return {
        configuration: { local_node_id: 'node-a' },
        peers: [
          { node_id: 'node-a', revoked: false },
          { node_id: 'node-b', revoked: false },
          { node_id: 'node-c', revoked: true },
          { node_id: 'node-d', revoked: false },
        ],
        transports: [
          { node_id: 'node-a', configured: true, revoked: false },
          { node_id: 'node-b', configured: true, revoked: false },
          { node_id: 'node-c', configured: true, revoked: false },
          { node_id: 'node-d', configured: false, revoked: false },
        ],
      };
    }
    if (args[1] === 'remote_reboot') throw new Error('403 ACL denied');
    if (args[1] === 'remote_shutdown') throw new Error('403 request replayed');
    return { scheduled: 'poweroff', node_id: args[2].node_id };
  },
  crypto: {
    randomUUID: () =>
      ++requestCounter === 1
        ? '00000000-0000-4000-8000-000000000001'
        : '00000000-0000-4000-8000-000000000002',
  },
  window: { prompt: () => prompts.shift() },
  errorMessage: (error) => error.message,
  toast: (message) => notices.push(message),
});
vm.runInContext(`${app.slice(start, end)}\nthis.render = renderServerPower;`, nodeMode);
const nodeRoot = new ElementStub();
await nodeMode.render(nodeRoot);
const nodeSection = nodeRoot.children[0];
const targetSelect = nodeSection.children[2].children[0];
assert.deepEqual(
  targetSelect.children.map((option) => option.value),
  ['', 'node-b'],
  'only non-revoked peers with a configured transport can be selected',
);
const nodeButtons = nodeSection.children[3].children;
assert.deepEqual(
  nodeButtons.map((button) => button.textContent),
  ['Restart node', 'Shut down node'],
  'node mode exposes target-specific remote power actions',
);
targetSelect.value = 'node-b';
targetSelect.onchange();
await nodeButtons[0].onclick();
assert.equal(nodeModeCalls.length, 1, 'a non-exact confirmation sends no operation');
await nodeButtons[0].onclick();
assert.deepEqual(JSON.parse(JSON.stringify(nodeModeCalls[1])), [
  'nodes.core',
  'remote_reboot',
  {
    node_id: 'node-b',
    request_id: '00000000-0000-4000-8000-000000000001',
    confirmation: 'REBOOT NODE node-b',
  },
]);
await nodeButtons[1].onclick();
assert.deepEqual(JSON.parse(JSON.stringify(nodeModeCalls[2])), [
  'nodes.core',
  'remote_shutdown',
  {
    node_id: 'node-b',
    request_id: '00000000-0000-4000-8000-000000000002',
    confirmation: 'SHUT DOWN NODE node-b',
  },
]);
assert.equal(nodeButtons[0].disabled, false, 'a denied request remains retryable');
assert.equal(nodeButtons[1].disabled, false, 'a replay rejection remains retryable');
assert.equal(
  nodeModeCalls.some(([plugin]) => plugin === 'system.core'),
  false,
);
assert.deepEqual(notices.slice(-2), ['403 ACL denied', '403 request replayed']);

console.log('Classic and node-targeted power ACL UI contracts passed.');
