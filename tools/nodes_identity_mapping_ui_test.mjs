#!/usr/bin/env node
// Exercise the guided Nodes identity mapping UI without invoking the real API.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const signature = 'async function renderNodeIdentityMappings(';
const start = app.indexOf(signature);
assert.ok(start >= 0, 'Nodes identity mapping renderer exists');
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
assert.ok(end > start, 'Nodes identity mapping renderer is complete');
assert.match(
  app,
  /if \(pluginId === 'nodes\.core'\)\s*\{\s*await renderNodeIdentityMappings\(host\);/,
  'the dedicated identity mapping manager is integrated into the Nodes page',
);

class ElementStub {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.value = '';
  }
  append(...children) {
    for (const child of children) child.parent = this;
    this.children.push(...children);
  }
  setAttribute(name, value) {
    this[name] = value;
  }
  replaceChildren(...children) {
    this.children = children;
  }
  replaceWith(replacement) {
    if (!this.parent) return;
    const index = this.parent.children.indexOf(this);
    if (index >= 0) {
      replacement.parent = this.parent;
      this.parent.children[index] = replacement;
    }
  }
  get lastChild() {
    return this.children.at(-1);
  }
  querySelector(selector) {
    const id = selector.startsWith('#') ? selector.slice(1) : null;
    if (id && this.id === id) return this;
    for (const child of this.children) {
      const match = child.querySelector?.(selector);
      if (match) return match;
    }
    return null;
  }
  querySelectorAll(selector) {
    const matches = [];
    for (const child of this.children) {
      if (selector === 'button' && child.tagName === 'button') matches.push(child);
      matches.push(...(child.querySelectorAll?.(selector) || []));
    }
    return matches;
  }
}

const peerId = 'node-peer';
const localNodeId = 'node-local';
const sourceId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const targetId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const disabledId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const initialMapping = {
  issuer_node_id: peerId,
  source_subject_id: sourceId,
  issuer_identity_public_key: 'not displayed',
  target_user_id: targetId,
};
const activeUser = {
  id: targetId,
  username: 'local-alice',
  display_name: 'Local Alice',
  enabled: true,
};
const disabledUser = {
  id: disabledId,
  username: 'disabled-user',
  display_name: 'Disabled User',
  enabled: false,
};

function createContext({ denyMappingList = false, denyUsers = false, failPostOnce = false } = {}) {
  const calls = [];
  let mappings = [initialMapping];
  let shouldFailPost = failPostOnce;
  const context = vm.createContext({
    document: { createElement: (tag) => new ElementStub(tag) },
    pluginOperation: async (...args) => {
      calls.push(['plugin', ...args]);
      if (args[1] === 'status') {
        return {
          configuration: { local_node_id: localNodeId },
          peers: [
            { node_id: localNodeId, revoked: false },
            { node_id: peerId, revoked: false },
            { node_id: 'revoked-peer', revoked: true },
          ],
        };
      }
      if (args[1] === 'list_remote_user_mappings') {
        if (denyMappingList) {
          const error = new Error('nodes.manage denied');
          error.status = 403;
          throw error;
        }
        return mappings;
      }
      throw new Error(`unexpected nodes operation ${args[1]}`);
    },
    json: async (url, options = {}) => {
      calls.push(['http', url, options]);
      if (url === '/api/v1/users' && !options.method) {
        if (denyUsers) {
          const error = new Error('users.manage denied');
          error.status = 403;
          throw error;
        }
        return [activeUser, disabledUser];
      }
      if (url === '/api/v1/nodes/identity-mappings' && options.method === 'POST') {
        if (shouldFailPost) {
          shouldFailPost = false;
          const error = new Error('temporary server failure');
          error.status = 503;
          throw error;
        }
        const body = JSON.parse(options.body);
        mappings = [
          ...mappings.filter(
            (mapping) =>
              mapping.issuer_node_id !== body.issuer_node_id ||
              mapping.source_subject_id !== body.source_subject_id,
          ),
          {
            issuer_node_id: body.issuer_node_id,
            source_subject_id: body.source_subject_id,
            target_user_id: body.target_user_id,
          },
        ];
        return { mapped: true };
      }
      if (url.startsWith('/api/v1/nodes/identity-mappings/') && options.method === 'DELETE') {
        const [issuer, source] = url.split('/').slice(-2);
        mappings = mappings.filter(
          (mapping) =>
            mapping.issuer_node_id !== decodeURIComponent(issuer) ||
            mapping.source_subject_id !== decodeURIComponent(source),
        );
        return { removed: true };
      }
      throw new Error(`unexpected HTTP request ${options.method || 'GET'} ${url}`);
    },
    ui: {
      button: (label) => {
        const button = new ElementStub('button');
        button.textContent = label;
        return button;
      },
      alert: (message) => {
        const alert = new ElementStub('p');
        alert.textContent = message;
        return alert;
      },
    },
    errorMessage: (error, fallback) => error.message || fallback,
    window: { confirm: () => true },
  });
  vm.runInContext(`${app.slice(start, end)}\nthis.render = renderNodeIdentityMappings;`, context);
  return {
    context,
    calls,
    get mappings() {
      return mappings;
    },
  };
}

function flattenText(node) {
  return [node.textContent || '', ...node.children.map(flattenText)].join(' ');
}

const manager = createContext({ failPostOnce: true });
const root = new ElementStub();
await manager.context.render(root);
assert.equal(root.children.length, 1);
let section = root.children[0];
assert.equal(section.id, 'nodes-identity-mappings');
const form = section.children.find((child) => child.tagName === 'form');
const [issuerField, sourceField, localField, saveButton] = form.children;
const issuerSelect = issuerField.children[0];
const sourceInput = sourceField.children[0];
const localSelect = localField.children[0];
assert.deepEqual(
  issuerSelect.children.map((option) => option.value),
  ['', peerId],
  'only active enrolled peers are eligible mapping issuers',
);
assert.equal(sourceInput.name, 'source_subject_id');
assert.deepEqual(
  localSelect.children.map((option) => option.value),
  ['', targetId],
  'the local account selector includes enabled users only',
);
assert.match(flattenText(section), /Source UUID aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/);
assert.doesNotMatch(flattenText(section), /not displayed|source username/i);

issuerSelect.value = peerId;
localSelect.value = targetId;
sourceInput.value = 'not-a-uuid';
await form.onsubmit({ preventDefault() {} });
assert.equal(
  manager.calls.some(
    ([kind, url, options]) =>
      kind === 'http' && url === '/api/v1/nodes/identity-mappings' && options.method === 'POST',
  ),
  false,
  'invalid source UUIDs never reach the API',
);
sourceInput.value = sourceId;
await form.onsubmit({ preventDefault() {} });
assert.match(flattenText(form), /temporary server failure/);
assert.equal(saveButton.disabled, false, 'a failed request can be retried');
await form.onsubmit({ preventDefault() {} });
const createCall = manager.calls.find(
  ([kind, url, options]) =>
    kind === 'http' && url === '/api/v1/nodes/identity-mappings' && options.method === 'POST',
);
assert.ok(createCall, 'creating a mapping uses the protected POST endpoint');
assert.deepEqual(JSON.parse(createCall[2].body), {
  issuer_node_id: peerId,
  source_subject_id: sourceId,
  target_user_id: targetId,
});
assert.equal(Object.hasOwn(JSON.parse(createCall[2].body), 'username'), false);
assert.equal(root.children.length, 1, 'refresh replaces the existing mapping section');
section = root.children[0];
assert.match(flattenText(section), /Local Alice \(local-alice\)/);

const removeButton = section
  .querySelectorAll('button')
  .find((button) => button.textContent === 'Remove mapping');
assert.ok(removeButton);
await removeButton.onclick();
assert.ok(
  manager.calls.some(
    ([kind, url, options]) =>
      kind === 'http' &&
      url === `/api/v1/nodes/identity-mappings/${peerId}/${sourceId}` &&
      options.method === 'DELETE',
  ),
  'removing a mapping uses its issuer and source UUID route',
);
assert.match(flattenText(root.children[0]), /No peer identity mappings/);

const denied = createContext({ denyMappingList: true });
const deniedRoot = new ElementStub();
await denied.context.render(deniedRoot);
assert.match(flattenText(deniedRoot), /requires nodes\.manage/);
assert.equal(
  deniedRoot.querySelector('form'),
  null,
  'users without nodes.manage cannot see the mapping mutation form',
);
assert.equal(
  denied.calls.some(([kind, , operation]) => kind === 'plugin' && operation === 'map_remote_user'),
  false,
  'the UI does not fall back to generic username mapping operations',
);

const uuidFallback = createContext({ denyUsers: true });
const fallbackRoot = new ElementStub();
await uuidFallback.context.render(fallbackRoot);
const fallbackForm = fallbackRoot.children[0].children.find((child) => child.tagName === 'form');
const localUuidInput = fallbackForm.children[2].children.find((child) => child.tagName === 'input');
assert.equal(localUuidInput.tagName, 'input');
assert.match(localUuidInput.pattern, /[0-9a-fA-F]/);
assert.match(flattenText(fallbackForm), /enter an enabled local account UUID/);

console.log('Nodes identity mapping UI workflow and nodes.manage gate passed.');
