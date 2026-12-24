#!/usr/bin/env node
// Exercise the S3 recovery UI through the real browser request helpers and a loopback-like API fixture.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();

function functionSource(name, nextName) {
  const start = source.indexOf(name);
  const end = source.indexOf(nextName, start);
  assert.ok(start >= 0 && end > start, `expected source section: ${name}`);
  return source.slice(start, end);
}

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.className = '';
    this.textContent = '';
    this.hidden = false;
    this.disabled = false;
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
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter((child) => child !== this);
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
}

function descendants(node) {
  return [node, ...node.children.flatMap((child) => (child instanceof Element ? descendants(child) : []))];
}

const apiCalls = [];
const toasts = [];
let discardAttempts = 0;
let confirmCalls = 0;
const csrfToken = 'session-bound-test-csrf';
const context = vm.createContext({
  Headers,
  document: {
    createElement: (tagName) => new Element(tagName),
    createTextNode: (text) => text,
  },
  sessionStorage: { getItem: (key) => (key === 'homekhelper.csrf' ? csrfToken : null) },
  window: {
    confirm: () => {
      confirmCalls += 1;
      return true;
    },
    prompt: () => null,
  },
  fetch: async (url, options) => {
    assert.equal(options.method, 'POST', 'plugin operations use POST');
    assert.equal(options.credentials, 'same-origin', 'browser cookies stay same-origin');
    assert.equal(options.headers.get('x-csrf-token'), csrfToken, 'browser request includes session CSRF');
    const operation = decodeURIComponent(String(url).split('/').at(-1));
    const input = JSON.parse(options.body);
    apiCalls.push({ operation, input });
    if (operation === 'list') return jsonResponse([{ id: 'offsite', name: 'Offsite', bucket: 'backups' }]);
    if (operation === 'versions') return jsonResponse({ error: 'S3 endpoint is offline' }, 503);
    if (operation === 'staging_status') {
      return jsonResponse([
        {
          staging_id: '0123456789abcdef0123456789abcdef',
          version: 'version-1',
          destination: 'restore-photos',
          state: 'staged',
        },
      ]);
    }
    if (operation === 'discard_staging') {
      discardAttempts += 1;
      if (discardAttempts === 1) return jsonResponse({ error: 'temporary cleanup failure' }, 503);
      return jsonResponse({ discarded: true, staging_id: input.staging_id });
    }
    throw new Error(`unexpected operation ${operation}`);
  },
  ui: {
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.onclick = options.onClick;
      button.disabled = Boolean(options.disabled);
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
  errorMessage: (error) => String(error?.message || error),
  toast: (message) => toasts.push(message),
  displayBytes: (bytes) => `${bytes} bytes`,
  s3DestinationEditor: () => {},
  renderBackupsManager: async () => {},
  validS3RestoreDestination: () => true,
  showLogin: () => {},
});

const extracted = [
  "const csrfKey = 'homekhelper.csrf';",
  'const hostAccessTokenKey = \'homekhelper.hostAccessToken\';',
  functionSource('async function json(', 'async function optionalJson('),
  functionSource('async function pluginOperation(', 'function runtimePluginId('),
  functionSource('async function renderS3BackupDestinations(', 'function buildPrivateAppVolumeRestoreTargets('),
].join('\n');
vm.runInContext(extracted + '\nthis.renderS3 = renderS3BackupDestinations;', context);

const shell = new Element('section');
const root = new Element('main');
await context.renderS3(shell, root);
const versionsButton = descendants(shell).find(
  (element) => element.tagName === 'button' && element.textContent === 'Versions',
);
assert.ok(versionsButton, 'S3 destination offers version and recovery inventory');
await versionsButton.onclick();

assert.ok(
  apiCalls.some((call) => call.operation === 'versions') &&
    apiCalls.some((call) => call.operation === 'staging_status'),
  'staging recovery is checked even when the remote S3 versions request fails',
);
assert.ok(
  descendants(shell).some((element) => element.textContent === 'Interrupted restores'),
  'local recovery actions remain visible while S3 is offline',
);
assert.ok(
  descendants(shell).some((element) => String(element.textContent || '').includes('S3 endpoint is offline')),
  'remote inventory failure is shown without replacing recovery controls',
);

const discard = descendants(shell).find(
  (element) => element.tagName === 'button' && element.textContent === 'Discard partial restore',
);
assert.ok(discard, 'a receipt-backed partial restore offers cleanup');
const stagingRow = discard.parent;
await discard.onclick();
assert.equal(discard.disabled, false, 'failed cleanup remains retryable');
assert.ok(toasts.includes('temporary cleanup failure'), 'cleanup failure is reported to the user');
await discard.onclick();
assert.equal(confirmCalls, 2, 'each cleanup attempt requires an explicit confirmation');
assert.equal(discardAttempts, 2, 'retry dispatches cleanup again');
assert.equal(
  apiCalls.at(-1).input.confirmation,
  'DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef',
  'cleanup sends the exact receipt-bound server confirmation',
);
assert.equal(
  descendants(shell).includes(stagingRow),
  false,
  'successful cleanup removes only the visible staging row',
);

console.log('S3 restore recovery UI and browser CSRF request regression passed.');

function jsonResponse(payload, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return payload;
    },
    async text() {
      return JSON.stringify(payload);
    },
  };
}
