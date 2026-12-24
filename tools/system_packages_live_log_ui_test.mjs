#!/usr/bin/env node
// Prove the APT package page renders helper output while the install request is still pending.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const start = source.indexOf('async function renderDynamicAptPackageManager(');
const end = source.indexOf('\nasync function renderPluginWorkspace(', start);
assert.ok(start >= 0 && end > start, 'dynamic Debian package manager renderer exists');

class ElementStub {
  constructor(tagName = 'div') {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.listeners = new Map();
    this.scrollHeight = 0;
  }

  append(...children) {
    this.children.push(...children);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  addEventListener(name, callback) {
    this.listeners.set(name, callback);
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  querySelector(selector) {
    if (selector.startsWith('.')) {
      const className = selector.slice(1);
      if (this.className.split(/\s+/).includes(className)) return this;
    }
    for (const child of this.children) {
      const match = child.querySelector?.(selector);
      if (match) return match;
    }
    return null;
  }

  querySelectorAll(selector) {
    const matches = [];
    const tagName = selector.startsWith('.') ? null : selector.toUpperCase();
    const visit = (node) => {
      if (
        (tagName && node.tagName === tagName) ||
        (selector.startsWith('.') && node.className?.split(/\s+/).includes(selector.slice(1)))
      ) {
        matches.push(node);
      }
      for (const child of node.children || []) visit(child);
    };
    visit(this);
    return matches;
  }
}

const target = new ElementStub('main');
const calls = [];
let resolveInstall;
const installPending = new Promise((resolve) => {
  resolveInstall = resolve;
});
const context = vm.createContext({
  crypto: { randomUUID: () => 'apt-live-log-test' },
  document: {
    createElement: (tagName) => new ElementStub(tagName),
    createDocumentFragment: () => new ElementStub('fragment'),
  },
  window: { confirm: () => true, setTimeout },
  ui: {
    card: (children, options = {}) => {
      const card = new ElementStub('section');
      card.className = options.className || '';
      card.append(...children);
      return card;
    },
    alert: (message) => {
      const alert = new ElementStub('p');
      alert.textContent = typeof message === 'string' ? message : message.message;
      return alert;
    },
    button: (label, options = {}) => {
      const button = new ElementStub('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.onclick = options.onClick;
      return button;
    },
  },
  pluginOperation: async (_plugin, operation, input) => {
    calls.push({ operation, input });
    if (operation === 'packages.list') {
      return [{ name: 'cowsay', installed: false, description: 'Console test package' }];
    }
    if (operation === 'packages.install_names') return installPending;
    if (operation === 'packages.log') {
      return { output: 'APT package operation started.\nReading package lists…\n' };
    }
    throw new Error(`unexpected operation ${operation}`);
  },
  operationIds: new Set(['packages.install_names', 'packages.remove_names', 'packages.log']),
  toast() {},
  errorMessage: (error, fallback) => error?.message || fallback,
});
vm.runInContext(`${source.slice(start, end)}\nthis.render = renderDynamicAptPackageManager;`, context);

await context.render(context.operationIds, target);
const checkboxes = target.querySelectorAll('input');
const packageCheckbox = checkboxes.find((checkbox) => checkbox.value === 'cowsay');
assert.ok(packageCheckbox, 'search result exposes the selected package');
packageCheckbox.checked = true;
const installButton = target
  .querySelectorAll('button')
  .find((button) => button.textContent === 'Install selected');
assert.ok(installButton, 'install action is available to an administrator');

const installation = installButton.onclick();
let log = null;
for (let attempt = 0; attempt < 100; attempt += 1) {
  log = target.querySelector('.package-operation-log');
  if (log?.textContent.includes('Reading package lists')) break;
  await new Promise((resolve) => setTimeout(resolve, 5));
}
assert.ok(log, 'operation creates an in-page log panel');
assert.match(log.textContent, /Reading package lists/);
assert.ok(
  calls.some(({ operation }) => operation === 'packages.log'),
  'the page reads the privileged helper log before installation finishes',
);

resolveInstall({ applied: true });
await installation;
assert.ok(calls.some(({ operation }) => operation === 'packages.list'));
console.log('APT live package log UI check passed');
