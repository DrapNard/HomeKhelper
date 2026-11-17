#!/usr/bin/env node
// Covers the admin-only app listing separately from launcher visibility.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const appSource = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const backendSource = readFileSync(new URL('../modules/apps/src/lib.rs', import.meta.url), 'utf8');
const renderSource = appSource.slice(
  appSource.indexOf('async function renderServerApps('),
  appSource.indexOf('function renderServerNetwork('),
);

assert.notEqual(renderSource.indexOf('async function renderServerApps('), -1);
assert.match(
  backendSource,
  /id: "list_managed"\.into\(\)[\s\S]*?capability: "app\.manage"\.into\(\)/,
);
assert.match(backendSource, /"list_managed" => Ok\("plugin:apps\.core"\.into\(\)\)/);
assert.match(
  backendSource,
  /if operation == "list_managed"[\s\S]*?for app in self\.list\(\)\?[\s\S]*?context\s*\.can\(&format!\("app:\{\}", app\.id\), "app\.manage"\)/,
);
assert.match(
  backendSource,
  /"list_managed" => \{\s*bail!\("list_managed requires an authorized invocation context"\)/,
);

function element(tagName) {
  return {
    tagName,
    children: [],
    textContent: '',
    append(...children) {
      this.children.push(...children);
    },
    replaceChildren(...children) {
      this.children = [...children];
    },
  };
}

async function runRenderer({ operationResult, operationError }) {
  const calls = [];
  const openedAccessRules = [];
  const document = {
    createElement: element,
    querySelector: () => ({ close() {} }),
  };
  const context = {
    document,
    pluginOperation: async (...args) => {
      calls.push(args);
      if (operationError) throw operationError;
      return operationResult;
    },
    settingsLaunchButton: (label, callback) => ({
      ...element('button'),
      label,
      onclick: callback,
    }),
    selectView() {},
    openAccessRuleForResource: (rule) => openedAccessRules.push(rule),
    errorMessage: (error, fallback) => error?.message || fallback,
    ui: {
      alert: (message, options) => ({ ...element('alert'), message, options }),
    },
  };
  const render = vm.runInNewContext(`${renderSource}; renderServerApps`, context);
  const root = element('root');
  await render(root);
  return { root, calls, openedAccessRules };
}

const disabledApp = { id: 'offline-dashboard', name: 'Offline dashboard', enabled: false };
const admin = await runRenderer({ operationResult: [disabledApp] });
assert.equal(admin.calls.length, 1);
assert.equal(admin.calls[0][0], 'apps.core');
assert.equal(admin.calls[0][1], 'list_managed');
assert.equal(JSON.stringify(admin.calls[0][2]), '{}');
const flatten = (node) => [node, ...(node.children || []).flatMap(flatten)];
const adminNodes = admin.root.children.flatMap(flatten);
assert.equal(
  adminNodes.some((node) => node.textContent === 'Disabled · app:offline-dashboard'),
  true,
);
assert.equal(
  adminNodes.some((node) => node.label === 'Access'),
  true,
);
const accessButton = admin.root.children.find((child) => child.className === 'setting-row')
  .children[1];
accessButton.onclick();
assert.equal(
  JSON.stringify(admin.openedAccessRules),
  JSON.stringify([
    {
      id: 'app-offline-dashboard',
      resource: 'app:offline-dashboard',
      action: 'app.view',
      label: 'Offline dashboard',
    },
  ]),
);

const viewer = await runRenderer({ operationError: { status: 403 } });
assert.equal(viewer.calls.length, 1);
assert.equal(viewer.calls[0][0], 'apps.core');
assert.equal(viewer.calls[0][1], 'list_managed');
assert.equal(JSON.stringify(viewer.calls[0][2]), '{}');
const denial = viewer.root.children.find((child) => child.tagName === 'alert');
assert.equal(denial.options.variant, 'warning');
assert.match(denial.message, /app\.manage/);
assert.equal(
  viewer.root.children.some((child) => child.className === 'setting-row'),
  false,
);

console.log('App admin ACL UI contract passed.');
