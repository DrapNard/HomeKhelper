#!/usr/bin/env node
// Covers the admin-only app listing separately from launcher visibility.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const appSource = readWebSource();
const backendSource = readFileSync(new URL('../modules/apps/src/lib.rs', import.meta.url), 'utf8');
const renderSource = appSource.slice(
  appSource.indexOf('async function renderServerApps('),
  appSource.indexOf('async function renderServerNetwork('),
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
    settingsLaunchButton: (label, callback) => {
      const button = element('button');
      button.label = label;
      button.onclick = callback;
      button.attributes = {};
      button.setAttribute = (name, value) => {
        button.attributes[name] = value;
      };
      return button;
    },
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
const managedRow = admin.root.children.find((child) => child.className === 'setting-row');
const accessButton = managedRow.children[1];
const openAccessButton = managedRow.children[2];
assert.equal(accessButton.label, 'Access');
assert.equal(
  accessButton.attributes['aria-label'],
  'Manage launcher visibility for Offline dashboard',
);
accessButton.onclick();
assert.equal(openAccessButton.label, 'Open access');
assert.equal(openAccessButton.attributes['aria-label'], 'Manage open access for Offline dashboard');
openAccessButton.onclick();
assert.equal(
  JSON.stringify(admin.openedAccessRules),
  JSON.stringify([
    {
      id: 'app-offline-dashboard',
      resource: 'app:offline-dashboard',
      action: 'app.view',
      label: 'Offline dashboard launcher visibility',
    },
    {
      id: 'app-offline-dashboard-open',
      resource: 'app:offline-dashboard',
      action: 'app.open',
      label: 'Offline dashboard launch access',
    },
  ]),
);

const accessRuleSource = appSource.slice(
  appSource.indexOf('async function openAccessRuleForResource('),
  appSource.indexOf('function renderQuickAccess('),
);
assert.notEqual(accessRuleSource.indexOf('async function openAccessRuleForResource('), -1);

async function runAccessRuleEditor({ rules, failRead = false }) {
  const opened = [];
  const notices = [];
  const context = {
    accessSubjects: () => [{ kind: 'group', value: 'family' }],
    json: async (url) => {
      assert.equal(url, '/api/v1/policy/rules');
      if (failRead) throw new Error('Policy service unavailable');
      return rules;
    },
    openRuleDialog: (seed) => opened.push(seed),
    toast: (message) => notices.push(message),
    errorMessage: (error, fallback) => error.message || fallback,
  };
  vm.runInNewContext(`${accessRuleSource}; this.open = openAccessRuleForResource`, context);
  await context.open({
    id: 'app-media',
    resource: 'app:media',
    action: 'app.view',
    label: 'Media launcher visibility',
  });
  return { opened, notices };
}

const existingDeny = await runAccessRuleEditor({
  rules: [
    {
      id: 'family-media-allow',
      priority: 100,
      subject: { group: 'family' },
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
    {
      id: 'family-media-deny',
      priority: 100,
      subject: { group: 'family' },
      resource: 'app:media',
      action: 'app.view',
      effect: 'deny',
    },
  ],
});
assert.equal(existingDeny.opened.length, 1);
assert.equal(existingDeny.opened[0].editing, true);
assert.equal(existingDeny.opened[0].id, 'family-media-deny');
assert.equal(existingDeny.opened[0].effect, 'deny');
assert.equal(existingDeny.opened[0].ensureAppsWorkspace, true);
assert.match(existingDeny.notices[0], /existing deny rule/);

const collision = await runAccessRuleEditor({
  rules: [
    {
      id: 'group-family-app-media-allow',
      priority: 100,
      subject: { user: 'someone-else' },
      resource: 'app:other',
      action: 'app.view',
      effect: 'allow',
    },
  ],
});
assert.equal(collision.opened[0].editing, false);
assert.equal(collision.opened[0].id, 'group-family-app-media-allow-2');

const unavailablePolicy = await runAccessRuleEditor({ rules: [], failRead: true });
assert.equal(unavailablePolicy.opened.length, 0);
assert.deepEqual(unavailablePolicy.notices, ['Policy service unavailable']);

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
