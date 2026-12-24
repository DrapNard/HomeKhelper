#!/usr/bin/env node
// Focused UI semantics and keyboard behavior checks; no server or browser runtime is required.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
const app = readWebSource();
const css = readFileSync(new URL('../web/style.css', import.meta.url), 'utf8');
const favicon = readFileSync(new URL('../web/favicon.svg', import.meta.url), 'utf8');

const attributes = (element) =>
  Object.fromEntries(
    [...element.matchAll(/([\w-]+)="([^"]*)"/g)].map(([, name, value]) => [name, value]),
  );

const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => id));
const staticTabs = [...html.matchAll(/<button\b(?=[^>]*\brole="tab")[^>]*>/gs)].map(([tag]) =>
  attributes(tag),
);
assert.ok(staticTabs.length >= 13, 'customize and server settings tabs are present');
for (const tab of staticTabs) {
  assert.ok(tab.id && ids.has(tab.id), 'each static tab has a document-unique ID');
  assert.ok(tab['aria-controls'] && ids.has(tab['aria-controls']), 'each tab names its panel');
  assert.ok(['true', 'false'].includes(tab['aria-selected']), 'each tab exposes selection');
  assert.ok(tab.tabindex === '0' || tab.tabindex === '-1', 'tabs use roving keyboard focus');
}
const staticPanels = [...html.matchAll(/<section\b(?=[^>]*\brole="tabpanel")[^>]*>/gs)].map(
  ([tag]) => attributes(tag),
);
for (const panel of staticPanels) {
  assert.ok(
    panel['aria-labelledby'] && ids.has(panel['aria-labelledby']),
    'each panel is labelled by its tab',
  );
  assert.equal(panel.tabindex, '0', 'tab panels can receive focus when entered');
}
for (const [tag] of html.matchAll(/<button\b(?=[^>]*\bclass="[^"]*icon-button)[^>]*>/gs)) {
  const button = attributes(tag);
  assert.ok(button['aria-label'], 'icon-only dialog buttons have an accessible name');
}

assert.ok(app.includes("close.setAttribute('aria-label', `Close ${tab.label} tab`);"));
assert.ok(app.includes("button.setAttribute('aria-current', 'page');"));
assert.ok(
  app.includes(
    "document.querySelectorAll('.login-error').forEach((node) => node.setAttribute('role', 'alert'))",
  ),
  'static user, group, ACL, app, and file form errors are announced to assistive technology',
);
assert.ok(app.includes("message.setAttribute('role', 'alert');"));
assert.ok(app.includes("tabButtons.setAttribute('aria-label', 'Plugin sections');"));
assert.ok(app.includes("button.setAttribute('aria-controls', panel.id);"));
assert.ok(app.includes("panel.setAttribute('aria-labelledby', `plugin-tab-${groupId}-${index}`);"));
assert.ok(app.includes("tabs.setAttribute('role', 'tablist');"));
assert.ok(app.includes("tabs.setAttribute('aria-label', 'User and group views');"));
assert.ok(app.includes("button.setAttribute('role', 'tab');"));
assert.ok(app.includes("panel.setAttribute('role', 'tabpanel');"));
assert.ok(
  app.includes('buttons[destination].focus();') && app.includes('selectPluginTab(destination);'),
);
assert.ok(app.includes("editor.setAttribute('aria-labelledby', title.id);"));
assert.ok(app.includes("status.setAttribute('aria-live', 'polite');"));
assert.ok(app.includes("row.setAttribute('aria-keyshortcuts', 'Shift+F10 ContextMenu');"));
assert.match(
  css,
  /\.file-row\s*\{[^}]*-webkit-touch-callout:\s*none;[^}]*user-select:\s*none;/s,
  'touching a file row does not select page text',
);
assert.ok(app.includes('if (invokerToRestore?.isConnected) invokerToRestore.focus();'));
assert.ok(html.includes('data-bloom-mark'), 'the shell exposes a HomeKhelper Bloom mark');
assert.ok(html.includes('data-bloom-status'), 'the server status has a Bloom indicator');
assert.ok(app.includes('function createBloom('), 'Bloom is built as a reusable inline SVG');
assert.ok(app.includes('`${instanceId}-gradient`'), 'inline Bloom instances use unique gradient IDs');
assert.ok(app.includes("setServerBloomState('loading')"));
assert.ok(app.includes("setServerBloomState('online')"));
assert.ok(app.includes("setServerBloomState('offline')"));
assert.match(favicon, /<linearGradient\b/);
assert.equal([...favicon.matchAll(/<path\b/g)].length, 4, 'the official Bloom has four separate petals');
assert.match(css, /\.bloom--loading\s+\.bloom-rotor[\s\S]*?@keyframes bloom-rotate/);
assert.match(css, /@media \(prefers-reduced-motion: reduce\)[\s\S]*?\.bloom-symbol[\s\S]*?animation: none !important/);
assert.ok(app.includes("menu.setAttribute('aria-label', `Actions for ${entry.name}`);"));
assert.ok(app.includes('nameLabel.append(name);') && app.includes('contentLabel.append(content);'));
assert.match(
  css,
  /\.file-context-menu button:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus-ring\)/s,
);
assert.match(
  css,
  /\.workspace-tab-close:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--focus-ring\)/s,
);

const functionSource = (signature, nextSignature) => {
  const start = app.indexOf(signature);
  const end = app.indexOf(nextSignature, start);
  assert.ok(start >= 0 && end > start, `source includes ${signature}`);
  return app.slice(start, end);
};

const namedFunctionSource = (name) => {
  const signature = `function ${name}(`;
  const start = app.indexOf(signature);
  assert.ok(start >= 0, `source includes ${signature}`);
  const bodyStart = app.indexOf('{', start + signature.length);
  let depth = 0;
  for (let index = bodyStart; index < app.length; index += 1) {
    if (app[index] === '{') depth += 1;
    if (app[index] === '}') depth -= 1;
    if (depth === 0) return app.slice(start, index + 1);
  }
  assert.fail(`${name} has a complete function body`);
};

const longPressTimers = new Map();
let nextLongPressTimer = 1;
const longPressContext = vm.createContext({
  window: {
    setTimeout(callback) {
      const id = nextLongPressTimer++;
      longPressTimers.set(id, callback);
      return id;
    },
    clearTimeout(id) {
      longPressTimers.delete(id);
    },
  },
});
vm.runInContext(
  `${namedFunctionSource('attachFileLongPressContextMenu')}\nthis.attach = attachFileLongPressContextMenu`,
  longPressContext,
);
class PointerRowStub {
  listeners = new Map();

  addEventListener(name, callback) {
    this.listeners.set(name, callback);
  }

  emit(name, event) {
    this.listeners.get(name)?.(event);
  }
}
const touchRow = new PointerRowStub();
let longPressMenuCount = 0;
const consumeTouchClick = longPressContext.attach(touchRow, (event) => {
  longPressMenuCount += 1;
  assert.equal(event.clientX, 24);
  assert.equal(event.clientY, 36);
});
touchRow.emit('pointerdown', {
  pointerType: 'mouse',
  button: 0,
  isPrimary: true,
  clientX: 24,
  clientY: 36,
});
assert.equal(longPressTimers.size, 0, 'desktop mouse clicks do not start the touch timer');
touchRow.emit('pointerdown', {
  pointerType: 'touch',
  button: 0,
  isPrimary: true,
  clientX: 24,
  clientY: 36,
});
const [longPressTimerId, longPressCallback] = [...longPressTimers.entries()][0] || [];
assert.ok(longPressCallback, 'a touch press schedules the long-press action');
longPressTimers.delete(longPressTimerId);
longPressCallback();
assert.equal(longPressMenuCount, 1, 'a held touch opens the file action menu');
assert.equal(consumeTouchClick(), true, 'the release click does not also open the file');
assert.equal(consumeTouchClick(), false, 'only the click following the long press is suppressed');
let nativeMenuPrevented = false;
let nativeMenuStopped = false;
touchRow.emit('contextmenu', {
  preventDefault() {
    nativeMenuPrevented = true;
  },
  stopImmediatePropagation() {
    nativeMenuStopped = true;
  },
});
assert.equal(nativeMenuPrevented, true, 'the browser menu does not duplicate the app menu');
assert.equal(nativeMenuStopped, true);

const movedTouchRow = new PointerRowStub();
longPressContext.attach(movedTouchRow, () => {
  longPressMenuCount += 1;
});
movedTouchRow.emit('pointerdown', {
  pointerType: 'touch',
  button: 0,
  isPrimary: true,
  clientX: 10,
  clientY: 10,
});
movedTouchRow.emit('pointermove', { clientX: 25, clientY: 10 });
assert.equal(longPressTimers.size, 0, 'dragging cancels the pending long-press');
assert.equal(longPressMenuCount, 1, 'dragging does not open the context menu');

const sftpRestoreContext = vm.createContext({});
const usersUi = namedFunctionSource('renderServerUsers');
const groupsUi = namedFunctionSource('renderServerGroups');
const aclUi = namedFunctionSource('renderAclRules');
assert.ok(
  usersUi.includes("membership.setAttribute('aria-label', `Manage groups for ${user.username}`);"),
);
assert.ok(
  usersUi.includes("password.setAttribute('aria-label', `Reset password for ${user.username}`);"),
);
assert.ok(usersUi.includes("remove.setAttribute('aria-label', `Delete user ${user.username}`);"));
assert.ok(
  groupsUi.includes(
    "manageMembers.setAttribute('aria-label', `Manage members of ${group.display_name}`);",
  ),
);
assert.ok(
  groupsUi.includes("remove.setAttribute('aria-label', `Delete group ${group.display_name}`);"),
);
assert.ok(aclUi.includes("remove.setAttribute('aria-label', `Remove access rule ${rule.id}`);"));
vm.runInContext(
  `${namedFunctionSource('validSftpRestoreDestination')}\nthis.validate = validSftpRestoreDestination`,
  sftpRestoreContext,
);
for (const valid of ['restored', 'files/restored', 'files/2026-11/documents']) {
  assert.equal(sftpRestoreContext.validate(valid), true, `${valid} is a valid restore path`);
}
for (const invalid of [
  '',
  'files/',
  '../escape',
  'files/../escape',
  'files//empty',
  'files\\escape',
]) {
  assert.equal(
    sftpRestoreContext.validate(invalid),
    false,
    `${invalid} is rejected as a restore path`,
  );
}
const sftpRestoreUi = namedFunctionSource('renderSftpBackupsManager');
assert.ok(sftpRestoreUi.includes("pluginOperation('backup.sftp', 'versions'"));
assert.ok(sftpRestoreUi.includes("pluginOperation('backup.sftp', 'verify_manifest'"));
assert.ok(sftpRestoreUi.includes("pluginOperation('backup.sftp', 'restore'"));
assert.ok(sftpRestoreUi.includes("restoreFeedback.setAttribute('aria-live', 'polite');"));
assert.ok(
  sftpRestoreUi.includes("destinationLabel.append(document.createTextNode('New restore folder'));"),
);
assert.ok(sftpRestoreUi.includes('The parent folder must already exist.'));
assert.ok(app.includes("['csv', 'tsv'].includes(extension)"));
assert.ok(
  app.includes("renderManagedCsvPreview(editor, path, name, extension === 'tsv' ? '\\t' : ',')"),
);
assert.ok(app.includes("pluginId === 'office.preview'"));
assert.ok(
  app.includes('function renderManagedOfficePreview(editor, path, name, openerPlugin, opener)'),
);
assert.ok(app.includes('appendOperationResult(output, result, openerPlugin);'));
assert.ok(app.includes('function renderOfficeDocumentDownload(editor, path, name)'));
assert.ok(app.includes("fileOperation('read_chunk', { path, offset, limit: chunkBytes })"));
assert.ok(app.includes("cell.scope = 'col';"));
assert.ok(app.includes('cell.textContent = value;'));
assert.ok(app.includes('This view is read-only.'));
const externalExposureUi = namedFunctionSource('renderExternalExposureWorkspace');
for (const operation of [
  'list',
  'upsert',
  'remove',
  'plan',
  'apply_firewall',
  'rollback_firewall',
  'apply',
  'disable',
]) {
  assert.ok(
    externalExposureUi.includes(`pluginOperation('network.external-exposure', '${operation}'`),
    `external exposure UI uses the ${operation} operation`,
  );
}
assert.ok(externalExposureUi.includes('Exposure intents'));
assert.ok(
  externalExposureUi.includes('plan.public_dns_provider'),
  'external exposure UI displays the selected provider-neutral public DNS adapter',
);
assert.ok(externalExposureUi.includes("'vpn.reverse-proxy'"));
assert.ok(externalExposureUi.includes("'network.external-exposure', 'upsert'"));
assert.ok(externalExposureUi.includes("'network.external-exposure', 'remove'"));
assert.ok(externalExposureUi.includes('manual forwarding'));
assert.ok(externalExposureUi.includes('window.confirm('));
assert.ok(externalExposureUi.includes("firewallStatus.setAttribute('aria-live', 'polite');"));
assert.ok(!externalExposureUi.includes('textarea'));
const genericOperationEditor = functionSource(
  'function renderCleanOperationEditor(',
  '\nconst luksRecoveryFlows =',
);
assert.equal(
  (genericOperationEditor.match(/feedback\.setAttribute\('aria-live', 'polite'\)/g) || []).length,
  2,
  'both schema-driven and simple plugin operation results use live regions',
);
assert.equal(
  (genericOperationEditor.match(/feedback\.setAttribute\('role', 'status'\)/g) || []).length,
  2,
  'both plugin operation editor variants expose a status role for keyboard and screen-reader users',
);
assert.equal(
  (genericOperationEditor.match(/feedback\.setAttribute\('aria-atomic', 'true'\)/g) || []).length,
  2,
  'operation feedback announcements include the whole result or error',
);

const tabsContext = vm.createContext({});
vm.runInContext(
  `${functionSource('function tabDestination(', 'function menuFocusDestination(')}\n${functionSource('function menuFocusDestination(', 'function openWorkspaceTab(')}`,
  tabsContext,
);
assert.equal(tabsContext.tabDestination(0, 3, 'ArrowLeft'), 2);
assert.equal(tabsContext.tabDestination(2, 3, 'ArrowRight'), 0);
assert.equal(tabsContext.tabDestination(1, 3, 'Home'), 0);
assert.equal(tabsContext.tabDestination(1, 3, 'End'), 2);
assert.equal(tabsContext.menuFocusDestination(0, 4, 'ArrowUp'), 3);
assert.equal(tabsContext.menuFocusDestination(3, 4, 'ArrowDown'), 0);
assert.equal(tabsContext.menuFocusDestination(1, 4, 'Home'), 0);
assert.equal(tabsContext.menuFocusDestination(1, 4, 'End'), 3);

const visibleTabsContext = vm.createContext({});
vm.runInContext(
  `${functionSource('function tabDestination(', 'function visibleTabDestination(')}\n${namedFunctionSource('visibleTabDestination')}`,
  visibleTabsContext,
);
const visibleAdminTab = { hidden: false, dataset: { settingsTab: 'access' } };
const hiddenSecurityTab = { hidden: true, dataset: { settingsTab: 'security' } };
const visibleAppsTab = { hidden: false, dataset: { settingsTab: 'apps' } };
const visibleSettingsTabs = [visibleAdminTab, hiddenSecurityTab, visibleAppsTab];
assert.ok(app.includes('const next = visibleTabDestination(tabs, tab, event.key);'));
assert.ok(app.includes('if (!targetTab || targetTab.hidden) return;'));
assert.equal(
  visibleTabsContext.visibleTabDestination(visibleSettingsTabs, visibleAdminTab, 'ArrowRight'),
  visibleAppsTab,
  'keyboard navigation skips server settings tabs hidden from non-admins',
);
assert.equal(
  visibleTabsContext.visibleTabDestination(visibleSettingsTabs, visibleAdminTab, 'End'),
  visibleAppsTab,
  'End selects the last visible server settings tab',
);
assert.equal(
  visibleTabsContext.visibleTabDestination(visibleSettingsTabs, hiddenSecurityTab, 'ArrowRight'),
  undefined,
  'hidden admin tabs cannot become the keyboard navigation origin',
);

class TabStub {
  constructor(dataKey, value) {
    this.dataset = { [dataKey]: value };
    this.attributes = {};
    this.hidden = false;
    this.tabIndex = 0;
    this.classes = new Set();
    this.classList = {
      toggle: (name, selected) => {
        if (selected) this.classes.add(name);
        else this.classes.delete(name);
      },
    };
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
}

const runTabSelection = (kind, values, panelValues, name) => {
  const dataKey = kind === 'customize' ? 'customizeTab' : 'settingsTab';
  const sectionKey = kind === 'customize' ? 'customizeSection' : 'settingsSection';
  const tabs = values.map((value) => new TabStub(dataKey, value));
  const panels = panelValues.map((value) => new TabStub(sectionKey, value));
  const context = vm.createContext({
    document: {
      querySelectorAll(selector) {
        if (selector === `[data-${kind}-tab]`) return tabs;
        if (selector === `[data-${kind}-section]`) return panels;
        throw new Error(`unexpected selector: ${selector}`);
      },
    },
  });
  const functionName = kind === 'customize' ? 'selectCustomizeTab' : 'selectSettingsTab';
  vm.runInContext(
    `${namedFunctionSource(functionName)}\nthis.selectTab = ${functionName}`,
    context,
  );
  context.selectTab(name);
  assert.deepEqual(
    tabs.map((tab) => tab.tabIndex),
    values.map((value) => (value === name ? 0 : -1)),
  );
  assert.deepEqual(
    tabs.map((tab) => tab.attributes['aria-selected']),
    values.map((value) => String(value === name)),
  );
  assert.deepEqual(
    panels.map((panel) => panel.hidden),
    panelValues.map((value) => value !== name),
  );
};

runTabSelection('customize', ['layout', 'theme'], ['layout', 'theme'], 'theme');
runTabSelection(
  'settings',
  ['overview', 'users', 'audit'],
  ['overview', 'users', 'audit'],
  'users',
);

const luksEditor = namedFunctionSource('renderLuksRecoveryManager');
assert.ok(luksEditor.includes("pluginOperation('storage.core', 'list', {})"));
assert.ok(luksEditor.includes("pluginOperation('storage.luks', flow.id"));
assert.ok(luksEditor.includes('const devicePath = `/dev/${selected.value}`'));
assert.ok(luksEditor.includes('flow.confirmation(devicePath)'));
assert.ok(luksEditor.includes('confirmationInput.value !== confirmation'));
assert.ok(luksEditor.includes('new Set(Object.values(references)).size'));
assert.ok(luksEditor.includes("input.pattern = '[A-Za-z0-9._\\\\-]{1,128}'"));
assert.ok(luksEditor.includes("input.autocomplete = 'off'"));
assert.ok(luksEditor.includes('raw key material is never requested'));
assert.ok(!luksEditor.includes("type: 'password'"));
const pluginOperationStart = app.indexOf('async function pluginOperation(');
const pluginOperationEnd = app.indexOf(
  '\n\nasync function confirmAdministratorElevation',
  pluginOperationStart,
);
assert.ok(pluginOperationStart >= 0 && pluginOperationEnd > pluginOperationStart);
const pluginOperationSource = app.slice(pluginOperationStart, pluginOperationEnd);
assert.ok(
  pluginOperationSource.includes("pluginId === 'storage.luks' && operation !== 'status'") &&
    pluginOperationSource.includes(
      "headers['x-homekhelper-host-access-token'] = sessionStorage.getItem(hostAccessTokenKey)",
    ),
  'all LUKS mutations use the existing administrator-elevation path',
);
const scopedDeviceBranch = pluginOperationSource.slice(
  pluginOperationSource.indexOf('if (requiresDeviceGrant)'),
);
assert.ok(
  pluginOperationSource.includes("headers['x-homekhelper-container-device-grant']") &&
    !scopedDeviceBranch.includes('x-homekhelper-host-access-token'),
  'container device access uses its own scoped token and cannot reuse global host elevation',
);
for (const operation of ['enroll_recovery_key', 'rotate_recovery_key', 'remove_recovery_key']) {
  assert.ok(app.includes(`id: '${operation}'`), `${operation} has a guided form`);
}

console.log('UI accessibility semantics and keyboard checks passed');
