#!/usr/bin/env node
// Exercise removable-backup plan editing and guard its operation contract without a server/device.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const between = (startText, endText) => {
  const start = source.indexOf(startText);
  const end = source.indexOf(endText, start);
  assert.ok(start >= 0 && end > start, `expected source section: ${startText}`);
  return source.slice(start, end);
};

class Element {
  constructor(tagName) {
    this.tagName = tagName;
    this.children = [];
    this.attributes = new Map();
    this.value = '';
    this.textContent = '';
    this.className = '';
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.readOnly = false;
  }
  get firstElementChild() {
    return this.children.find((child) => child instanceof Element);
  }
  get lastElementChild() {
    return this.children.findLast((child) => child instanceof Element);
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
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
  querySelectorAll() {
    return [];
  }
  focus() {
    this.focused = true;
  }
}

const eventSockets = [];
const scheduledTimers = new Map();
let nextTimerId = 0;
class FakeWebSocket {
  constructor(url) {
    this.url = String(url);
    this.closed = false;
    eventSockets.push(this);
  }
  open() {
    this.onopen?.({});
  }
  sendEvent(event) {
    this.onmessage?.({ data: JSON.stringify(event) });
  }
  close() {
    this.closed = true;
    this.onclose?.({ code: 1000 });
  }
}

const runTimerWithDelay = (delay) => {
  const match = [...scheduledTimers].find(([, timer]) => timer.delay === delay);
  assert.ok(match, `expected a scheduled timer with delay ${delay}ms`);
  scheduledTimers.delete(match[0]);
  match[1].callback();
};

function descendants(node) {
  return [
    node,
    ...node.children.flatMap((child) => (child instanceof Element ? descendants(child) : [])),
  ];
}

const requests = [];
let operationHandler = async (...args) => {
  requests.push(args);
  if (args[1] === 'available_mounts') return [{ id: 'usb1' }];
  return {};
};
let confirmResult = true;
let confirmCount = 0;
const context = vm.createContext({
  document: { createElement: (name) => new Element(name), createTextNode: (text) => text },
  window: {
    location: { href: 'http://homekhelper.test/' },
    WebSocket: FakeWebSocket,
    setTimeout(callback, delay = 0) {
      const id = ++nextTimerId;
      scheduledTimers.set(id, { callback, delay });
      return id;
    },
    clearTimeout(id) {
      scheduledTimers.delete(id);
    },
    confirm: () => {
      confirmCount += 1;
      return confirmResult;
    },
  },
  ui: {
    card(children = []) {
      const card = new Element('article');
      card.append(...children);
      return card;
    },
    emptyState(title, description) {
      const state = new Element('div');
      state.textContent = `${title} ${description}`;
      return state;
    },
    button(label, options = {}) {
      const button = new Element('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.disabled = Boolean(options.disabled);
      button.onclick = options.onClick;
      return button;
    },
  },
  FormData: class {
    constructor(form) {
      this.form = form;
    }
    get(name) {
      const field = descendants(this.form).find((element) => element.name === name);
      if (!field) return null;
      if (field.type === 'checkbox') return field.checked ? 'on' : null;
      return field.value;
    }
  },
  pluginOperation: (...args) => operationHandler(...args),
  icon: (name) => {
    const result = new Element('span');
    result.textContent = name;
    return result;
  },
  managerHeading: (_eyebrow, title, actionLabel, onAction) => {
    const heading = new Element('header');
    const titleElement = new Element('h2');
    titleElement.textContent = title;
    const action = new Element('button');
    action.textContent = actionLabel;
    action.onclick = onAction;
    heading.append(titleElement, action);
    return heading;
  },
  renderUnifiedBackupRestoreWorkspace: async () => {},
  applyAppsFormPrimitives(form) {
    assert.equal(form.tagName, 'form');
  },
  managerTextField(labelText, name, value = '', options = {}) {
    const label = new Element('label');
    label.className = 'field-label ui-field';
    label.textContent = labelText;
    const input = new Element(options.multiline ? 'textarea' : 'input');
    input.name = name;
    input.value = value;
    input.readOnly = Boolean(options.readOnly);
    input.required = Boolean(options.required);
    input.pattern = options.pattern;
    label.append(input);
    return label;
  },
  renderRemovableBackupsManager: async () => {},
  toast: () => {},
  errorMessage: (error) => String(error?.message || error),
  URL,
});

vm.runInContext(
  `state.activeView = 'plugin:backup.removable';
   state.workspaceTabs = [{ id: state.activeView, route: state.activeView }];
   state.removableBackupEventGeneration = 0;
   state.removableBackupEventSocket = null;
   state.removableBackupEventRetryTimer = null;
   state.removableBackupEventRefreshTimer = null;
   state.removableBackupEventRetryAttempt = 0;\n` +
    'const REMOVABLE_BACKUP_EVENT_MAX_RETRIES = 8;\n' +
    between('function stopRemovableBackupEventStream', 'function activeWorkspaceRoute()') +
    between('function activeWorkspaceRoute()', 'function renderWorkspaceTabs()'),
  context,
);

vm.runInContext(
  between(
    'function validRemovablePlanIdentifier(',
    'async function renderRemovableBackupsManager(',
  ),
  context,
);
const root = new Element('main');
await context.removableBackupPlanEditor(root);
const form = descendants(root).find((element) => element.tagName === 'form');
assert.ok(form, 'plan editor renders a form');
requests.length = 0;
const fields = (name) => descendants(form).find((element) => element.name === name);
fields('id').value = 'usb-documents';
fields('name').value = 'USB Documents';
fields('mount_id').value = 'usb1';
fields('source').value = '/etc';
fields('destination').value = 'backups/documents';
fields('keep_versions').value = '5';
fields('enabled').checked = true;
let prevented = false;
await form.onsubmit({ preventDefault: () => (prevented = true) });
assert.equal(prevented, true);
assert.equal(requests.length, 0, 'absolute source paths must be rejected before the API call');
assert.match(
  descendants(form).find((element) => element.attributes.get('role') === 'alert').textContent,
  /relative managed path/i,
);

fields('source').value = 'files/documents/2026';
requests.length = 0;
await form.onsubmit({ preventDefault() {} });
assert.equal(requests.length, 1, 'a valid plan is saved using the declared upsert operation');
assert.equal(
  JSON.stringify(requests[0]),
  JSON.stringify([
    'backup.removable',
    'upsert',
    {
      id: 'usb-documents',
      name: 'USB Documents',
      mount_id: 'usb1',
      source: 'files/documents/2026',
      destination: 'backups/documents',
      enabled: true,
      keep_versions: 5,
    },
  ]),
);

const existing = {
  id: 'usb-documents',
  name: 'USB Documents',
  mount_id: 'usb1',
  source: 'files/documents/2026',
  destination: 'backups/documents',
  enabled: true,
  keep_versions: null,
};
const previousConfirmResult = confirmResult;
confirmResult = false;
await context.removableBackupPlanEditor(root, existing);
requests.length = 1;
const editForm = descendants(root).find((element) => element.tagName === 'form');
for (const [name, value] of Object.entries({
  id: existing.id,
  name: existing.name,
  mount_id: existing.mount_id,
  source: existing.source,
  destination: existing.destination,
  keep_versions: '3',
})) {
  descendants(editForm).find((element) => element.name === name).value = value;
}
descendants(editForm).find((element) => element.name === 'enabled').checked = true;
const confirmationsBeforeRetention = confirmCount;
await editForm.onsubmit({ preventDefault() {} });
assert.equal(confirmCount, confirmationsBeforeRetention + 1, 'new retention is confirmed');
assert.equal(requests.length, 1, 'cancelled retention changes do not update the plan');
confirmResult = previousConfirmResult;

const manager = between(
  'async function renderRemovableBackupsManager(',
  'async function renderSftpBackupsManager(',
);
for (const operation of ['list', 'available_mounts', 'upsert', 'remove', 'run', 'list_versions', 'verify', 'restore']) {
  assert.ok(
    source.includes(`'backup.removable', '${operation}'`) ||
      manager.includes(`'backup.removable', '${operation}'`),
    `dedicated UI uses the declared ${operation} operation`,
  );
}
assert.ok(manager.includes('overwrite: false'));
assert.ok(manager.includes('Stored versions on the drive will remain'));
vm.runInContext(manager, context);

const removablePlan = {
  id: 'usb-documents',
  name: 'USB Documents',
  mount_id: 'usb1',
  source: 'files/documents',
  destination: 'backups/documents',
  enabled: true,
  keep_versions: null,
};
let mountState = true;
let mountListRequests = 0;
operationHandler = async (plugin, operation) => {
  assert.equal(plugin, 'backup.removable');
  if (operation === 'list') {
    mountListRequests += 1;
    return [{ ...removablePlan, mount_available: mountState }];
  }
  if (operation === 'run') {
    throw new Error('configured removable destination is not an active removable filesystem mount');
  }
  throw new Error(`unexpected operation ${operation}`);
};
const managerRoot = new Element('main');
const readMountState = () => {
  const rendered = descendants(managerRoot);
  return {
    status: rendered.find((element) => element.attributes.get('aria-live') === 'polite')
      .textContent,
    runDisabled: rendered.find((element) => element.textContent === 'Run now').disabled,
    run: rendered.find((element) => element.textContent === 'Run now'),
    refresh: rendered.find((element) => element.textContent === 'Refresh status'),
    snapshotNotice: rendered.find((element) =>
      element.textContent.includes('This view refreshes when Linux reports a drive change'),
    ),
  };
};
const renderAndReadMountState = async () => {
  await context.renderRemovableBackupsManager(managerRoot);
  return readMountState();
};
let mountView = await renderAndReadMountState();
assert.match(mountView.status, /Drive connected/);
assert.equal(mountView.runDisabled, false);
assert.ok(mountView.refresh, 'the UI exposes an explicit status refresh command');
assert.ok(
  mountView.snapshotNotice,
  'the UI explains that connection state refreshes on drive events',
);
assert.equal(mountListRequests, 1);
mountState = false;
await mountView.run.onclick();
mountView = readMountState();
assert.equal(
  mountView.runDisabled,
  true,
  'a mount loss discovered during a run marks the status stale',
);
assert.match(mountView.status, /Refresh status before trying again/);
await mountView.refresh.onclick();
mountView = readMountState();
assert.match(mountView.status, /Drive offline/);
assert.equal(mountView.runDisabled, true, 'offline media cannot be started from the UI');
assert.equal(mountListRequests, 2, 'refresh asks the API for a new mount snapshot');
mountState = true;
await mountView.refresh.onclick();
mountView = readMountState();
assert.match(mountView.status, /Drive connected/);
assert.equal(
  mountView.runDisabled,
  false,
  'reconnected media can be used after refreshing the list',
);
assert.equal(mountListRequests, 3);

let eventSocket = eventSockets.at(-1);
assert.match(eventSocket.url, /^ws:\/\/homekhelper\.test\/api\/v1\/events$/);
eventSocket.close();
assert.equal([...scheduledTimers.values()][0]?.delay, 1000, 'failed initial connection retries');
runTimerWithDelay(1000);
eventSocket = eventSockets.at(-1);
eventSocket.open();
assert.equal(
  [...scheduledTimers.values()][0]?.delay,
  0,
  'first successful connection after failure refreshes the missed state',
);
runTimerWithDelay(0);
await new Promise((resolve) => setImmediate(resolve));
assert.equal(mountListRequests, 4, 'initial reconnect reloads the drive state');

eventSocket = eventSockets.at(-1);
eventSocket.open();
eventSocket.sendEvent({ topic: 'system.health.changed' });
assert.equal(
  [...scheduledTimers.values()].some((timer) => timer.delay === 250),
  false,
  'unrelated events do not refresh removable backup state',
);
eventSocket.sendEvent({ topic: 'backup.removable.media.changed' });
assert.equal(
  [...scheduledTimers.values()].some((timer) => timer.delay === 250),
  true,
  'removable-drive events schedule a coalesced refresh',
);
runTimerWithDelay(250);
await new Promise((resolve) => setImmediate(resolve));
assert.equal(mountListRequests, 5, 'a removable-media event reloads the plan and mount state');

eventSocket = eventSockets.at(-1);
eventSocket.open();
eventSocket.sendEvent({ topic: 'storage.mount.changed' });
assert.equal(
  [...scheduledTimers.values()].some((timer) => timer.delay === 250),
  true,
  'managed storage operations schedule the same coalesced ACL-checked refresh',
);
runTimerWithDelay(250);
await new Promise((resolve) => setImmediate(resolve));
assert.equal(mountListRequests, 6, 'managed mount changes refresh availability without polling');

eventSocket = eventSockets.at(-1);
eventSocket.open();
eventSocket.close();
assert.equal([...scheduledTimers.values()][0]?.delay, 1000, 'reconnect starts with one second');
runTimerWithDelay(1000);
eventSocket = eventSockets.at(-1);
eventSocket.open();
assert.equal(
  [...scheduledTimers.values()][0]?.delay,
  0,
  'a reconnected stream refreshes missed state',
);
runTimerWithDelay(0);
await new Promise((resolve) => setImmediate(resolve));
assert.equal(
  mountListRequests,
  7,
  'successful reconnect reloads state that may have changed offline',
);

const retryDelays = [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000];
for (const delay of retryDelays) {
  eventSocket = eventSockets.at(-1);
  eventSocket.close();
  assert.equal(
    [...scheduledTimers.values()][0]?.delay,
    delay,
    'retry delay is exponentially bounded',
  );
  runTimerWithDelay(delay);
}
eventSocket = eventSockets.at(-1);
eventSocket.close();
assert.equal(scheduledTimers.size, 0, 'the reconnect attempt count is bounded');

vm.runInContext("activeView = 'home'; workspaceTabs = [{ id: 'home', route: 'home' }]", context);
const routeStaleSocket = eventSockets.at(-1);
routeStaleSocket.sendEvent({ topic: 'backup.removable.media.changed' });
assert.equal(scheduledTimers.size, 0, 'events are ignored after the workspace route changes');
vm.runInContext('stopRemovableBackupEventStream()', context);
assert.equal(routeStaleSocket.closed, true, 'session/route teardown closes the socket');

assert.match(
  source,
  /function resetWorkspaceForSession\(\) \{\s*stopRemovableBackupEventStream\(\);/,
  'session reset closes the live event stream',
);
assert.match(
  source,
  /function selectView\([^)]*\) \{\s*stopRemovableBackupEventStream\(\);/,
  'switching to a non-plugin workspace closes the live event stream',
);
assert.match(
  source,
  /async function selectPluginPage\([^)]*\) \{\s*if \(pluginId !== 'backup\.removable'\) stopRemovableBackupEventStream\(\);/,
  'opening another plugin closes the live event stream',
);
console.log('Removable backup plan editor and operation wiring checks passed');
