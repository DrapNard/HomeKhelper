#!/usr/bin/env node
// Exercise Samba account create, edit, apply and remove flows without a server or host mutations.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const source = readWebSource();
const browserHarness = readFileSync(
  new URL('./samba_account_browser_e2e.py', import.meta.url),
  'utf8',
);
const vmHarness = readFileSync(new URL('./shares_vm_e2e.sh', import.meta.url), 'utf8');
assert.ok(
  !browserHarness.includes('selectPluginPage('),
  'browser harness must navigate through the UI',
);
assert.ok(
  browserHarness.indexOf('initial_login = json.loads') <
    browserHarness.indexOf('Reload after establishing the'),
  'the app is reloaded after authentication so its plugin inventory initializes in-session',
);
assert.ok(
  browserHarness.includes("document.querySelectorAll('#plugin-tools .plugin-tool-card')") &&
    browserHarness.includes('sharesCard.closest(\'[role="tabpanel"]\')') &&
    browserHarness.includes('categoryTab.click()') &&
    browserHarness.includes("button.textContent.trim() === 'Open tool'"),
  'Samba browser harness selects the Shares card category and opens it through the user-facing tool action',
);
const shareAuthPassed = vmHarness.indexOf("'SMB provider passed.'");
const browserFlow = vmHarness.indexOf('PYTHONPATH=');
const deauthorizeAccount = vmHarness.indexOf('deauthorize_status=');
const passdbFailure = vmHarness.indexOf('pdbedit_failure_status=');
assert.ok(
  shareAuthPassed >= 0 &&
    browserFlow > shareAuthPassed &&
    deauthorizeAccount > browserFlow &&
    passdbFailure > deauthorizeAccount,
  'passdb-failure simulation runs only after real SMB and browser flows, with the user deauthorized',
);
assert.ok(
  vmHarness.includes("error.startswith('share apply failed; previous definition was restored')"),
  'test checks the stable rollback error exposed by the API',
);
const shareUi = source.slice(
  source.indexOf('async function shareEditor('),
  source.indexOf('function backupEditor('),
);
assert.ok(shareUi.includes('function renderSharesManager(root)'), 'shares UI source is available');

class TestElement {
  constructor(tagName = 'section') {
    this.tagName = tagName.toUpperCase();
    this.children = [];
    this.attributes = new Map();
    this.textContent = '';
    this.disabled = false;
    this.hidden = false;
    this.value = '';
  }

  append(...children) {
    for (const child of children) {
      if (child instanceof TestElement) child.parent = this;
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
}

const descendants = (element) => [
  element,
  ...element.children.flatMap((child) => (child instanceof TestElement ? descendants(child) : [])),
];
const messages = [];
const requests = [];
const confirmations = [];
let accountPlans = [{ username: 'family', password_secret_key: 'family-samba', enabled: true }];
let guestAllowedByShare = false;
let oldSecretCleanupPending = false;
const failures = new Map([
  ['provision_samba_account', 1],
  ['upsert_samba_account', 1],
  ['rotate_samba_account', 1],
  ['set_samba_account_enabled', 1],
  ['remove_samba_account', 1],
]);

const context = vm.createContext({
  document: { createElement: (tagName) => new TestElement(tagName) },
  window: {
    confirm: (message) => {
      confirmations.push(message);
      return true;
    },
    prompt: () => {
      throw new Error('Samba key editing must use the page form, not a browser prompt');
    },
  },
  ui: {
    button(label, options = {}) {
      const button = new TestElement('button');
      button.textContent = label;
      button.type = options.type || 'button';
      button.onclick = options.onClick;
      return button;
    },
  },
  managerHeading: (_eyebrow, title, actionLabel, onAction) => {
    const heading = new TestElement('header');
    const titleElement = new TestElement('h2');
    titleElement.textContent = title;
    const action = new TestElement('button');
    action.textContent = actionLabel;
    action.onclick = onAction;
    heading.append(titleElement, action);
    return heading;
  },
  managerTextField: (label, name, value = '', options = {}) => {
    const field = new TestElement('input');
    field.name = name;
    field.value = value;
    field.required = Boolean(options.required);
    field.pattern = options.pattern;
    field.placeholder = options.placeholder;
    field.textContent = label;
    return field;
  },
  FormData: class {
    constructor(form) {
      this.form = form;
    }
    get(name) {
      return descendants(this.form).find((element) => element.name === name)?.value ?? null;
    }
  },
  pluginOperation: async (plugin, operation, input) => {
    requests.push({ plugin, operation, input });
    assert.equal(plugin, 'shares.core');
    const remaining = failures.get(operation) || 0;
    if (remaining > 0) {
      failures.set(operation, remaining - 1);
      throw new Error(`simulated ${operation} failure`);
    }
    switch (operation) {
      case 'list':
        return [];
      case 'list_samba_accounts':
        return accountPlans.map((plan) => ({ ...plan }));
      case 'upsert_samba_account':
        accountPlans = [
          ...accountPlans.filter((plan) => plan.username !== input.username),
          { ...input, enabled: true },
        ];
        return input;
      case 'provision_samba_account':
        return { provisioned: input.username };
      case 'set_samba_account_enabled':
        accountPlans = accountPlans.map((plan) =>
          plan.username === input.username ? { ...plan, enabled: input.enabled } : plan,
        );
        return { username: input.username, enabled: input.enabled };
      case 'rotate_samba_account':
        accountPlans = accountPlans.map((plan) =>
          plan.username === input.username
            ? { ...plan, password_secret_key: input.password_secret_key }
            : plan,
        );
        return {
          rotated: input.username,
          old_secret_cleanup_pending: oldSecretCleanupPending,
        };
      case 'remove_samba_account':
        if (input.username === 'guest' && guestAllowedByShare) {
          throw new Error('Samba account is still authorized for one or more SMB shares');
        }
        accountPlans = accountPlans.filter((plan) => plan.username !== input.username);
        return { removed: input.username };
      default:
        throw new Error(`unexpected Samba UI operation: ${operation}`);
    }
  },
  toast: (message) => messages.push(message),
  errorMessage: (error, fallback) => error?.message || fallback,
});

vm.runInContext(shareUi, context);
const root = new TestElement('main');
const render = () => context.renderSharesManager(root);
const elements = () => descendants(root);
const byText = (text) => elements().find((element) => element.textContent === text);
const formFor = (name) =>
  elements().find(
    (element) =>
      element.tagName === 'FORM' && descendants(element).some((field) => field.name === name),
  );
const setField = (form, name, value) => {
  const field = descendants(form).find((element) => element.name === name);
  assert.ok(field, `form contains ${name}`);
  field.value = value;
};
const submit = (form) => form.onsubmit({ preventDefault() {} });

await render();

const provision = byText('Create or apply password');
assert.ok(provision, 'existing account exposes its apply action');
await provision.onclick();
assert.equal(provision.disabled, false, 'failed provision remains retryable');
assert.ok(messages.includes('simulated provision_samba_account failure'));
await provision.onclick();
assert.ok(messages.includes('Samba account password applied'));

const disableFamily = byText('Disable login');
assert.ok(disableFamily, 'enabled account exposes a disable action');
await disableFamily.onclick();
assert.equal(disableFamily.disabled, false, 'failed disable remains retryable');
assert.ok(messages.includes('simulated set_samba_account_enabled failure'));
await disableFamily.onclick();
await render();
assert.match(byText('Disabled · SecretStore key: family-samba').textContent, /^Disabled/);
assert.equal(byText('Enable login').textContent, 'Enable login', 'disabled account can be enabled');
assert.ok(
  requests.some(
    (request) =>
      request.operation === 'set_samba_account_enabled' &&
      request.input.username === 'family' &&
      request.input.enabled === false,
  ),
  'disable action updates the Samba account state',
);
await byText('Enable login').onclick();
await render();
assert.match(byText('Enabled · SecretStore key: family-samba').textContent, /^Enabled/);
assert.ok(
  requests.some(
    (request) =>
      request.operation === 'set_samba_account_enabled' &&
      request.input.username === 'family' &&
      request.input.enabled === true,
  ),
  'enable action restores the Samba login',
);

let createForm = formFor('username');
assert.ok(createForm, 'account plan creation is available in the page');
setField(createForm, 'username', 'guest');
setField(createForm, 'password_secret_key', 'guest-samba-key');
await submit(createForm);
assert.match(
  descendants(createForm).find((element) => element.attributes.get('role') === 'alert').textContent,
  /simulated upsert_samba_account failure/,
  'creation failure is shown inline',
);
const createButton = descendants(createForm).find(
  (element) => element.textContent === 'Save account plan',
);
assert.equal(createButton.disabled, false, 'failed creation remains retryable');
await submit(createForm);
assert.ok(messages.includes('Samba account plan saved'));

const guestName = byText('guest');
assert.ok(guestName, 'created account appears in the account list');
const guestCard = guestName.parent;
const changeReference = descendants(guestCard).find(
  (element) => element.textContent === 'Change password reference',
);
assert.ok(changeReference, 'account reference can be edited graphically');
changeReference.onclick();
const rotateForm = descendants(guestCard).find((element) => element.tagName === 'FORM');
setField(rotateForm, 'password_secret_key', 'guest-samba-key-v2');
await submit(rotateForm);
assert.match(
  descendants(rotateForm).find((element) => element.attributes.get('role') === 'alert').textContent,
  /simulated rotate_samba_account failure/,
  'reference update failure is shown inline',
);
assert.equal(
  descendants(rotateForm).find((element) => element.textContent === 'Apply new reference').disabled,
  false,
  'failed reference update remains retryable',
);
await submit(rotateForm);
assert.ok(messages.includes('Samba password rotated'));
assert.ok(
  requests.some(
    (request) =>
      request.operation === 'rotate_samba_account' &&
      request.input.username === 'guest' &&
      request.input.password_secret_key === 'guest-samba-key-v2',
  ),
  'rotation sends only the account name and SecretStore reference',
);

oldSecretCleanupPending = true;
const rotatedGuest = byText('guest');
const retryRotation = descendants(rotatedGuest.parent).find(
  (element) => element.textContent === 'Change password reference',
);
retryRotation.onclick();
const retryRotationForm = descendants(rotatedGuest.parent).find(
  (element) => element.tagName === 'FORM',
);
setField(retryRotationForm, 'password_secret_key', 'guest-samba-key-v3');
await submit(retryRotationForm);
assert.ok(
  messages.includes(
    'Samba password rotated; previous SecretStore key guest-samba-key-v2 still needs cleanup.',
  ),
  'a successful rotation with failed old-key cleanup is not reported as fully clean',
);
oldSecretCleanupPending = false;

const refreshedGuest = byText('guest');
const remove = descendants(refreshedGuest.parent).find(
  (element) => element.textContent === 'Remove Samba login',
);
await remove.onclick();
assert.equal(remove.disabled, false, 'failed removal remains retryable');
assert.ok(messages.includes('simulated remove_samba_account failure'));
guestAllowedByShare = true;
await remove.onclick();
assert.equal(
  remove.disabled,
  false,
  'a share-authorized account stays available after refused removal',
);
assert.ok(
  messages.includes('Samba account is still authorized for one or more SMB shares'),
  'the UI explains that the account must be removed from shares before deleting its Samba login',
);
assert.ok(byText('guest'), 'refused removal keeps the Samba account visible');
guestAllowedByShare = false;
await remove.onclick();
assert.ok(messages.includes('Samba login removed'));
assert.deepEqual(confirmations, [
  "Disable family's Samba login? Their local account and files will remain.",
  "Disable family's Samba login? Their local account and files will remain.",
  'Remove guest from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.',
  'Remove guest from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.',
  'Remove guest from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.',
]);
assert.deepEqual(
  JSON.parse(
    JSON.stringify(requests.filter((request) => request.operation === 'remove_samba_account')),
  ),
  [
    {
      plugin: 'shares.core',
      operation: 'remove_samba_account',
      input: { username: 'guest', confirmation: 'remove-samba-account:guest' },
    },
    {
      plugin: 'shares.core',
      operation: 'remove_samba_account',
      input: { username: 'guest', confirmation: 'remove-samba-account:guest' },
    },
    {
      plugin: 'shares.core',
      operation: 'remove_samba_account',
      input: { username: 'guest', confirmation: 'remove-samba-account:guest' },
    },
  ],
  'removal sends the exact API confirmation contract',
);
assert.ok(
  requests.every((request) => !Object.hasOwn(request.input, 'password')),
  'the UI never sends a plaintext password',
);
assert.equal(byText('guest'), undefined, 'removed Samba account disappears after list refresh');

console.log(
  'Samba account UI create, edit, provision, enable/disable, removal and failure flows passed.',
);
