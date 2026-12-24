#!/usr/bin/env node
// Exercise admin form handlers with a fake API; no daemon, disk, or network is used.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const app = readWebSource();
const css = readFileSync(new URL('../web/style.css', import.meta.url), 'utf8');
const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
const browserFlow = readFileSync(new URL('./ui_browser_vm_e2e.py', import.meta.url), 'utf8');
const browserLauncher = readFileSync(new URL('./ui_vm_e2e.sh', import.meta.url), 'utf8');
const makefile = readFileSync(new URL('../Makefile', import.meta.url), 'utf8');

class ElementStub {
  constructor(tag = 'div') {
    this.tagName = tag;
    this.children = [];
    this.attributes = {};
    this.classList = { add() {}, remove() {}, toggle() {} };
    this.dataset = {};
    this.parentElement = null;
  }
  append(...children) {
    for (const child of children) child.parentElement = this;
    this.children.push(...children);
  }
  replaceChildren(...children) {
    for (const child of this.children) child.parentElement = null;
    for (const child of children) child.parentElement = this;
    this.children = children;
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  focus() {
    this.focused = true;
  }
  querySelectorAll(selector) {
    const descendants = [];
    const visit = (node) => {
      for (const child of node.children || []) {
        descendants.push(child);
        visit(child);
      }
    };
    visit(this);
    if (selector === '.setting-row') {
      return descendants.filter((node) => node.className?.split(/\s+/).includes('setting-row'));
    }
    if (selector === '.setting-row-actions button') {
      return descendants.filter((node) => {
        if (node.tagName !== 'button') return false;
        for (let parent = node.parentElement; parent; parent = parent.parentElement) {
          if (parent.className?.split(/\s+/).includes('setting-row-actions')) return true;
        }
        return false;
      });
    }
    if (selector === 'button') return descendants.filter((node) => node.tagName === 'button');
    if (selector === 'input, button') {
      return descendants.filter((node) => ['input', 'button'].includes(node.tagName));
    }
    return [];
  }
  querySelector(selector) {
    if (selector === '.section-title button') {
      return (
        this.querySelectorAll('button').find((node) => {
          for (let parent = node.parentElement; parent; parent = parent.parentElement) {
            if (parent.className?.split(/\s+/).includes('section-title')) return true;
          }
          return false;
        }) || null
      );
    }
    if (selector === 'button') return this.querySelectorAll('button')[0] || null;
    return this.querySelectorAll(selector)[0] || null;
  }
}

const functionSource = (name) => {
  const signature = `function ${name}(`;
  const start = app.indexOf(signature);
  assert.ok(start >= 0, `${name} is present`);
  const open = app.indexOf('{', start + signature.length);
  let depth = 0;
  for (let index = open; index < app.length; index += 1) {
    if (app[index] === '{') depth += 1;
    if (app[index] === '}') depth -= 1;
    if (depth === 0) return app.slice(start, index + 1);
  }
  assert.fail(`${name} is complete`);
};

const asyncFunctionSource = (name) => {
  const signature = `async function ${name}(`;
  const start = app.indexOf(signature);
  assert.ok(start >= 0, `${name} is present`);
  const open = app.indexOf('{', start + signature.length);
  let depth = 0;
  for (let index = open; index < app.length; index += 1) {
    if (app[index] === '{') depth += 1;
    if (app[index] === '}') depth -= 1;
    if (depth === 0) return app.slice(start, index + 1);
  }
  assert.fail(`${name} is complete`);
};

const assignmentSource = (startNeedle, endNeedle) => {
  const start = app.indexOf(startNeedle);
  const end = app.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `${startNeedle} handler is present`);
  return app.slice(start, end);
};

class FormDataStub {
  constructor(form) {
    this.values = form.values;
  }
  get(key) {
    return this.values[key] ?? null;
  }
}

const setContext = (context, entries) => Object.assign(context, entries);

async function createUserFlow() {
  const requests = [];
  const form = {
    values: {
      username: 'casey',
      display_name: 'Casey Home',
      password: 'a strong test password',
      password_confirmation: 'different password',
      administrator: 'on',
    },
  };
  const error = new ElementStub();
  error.hidden = true;
  const dialog = {
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const document = {
    querySelector(selector) {
      return {
        '#create-user-form': form,
        '#create-user-error': error,
        '#create-user-dialog': dialog,
      }[selector];
    },
    querySelectorAll: () => [],
  };
  let fail = true;
  const context = vm.createContext({
    document,
    FormData: FormDataStub,
    serverUsers: [],
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (fail) throw Object.assign(new Error('Access denied by policy.'), { status: 403 });
      if (url === '/api/v1/users') {
        return [{ username: 'casey', groups: [], enabled: true, roles: ['administrator'] }];
      }
      if (url === '/api/v1/groups') return [];
      return {};
    },
    renderServerUsers() {},
    renderServerGroups() {},
    toast() {},
    errorMessage: (error) => error.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#create-user-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-create-group"]\')')}\nthis.handler = document.querySelector('#create-user-form').onsubmit;`,
    context,
  );
  const event = { currentTarget: form, preventDefault() {} };
  await context.handler(event);
  assert.equal(error.textContent, 'Passwords do not match.');
  assert.equal(requests.length, 0, 'a mismatched password is never sent to the API');
  form.values.password_confirmation = form.values.password;
  error.hidden = true;
  await context.handler(event);
  assert.equal(error.textContent, 'Access denied by policy.');
  assert.equal(error.hidden, false);
  assert.equal(error.focused, true, 'failed account creation focuses its announced error');
  assert.equal(error.attributes.tabindex, '-1');
  assert.equal(requests[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(requests[0][1].body), {
    username: 'casey',
    display_name: 'Casey Home',
    password: 'a strong test password',
    administrator: true,
  });
  fail = false;
  await context.handler(event);
  assert.equal(dialog.closed, true);
  assert.equal(
    requests.filter(([url, options]) => url === '/api/v1/users' && options.method === 'POST')
      .length,
    2,
    'failed creation is reported once and the retry submits once',
  );
}

async function resetPasswordRequiresMatchingConfirmation() {
  const requests = [];
  const effects = [];
  const error = new ElementStub();
  error.hidden = true;
  const submit = { disabled: false };
  const loginUsername = new ElementStub();
  const form = {
    values: { password: 'new secure password', password_confirmation: 'mistyped password' },
    reset() {
      this.values.password = '';
      this.values.password_confirmation = '';
    },
    querySelector: () => submit,
  };
  const dialog = {
    dataset: { username: 'casey' },
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        return {
          '#reset-user-password-form': form,
          '#reset-user-password-dialog': dialog,
          '#reset-user-password-error': error,
          '#login-username': loginUsername,
        }[selector];
      },
    },
    FormData: FormDataStub,
    json: async (url, options) => requests.push([url, options]),
    toast: (message) => effects.push(['toast', message]),
    errorMessage: (reason) => reason.message,
    currentSubject: { username: 'admin' },
    csrfKey: 'csrf-token',
    sessionStorage: { removeItem: (key) => effects.push(['csrf', key]) },
    clearHostFilesystemElevation: () => effects.push('clear-elevation'),
    preferencesLoaded: true,
    resetWorkspaceForSession: () => effects.push('reset-workspace'),
    setCurrentSubject(subject) {
      context.currentSubject = subject;
      effects.push(['subject', subject]);
    },
    showLogin: () => effects.push('show-login'),
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${functionSource('clearResetPasswordForm')}\n${assignmentSource("document.querySelector('#reset-user-password-form').onsubmit", 'function renderAuditLog(')}\nthis.submit = document.querySelector('#reset-user-password-form').onsubmit;\nthis.clear = clearResetPasswordForm;`,
    context,
  );
  const event = { currentTarget: form, preventDefault() {} };
  await context.submit(event);
  assert.equal(error.textContent, 'Passwords do not match.');
  assert.equal(error.focused, true);
  assert.equal(requests.length, 0, 'a mismatched reset password never reaches the API');

  form.values.password_confirmation = form.values.password;
  error.hidden = true;
  await context.submit(event);
  assert.equal(dialog.closed, true);
  assert.equal(requests.length, 1);
  assert.deepEqual(JSON.parse(requests[0][1].body), { password: 'new secure password' });
  assert.deepEqual(form.values, { password: '', password_confirmation: '' });
  assert.equal('username' in dialog.dataset, false);
  assert.equal(submit.disabled, false);

  dialog.dataset.username = 'admin';
  context.currentSubject = { username: 'admin' };
  form.values.password = 'new admin password';
  form.values.password_confirmation = 'new admin password';
  await context.submit(event);
  assert.equal(loginUsername.value, 'admin');
  assert.equal(context.currentSubject, null);
  assert.equal(context.preferencesLoaded, false);
  assert.ok(effects.includes('clear-elevation'));
  assert.ok(effects.includes('reset-workspace'));
  assert.ok(effects.includes('show-login'));
  assert.ok(effects.some(([kind, key]) => kind === 'csrf' && key === 'csrf-token'));
  assert.ok(
    effects.some(
      (entry) => Array.isArray(entry) && entry[0] === 'toast' && /Sign in again/.test(entry[1]),
    ),
  );

  form.values.password = 'cancelled secret';
  form.values.password_confirmation = 'cancelled secret';
  dialog.dataset.username = 'casey';
  context.clear();
  assert.deepEqual(form.values, { password: '', password_confirmation: '' });
  assert.equal('username' in dialog.dataset, false);
}

async function createIdentityReadbackUsesCanonicalIds() {
  for (const kind of ['user', 'group']) {
    const users = [];
    const groups = [];
    const requests = [];
    const error = new ElementStub();
    error.hidden = true;
    const dialog = {
      closed: false,
      close() {
        this.closed = true;
      },
    };
    const form = {
      values:
        kind === 'user'
          ? {
              username: 'Casey',
              display_name: 'Casey Home',
              password: 'a strong test password',
              password_confirmation: 'a strong test password',
              administrator: '',
            }
          : { name: 'FaMiLy', display_name: 'Family' },
    };
    const endpoint = kind === 'user' ? '/api/v1/users' : '/api/v1/groups';
    const idField = kind === 'user' ? 'username' : 'name';
    const records = kind === 'user' ? users : groups;
    const context = vm.createContext({
      document: {
        querySelector(selector) {
          return {
            [`#create-${kind}-form`]: form,
            [`#create-${kind}-error`]: error,
            [`#create-${kind}-dialog`]: dialog,
          }[selector];
        },
        querySelectorAll: () => [],
      },
      FormData: FormDataStub,
      serverUsers: [],
      serverGroups: [],
      json: async (url, options = {}) => {
        requests.push([url, options]);
        if (url === endpoint && options.method === 'POST') {
          const payload = JSON.parse(options.body);
          records.push({
            [idField]: payload[idField].toLowerCase(),
            display_name: payload.display_name,
          });
          throw new Error('connection dropped after create committed');
        }
        if (url === '/api/v1/users') return users;
        if (url === '/api/v1/groups') return groups;
        throw new Error(`Unexpected request: ${url}`);
      },
      renderServerUsers() {},
      renderServerGroups() {},
      toast() {},
      errorMessage: (reason) => reason.message,
    });
    const boundary =
      kind === 'user'
        ? 'document.querySelectorAll(\'[data-action="close-create-group"]\')'
        : 'document.querySelectorAll(\'[data-action="close-membership"]\')';
    vm.runInContext(
      `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource(`document.querySelector('#create-${kind}-form').onsubmit`, boundary)}\nthis.submit = document.querySelector('#create-${kind}-form').onsubmit;`,
      context,
    );
    await context.submit({ currentTarget: form, preventDefault() {} });

    const payload = JSON.parse(requests[0][1].body);
    assert.equal(payload[idField], kind === 'user' ? 'casey' : 'family');
    assert.equal(dialog.closed, true, `${kind} creation is recognized after a lost response`);
    assert.equal(error.hidden, true, `${kind} creation does not show a false error`);
    assert.equal(context[kind === 'user' ? 'serverUsers' : 'serverGroups'].length, 1);
  }
}

async function userEditDeleteFlow() {
  const requests = [];
  const confirmations = [];
  const toasts = [];
  let loseNextUserPatchResponse = false;
  let loseNextUserDeleteResponse = false;
  let currentUser = {
    username: 'casey',
    display_name: 'Casey',
    groups: [],
    enabled: true,
    roles: [],
  };
  const root = new ElementStub();
  let openedEditor;
  const document = {
    querySelector: (selector) => (selector === '#server-users' ? root : new ElementStub()),
    createElement: (tag) => new ElementStub(tag),
  };
  const context = vm.createContext({
    document,
    window: {
      confirm: (message) => {
        confirmations.push(message);
        return true;
      },
    },
    serverDirectoryAccess: { users: true, groups: true },
    serverGroups: [],
    renderServerUsers() {},
    renderServerGroups() {},
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url === '/api/v1/users/casey' && options.method === 'PATCH') {
        const update = JSON.parse(options.body);
        currentUser = { ...currentUser };
        if (Object.hasOwn(update, 'enabled')) currentUser.enabled = update.enabled;
        if (Object.hasOwn(update, 'administrator')) {
          currentUser.roles = update.administrator ? ['administrator'] : [];
        }
        if (loseNextUserPatchResponse) {
          loseNextUserPatchResponse = false;
          throw new Error('The response was lost after the server committed the update.');
        }
        return currentUser;
      }
      if (url === '/api/v1/users/casey' && options.method === 'DELETE') {
        currentUser = null;
        if (loseNextUserDeleteResponse) {
          loseNextUserDeleteResponse = false;
          throw new Error('The response was lost after the server deleted the user.');
        }
        return {};
      }
      if (url === '/api/v1/users') return currentUser ? [currentUser] : [];
      if (url === '/api/v1/groups') return [];
      throw new Error(`Unexpected API request: ${url}`);
    },
    openMembershipEditor() {},
    openDirectoryDisplayNameEditor: (...args) => {
      openedEditor = args;
    },
    openPasswordReset() {},
    toast: (message) => toasts.push(message),
    errorMessage: (error) => error.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminRowAction')}\n${functionSource('focusAdminNamedAction')}\n${asyncFunctionSource('refreshServerDirectory')}\n${asyncFunctionSource('deleteDirectoryRecordAndConfirm')}\n${asyncFunctionSource('patchUserAndConfirm')}\n${functionSource('renderServerUsers')}\nthis.render = renderServerUsers`,
    context,
  );
  context.render([currentUser]);
  assert.equal(root.children[1].attributes.role, 'group');
  assert.match(root.children[1].attributes['aria-label'], /User Casey, casey/);
  let controls = root.children[1].children[1].children;
  await controls.find((button) => button.textContent === 'Edit name').onclick();
  assert.deepEqual(openedEditor, ['user', 'casey', 'Casey']);
  assert.equal(controls[3].textContent, 'Make administrator');
  assert.equal(controls[3].attributes['aria-label'], 'Grant administrator role to casey');
  context.window.confirm = () => false;
  await controls[3].onclick();
  assert.equal(requests.length, 0, 'cancelled role promotion does not mutate the account');
  context.window.confirm = (message) => {
    confirmations.push(message);
    return true;
  };
  loseNextUserPatchResponse = true;
  await controls[3].onclick();
  assert.deepEqual(JSON.parse(requests[0][1].body), { administrator: true });
  assert.deepEqual(currentUser.roles, ['administrator']);
  assert.equal(
    toasts.at(-1),
    'Administrator access granted',
    'a lost response after committing a role change is confirmed from fresh server state',
  );
  assert.match(confirmations[0], /full administrator access/);
  controls = root.children[1].children[1].children;
  assert.equal(controls[3].textContent, 'Remove administrator');
  assert.equal(controls[3].attributes['aria-label'], 'Remove administrator role from casey');
  await controls[3].onclick();
  const demoteRequest = requests.find(([, options]) => options.body === '{"administrator":false}');
  assert.deepEqual(JSON.parse(demoteRequest[1].body), { administrator: false });
  controls = root.children[1].children[1].children;
  assert.equal(controls[3].textContent, 'Make administrator');
  await controls.find((button) => button.textContent === 'Disable').onclick();
  const disableRequest = requests.find(([, options]) => options.body === '{"enabled":false}');
  assert.equal(disableRequest[0], '/api/v1/users/casey');
  assert.equal(disableRequest[1].method, 'PATCH');
  assert.deepEqual(JSON.parse(disableRequest[1].body), { enabled: false });
  controls = root.children[1].children[1].children;
  assert.equal(controls.at(-1).attributes['aria-label'], 'Delete user casey');
  loseNextUserDeleteResponse = true;
  await controls.at(-1).onclick();
  assert.ok(
    requests.some(([url, options]) => url === '/api/v1/users/casey' && options.method === 'DELETE'),
  );
  assert.equal(
    root.children[0].children[1].focused,
    true,
    'focus returns to Create user after deletion',
  );
  assert.equal(toasts.at(-1), 'User deleted', 'a lost delete response is confirmed by readback');
}

async function groupMembershipFlow() {
  const requests = [];
  const toasts = [];
  let refreshedUsers = [];
  let refreshedGroups = [];
  let groupsForUser = [];
  let loseMembershipResponse = true;
  const checkbox = { checked: true };
  const dialog = {
    dataset: { username: 'casey' },
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const form = {};
  const error = new ElementStub();
  error.hidden = true;
  const selectors = [];
  const document = {
    querySelector(selector) {
      selectors.push(selector);
      if (selector === '#group-membership-dialog') return dialog;
      if (selector === '#group-membership-error') return error;
      if (selector === '#group-membership-form') return form;
      if (selector.includes('#group-membership-options input')) return checkbox;
      return new ElementStub();
    },
  };
  const context = vm.createContext({
    document,
    CSS: { escape: (value) => value },
    serverGroups: [{ name: 'family', display_name: 'Family' }],
    serverUsers: [{ username: 'casey', groups: [] }],
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url === '/api/v1/users/casey/groups' && options.method === 'PUT') {
        groupsForUser = JSON.parse(options.body).groups;
        if (loseMembershipResponse) {
          loseMembershipResponse = false;
          throw new Error('The response was lost after membership was saved.');
        }
        return {};
      }
      if (url === '/api/v1/users') return [{ username: 'casey', groups: groupsForUser }];
      if (url === '/api/v1/groups') return [{ name: 'family', display_name: 'Family' }];
      throw new Error(`Unexpected request: ${url}`);
    },
    renderServerUsers(users) {
      refreshedUsers = users;
    },
    renderServerGroups(groups) {
      refreshedGroups = groups;
    },
    toast: (message) => toasts.push(message),
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#group-membership-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-manage-group-members"]\')')}\nthis.handler = document.querySelector('#group-membership-form').onsubmit;`,
    context,
  );
  await context.handler({ preventDefault() {} });
  assert.equal(requests[0][0], '/api/v1/users/casey/groups');
  assert.equal(requests[0][1].method, 'PUT');
  assert.deepEqual(JSON.parse(requests[0][1].body), { groups: ['family'] });
  assert.ok(selectors.some((selector) => selector.includes('name="family"')));
  assert.deepEqual(context.serverUsers[0].groups, ['family']);
  assert.deepEqual(refreshedUsers[0].groups, ['family']);
  assert.deepEqual(refreshedGroups, [{ name: 'family', display_name: 'Family' }]);
  assert.equal(dialog.closed, true, 'a committed membership edit closes after readback');
  assert.deepEqual(toasts, ['Group membership saved']);
}

async function groupMembershipSaveCannotBeSubmittedTwice() {
  let writeCount = 0;
  let finishWrite;
  let savedGroups = [];
  const dialog = { dataset: { username: 'casey' }, close() {} };
  const checkbox = { checked: true, disabled: false };
  const saveButton = { disabled: false };
  const cancelButton = { disabled: true };
  const controls = [checkbox, saveButton, cancelButton];
  const form = {
    attributes: {},
    querySelectorAll: () => controls,
    setAttribute(name, value) {
      this.attributes[name] = value;
    },
    removeAttribute(name) {
      delete this.attributes[name];
    },
  };
  const error = new ElementStub();
  error.hidden = true;
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#group-membership-dialog') return dialog;
        if (selector === '#group-membership-form') return form;
        if (selector === '#group-membership-error') return error;
        if (selector.includes('#group-membership-options input')) return checkbox;
        return new ElementStub();
      },
    },
    CSS: { escape: (value) => value },
    serverGroups: [{ name: 'family', display_name: 'Family' }],
    serverUsers: [{ username: 'casey', groups: [] }],
    json: async (url, options = {}) => {
      if (url === '/api/v1/users/casey/groups' && options.method === 'PUT') {
        writeCount += 1;
        return await new Promise((resolve) => {
          finishWrite = () => {
            savedGroups = JSON.parse(options.body).groups;
            resolve({});
          };
        });
      }
      if (url === '/api/v1/users') return [{ username: 'casey', groups: savedGroups }];
      if (url === '/api/v1/groups') return [{ name: 'family', display_name: 'Family' }];
      throw new Error(`Unexpected request: ${url}`);
    },
    renderServerUsers() {},
    renderServerGroups() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#group-membership-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-manage-group-members"]\')')}\nthis.handler = document.querySelector('#group-membership-form').onsubmit;`,
    context,
  );

  const firstSubmission = context.handler({ preventDefault() {}, currentTarget: form });
  await Promise.resolve();
  assert.equal(dialog.dataset.saving, 'true', 'the dialog is marked while its save is pending');
  assert.equal(form.attributes['aria-busy'], 'true', 'assistive technology receives busy state');
  assert.ok(
    controls.every((control) => control.disabled),
    'all membership controls are locked',
  );
  await context.handler({ preventDefault() {}, currentTarget: form });
  assert.equal(writeCount, 1, 'a repeated submit cannot send the membership mutation twice');

  finishWrite();
  await firstSubmission;
  assert.equal(dialog.dataset.saving, undefined, 'the save lock is released after completion');
  assert.equal(form.attributes['aria-busy'], undefined, 'the busy state is cleared');
  assert.deepEqual(
    controls.map((control) => control.disabled),
    [false, false, true],
    'the original disabled state of each control is restored',
  );
}

async function groupMembershipHttpFailureIsNotReportedAsSuccess() {
  const member = { username: 'casey', groups: [] };
  const currentUser = { ...member, groups: ['family'] };
  const dialog = { dataset: { username: 'casey' }, close() {} };
  const error = new ElementStub();
  const form = {};
  error.hidden = true;
  const checkbox = { checked: true };
  const toasts = [];
  const reopened = [];
  const focused = [];
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#group-membership-dialog') return dialog;
        if (selector === '#group-membership-error') return error;
        if (selector === '#group-membership-form') return form;
        if (selector.includes('#group-membership-options input')) return checkbox;
        return new ElementStub();
      },
    },
    CSS: { escape: (value) => value },
    serverGroups: [{ name: 'family', display_name: 'Family' }],
    serverUsers: [member],
    json: async (url) => {
      if (url === '/api/v1/users/casey/groups') {
        const failure = new Error('Membership saved but audit write failed.');
        failure.status = 500;
        throw failure;
      }
      if (url === '/api/v1/users') return [currentUser];
      if (url === '/api/v1/groups') return [{ name: 'family', display_name: 'Family' }];
      throw new Error(`Unexpected request: ${url}`);
    },
    renderServerUsers() {},
    renderServerGroups() {},
    openMembershipEditor: (user) => reopened.push(user),
    toast: (message) => toasts.push(message),
    errorMessage: (reason) => reason.message,
    focusAdminError: (node) => focused.push(node),
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#group-membership-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-manage-group-members"]\')')}\nthis.handler = document.querySelector('#group-membership-form').onsubmit;`,
    context,
  );

  await context.handler({ preventDefault() {} });

  assert.equal(error.hidden, false);
  assert.match(error.textContent, /server reported a failure/i);
  assert.match(error.textContent, /check the audit status/i);
  assert.deepEqual(reopened, [currentUser], 'the editor reopens with the persisted membership');
  assert.deepEqual(toasts, [], 'an HTTP failure is never reported as a successful save');
  assert.deepEqual(focused, [error]);
}

async function partialGroupMembershipSaveReloadsCurrentState() {
  const users = [
    { username: 'alice', groups: [] },
    { username: 'bob', groups: [] },
  ];
  const groups = [{ name: 'family', display_name: 'Family' }];
  const requests = [];
  const checkboxes = new Map([
    ['alice', { checked: true }],
    ['bob', { checked: true }],
  ]);
  const dialog = {
    dataset: { group: 'family' },
    close() {
      this.closed = true;
    },
  };
  dialog.showModal = () => {
    dialog.open = true;
  };
  const options = new ElementStub();
  const title = new ElementStub('h2');
  const error = new ElementStub();
  error.hidden = true;
  const submit = { disabled: false };
  const form = { querySelectorAll: () => [submit] };
  let finishAlice;
  let refreshReads = 0;
  const context = vm.createContext({
    document: {
      createElement: (tag) => new ElementStub(tag),
      querySelector(selector) {
        if (selector === '#manage-group-members-dialog') return dialog;
        if (selector === '#manage-group-members-options') return options;
        if (selector === '#manage-group-members-title') return title;
        if (selector === '#manage-group-members-error') return error;
        if (selector === '#manage-group-members-form') return form;
        const match = selector.match(/input\[name="([^"]+)"\]/);
        if (match) return checkboxes.get(match[1]);
        return new ElementStub();
      },
    },
    CSS: { escape: (value) => value },
    serverUsers: users,
    serverGroups: groups,
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url.endsWith('/members') && options.method === 'POST') {
        const change = JSON.parse(options.body);
        if (change.username === 'bob') throw new Error('Temporary membership failure');
        return await new Promise((resolve) => {
          finishAlice = () => {
            users[0].groups = ['family'];
            resolve({});
          };
        });
      }
      if (url === '/api/v1/users' || url === '/api/v1/groups') refreshReads += 1;
      if (url === '/api/v1/users') return users;
      if (url === '/api/v1/groups') return groups;
      throw new Error(`Unexpected request: ${url}`);
    },
    renderServerUsers() {},
    renderServerGroups() {},
    focusAdminError(errorElement) {
      errorElement.setAttribute('tabindex', '-1');
      errorElement.focus();
    },
    errorMessage: (reason) => reason.message,
    toast() {},
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${functionSource('openGroupMembersEditor')}\n${assignmentSource("document.querySelector('#manage-group-members-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-acl-rule"]\')')}\nthis.handler = document.querySelector('#manage-group-members-form').onsubmit;`,
    context,
  );

  const pendingSave = context.handler({ currentTarget: form, preventDefault() {} });
  await Promise.resolve();
  assert.equal(refreshReads, 0, 'the UI waits for every membership request before reloading');
  finishAlice();
  await pendingSave;

  assert.equal(refreshReads, 2, 'both user and group membership state are reloaded');
  assert.deepEqual(context.serverUsers[0].groups, ['family']);
  assert.deepEqual(context.serverUsers[1].groups, []);
  assert.equal(dialog.open, true, 'the membership editor reopens after refreshing');
  assert.deepEqual(
    options.children.map((row) => row.children[1].checked),
    [true, false],
    'the reopened editor reflects only the membership change that actually succeeded',
  );
  assert.match(error.textContent, /1 membership change could not be saved/);
  assert.match(error.textContent, /Current memberships have been reloaded/);
  assert.equal(error.hidden, false);
  assert.equal(error.focused, true, 'the partial-save error receives focus');
  assert.equal(submit.disabled, false);
}

async function groupCreateDeleteFlow() {
  const requests = [];
  let groups = [];
  const form = { values: { name: 'family', display_name: 'Family' } };
  const error = new ElementStub();
  error.hidden = true;
  const dialog = {
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const document = {
    querySelector(selector) {
      return {
        '#create-group-form': form,
        '#create-group-error': error,
        '#create-group-dialog': dialog,
      }[selector];
    },
    querySelectorAll: () => [],
  };
  const createContext = vm.createContext({
    document,
    FormData: FormDataStub,
    serverUsers: [],
    serverGroups: [],
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url === '/api/v1/groups' && options.method === 'POST') {
        groups = [{ name: 'family', display_name: 'Family' }];
        return groups[0];
      }
      if (url === '/api/v1/groups') return groups;
      if (url === '/api/v1/users') return [];
      throw new Error(`Unexpected API request: ${url}`);
    },
    renderServerGroups() {},
    renderServerUsers() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#create-group-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-membership"]\')')}\nthis.handler = document.querySelector('#create-group-form').onsubmit;`,
    createContext,
  );
  await createContext.handler({ currentTarget: form, preventDefault() {} });
  assert.equal(dialog.closed, true);
  assert.equal(requests[0][0], '/api/v1/groups');
  assert.equal(requests[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(requests[0][1].body), { name: 'family', display_name: 'Family' });
  assert.deepEqual(createContext.serverGroups, [{ name: 'family', display_name: 'Family' }]);

  groups = [{ name: 'family', display_name: 'Family' }];
  const root = new ElementStub();
  const deletionToasts = [];
  let openedEditor;
  let loseDeleteResponse = true;
  let failAclCleanup = false;
  const removeContext = vm.createContext({
    document: {
      querySelector: (selector) => (selector === '#server-groups' ? root : new ElementStub()),
      createElement: (tag) => new ElementStub(tag),
    },
    window: { confirm: () => true },
    serverDirectoryAccess: { users: true, groups: true },
    serverUsers: [{ username: 'casey', groups: ['family'] }],
    serverGroups: [{ name: 'family', display_name: 'Family' }],
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url === '/api/v1/groups/family' && options.method === 'DELETE') {
        groups = [];
        if (failAclCleanup) {
          const error = new Error(
            'Group was deleted, but old access rules could not be removed; remove them before reusing this group name.',
          );
          error.status = 500;
          throw error;
        }
        if (loseDeleteResponse) {
          loseDeleteResponse = false;
          throw new Error('The response was lost after the server deleted the group.');
        }
        return {};
      }
      if (url === '/api/v1/groups') return groups;
      if (url === '/api/v1/users') return [{ username: 'casey', groups: [] }];
      throw new Error(`Unexpected API request: ${url}`);
    },
    openGroupMembersEditor() {},
    openDirectoryDisplayNameEditor: (...args) => {
      openedEditor = args;
    },
    renderServerUsers() {},
    renderServerGroups() {},
    toast: (message) => deletionToasts.push(message),
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminRowAction')}\n${asyncFunctionSource('refreshServerDirectory')}\n${asyncFunctionSource('deleteDirectoryRecordAndConfirm')}\n${functionSource('renderServerGroups')}\nthis.render = renderServerGroups`,
    removeContext,
  );
  removeContext.render(groups);
  const actions = root.children[1].children[1].children;
  assert.equal(root.children[1].attributes.role, 'group');
  assert.match(root.children[1].attributes['aria-label'], /Group Family, family, 1 member/);
  const remove = actions.find((button) => button.textContent === 'Delete');
  await actions.find((button) => button.textContent === 'Edit name').onclick();
  assert.deepEqual(openedEditor, ['group', 'family', 'Family']);
  assert.equal(remove.attributes['aria-label'], 'Delete group Family');
  await remove.onclick();
  assert.ok(
    requests.some(
      ([url, options]) => url === '/api/v1/groups/family' && options.method === 'DELETE',
    ),
  );
  assert.deepEqual(removeContext.serverGroups, []);
  assert.deepEqual(removeContext.serverUsers[0].groups, []);
  assert.equal(
    root.children[0].children[1].focused,
    true,
    'focus returns to Create group after deletion',
  );
  assert.deepEqual(deletionToasts, ['Group deleted']);

  groups = [{ name: 'family', display_name: 'Family' }];
  removeContext.serverGroups = groups;
  removeContext.render(groups);
  failAclCleanup = true;
  const partialDelete = root.children[1].children[1].children.find(
    (button) => button.textContent === 'Delete',
  );
  await partialDelete.onclick();
  assert.equal(removeContext.serverGroups.length, 0);
  assert.equal(
    deletionToasts.at(-1),
    'Group was deleted, but old access rules could not be removed; remove them before reusing this group name.',
    'a partial HTTP failure remains visible after readback confirms the group was deleted',
  );
}

async function directoryDisplayNameEditFlow() {
  for (const [kind, identifier, url, resourceKey] of [
    ['user', 'casey', '/api/v1/users/casey', 'username'],
    ['group', 'family', '/api/v1/groups/family', 'groupName'],
  ]) {
    const requests = [];
    const dialog = {
      dataset: { kind, identifier },
      closed: false,
      close() {
        this.closed = true;
      },
    };
    const input = { value: '  New display name  ' };
    const error = { hidden: true };
    const submit = { disabled: false };
    const root = new ElementStub();
    const focused = [];
    const notices = [];
    const document = {
      querySelector(selector) {
        return {
          '#edit-directory-label-dialog': dialog,
          '#directory-label-input': input,
          '#directory-label-error': error,
          '#server-users': root,
          '#server-groups': root,
        }[selector];
      },
    };
    const context = vm.createContext({
      document,
      json: async (requestUrl, options) => {
        requests.push([requestUrl, options]);
        return {};
      },
      refreshServerDirectory: async () => {},
      focusAdminNamedAction: (...args) => focused.push(args),
      toast: (message) => notices.push(message),
      errorMessage: (reason) => reason.message,
    });
    vm.runInContext(
      `${asyncFunctionSource('submitDirectoryDisplayNameEdit')}\nthis.submit = submitDirectoryDisplayNameEdit;`,
      context,
    );
    await context.submit({ currentTarget: { querySelector: () => submit }, preventDefault() {} });
    assert.equal(requests[0][0], url);
    assert.equal(requests[0][1].method, 'PATCH');
    assert.equal(requests[0][1].headers['content-type'], 'application/json');
    assert.deepEqual(JSON.parse(requests[0][1].body), { display_name: 'New display name' });
    assert.equal(dialog.closed, true);
    assert.equal(submit.disabled, false);
    assert.equal(error.hidden, true);
    assert.equal(focused[0][1], resourceKey);
    assert.equal(focused[0][2], identifier);
    assert.equal(notices.length, 1);
  }

  for (const [kind, identifier, key, label] of [
    ['user', 'casey', 'username', 'User name updated'],
    ['group', 'family', 'name', 'Group name updated'],
  ]) {
    let persistedName = 'Old name';
    let patchCalls = 0;
    let directoryReads = 0;
    const dialog = {
      dataset: { kind, identifier },
      closed: false,
      close() {
        this.closed = true;
      },
    };
    const input = { value: 'New name' };
    const error = { hidden: true };
    const submit = { disabled: false };
    const root = new ElementStub();
    const toasts = [];
    const record = () => ({ [key]: identifier, display_name: persistedName });
    const context = vm.createContext({
      document: {
        querySelector(selector) {
          return {
            '#edit-directory-label-dialog': dialog,
            '#directory-label-input': input,
            '#directory-label-error': error,
            '#server-users': root,
            '#server-groups': root,
          }[selector];
        },
      },
      json: async (_url, options) => {
        assert.equal(options.method, 'PATCH');
        patchCalls += 1;
        persistedName = JSON.parse(options.body).display_name;
        throw new Error('response lost after commit');
      },
      refreshServerDirectory: async () => {
        directoryReads += 1;
        return {
          usersAccess: true,
          groupsAccess: true,
          users: kind === 'user' ? [record()] : [],
          groups: kind === 'group' ? [record()] : [],
        };
      },
      focusAdminNamedAction() {},
      toast: (message) => toasts.push(message),
      errorMessage: (reason) => reason.message,
    });
    vm.runInContext(
      `${asyncFunctionSource('submitDirectoryDisplayNameEdit')}\nthis.submit = submitDirectoryDisplayNameEdit;`,
      context,
    );
    await context.submit({ currentTarget: { querySelector: () => submit }, preventDefault() {} });
    assert.equal(patchCalls, 1);
    assert.equal(directoryReads, 1, 'a lost mutation response triggers a directory readback');
    assert.equal(dialog.closed, true, 'a committed display-name change is reported as successful');
    assert.equal(error.hidden, true);
    assert.deepEqual(toasts, [label]);
  }
}

async function aclRuleRemovalFlow() {
  const rules = [
    {
      id: 'family-files',
      priority: 10,
      subject: { group: 'family' },
      resource: 'file:/photos',
      action: 'files.read',
      effect: 'allow',
    },
    {
      id: 'guest-files',
      priority: 20,
      subject: { group: 'guest' },
      resource: 'file:/photos',
      action: 'files.read',
      effect: 'deny',
    },
  ];
  const requests = [];
  const confirmations = [];
  const toasts = [];
  const root = new ElementStub();
  let loseDeleteResponse = true;
  const context = vm.createContext({
    document: {
      querySelector: () => root,
      createElement: (tag) => new ElementStub(tag),
    },
    window: {
      confirm(message) {
        confirmations.push(message);
        return confirmations.length > 1;
      },
    },
    renderQuickAccess: () => new ElementStub('section'),
    toast: (message) => toasts.push(message),
    errorMessage: (error) => error.message,
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (options.method === 'DELETE') {
        const id = decodeURIComponent(url.split('/').at(-1));
        rules.splice(
          rules.findIndex((rule) => rule.id === id),
          1,
        );
        if (loseDeleteResponse) {
          loseDeleteResponse = false;
          throw new Error('The response was lost after the server removed the ACL.');
        }
        return {};
      }
      return rules;
    },
  });
  vm.runInContext(
    `${functionSource('focusAdminRowAction')}\n${functionSource('subjectLabel')}\n${functionSource('renderAclRules')}\nthis.render = renderAclRules;`,
    context,
  );
  context.render(rules);
  const initialRows = root.querySelectorAll('.setting-row');
  assert.equal(initialRows.length, 2);
  assert.equal(initialRows[0].attributes.role, 'group');
  assert.match(initialRows[0].attributes['aria-label'], /Access rule family-files/);
  const remove = initialRows[0].querySelectorAll('.setting-row-actions button')[1];
  await remove.onclick();
  assert.equal(
    requests.some(([, options]) => options.method === 'DELETE'),
    false,
  );
  assert.match(confirmations[0], /takes effect immediately/);

  await remove.onclick();
  assert.equal(requests.filter(([, options]) => options.method === 'DELETE').length, 1);
  assert.equal(
    requests.filter(([url, options]) => url === '/api/v1/policy/rules' && !options.method).length,
    1,
    'the rule list is reread to verify the ACL revocation',
  );
  assert.equal(rules[0].id, 'guest-files');
  const nextEdit = root.querySelectorAll('.setting-row-actions button')[0];
  assert.equal(nextEdit.getAttribute('aria-label'), 'Edit access rule guest-files');
  assert.equal(nextEdit.focused, true, 'focus moves to the remaining ACL rule after removal');
  assert.deepEqual(toasts, ['Access rule removed']);
}

async function aclPriorityDenyFlow() {
  const requests = [];
  const formElement = { dataset: { ensureAppsWorkspace: '' } };
  const values = {
    id: 'casey-jellyfin-deny',
    priority: '25',
    subject_kind: 'group',
    subject_value: 'family',
    resource: 'app:jellyfin',
    action: 'app.view',
    effect: 'deny',
  };
  const error = new ElementStub();
  error.hidden = true;
  const document = {
    querySelector(selector) {
      return selector === '#create-acl-rule-form'
        ? formElement
        : selector === '#create-acl-rule-error'
          ? error
          : new ElementStub();
    },
  };
  const context = vm.createContext({
    document,
    FormData: FormDataStub,
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (requests.length === 1)
        throw Object.assign(new Error('Policy denied this action.'), { status: 403 });
      return [];
    },
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    renderAclRules() {},
    toast: (message) => toasts.push(message),
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
    context,
  );
  for (const invalidPriority of ['1.5', '2147483648', '-2147483649', '']) {
    values.priority = invalidPriority;
    await context.handler({ currentTarget: { values }, preventDefault() {} });
    assert.equal(
      requests.length,
      0,
      `invalid ACL priority ${invalidPriority} is not sent to the API`,
    );
    assert.match(error.textContent, /whole number between -2147483648 and 2147483647/);
  }
  values.priority = '25';
  await context.handler({ currentTarget: { values }, preventDefault() {} });
  assert.equal(error.textContent, 'Policy denied this action.');
  assert.equal(error.hidden, false);
  await context.handler({ currentTarget: { values }, preventDefault() {} });
  assert.equal(requests[0][0], '/api/v1/policy/rules');
  assert.equal(requests[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(requests[0][1].body), {
    id: 'casey-jellyfin-deny',
    priority: 25,
    subject: { group: 'family' },
    resource: 'app:jellyfin',
    action: 'app.view',
    effect: 'deny',
  });
}

async function appGrantPartialFailureReloadsAndCanRetry() {
  const requests = [];
  const rules = [];
  const renderedRules = [];
  const form = {
    dataset: { ensureAppsWorkspace: 'true' },
    values: {
      id: 'family-media-allow',
      priority: '100',
      subject_kind: 'group',
      subject_value: 'family',
      subject_key: '',
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
  };
  const error = new ElementStub();
  error.hidden = true;
  const dialog = {
    closed: false,
    close() {
      this.closed = true;
    },
  };
  let failWorkspaceGrant = true;
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#create-acl-rule-form') return form;
        if (selector === '#create-acl-rule-error') return error;
        if (selector === '#create-acl-rule-dialog') return dialog;
        return new ElementStub();
      },
    },
    FormData: FormDataStub,
    json: async (url, options = {}) => {
      requests.push([url, options]);
      if (url === '/api/v1/policy/rules' && options.method === 'POST') {
        const rule = JSON.parse(options.body);
        if (rule.resource === 'plugin:apps.core' && failWorkspaceGrant) {
          failWorkspaceGrant = false;
          throw new Error('Workspace policy write failed');
        }
        const existing = rules.findIndex((candidate) => candidate.id === rule.id);
        if (existing >= 0) rules[existing] = rule;
        else rules.push(rule);
        return rule;
      }
      if (url === '/api/v1/policy/rules') return structuredClone(rules);
      throw new Error(`Unexpected request: ${url}`);
    },
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    renderAclRules: (current) => renderedRules.push(structuredClone(current)),
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
    context,
  );

  await context.handler({ currentTarget: form, preventDefault() {} });
  assert.equal(
    rules.length,
    1,
    'the first app rule was persisted before the workspace write failed',
  );
  assert.equal(rules[0].resource, 'app:media');
  assert.equal(dialog.closed, false, 'the incomplete grant remains editable');
  assert.match(error.textContent, /App access was saved, but Apps workspace access was not/);
  assert.match(error.textContent, /ACL list was reloaded/);
  assert.equal(renderedRules.at(-1)[0].id, 'family-media-allow');
  assert.equal(error.focused, true, 'the partial-save explanation receives focus');

  await context.handler({ currentTarget: form, preventDefault() {} });
  assert.equal(dialog.closed, true, 'retry closes the editor after both rules save');
  assert.ok(rules.some((rule) => rule.resource === 'plugin:apps.core' && rule.effect === 'allow'));
  assert.equal(error.hidden, true);
  assert.ok(renderedRules.at(-1).some((rule) => rule.resource === 'plugin:apps.core'));
  assert.equal(requests.filter(([, options]) => options.method === 'POST').length, 4);
}

async function appWorkspaceRulesAvoidSanitizedGroupIdCollisions() {
  const rules = [];
  const form = {
    dataset: { ensureAppsWorkspace: 'true' },
    values: {
      id: 'team-colon-app-view',
      priority: '100',
      subject_kind: 'group',
      subject_value: 'team:ops',
      subject_key: '',
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
  };
  const error = new ElementStub();
  error.hidden = true;
  const dialog = { close() {} };
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#create-acl-rule-form') return form;
        if (selector === '#create-acl-rule-error') return error;
        if (selector === '#create-acl-rule-dialog') return dialog;
        return new ElementStub();
      },
    },
    FormData: FormDataStub,
    json: async (url, options = {}) => {
      if (url !== '/api/v1/policy/rules') throw new Error(`Unexpected request: ${url}`);
      if (options.method === 'POST') {
        const rule = JSON.parse(options.body);
        if (rules.some((existing) => existing.id === rule.id)) {
          throw Object.assign(new Error('Rule id already exists.'), { status: 409 });
        }
        rules.push(rule);
        return rule;
      }
      return structuredClone(rules);
    },
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    renderAclRules() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
    context,
  );

  await context.handler({ currentTarget: form, preventDefault() {} });
  Object.assign(form.values, {
    id: 'team-dash-app-view',
    subject_value: 'team-ops',
  });
  await context.handler({ currentTarget: form, preventDefault() {} });

  const workspaceRules = rules.filter(
    (rule) => rule.resource === 'plugin:apps.core' && rule.action === 'plugin.view',
  );
  assert.equal(workspaceRules.length, 2, 'each distinct group gets an Apps workspace allow');
  assert.notEqual(workspaceRules[0].id, workspaceRules[1].id);
  assert.deepEqual(
    new Set(workspaceRules.map((rule) => rule.subject.group)),
    new Set(['team:ops', 'team-ops']),
  );
  assert.equal(error.hidden, true, 'both ACL forms complete without a partial-save error');
}

async function aclGrantResponseLossIsVerifiedFromServer() {
  const rules = [];
  const renderedRules = [];
  const form = {
    dataset: { ensureAppsWorkspace: 'true' },
    values: {
      id: 'family-media-allow',
      priority: '100',
      subject_kind: 'group',
      subject_value: 'family',
      subject_key: '',
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
  };
  const error = new ElementStub();
  error.hidden = true;
  const dialog = {
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const toasts = [];
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#create-acl-rule-form') return form;
        if (selector === '#create-acl-rule-error') return error;
        if (selector === '#create-acl-rule-dialog') return dialog;
        return new ElementStub();
      },
    },
    FormData: FormDataStub,
    json: async (url, options = {}) => {
      if (url === '/api/v1/policy/rules' && options.method === 'POST') {
        const rule = JSON.parse(options.body);
        const existing = rules.findIndex((candidate) => candidate.id === rule.id);
        if (existing >= 0) rules[existing] = rule;
        else rules.push(rule);
        if (rule.resource === 'plugin:apps.core') {
          throw new Error('response lost after commit');
        }
        return rule;
      }
      if (url === '/api/v1/policy/rules') return structuredClone(rules);
      throw new Error(`Unexpected request: ${url}`);
    },
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    renderAclRules: (current) => renderedRules.push(structuredClone(current)),
    toast: (message) => toasts.push(message),
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
    context,
  );

  await context.handler({ currentTarget: form, preventDefault() {} });
  assert.equal(rules.length, 2, 'both the app and Apps workspace rules committed');
  assert.equal(dialog.closed, true, 'a lost second-write response is verified as completed');
  assert.equal(error.hidden, true, 'a verified write does not leave a false error in the form');
  assert.deepEqual(toasts, ['Access rule saved']);
  assert.equal(renderedRules.at(-1).length, 2, 'the UI shows the verified persisted ACL rules');
}

async function adminUserGroupAppFileAclJourney() {
  const state = { users: [], groups: [], rules: [] };
  const requests = [];
  const clone = (value) => structuredClone(value);
  const api = async (url, options = {}) => {
    requests.push([url, options.method || 'GET']);
    const body = options.body ? JSON.parse(options.body) : {};
    if (url === '/api/v1/users' && options.method === 'POST') {
      const user = {
        ...body,
        groups: [],
        enabled: true,
        roles: body.administrator ? ['administrator'] : [],
      };
      delete user.password;
      delete user.administrator;
      state.users.push(user);
      return clone(user);
    }
    if (url === '/api/v1/groups' && options.method === 'POST') {
      const group = { ...body };
      state.groups.push(group);
      return clone(group);
    }
    if (url === '/api/v1/users') return clone(state.users);
    if (url === '/api/v1/groups') return clone(state.groups);
    if (url === '/api/v1/users/casey/groups' && options.method === 'PUT') {
      state.users[0].groups = [...body.groups];
      return clone(state.users[0]);
    }
    if (url === '/api/v1/users/casey' && options.method === 'PATCH') {
      if (Object.hasOwn(body, 'administrator')) {
        state.users[0].roles = body.administrator ? ['administrator'] : [];
      }
      return clone(state.users[0]);
    }
    if (url === '/api/v1/policy/rules' && options.method === 'POST') {
      const index = state.rules.findIndex((rule) => rule.id === body.id);
      if (index < 0) state.rules.push(body);
      else state.rules[index] = body;
      return clone(body);
    }
    if (url === '/api/v1/policy/rules') return clone(state.rules);
    throw new Error(`Unexpected journey API request: ${options.method || 'GET'} ${url}`);
  };
  const refreshSource = asyncFunctionSource('refreshServerDirectory');
  const focusErrorSource = functionSource('focusAdminError');
  const renderers = { renderServerUsers() {}, renderServerGroups() {} };

  const userForm = {
    values: {
      username: 'casey',
      display_name: 'Casey',
      password: 'local test password',
      password_confirmation: 'local test password',
      administrator: '',
    },
  };
  const userDialog = { close() {} };
  const userCtx = vm.createContext({
    document: {
      querySelector: (selector) =>
        ({
          '#create-user-form': userForm,
          '#create-user-error': new ElementStub(),
          '#create-user-dialog': userDialog,
        })[selector],
      querySelectorAll: () => [],
    },
    FormData: FormDataStub,
    json: api,
    serverUsers: [],
    serverGroups: [],
    ...renderers,
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${focusErrorSource}\n${refreshSource}\n${assignmentSource("document.querySelector('#create-user-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-create-group"]\')')}\nthis.submit = document.querySelector('#create-user-form').onsubmit;`,
    userCtx,
  );
  await userCtx.submit({ currentTarget: userForm, preventDefault() {} });
  assert.equal(state.users[0].username, 'casey', 'the user create form seeds the shared directory');

  const groupForm = { values: { name: 'family', display_name: 'Family' } };
  const groupCtx = vm.createContext({
    document: {
      querySelector: (selector) =>
        ({
          '#create-group-form': groupForm,
          '#create-group-error': new ElementStub(),
          '#create-group-dialog': { close() {} },
        })[selector],
      querySelectorAll: () => [],
    },
    FormData: FormDataStub,
    json: api,
    serverUsers: state.users,
    serverGroups: state.groups,
    ...renderers,
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${focusErrorSource}\n${refreshSource}\n${assignmentSource("document.querySelector('#create-group-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-membership"]\')')}\nthis.submit = document.querySelector('#create-group-form').onsubmit;`,
    groupCtx,
  );
  await groupCtx.submit({ currentTarget: groupForm, preventDefault() {} });
  assert.equal(state.groups[0].name, 'family', 'the group create form seeds the shared directory');

  const membershipDialog = { dataset: { username: 'casey' }, close() {} };
  const membershipCheckbox = { checked: true };
  const membershipForm = {};
  const membershipCtx = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#group-membership-dialog') return membershipDialog;
        if (selector === '#group-membership-error') return new ElementStub();
        if (selector === '#group-membership-form') return membershipForm;
        if (selector.includes('#group-membership-options input')) return membershipCheckbox;
        return new ElementStub();
      },
    },
    CSS: { escape: (value) => value },
    FormData: FormDataStub,
    json: api,
    serverUsers: clone(state.users),
    serverGroups: clone(state.groups),
    ...renderers,
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${refreshSource}\n${assignmentSource("document.querySelector('#group-membership-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-manage-group-members"]\')')}\nthis.submit = document.querySelector('#group-membership-form').onsubmit;`,
    membershipCtx,
  );
  await membershipCtx.submit({ currentTarget: membershipForm, preventDefault() {} });
  assert.deepEqual(
    state.users[0].groups,
    ['family'],
    'the user membership form updates the API state',
  );

  const userRoot = new ElementStub();
  const roleCtx = vm.createContext({
    document: {
      querySelector: (selector) => (selector === '#server-users' ? userRoot : new ElementStub()),
      createElement: (tag) => new ElementStub(tag),
    },
    window: { confirm: () => true },
    serverDirectoryAccess: { users: true, groups: true },
    serverGroups: clone(state.groups),
    json: api,
    refreshServerDirectory: async () => ({
      users: clone(state.users),
      groups: clone(state.groups),
    }),
    openMembershipEditor() {},
    openPasswordReset() {},
    openDirectoryDisplayNameEditor() {},
    focusAdminNamedAction() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${asyncFunctionSource('patchUserAndConfirm')}\n${functionSource('renderServerUsers')}\nthis.render = renderServerUsers;`,
    roleCtx,
  );
  roleCtx.render(clone(state.users));
  const promote = userRoot.children[1].children[1].children.find((button) =>
    button.textContent.includes('administrator'),
  );
  await promote.onclick();
  assert.ok(
    state.users[0].roles.includes('administrator'),
    'role action updates the same user record',
  );

  const aclForm = {
    dataset: { ensureAppsWorkspace: 'true' },
    values: {
      id: 'family-media-view',
      priority: '100',
      subject_kind: 'group',
      subject_value: 'family',
      subject_key: '',
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
  };
  const aclDialog = { close() {} };
  const aclCtx = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#create-acl-rule-form') return aclForm;
        if (selector === '#create-acl-rule-error') return new ElementStub();
        if (selector === '#create-acl-rule-dialog') return aclDialog;
        return new ElementStub();
      },
    },
    FormData: FormDataStub,
    json: api,
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    renderAclRules() {},
    focusAdminError() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.submit = document.querySelector('#create-acl-rule-form').onsubmit;`,
    aclCtx,
  );
  await aclCtx.submit({ currentTarget: aclForm, preventDefault() {} });
  aclForm.dataset.ensureAppsWorkspace = '';
  Object.assign(aclForm.values, {
    id: 'family-private-files-read',
    resource: 'file:/shared/private',
    action: 'files.read',
  });
  await aclCtx.submit({ currentTarget: aclForm, preventDefault() {} });

  assert.ok(
    state.rules.some((rule) => rule.subject.group === 'family' && rule.resource === 'app:media'),
    'the group app-visibility grant is saved through the ACL form',
  );
  assert.ok(
    state.rules.some(
      (rule) => rule.resource === 'plugin:apps.core' && rule.action === 'plugin.view',
    ),
    'the app grant also supplies access to the Apps workspace',
  );
  assert.ok(
    state.rules.some(
      (rule) => rule.subject.group === 'family' && rule.resource === 'file:/shared/private',
    ),
    'the same group receives the path-scoped file ACL from the rule form',
  );
  assert.deepEqual(
    requests.slice(0, 6).map(([url, method]) => `${method} ${url}`),
    [
      'POST /api/v1/users',
      'GET /api/v1/users',
      'GET /api/v1/groups',
      'POST /api/v1/groups',
      'GET /api/v1/users',
      'GET /api/v1/groups',
    ],
    'the journey starts with real user and group UI operations before granting membership and policy',
  );
}

async function singleSessionRoleGroupAppFilePermissionJourney() {
  const state = {
    users: [
      {
        id: 'user-casey',
        username: 'casey',
        display_name: 'Casey',
        enabled: true,
        groups: [],
        roles: [],
      },
    ],
    groups: [{ name: 'family', display_name: 'Family' }],
    rules: [],
  };
  const sessionId = 'single-admin-browser-session';
  const requests = [];
  const elements = new Map();
  const userRoot = new ElementStub();
  elements.set('#server-users', userRoot);
  const clone = (value) => structuredClone(value);
  const api = async (url, options = {}) => {
    requests.push([sessionId, url, options.method || 'GET']);
    const body = options.body ? JSON.parse(options.body) : {};
    if (url === '/api/v1/users') return clone(state.users);
    if (url === '/api/v1/groups') return clone(state.groups);
    if (url === '/api/v1/users/casey' && options.method === 'PATCH') {
      if (Object.hasOwn(body, 'administrator')) {
        state.users[0].roles = body.administrator ? ['administrator'] : [];
      }
      return clone(state.users[0]);
    }
    if (url === '/api/v1/users/casey/groups' && options.method === 'PUT') {
      state.users[0].groups = [...body.groups];
      return clone(state.users[0]);
    }
    if (url === '/api/v1/policy/rules' && options.method === 'POST') {
      const index = state.rules.findIndex((rule) => rule.id === body.id);
      if (index < 0) state.rules.push(body);
      else state.rules[index] = body;
      return clone(body);
    }
    if (url === '/api/v1/policy/rules') return clone(state.rules);
    throw new Error(`Unexpected single-session API request: ${options.method || 'GET'} ${url}`);
  };
  const context = vm.createContext({
    document: {
      querySelector: (selector) => elements.get(selector) || new ElementStub(),
      querySelectorAll: () => [],
      createElement: (tag) => new ElementStub(tag),
    },
    window: { confirm: () => true },
    CSS: { escape: (value) => value },
    FormData: FormDataStub,
    json: api,
    serverUsers: clone(state.users),
    serverGroups: clone(state.groups),
    serverDirectoryAccess: { users: true, groups: true },
    renderServerUsers() {},
    renderServerGroups() {},
    renderAclRules() {},
    focusAdminError() {},
    subjectLabel: (subject) => `${Object.keys(subject)[0]}:${Object.values(subject)[0]}`,
    toast() {},
    errorMessage: (error) => error.message,
    openMembershipEditor() {},
    openPasswordReset() {},
    openDirectoryDisplayNameEditor() {},
    focusAdminNamedAction() {},
  });
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${asyncFunctionSource('patchUserAndConfirm')}\n${functionSource('renderServerUsers')}\nthis.renderUsers = renderServerUsers;`,
    context,
  );
  context.renderUsers(clone(state.users));
  const promote = userRoot.children[1].children[1].children.find((button) =>
    button.textContent.includes('administrator'),
  );
  await promote.onclick();
  assert.ok(state.users[0].roles.includes('administrator'));

  const membershipDialog = { dataset: { username: 'casey' }, close() {} };
  const membershipError = new ElementStub();
  const membershipForm = {};
  const membershipCheckbox = { checked: true };
  elements.set('#group-membership-dialog', membershipDialog);
  elements.set('#group-membership-error', membershipError);
  elements.set('#group-membership-form', membershipForm);
  elements.set('#group-membership-options input[name="family"]', membershipCheckbox);
  vm.runInContext(
    `${asyncFunctionSource('refreshServerDirectory')}\n${assignmentSource("document.querySelector('#group-membership-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-manage-group-members"]\')')}\nthis.submitMembership = document.querySelector('#group-membership-form').onsubmit;`,
    context,
  );

  await context.submitMembership({ currentTarget: membershipForm, preventDefault() {} });
  assert.deepEqual(state.users[0].groups, ['family']);

  const aclError = new ElementStub();
  const aclForm = {
    dataset: { ensureAppsWorkspace: 'true' },
    values: {
      id: 'family-media-view',
      priority: '100',
      subject_kind: 'group',
      subject_value: 'family',
      subject_key: '',
      resource: 'app:media',
      action: 'app.view',
      effect: 'allow',
    },
  };
  elements.set('#create-acl-rule-form', aclForm);
  elements.set('#create-acl-rule-error', aclError);
  elements.set('#create-acl-rule-dialog', { close() {} });
  vm.runInContext(
    `${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.submitRule = document.querySelector('#create-acl-rule-form').onsubmit;`,
    context,
  );
  await context.submitRule({ currentTarget: aclForm, preventDefault() {} });
  aclForm.dataset.ensureAppsWorkspace = '';
  Object.assign(aclForm.values, {
    id: 'family-private-files-read',
    resource: 'file:/shared/private',
    action: 'files.read',
  });
  await context.submitRule({ currentTarget: aclForm, preventDefault() {} });

  const appRule = state.rules.find(
    (rule) => rule.resource === 'app:media' && rule.action === 'app.view',
  );
  const fileRule = state.rules.find(
    (rule) => rule.resource === 'file:/shared/private' && rule.action === 'files.read',
  );
  assert.equal(appRule.subject.group, 'family', 'app visibility is granted to the selected group');
  assert.equal(fileRule.subject.group, 'family', 'file access is granted to the same group');
  assert.ok(state.users[0].groups.includes(appRule.subject.group));
  assert.ok(state.users[0].groups.includes(fileRule.subject.group));
  assert.ok(
    state.rules.some(
      (rule) => rule.resource === 'plugin:apps.core' && rule.action === 'plugin.view',
    ),
    'opening Apps workspace is included with app visibility',
  );
  assert.deepEqual(
    [...new Set(requests.map(([requestSession]) => requestSession))],
    [sessionId],
    'group membership and app/file ACL changes share one authenticated API session',
  );
  assert.ok(
    requests.some(([, url, method]) => url === '/api/v1/users/casey/groups' && method === 'PUT'),
  );
  assert.ok(
    requests.some(([, url, method]) => url === '/api/v1/users/casey' && method === 'PATCH'),
    'the administrator role action uses the same authenticated API session',
  );
  assert.equal(
    requests.filter(([, url, method]) => url === '/api/v1/policy/rules' && method === 'POST')
      .length,
    3,
    'the app, Apps workspace, and file permission rules are all persisted in the same session',
  );
}

async function aclTrustedSubjectFlow() {
  const submit = assignmentSource(
    "document.querySelector('#create-acl-rule-form').onsubmit",
    'function selectView(',
  );
  const cases = [
    {
      kind: 'network_login',
      value: 'alice@example.test',
      expected: { network_login: 'alice@example.test' },
    },
    {
      kind: 'network_node',
      value: 'guest-laptop',
      expected: { network_node: 'guest-laptop' },
    },
    {
      kind: 'network_tag',
      value: 'tag:family',
      expected: { network_tag: 'tag:family' },
    },
    {
      kind: 'context',
      key: 'network_login',
      value: 'alice@example.test',
      expected: { context: { key: 'network_login', value: 'alice@example.test' } },
    },
  ];
  for (const [index, candidate] of cases.entries()) {
    const requests = [];
    const formElement = { dataset: { ensureAppsWorkspace: '' } };
    const values = {
      id: `trusted-subject-${index}`,
      priority: '100',
      subject_kind: candidate.kind,
      subject_key: candidate.key || '',
      subject_value: candidate.value,
      resource: 'app:jellyfin',
      action: 'app.view',
      effect: 'allow',
    };
    formElement.values = values;
    const error = new ElementStub();
    error.hidden = true;
    const dialog = { close() {} };
    const context = vm.createContext({
      document: {
        querySelector(selector) {
          return selector === '#create-acl-rule-form'
            ? formElement
            : selector === '#create-acl-rule-error'
              ? error
              : dialog;
        },
      },
      FormData: FormDataStub,
      json: async (url, options = {}) => {
        requests.push([url, options]);
        return url === '/api/v1/policy/rules' && options.method === 'POST' ? {} : [];
      },
      renderAclRules() {},
      toast() {},
      errorMessage: (reason) => reason.message,
    });
    vm.runInContext(
      `${functionSource('focusAdminError')}\n${submit}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
      context,
    );
    await context.handler({ currentTarget: formElement, preventDefault() {} });
    assert.equal(error.hidden, true, `${candidate.kind} subject is accepted: ${error.textContent}`);
    assert.deepEqual(JSON.parse(requests[0][1].body).subject, candidate.expected);
  }

  const labelContext = vm.createContext({});
  vm.runInContext(`${functionSource('subjectLabel')}\nthis.label = subjectLabel;`, labelContext);
  assert.equal(
    labelContext.label({ context: { key: 'network_login', value: 'alice@example.test' } }),
    'context:network_login=alice@example.test',
  );
  for (const kind of ['network_login', 'network_node', 'network_tag', 'context']) {
    assert.ok(html.includes(`<option value="${kind}">`), `${kind} appears in the ACL form`);
  }
}

async function aclRuleEditFlow() {
  const rule = {
    id: 'deny-family-files',
    priority: 42,
    subject: { context: { key: 'network_tag', value: 'tag:family' } },
    resource: 'file:/photos',
    action: 'files.write',
    effect: 'deny',
  };
  const root = new ElementStub();
  const seeds = [];
  const renderContext = vm.createContext({
    document: {
      querySelector: () => root,
      createElement: (tag) => new ElementStub(tag),
    },
    renderQuickAccess: () => new ElementStub('section'),
    openRuleDialog: (seed) => seeds.push(seed),
    window: { confirm: () => true },
    json: async () => [],
    toast() {},
    errorMessage: (error) => error.message,
  });
  vm.runInContext(
    `${functionSource('subjectLabel')}\n${functionSource('renderAclRules')}\nthis.render = renderAclRules;`,
    renderContext,
  );
  renderContext.render([rule]);
  const edit = root.children[3].children[1].children[0];
  assert.equal(edit.textContent, 'Edit');
  assert.equal(edit.attributes['aria-label'], `Edit access rule ${rule.id}`);
  edit.onclick();
  assert.deepEqual(JSON.parse(JSON.stringify(seeds[0])), {
    editing: true,
    id: rule.id,
    priority: rule.priority,
    subjectKind: 'context',
    subjectValue: 'tag:family',
    subjectKey: 'network_tag',
    resource: rule.resource,
    action: rule.action,
    effect: rule.effect,
  });

  const editorDialog = { showModal() {} };
  const editorTitle = new ElementStub('h2');
  const contextField = new ElementStub('label');
  const valueLabel = new ElementStub('span');
  const editorError = new ElementStub('p');
  editorError.hidden = true;
  const editorForm = {
    dataset: {},
    elements: {
      id: {},
      priority: {},
      subject_kind: { value: '' },
      subject_value: {},
      subject_key: {},
      resource: {},
      action: {},
      effect: {},
    },
    reset() {
      for (const element of Object.values(this.elements)) element.value = '';
    },
  };
  const editorContext = vm.createContext({
    document: {
      querySelector(selector) {
        return {
          '#create-acl-rule-dialog': editorDialog,
          '#create-acl-rule-form': editorForm,
          '#acl-rule-dialog-title': editorTitle,
          '#acl-subject-key-field': contextField,
          '#acl-subject-value-label': valueLabel,
          '#create-acl-rule-error': editorError,
        }[selector];
      },
    },
  });
  vm.runInContext(
    `${functionSource('updateAclSubjectFields')}\n${assignmentSource('function openRuleDialog(', 'async function openAccessRuleForResource(')}\nthis.open = openRuleDialog;`,
    editorContext,
  );
  editorContext.open(seeds[0]);
  assert.equal(editorTitle.textContent, 'Edit ACL rule');
  assert.equal(editorForm.elements.id.value, rule.id);
  assert.equal(editorForm.elements.id.readOnly, true);
  assert.equal(editorForm.elements.priority.value, String(rule.priority));
  assert.equal(editorForm.elements.subject_kind.value, 'context');
  assert.equal(editorForm.elements.subject_key.value, 'network_tag');
  assert.equal(editorForm.elements.subject_value.value, 'tag:family');
  assert.equal(editorForm.elements.resource.value, rule.resource);
  assert.equal(editorForm.elements.action.value, rule.action);
  assert.equal(editorForm.elements.effect.value, rule.effect);

  const requests = [];
  const error = new ElementStub();
  error.hidden = true;
  const dialog = {
    closed: false,
    close() {
      this.closed = true;
    },
  };
  const form = {
    dataset: { editing: 'true', ensureAppsWorkspace: '' },
    values: {
      id: rule.id,
      priority: String(rule.priority),
      subject_kind: 'context',
      subject_key: 'network_tag',
      subject_value: 'tag:family',
      resource: rule.resource,
      action: rule.action,
      effect: rule.effect,
    },
  };
  const saveContext = vm.createContext({
    document: {
      querySelector(selector) {
        return selector === '#create-acl-rule-form'
          ? form
          : selector === '#create-acl-rule-error'
            ? error
            : dialog;
      },
    },
    FormData: FormDataStub,
    json: async (url, options = {}) => {
      requests.push([url, options]);
      return [];
    },
    renderAclRules() {},
    toast() {},
    errorMessage: (reason) => reason.message,
  });
  vm.runInContext(
    `${functionSource('focusAdminError')}\n${assignmentSource("document.querySelector('#create-acl-rule-form').onsubmit", 'function selectView(')}\nthis.handler = document.querySelector('#create-acl-rule-form').onsubmit;`,
    saveContext,
  );
  await saveContext.handler({ currentTarget: form, preventDefault() {} });
  assert.equal(requests[0][0], `/api/v1/policy/rules/${rule.id}`);
  assert.equal(requests[0][1].method, 'PUT');
  assert.deepEqual(JSON.parse(requests[0][1].body), rule);
  assert.equal(dialog.closed, true);
}

async function filePermissionRulesHaveIndependentIds() {
  const dialog = { showModal() {}, close() {} };
  const title = new ElementStub('h2');
  const path = new ElementStub('p');
  const rulesRoot = new ElementStub('section');
  const seeds = [];
  let token = 0;
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        return {
          '#file-properties-dialog': dialog,
          '#file-properties-title': title,
          '#file-properties-path': path,
          '#file-properties-rules': rulesRoot,
        }[selector];
      },
      createElement: (tag) => new ElementStub(tag),
    },
    crypto: { randomUUID: () => `00000000-0000-4000-8000-${String(++token).padStart(12, '0')}` },
    json: async () => [],
    displayBytes: () => '12 B',
    filePolicyRuleApplies: () => false,
    openRuleDialog: (seed) => seeds.push(seed),
  });
  vm.runInContext(
    `${asyncFunctionSource('openFileProperties')}\nthis.open = openFileProperties;`,
    context,
  );

  const file = { name: 'shared.txt', directory: false, bytes: 12, modified_unix: 0 };
  await context.open('family/shared.txt', file);
  rulesRoot.children
    .find((button) => button.attributes['aria-label'] === 'Add read access for shared.txt')
    .onclick();
  await context.open('family/shared.txt', file);
  rulesRoot.children
    .find((button) => button.attributes['aria-label'] === 'Add read access for shared.txt')
    .onclick();

  assert.equal(seeds.length, 2);
  assert.notEqual(
    seeds[0].id,
    seeds[1].id,
    'adding a second user/group rule for the same path must not overwrite the first rule',
  );
  assert.match(seeds[0].id, /^file-family-shared\.txt-[A-Fa-f0-9]{32}$/);
  assert.equal(seeds[0].resource, 'file:/family/shared.txt');
  assert.equal(seeds[0].action, 'files.read');
}

async function openVsCodeLaunchUsesAuthenticatedApiAndIsolatedOriginLink() {
  const requests = [];
  const saved = [];
  const launchUrl =
    'https://0c8b071a-e96b-4a90-b1ad-2e020d3b3fc1.editor.example.test/?__hk_ticket=one-use';
  const editor = new ElementStub('dialog');
  const root = {
    querySelector(selector) {
      assert.equal(selector, '#file-editor');
      return editor;
    },
  };
  const context = vm.createContext({
    document: { createElement: (tag) => new ElementStub(tag) },
    sessionStorage: {
      setItem: (key, value) => saved.push([key, value]),
      removeItem: (key) => saved.push([key, null]),
    },
    ui: {
      button(label, options) {
        const button = new ElementStub('button');
        button.textContent = label;
        button.onclick = options.onClick;
        return button;
      },
    },
    json: async (url, options) => {
      requests.push([url, options]);
      return {
        id: '0c8b071a-e96b-4a90-b1ad-2e020d3b3fc1',
        origin: 'https://0c8b071a-e96b-4a90-b1ad-2e020d3b3fc1.editor.example.test',
        launch_url: launchUrl,
        launch_token: 'one-use',
        expires_in_seconds: 3600,
      };
    },
    toast() {},
    errorMessage: (error) => error.message,
  });
  vm.runInContext(
    `let openVsCodeSessionState = null;\n${functionSource('saveOpenVsCodeSessionState')}\n${functionSource('renderOpenVsCodeSession')}\n${asyncFunctionSource('startOpenVsCodeSession')}\nthis.start = startOpenVsCodeSession;\nthis.current = () => openVsCodeSessionState;`,
    context,
  );

  await context.start(root, 'notes/e2e.txt');

  assert.equal(requests.length, 1);
  assert.equal(requests[0][0], '/api/v1/openvscode/sessions');
  assert.equal(requests[0][1].method, 'POST');
  assert.deepEqual(JSON.parse(requests[0][1].body), { selected_file: 'notes/e2e.txt' });
  assert.equal(context.current().path, 'notes/e2e.txt');
  assert.equal(saved[0][0], 'homekhelper.openvscode-session');
  const launch = editor.children
    .flatMap((child) => child.children || [])
    .find((child) => child.tagName === 'a');
  assert.ok(launch, 'Files exposes the editor launch in a separate tab');
  assert.equal(launch.href, launchUrl);
  assert.equal(launch.target, '_blank');
  assert.equal(launch.rel, 'noopener noreferrer');
}

async function filePermissionDeleteFailureStaysInProperties() {
  const dialog = {
    opened: false,
    closed: false,
    showModal() {
      this.opened = true;
    },
    close() {
      this.closed = true;
    },
  };
  const title = new ElementStub('h2');
  const path = new ElementStub('p');
  const rulesRoot = new ElementStub('section');
  const rule = {
    id: 'family-shared-read',
    subject: { group: 'family' },
    resource: 'file:/shared',
    action: 'files.read',
    effect: 'allow',
  };
  const notices = [];
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        return {
          '#file-properties-dialog': dialog,
          '#file-properties-title': title,
          '#file-properties-path': path,
          '#file-properties-rules': rulesRoot,
        }[selector];
      },
      createElement: (tag) => new ElementStub(tag),
    },
    json: async (url, options = {}) => {
      if (options.method === 'DELETE') {
        throw Object.assign(new Error('Only an administrator can change access rules.'), {
          status: 403,
        });
      }
      assert.equal(url, '/api/v1/policy/rules');
      return [rule];
    },
    filePolicyRuleApplies: () => true,
    subjectLabel: (subject) => `group:${subject.group}`,
    displayBytes: () => '12 B',
    errorMessage: (error, fallback) => error.message || fallback,
    toast: (message) => notices.push(message),
  });
  vm.runInContext(
    `${asyncFunctionSource('openFileProperties')}\nthis.open = openFileProperties;`,
    context,
  );

  await context.open('shared/report.txt', {
    name: 'report.txt',
    directory: false,
    bytes: 12,
    modified_unix: 1,
  });
  const ruleRow = rulesRoot.children.find((child) => child.className === 'setting-row');
  const remove = ruleRow.children[1];
  await remove.onclick();

  assert.equal(remove.disabled, false, 'the failed action becomes retryable');
  assert.equal(dialog.closed, false, 'a denied change leaves file properties open');
  assert.ok(rulesRoot.children.includes(ruleRow), 'the rule remains visible after a denied change');
  assert.equal(rulesRoot.children.at(-1).attributes.role, 'alert');
  assert.match(rulesRoot.children.at(-1).textContent, /Only an administrator/);
  assert.deepEqual(notices, ['Only an administrator can change access rules.']);
}

async function sftpWorkspaceShowsLoadingState() {
  const root = new ElementStub();
  let resolvePlans;
  const context = vm.createContext({
    document: {
      createElement: (tag) => new ElementStub(tag),
    },
    ui: {
      button: (label, options = {}) =>
        Object.assign(new ElementStub('button'), { textContent: label, onclick: options.onClick }),
      emptyState: (title, description) => {
        const state = new ElementStub();
        state.title = title;
        state.description = description;
        return state;
      },
      alert: (message) => Object.assign(new ElementStub(), { textContent: message }),
    },
    pluginOperation: () =>
      new Promise((resolve) => {
        resolvePlans = resolve;
      }),
    errorMessage: (error) => error.message,
  });
  vm.runInContext(
    `${asyncFunctionSource('renderSftpBackupsManager')}\nthis.render = renderSftpBackupsManager;`,
    context,
  );
  const pending = context.render(root);
  assert.equal(
    root.children.length,
    1,
    'the SFTP workspace is visible before its API request resolves',
  );
  const shell = root.children[0];
  assert.equal(shell.children[0].children[0].textContent, 'SFTP backup destinations');
  const grid = shell.children[2];
  assert.equal(grid.attributes['aria-busy'], 'true');
  assert.equal(grid.children[0].title, 'Loading SFTP destinations');

  resolvePlans([]);
  await pending;
  assert.equal(grid.attributes['aria-busy'], 'false');
  assert.equal(grid.children[0].title, 'No SFTP destinations configured');
}

async function directoryPermissionFailuresClearStaleRows() {
  const usersRoot = new ElementStub();
  const groupsRoot = new ElementStub();
  usersRoot.append(new ElementStub('button'));
  groupsRoot.append(new ElementStub('button'));
  const context = vm.createContext({
    document: {
      createElement: (tag) => new ElementStub(tag),
      querySelector(selector) {
        return {
          '#server-users': usersRoot,
          '#server-groups': groupsRoot,
        }[selector];
      },
    },
    serverDirectoryAccess: { users: true, groups: true },
    serverUsers: [{ username: 'stale-user' }],
    serverGroups: [{ name: 'stale-group' }],
    json: async () => {
      const error = new Error('Access denied by policy.');
      error.status = 403;
      throw error;
    },
    renderServerUsers() {
      assert.fail('unauthorized user data must not render');
    },
    renderServerGroups() {
      assert.fail('unauthorized group data must not render');
    },
    errorMessage: (error, fallback) => error?.message || fallback,
  });
  vm.runInContext(
    `${functionSource('renderSettingsSectionFailure')}\n${asyncFunctionSource('refreshServerDirectory')}` +
      '\nthis.refresh = refreshServerDirectory;',
    context,
  );

  const result = await context.refresh();
  assert.equal(result.usersAccess, false);
  assert.equal(result.groupsAccess, false);
  assert.deepEqual(JSON.parse(JSON.stringify(context.serverUsers)), []);
  assert.deepEqual(JSON.parse(JSON.stringify(context.serverGroups)), []);
  for (const root of [usersRoot, groupsRoot]) {
    assert.equal(root.children.length, 1, 'the old row is replaced by the access notice');
    assert.equal(root.children[0].tagName, 'p');
    assert.equal(root.querySelectorAll('button').length, 0, 'stale actions are removed');
    assert.match(root.children[0].textContent, /do not have permission/);
  }
}

async function podmanRuntimeToggleConfirmsThePostRestartState() {
  const runScenario = async ({ initial, apply, expectedEnabled, expectedMessage }) => {
    const requests = [];
    let enabled = initial;
    const target = new ElementStub();
    const context = vm.createContext({
      document: { createElement: (tag) => new ElementStub(tag) },
      window: { setTimeout: (resolve) => resolve() },
      ui: {
        card: (_children, options = {}) => Object.assign(new ElementStub(), options),
        button: (label, options = {}) =>
          Object.assign(new ElementStub('button'), {
            textContent: label,
            disabled: false,
            onclick: options.onClick,
          }),
        alert: (message, options = {}) =>
          Object.assign(new ElementStub(), { textContent: message, ...options }),
      },
      toast: (message) => requests.push({ toast: message }),
      errorMessage: (error, fallback) => error?.message || fallback,
      pluginOperation: async (_plugin, operation, input) => {
        requests.push({ operation, input });
        if (operation === 'podman.status') return { enabled, installed: true };
        if (operation === 'podman.configure') {
          enabled = apply(input.enabled, enabled);
          if (enabled === input.enabled && expectedMessage === 'enabled') {
            throw new TypeError('daemon restarted before the HTTP response arrived');
          }
          throw new Error('service restart failed; previous state restored');
        }
        throw new Error(`unexpected operation: ${operation}`);
      },
    });
    vm.runInContext(
      `${asyncFunctionSource('renderPodmanRuntimeManager')}\nthis.render = renderPodmanRuntimeManager;`,
      context,
    );
    await context.render([{ id: 'podman.status' }, { id: 'podman.configure' }], target);
    const card = target.children[0];
    const toggle = card.children[3];
    await toggle.onclick();
    assert.equal(enabled, expectedEnabled);
    assert.equal(toggle.textContent, expectedEnabled ? 'Disable Podman' : 'Enable Podman');
    assert.equal(card.children[4].children[0].textContent.includes(expectedMessage), true);
    return requests;
  };

  const applied = await runScenario({
    initial: false,
    apply: (desired) => desired,
    expectedEnabled: true,
    expectedMessage: 'enabled',
  });
  assert.ok(applied.some((request) => request.operation === 'podman.configure'));
  assert.ok(applied.filter((request) => request.operation === 'podman.status').length >= 2);

  await runScenario({
    initial: true,
    apply: (_desired, previous) => previous,
    expectedEnabled: true,
    expectedMessage: 'service restart failed',
  });
}

async function groupMembersEditorLocksDuringSave() {
  let finishRequest;
  const dialog = { dataset: { group: 'family' }, close() {} };
  const error = new ElementStub();
  const form = new ElementStub('form');
  const closeButton = new ElementStub('button');
  const cancelButton = new ElementStub('button');
  const submitButton = new ElementStub('button');
  const memberCheckbox = new ElementStub('input');
  closeButton.setAttribute('type', 'button');
  cancelButton.setAttribute('type', 'button');
  submitButton.setAttribute('type', 'submit');
  memberCheckbox.checked = true;
  form.append(closeButton, cancelButton, submitButton, memberCheckbox);
  const member = { username: 'casey', groups: [] };
  const context = vm.createContext({
    document: {
      querySelector(selector) {
        if (selector === '#manage-group-members-dialog') return dialog;
        if (selector === '#manage-group-members-error') return error;
        if (selector === '#manage-group-members-form') return form;
        if (selector === '#manage-group-members-options input[name="casey"]') {
          return memberCheckbox;
        }
        return new ElementStub();
      },
    },
    CSS: { escape: (value) => value },
    serverUsers: [member],
    json: () => new Promise((resolve) => (finishRequest = resolve)),
    refreshServerDirectory: async () => ({
      users: [{ ...member, groups: ['family'] }],
      groups: [],
    }),
    openGroupMembersEditor() {},
    toast() {},
    errorMessage: (reason) => reason.message,
    focusAdminError() {},
  });
  vm.runInContext(
    `${assignmentSource("document.querySelector('#manage-group-members-form').onsubmit", 'document.querySelectorAll(\'[data-action="close-acl-rule"]\')')}\nthis.submit = document.querySelector('#manage-group-members-form').onsubmit;`,
    context,
  );

  const pending = context.submit({ currentTarget: form, preventDefault() {} });
  const controls = [closeButton, cancelButton, submitButton, memberCheckbox];
  assert.ok(
    controls.every((control) => control.disabled),
    'membership choices and dialog-close actions stay locked while the batch save is pending',
  );
  finishRequest({});
  await pending;
  assert.ok(
    controls.every((control) => !control.disabled),
    'membership controls are restored after the save completes',
  );
}

await createUserFlow();
await resetPasswordRequiresMatchingConfirmation();
await createIdentityReadbackUsesCanonicalIds();
await userEditDeleteFlow();
await groupCreateDeleteFlow();
await directoryDisplayNameEditFlow();
await groupMembershipFlow();
await groupMembershipSaveCannotBeSubmittedTwice();
await groupMembershipHttpFailureIsNotReportedAsSuccess();
await partialGroupMembershipSaveReloadsCurrentState();
await aclPriorityDenyFlow();
await appGrantPartialFailureReloadsAndCanRetry();
await appWorkspaceRulesAvoidSanitizedGroupIdCollisions();
await aclGrantResponseLossIsVerifiedFromServer();
await adminUserGroupAppFileAclJourney();
await singleSessionRoleGroupAppFilePermissionJourney();
await groupMembersEditorLocksDuringSave();
await aclTrustedSubjectFlow();
await directoryPermissionFailuresClearStaleRows();
await aclRuleEditFlow();
await filePermissionRulesHaveIndependentIds();
await openVsCodeLaunchUsesAuthenticatedApiAndIsolatedOriginLink();
await filePermissionDeleteFailureStaysInProperties();
await aclRuleRemovalFlow();
await sftpWorkspaceShowsLoadingState();
await podmanRuntimeToggleConfirmsThePostRestartState();

const mobileStart = css.lastIndexOf('@media (max-width: 600px)');
assert.ok(mobileStart >= 0);
let depth = 0;
let mobileEnd = -1;
for (let index = css.indexOf('{', mobileStart); index < css.length; index += 1) {
  if (css[index] === '{') depth += 1;
  if (css[index] === '}') depth -= 1;
  if (depth === 0) {
    mobileEnd = index;
    break;
  }
}
const mobileCss = css.slice(mobileStart, mobileEnd + 1);
assert.ok(mobileCss.includes('#server-users .setting-row-actions > button'));
assert.ok(mobileCss.includes('#server-groups .setting-row-actions > button'));
assert.ok(mobileCss.includes('#server-acl .setting-row-actions > button'));
assert.ok(mobileCss.includes('min-height: 44px'));
assert.ok(mobileCss.includes('flex-wrap: wrap'));
assert.ok(browserFlow.includes('mobileAdminTargets'));
assert.ok(browserFlow.includes('aclEditorVisible:'));
assert.ok(browserFlow.includes('def edit_file_acl_effect(effect: str)'));
assert.ok(browserFlow.includes("subject.value = 'group:browser-e2e-group'"));
assert.ok(browserFlow.includes("rule.subject?.group === 'browser-e2e-group'"));
assert.ok(browserFlow.includes('if (!membershipSaved) throw new Error'));
assert.ok(browserFlow.includes("button.textContent.trim() === 'Make administrator'"));
assert.ok(browserFlow.includes('Promoted administrator role'));
assert.ok(browserFlow.includes('simulated lost group-create response after commit'));
assert.ok(browserFlow.includes('simulated lost user-create response after commit'));
assert.ok(browserFlow.includes('groupCreateResponseRecovery'));
assert.ok(browserFlow.includes('userCreateResponseRecovery'));
assert.ok(browserFlow.includes('Last-admin browser check requires'));
assert.ok(browserFlow.includes('finalAdminResponseStatus === 400'));
assert.ok(browserFlow.includes("currentAdminAfterAttempt.roles.includes('administrator')"));
assert.ok(browserFlow.includes('form.requestSubmit()'));
assert.ok(browserFlow.includes('edit_file_acl_effect("deny")'));
assert.ok(browserFlow.includes('edit_file_acl_effect("allow")'));
assert.ok(browserFlow.includes('admin_acl_acceptance = {'));
for (const evidence of [
  '"role_and_group_app_grants": interaction["adminFlow"]',
  '"user_and_group_file_acl_ui": file_acl_ui["allowRuleSaved"]',
  '"user_and_group_app_visible_to_user": restricted_app_and_file_allow["visible"]',
  '"file_explicit_deny_takes_effect": restricted_file_deny["fileRead"] == 403',
  '"file_allow_restores_access": restricted_file_allow_restored["fileRead"] == 200',
  '"app_open_requires_its_own_acl": (',
  'restricted_app_and_file_allow["appOpenAllowed"] == 200',
  'restricted_app_and_file_allow["appOpenDenied"] == 403',
  "rule.action === 'app.open' && rule.subject?.group === 'browser-e2e-group'",
  '"equal_priority_app_open_deny_wins_and_allow_restores": (',
  'restricted_app_open_deny["appOpenAllowed"] == 403',
  'restricted_app_open_allow_restored["appOpenAllowed"] == 200',
  'if not all(admin_acl_acceptance.values()):',
  "userSubject.value = 'user:browser-e2e-user'",
  "rule.resource === 'app:browser-e2e-user-access'",
  '"visible": ["browser-e2e-access", "browser-e2e-user-access"]',
]) {
  assert.ok(
    browserFlow.includes(evidence),
    `the same authenticated browser run asserts ${evidence}`,
  );
}
assert.ok(
  browserFlow.includes('return result\n    finally:'),
  'normal-user results are returned after checking each profile',
);
const adminAclFlowOrder = [
  'const rolePromotionSaved',
  'const roleDemotionSaved',
  'const membershipSaved',
  'const accessAppSaved',
  'const accessUserAppSaved',
  'file_acl_ui = json.loads(',
  'restricted_app_and_file_allow = verify_restricted_apps_workspace(',
  'admin_acl_acceptance = {',
].map((marker) => browserFlow.indexOf(marker));
assert.ok(
  adminAclFlowOrder.every(
    (position, index) => position >= 0 && (index === 0 || position > adminAclFlowOrder[index - 1]),
  ),
  'one authenticated browser run performs role, membership, app grants, file ACL, then normal-user checks',
);
assert.ok(
  (browserFlow.match(/start_chromium\(profile, debug_port, BASE_URL\)/g) || []).length >= 2,
  'administrator and restricted-user profiles exercise the same daemon origin',
);
assert.ok(makefile.includes('ui-candidate-vm-e2e:'));
assert.ok(browserLauncher.includes('candidate_artifact.sh" verify'));
assert.ok(
  browserLauncher.includes(
    'tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar"',
  ) &&
    browserLauncher.includes('candidate_artifact_sha256') &&
    browserLauncher.includes('candidate_sha256 == "$candidate_artifact_sha256"'),
  'candidate browser gate extracts the daemon from the verified archive and matches its signed digest',
);
assert.ok(browserLauncher.includes('ui_isolated_vm_e2e.py'));
assert.ok(browserLauncher.includes('ui_browser_vm_e2e.py'));
assert.ok(browserLauncher.includes('homekhelper-ui-candidate-*'));
const stackDecommissionStart = browserFlow.indexOf(
  'const acknowledgeRemoval = decommission?.querySelector(\'input[name="acknowledge"]\')',
);
const stackDecommissionClick = browserFlow.indexOf(
  'removeWorkloads.click();',
  stackDecommissionStart,
);
assert.ok(stackDecommissionStart >= 0 && stackDecommissionClick > stackDecommissionStart);
const stackDecommissionUi = browserFlow.slice(stackDecommissionStart, stackDecommissionClick);
assert.ok(stackDecommissionUi.includes('input[name="network-confirmation"]'));
assert.ok(stackDecommissionUi.includes('networkConfirmation?.required'));
assert.ok(stackDecommissionUi.includes('`REMOVE NETWORKS ${{editedNetwork}}`'));
const networkConfirmationSet = stackDecommissionUi.indexOf('networkConfirmation.value =');
assert.ok(
  networkConfirmationSet >= 0,
  'browser decommission flow supplies its required network confirmation before mutation',
);
const migrationFlowStart = app.indexOf('async function reconcileComposeWorkloads(');
const migrationFlowEnd = app.indexOf('\nfunction ', migrationFlowStart);
assert.ok(migrationFlowStart >= 0 && migrationFlowEnd > migrationFlowStart);
const storageMigrationFlow = app.slice(migrationFlowStart, migrationFlowEnd);
const migrationPreflight = storageMigrationFlow.indexOf('preflightComposeReconciliation(');
const migrationElevation = storageMigrationFlow.indexOf('await confirmAdministratorElevation()');
const networkMutation = storageMigrationFlow.indexOf(
  "pluginOperation(runtimePlugin, 'ensure_network'",
);
assert.ok(
  migrationPreflight >= 0 &&
    migrationElevation > migrationPreflight &&
    networkMutation > migrationElevation,
  'Compose volume migration completes read-only preflight and fresh elevation before creating networks',
);
assert.ok(storageMigrationFlow.includes('updateCatalogWorkloadWithRollback('));
assert.ok(storageMigrationFlow.includes('onMigrationProgress'));
const catalogUpdateStart = app.indexOf('async function updateCatalogWorkloadWithRollback(');
const catalogUpdateEnd = app.indexOf('\nfunction ', catalogUpdateStart);
assert.ok(catalogUpdateStart >= 0 && catalogUpdateEnd > catalogUpdateStart);
const catalogUpdateFlow = app.slice(catalogUpdateStart, catalogUpdateEnd);
const storageCopyPreflight = catalogUpdateFlow.indexOf("'preflight_managed_volume_copy'");
const elevationBeforeReplacement = catalogUpdateFlow.indexOf(
  'await confirmAdministratorElevation()',
);
const catalogWorkloadStop = catalogUpdateFlow.indexOf("pluginOperation(runtimePlugin, 'stop'");
assert.ok(
  storageCopyPreflight >= 0 &&
    elevationBeforeReplacement > storageCopyPreflight &&
    catalogWorkloadStop > elevationBeforeReplacement,
  'catalog migration preflights storage, confirms elevation, then stops the old workload',
);
const volumePlan = functionSource('managedVolumeRootMigrations');
assert.ok(volumePlan.includes('source_root: sourceRoot'));
assert.ok(volumePlan.includes('target_root: targetRoot'));
const sharedPlanContext = vm.createContext({ Map, JSON });
const sharedPlanner = functionSource('prepareSharedStackVolumeMigrations');
vm.runInContext(
  `${volumePlan}\n${sharedPlanner}\nthis.plan = prepareSharedStackVolumeMigrations;`,
  sharedPlanContext,
);
const sharedEntry = (id, action, root) => ({
  id,
  action,
  runtime: 'docker',
  runtimeState: id === 'media-api' ? 'running' : 'stopped',
  previous: {
    id,
    runtime: 'docker',
    package: {
      deployment: { volumes: [{ name: 'database', shared_scope: 'media', storage_root: 'fast' }] },
    },
  },
  next: {
    id,
    package: {
      deployment: { volumes: [{ name: 'database', shared_scope: 'media', storage_root: root }] },
    },
  },
});
const sharedStackPlan = {
  runtime: 'docker',
  nextStack: { id: 'media', app_ids: ['media-api', 'media-worker'] },
  actions: [
    sharedEntry('media-api', 'update', 'bulk'),
    sharedEntry('media-worker', 'unchanged', 'fast'),
  ],
  catalogSnapshot: [
    sharedEntry('media-api', 'unchanged', 'fast').previous,
    sharedEntry('media-worker', 'unchanged', 'fast').previous,
  ],
};
const sharedMigrationPlans = sharedPlanContext.plan(sharedStackPlan);
assert.equal(
  sharedMigrationPlans.length,
  1,
  'one shared volume yields one copy regardless of consumers',
);
assert.equal(sharedMigrationPlans[0].consumers.length, 2, 'the whole stack is included');
assert.equal(sharedStackPlan.actions[0].action, 'update');
assert.equal(sharedStackPlan.actions[1].action, 'update');
assert.ok(
  sharedStackPlan.actions.every(
    (item) => item.next.package.deployment.volumes[0].storage_root === 'bulk',
  ),
  'every consumer declaration switches to the target root',
);
const sharedStackFlow = app.slice(
  app.indexOf('async function reconcileComposeWorkloads('),
  app.indexOf(
    '\nasync function removeComposeProxyPublications',
    app.indexOf('async function reconcileComposeWorkloads('),
  ),
);
assert.ok(sharedStackFlow.length > 0, 'shared Compose reconciliation flow is present');
assert.ok(sharedStackFlow.includes('shared_scope: migration.shared_scope'));
assert.ok(sharedStackFlow.includes("'copy_managed_volume'"));
assert.ok(sharedStackFlow.includes("'rollback_managed_volume_copy'"));
assert.ok(
  sharedStackFlow.includes(
    "'stop', {\n          ...runtimeTargetInput(consumer.id, consumerAction.runtimeName),",
  ),
);
assert.ok(sharedStackFlow.includes('expected_runtime_id: consumerAction.expectedRuntimeId'));
assert.ok(
  sharedStackFlow.includes(
    "'start', {\n        ...runtimeTargetInput(item.id, item.nextRuntimeName || item.runtimeName),",
  ),
);
assert.ok(sharedStackFlow.includes("expected_runtime_state: 'stopped'"));
assert.ok(
  sharedStackFlow.indexOf(
    "'stop', {\n          ...runtimeTargetInput(consumer.id, consumerAction.runtimeName),",
  ) < sharedStackFlow.indexOf("'copy_managed_volume'") &&
    sharedStackFlow.indexOf("'copy_managed_volume'") <
      sharedStackFlow.indexOf('updateCatalogWorkloadWithRollback('),
  'shared migration stops consumers, copies once, then recreates workloads',
);
const catalogMigrationUi = asyncFunctionSource('renderInstalledStackComposeEditor');
assert.ok(catalogMigrationUi.includes('APPLY STACK VOLUMES ${stack.id}'));
assert.ok(catalogMigrationUi.includes('aria-live'));
assert.ok(catalogMigrationUi.includes('Source data is retained'));
const catalogAppEditor = functionSource('renderCatalogPackageEditor');
assert.ok(catalogAppEditor.includes('migrationDetails'));
assert.ok(catalogAppEditor.includes('the source data is retained'));
assert.ok(app.includes("pluginId === 'storage.core'"));
assert.ok(app.includes("'retire_managed_volume'"));
assert.ok(app.includes("headers['x-homekhelper-host-access-token']"));
console.log('Admin user/group/ACL, Podman runtime, and mobile UI checks passed');
