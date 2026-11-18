#!/usr/bin/env node
// Exercise real admin form handlers and browser FormData against an isolated policy API fixture.
// No daemon, persistent state, network, disk provider, or VM is used.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const source = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
const chromium =
  process.env.HOMEKHELPER_CHROMIUM ||
  ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome'].find(existsSync);
if (!chromium) {
  console.log('Admin access Chromium fixture skipped: Chromium is not installed.');
  process.exit(0);
}

const between = (startNeedle, endNeedle) => {
  const start = source.indexOf(startNeedle);
  const end = source.indexOf(endNeedle, start);
  assert.ok(start >= 0 && end > start, `app.js contains ${startNeedle}`);
  return source.slice(start, end);
};
const form = (id) => {
  const start = html.indexOf(`<form id="${id}"`);
  const end = html.indexOf('</form>', start);
  assert.ok(start >= 0 && end > start, `index.html contains #${id}`);
  return html.slice(start, end + '</form>'.length);
};
const handler = (id, next) =>
  between(`document.querySelector('#${id}').onsubmit = async (event) => {`, next);
const closeUser = `document.querySelectorAll('[data-action="close-create-group"]')`;
const closeGroup = `document.querySelectorAll('[data-action="close-membership"]')`;
const closeMembership = `document.querySelectorAll('[data-action="close-manage-group-members"]')`;

const browserScript = [
  between('async function refreshServerDirectory()', '\nfunction subjectLabel('),
  between('function focusAdminError(', '\nfunction renderServerUsers('),
  between('function openMembershipEditor(', '\nfunction renderServerGroups('),
  handler('create-user-form', closeUser),
  handler('create-group-form', closeGroup),
  handler('group-membership-form', closeMembership),
  handler('create-acl-rule-form', 'function selectView('),
  between('function subjectLabel(', '\nfunction updateAclSubjectFields('),
  `
    const state = { users: [], groups: [], rules: [] };
    let authenticatedUser = null;
    let simulatedUserPostResponseLoss = false;
    let simulatedGroupPostResponseLoss = false;
    const clone = (value) => JSON.parse(JSON.stringify(value));
    const matches = (pattern, value) => {
      const wildcard = pattern.indexOf('*');
      if (wildcard < 0) return pattern === value;
      return value.startsWith(pattern.slice(0, wildcard)) && value.endsWith(pattern.slice(wildcard + 1));
    };
    const matchesSubject = (rule, user) =>
      rule.subject === 'everyone' ||
      (rule.subject?.user === user.username) ||
      (rule.subject?.group && user.groups.includes(rule.subject.group));
    const authorize = (resource, action) => {
      const user = state.users.find((candidate) => candidate.username === authenticatedUser);
      if (!user) return { status: 401, body: { error: 'Authentication required' } };
      const applicable = state.rules
        .filter((rule) => matchesSubject(rule, user) && matches(rule.resource, resource) && matches(rule.action, action))
        .sort((left, right) =>
          right.priority - left.priority ||
          Number(right.effect === 'deny') - Number(left.effect === 'deny') ||
          left.id.localeCompare(right.id),
        );
      const winner = applicable[0];
      if (!winner || winner.effect === 'deny') {
        return { status: 403, body: { error: winner ? 'Denied by ACL' : 'No matching allow rule' } };
      }
      return { status: 200, body: { resource, action, allowed: true } };
    };
    async function json(url, options = {}) {
      const method = options.method || 'GET';
      const body = options.body ? JSON.parse(options.body) : {};
      if (url === '/api/v1/users' && method === 'POST') {
        if (state.users.some((user) => user.username === body.username)) throw new Error('User exists');
        const user = { username: body.username, display_name: body.display_name, enabled: true, groups: [], roles: [] };
        state.users.push(user);
        if (body.username === 'casey') {
          simulatedUserPostResponseLoss = true;
          throw new Error('Simulated lost response after user commit');
        }
        return clone(user);
      }
      if (url === '/api/v1/users') return clone(state.users);
      if (url === '/api/v1/groups' && method === 'POST') {
        if (state.groups.some((group) => group.name === body.name)) throw new Error('Group exists');
        const group = { name: body.name, display_name: body.display_name };
        state.groups.push(group);
        simulatedGroupPostResponseLoss = true;
        throw new Error('Simulated lost response after group commit');
      }
      if (url === '/api/v1/groups') return clone(state.groups);
      if (url === '/api/v1/users/casey/groups' && method === 'PUT') {
        state.users.find((user) => user.username === 'casey').groups = [...body.groups];
        return clone(state.users.find((user) => user.username === 'casey'));
      }
      if (url === '/api/v1/policy/rules' && method === 'POST') {
        const existing = state.rules.findIndex((rule) => rule.id === body.id);
        if (existing < 0) state.rules.push(body);
        else state.rules[existing] = body;
        return clone(body);
      }
      if (url === '/api/v1/policy/rules') return clone(state.rules);
      if (url === '/api/v1/apps/photos') {
        const result = authorize('app:photos', 'app.view');
        if (result.status !== 200) throw Object.assign(new Error(result.body.error), { status: result.status });
        return { ...result.body, status: result.status };
      }
      if (url.startsWith('/api/v1/files/')) {
        const path = decodeURIComponent(url.slice('/api/v1/files/'.length));
        const result = authorize('file:/' + path, 'files.read');
        if (result.status !== 200) throw Object.assign(new Error(result.body.error), { status: result.status });
        return { ...result.body, status: result.status };
      }
      throw new Error('Unexpected fixture API request: ' + method + ' ' + url);
    }
    let serverUsers = [];
    let serverGroups = [];
    function renderServerUsers() {}
    function renderServerGroups() {}
    function renderAclRules() {}
    function toast() {}
    function errorMessage(reason, fallback) { return reason?.message || fallback; }
    window.fixture = { state, json, authorize, setUser(username) { authenticatedUser = username; }, get lostResponses() { return {user: simulatedUserPostResponseLoss, group: simulatedGroupPostResponseLoss}; } };
  `,
  `
    window.runJourney = async () => {
      try {
        const submit = async (formId) => {
          const target = document.querySelector('#' + formId);
          if (!target.checkValidity()) throw new Error(formId + ' HTML constraints failed');
          await target.onsubmit.call(target, { currentTarget: target, preventDefault() {} });
        };
        const set = (target, name, value) => {
          target.querySelector('[name="' + name + '"]').value = value;
        };
        const userForm = document.querySelector('#create-user-form');
        const userDialog = document.querySelector('#create-user-dialog');
        userDialog.showModal();
        set(userForm, 'username', 'casey');
        set(userForm, 'display_name', 'Casey');
        set(userForm, 'password', 'fixture-local-password');
        await submit('create-user-form');
        const userCreateRecovered = !userDialog.open && document.querySelector('#create-user-error').hidden;
        userDialog.showModal();
        await submit('create-user-form');
        const duplicateUserNotReportedAsCreated = userDialog.open && !document.querySelector('#create-user-error').hidden;
        userDialog.close();
        userDialog.showModal();
        set(userForm, 'username', 'outsider');
        set(userForm, 'display_name', 'Outsider');
        set(userForm, 'password', 'fixture-outsider-password');
        await submit('create-user-form');
        const groupForm = document.querySelector('#create-group-form');
        const groupDialog = document.querySelector('#create-group-dialog');
        groupDialog.showModal();
        set(groupForm, 'name', 'family');
        set(groupForm, 'display_name', 'Family');
        await submit('create-group-form');
        const groupCreateRecovered = !groupDialog.open && document.querySelector('#create-group-error').hidden;
        groupDialog.showModal();
        await submit('create-group-form');
        const duplicateGroupNotReportedAsCreated = groupDialog.open && !document.querySelector('#create-group-error').hidden;
        groupDialog.close();
        openMembershipEditor(serverUsers.find((user) => user.username === 'casey'));
        const familyMembership = document.querySelector('#group-membership-options input[name="family"]');
        if (!familyMembership) throw new Error('membership UI did not create the family control');
        familyMembership.checked = true;
        await submit('group-membership-form');

        const saveRule = async (id, resource, effect) => {
          const aclForm = document.querySelector('#create-acl-rule-form');
          set(aclForm, 'id', id);
          set(aclForm, 'priority', '100');
          set(aclForm, 'subject_kind', 'group');
          set(aclForm, 'subject_value', 'family');
          set(aclForm, 'resource', resource);
          set(aclForm, 'action', resource.startsWith('app:') ? 'app.view' : 'files.read');
          set(aclForm, 'effect', effect);
          aclForm.dataset.ensureAppsWorkspace = '';
          await submit('create-acl-rule-form');
          if (document.querySelector('#create-acl-rule-dialog').open) {
            throw new Error(document.querySelector('#create-acl-rule-error').textContent || 'ACL save failed');
          }
        };
        await saveRule('family-photos', 'app:photos', 'allow');
        await saveRule('family-files', 'file:/shared/family/*', 'allow');
        await saveRule('family-private-deny', 'file:/shared/family/private/*', 'deny');

        window.fixture.setUser('casey');
        const app = await window.fixture.json('/api/v1/apps/photos');
        const file = await window.fixture.json('/api/v1/files/shared/family/readme.txt');
        let privateFileStatus = 0;
        try { await window.fixture.json('/api/v1/files/shared/family/private/notes.txt'); }
        catch (error) { privateFileStatus = error.status || 0; }
        window.fixture.setUser('outsider');
        let outsiderStatus = 0;
        try { await window.fixture.json('/api/v1/apps/photos'); }
        catch (error) { outsiderStatus = error.status || 0; }
        const checks = {
          createdUserAndGroup: state.users.some((user) => user.username === 'casey') && state.groups.some((group) => group.name === 'family'),
          committedUserResponseLossRecovered: window.fixture.lostResponses.user && userCreateRecovered,
          committedGroupResponseLossRecovered: window.fixture.lostResponses.group && groupCreateRecovered,
          duplicateUserConflictIsNotReportedAsSuccess: duplicateUserNotReportedAsCreated,
          duplicateGroupConflictIsNotReportedAsSuccess: duplicateGroupNotReportedAsCreated,
          membershipSaved: state.users.find((user) => user.username === 'casey')?.groups.includes('family'),
          appAllowedByApi: app.status === 200,
          managedFileAllowedByApi: file.status === 200,
          explicitSamePriorityDenyReturns403: privateFileStatus === 403,
          nonMemberDeniedByApi: outsiderStatus === 403,
        };
        document.body.dataset.checks = JSON.stringify(checks);
        document.body.dataset.result = Object.values(checks).every(Boolean) ? 'passed' : JSON.stringify(checks);
      } catch (error) {
        document.body.dataset.result = error?.stack || error?.message || String(error);
      }
    };
    window.runJourney();
  `,
].join('\n');

const fixtureHtml = `<!doctype html><html><head><meta charset="utf-8"><title>Admin ACL fixture</title></head><body>
  <dialog id="create-user-dialog">${form('create-user-form')}</dialog>
  <dialog id="create-group-dialog">${form('create-group-form')}</dialog>
  <dialog id="group-membership-dialog">${form('group-membership-form')}</dialog>
  <dialog id="create-acl-rule-dialog">${form('create-acl-rule-form')}</dialog>
  <main id="fixture-result"></main><script>${browserScript}</script></body></html>`;
const temporaryDirectory = mkdtempSync(join(tmpdir(), 'homekhelper-admin-acl-browser-'));
try {
  const htmlPath = join(temporaryDirectory, 'admin-acl.html');
  writeFileSync(htmlPath, fixtureHtml);
  const result = spawnSync(
    chromium,
    [
      '--headless',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--virtual-time-budget=1000',
      '--dump-dom',
      pathToFileURL(htmlPath).href,
    ],
    { encoding: 'utf8', timeout: 20_000 },
  );
  assert.equal(result.status, 0, result.stderr.slice(-4000));
  const journeyResult = result.stdout.match(/data-result="([^"]*)"/);
  assert.equal(
    journeyResult?.[1],
    'passed',
    `Admin browser journey did not pass: ${journeyResult?.[1] || result.stdout.slice(-1000)}`,
  );
  console.log(
    'Admin browser fixture created a user/group, saved app/file ACLs, and checked API allow/deny responses.',
  );
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
