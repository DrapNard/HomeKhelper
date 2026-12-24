#!/usr/bin/env node
// Exercise real admin form handlers and browser FormData against an isolated policy API fixture.
// No daemon, persistent state, network, disk provider, or VM is used.
import { readWebSource } from './lib/web_source.mjs';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const source = readWebSource();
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
  between('function renderSettingsSectionFailure(', '\nasync function loadSettingsSection('),
  between('async function patchUserAndConfirm(', '\nfunction focusAdminError('),
  between('function focusAdminError(', '\nfunction renderServerUsers('),
  between('function renderServerUsers(', '\nfunction openPasswordReset('),
  between('function openMembershipEditor(', '\nfunction renderServerGroups('),
  between('function updateAclSubjectFields(', '\nfunction renderAclRules('),
  between('function openRuleDialog(', '\nasync function openAccessRuleForResource('),
  between('function policyPatternMatches(', '\nfunction filePolicyRuleApplies('),
  between('function filePolicyRuleApplies(', '\nasync function openFileProperties('),
  between('async function openFileProperties(', '\ndocument.addEventListener('),
  handler('create-user-form', closeUser),
  handler('create-group-form', closeGroup),
  handler('group-membership-form', closeMembership),
  handler('create-acl-rule-form', 'function selectView('),
  between('function subjectLabel(', '\nfunction updateAclSubjectFields('),
  `
    const state = {
      users: [{ username: 'admin', display_name: 'Administrator', enabled: true, groups: [], roles: ['administrator'] }],
      groups: [],
      rules: [],
    };
    let authenticatedUser = 'admin';
    let simulatedUserPostResponseLoss = false;
    let simulatedGroupPostResponseLoss = false;
    let simulatedPatchHttpErrorAfterCommit = false;
    let simulatedAclHttpErrorAfterCommit = false;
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
      if (user.roles.includes('administrator')) return { status: 200, body: { resource, action, allowed: true } };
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
    const reject = (status, message) => { throw Object.assign(new Error(message), { status }); };
    async function json(url, options = {}) {
      const method = options.method || 'GET';
      const body = options.body ? JSON.parse(options.body) : {};
      if (url === '/api/v1/users' && method === 'POST') {
        const createAllowed = authorize('users', 'users.manage');
        if (createAllowed.status !== 200) reject(createAllowed.status, createAllowed.body.error);
        if (body.administrator) {
          const roleAllowed = authorize('users', 'users.roles.manage');
          if (roleAllowed.status !== 200) reject(roleAllowed.status, roleAllowed.body.error);
        }
        if (state.users.some((user) => user.username === body.username)) throw new Error('User exists');
        const user = { username: body.username, display_name: body.display_name, enabled: true, groups: [], roles: body.administrator ? ['administrator'] : [] };
        state.users.push(user);
        if (body.username === 'casey') {
          simulatedUserPostResponseLoss = true;
          throw new Error('Simulated lost response after user commit');
        }
        return clone(user);
      }
      if (url === '/api/v1/users') {
        const allowed = authorize('users', 'users.manage');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        return clone(state.users);
      }
      const userId = url.startsWith('/api/v1/users/') ? decodeURIComponent(url.slice('/api/v1/users/'.length)) : '';
      if (userId && !userId.includes('/') && method === 'PATCH') {
        const username = userId;
        const target = state.users.find((user) => user.username === username);
        if (!target) reject(404, 'User not found');
        const basicAllowed = authorize('user:' + username, 'users.manage');
        if (basicAllowed.status !== 200) reject(basicAllowed.status, basicAllowed.body.error);
        if (target.roles.includes('administrator') || body.administrator !== undefined) {
          const roleAllowed = authorize('users', 'users.roles.manage');
          if (roleAllowed.status !== 200) reject(roleAllowed.status, roleAllowed.body.error);
        }
        if (target.enabled && target.roles.includes('administrator') && (body.enabled === false || body.administrator === false) && state.users.filter((user) => user.enabled && user.roles.includes('administrator')).length === 1) {
          reject(400, 'Cannot disable or demote the final enabled administrator');
        }
        if (body.display_name !== undefined) target.display_name = body.display_name;
        if (body.enabled !== undefined) target.enabled = body.enabled;
        if (body.administrator !== undefined) target.roles = body.administrator ? [...new Set([...target.roles, 'administrator'])] : target.roles.filter((role) => role !== 'administrator');
        if (username === 'outsider' && body.enabled === false && simulatedPatchHttpErrorAfterCommit) {
          throw Object.assign(new Error('Simulated session revocation failed after user update'), { status: 500 });
        }
        return clone(target);
      }
      if (userId && !userId.includes('/') && method === 'DELETE') {
        const username = userId;
        const target = state.users.find((user) => user.username === username);
        if (!target) reject(404, 'User not found');
        const basicAllowed = authorize('user:' + username, 'users.manage');
        if (basicAllowed.status !== 200) reject(basicAllowed.status, basicAllowed.body.error);
        if (target.roles.includes('administrator')) {
          const roleAllowed = authorize('users', 'users.roles.manage');
          if (roleAllowed.status !== 200) reject(roleAllowed.status, roleAllowed.body.error);
        }
        if (target.enabled && target.roles.includes('administrator') && state.users.filter((user) => user.enabled && user.roles.includes('administrator')).length === 1) {
          reject(400, 'Cannot delete the final enabled administrator');
        }
        state.users = state.users.filter((user) => user.username !== username);
        return null;
      }
      if (url === '/api/v1/groups' && method === 'POST') {
        const allowed = authorize('groups', 'groups.manage');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        if (state.groups.some((group) => group.name === body.name)) throw new Error('Group exists');
        const group = { name: body.name, display_name: body.display_name };
        state.groups.push(group);
        simulatedGroupPostResponseLoss = true;
        throw new Error('Simulated lost response after group commit');
      }
      if (url === '/api/v1/groups') {
        const allowed = authorize('groups', 'groups.manage');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        return clone(state.groups);
      }
      if (url.startsWith('/api/v1/users/') && url.endsWith('/groups') && method === 'PUT') {
        const username = decodeURIComponent(url.slice('/api/v1/users/'.length, -'/groups'.length));
        const allowed = authorize('groups', 'groups.membership.replace');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        const user = state.users.find((candidate) => candidate.username === username);
        if (!user) reject(404, 'User not found');
        if (body.groups.some((group) => !state.groups.some((entry) => entry.name === group))) {
          reject(400, 'Unknown group');
        }
        user.groups = [...body.groups];
        return clone(user);
      }
      const groupMembersMatch = url.match(/^\\/api\\/v1\\/groups\\/([^/]+)\\/members$/);
      if (groupMembersMatch && method === 'POST') {
        const allowed = authorize('groups', 'groups.membership.update');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        const groupName = decodeURIComponent(groupMembersMatch[1]);
        const user = state.users.find((candidate) => candidate.username === body.username);
        if (!state.groups.some((group) => group.name === groupName) || !user) {
          reject(404, 'Group or user not found');
        }
        user.groups = body.member
          ? [...new Set([...user.groups, groupName])]
          : user.groups.filter((group) => group !== groupName);
        return clone(user);
      }
      if (url === '/api/v1/policy/rules' && method === 'POST') {
        const allowed = authorize('policy', 'policy.manage');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        const existing = state.rules.findIndex((rule) => rule.id === body.id);
        if (existing < 0) state.rules.push(body);
        else state.rules[existing] = body;
        if (simulatedAclHttpErrorAfterCommit) {
          simulatedAclHttpErrorAfterCommit = false;
          throw Object.assign(new Error('Simulated audit record failure after ACL update'), { status: 500 });
        }
        return clone(body);
      }
      if (url === '/api/v1/policy/rules') {
        const allowed = authorize('policy', 'policy.view');
        if (allowed.status !== 200) reject(allowed.status, allowed.body.error);
        return clone(state.rules);
      }
      if (url === '/api/v1/apps/photos') {
        const result = authorize('app:photos', 'app.view');
        if (result.status !== 200) throw Object.assign(new Error(result.body.error), { status: result.status });
        return { ...result.body, status: result.status };
      }
      if (url === '/api/v1/apps/photos/open') {
        const result = authorize('app:photos', 'app.open');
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
    let serverDirectoryAccess = { users: false, groups: false };
    function focusAdminNamedAction() {}
    function openPasswordReset() {}
    function openDirectoryDisplayNameEditor() {}
    function deleteDirectoryRecordAndConfirm() {}
    function renderServerGroups() {}
    function renderAclRules() {}
    function displayBytes() { return '1 KiB'; }
    const toastMessages = [];
    function toast(message) { toastMessages.push(message); }
    function errorMessage(reason, fallback) { return reason?.message || fallback; }
    window.confirm = () => true;
    window.fixture = { state, json, authorize, setUser(username) { authenticatedUser = username; }, get lostResponses() { return {user: simulatedUserPostResponseLoss, group: simulatedGroupPostResponseLoss}; }, simulatePatchHttpErrorAfterCommit(value) { simulatedPatchHttpErrorAfterCommit = value; }, simulateAclHttpErrorAfterCommit(value) { simulatedAclHttpErrorAfterCommit = value; } };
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
        set(userForm, 'password_confirmation', 'fixture-local-password');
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
        set(userForm, 'password_confirmation', 'fixture-outsider-password');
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

        const saveRule = async (id, subjectKind, subjectValue, resource, action, effect) => {
          const aclForm = document.querySelector('#create-acl-rule-form');
          set(aclForm, 'id', id);
          set(aclForm, 'priority', '100');
          set(aclForm, 'subject_kind', subjectKind);
          set(aclForm, 'subject_value', subjectValue);
          set(aclForm, 'resource', resource);
          set(aclForm, 'action', action);
          set(aclForm, 'effect', effect);
          aclForm.dataset.ensureAppsWorkspace = '';
          await submit('create-acl-rule-form');
          if (document.querySelector('#create-acl-rule-dialog').open) {
            throw new Error(document.querySelector('#create-acl-rule-error').textContent || 'ACL save failed');
          }
        };
        await saveRule('family-photos', 'group', 'family', 'app:photos', 'app.view', 'allow');
        await saveRule('family-photos-open', 'group', 'family', 'app:photos', 'app.open', 'allow');
        window.fixture.setUser('casey');
        const appOpenAllowedBeforeDeny = await window.fixture.json('/api/v1/apps/photos/open');
        window.fixture.setUser('admin');
        await openFileProperties('shared/family', {
          name: 'family', directory: true, bytes: 0, modified_unix: null,
        });
        const addFileRead = document.querySelector(
          '#file-properties-rules button[aria-label="Add read access for family"]',
        );
        if (!addFileRead) throw new Error('folder Properties did not offer Add read access');
        addFileRead.click();
        const fileRuleForm = document.querySelector('#create-acl-rule-form');
        const fileRuleSeed = {
          resource: fileRuleForm.elements.resource.value,
          action: fileRuleForm.elements.action.value,
        };
        if (fileRuleSeed.resource !== 'file:/shared/family/*' || fileRuleSeed.action !== 'files.read') {
          throw new Error('folder Properties seeded the wrong ACL resource or action');
        }
        fileRuleForm.elements.subject_kind.value = 'group';
        fileRuleForm.elements.subject_value.value = 'family';
        fileRuleForm.elements.effect.value = 'allow';
        await submit('create-acl-rule-form');
        const fileRuleCreatedFromProperties = state.rules.some((rule) =>
          rule.resource === 'file:/shared/family/*' && rule.action === 'files.read' &&
          rule.effect === 'allow' && rule.subject.group === 'family');
        if (!fileRuleCreatedFromProperties) {
          throw new Error('folder Properties ACL did not reach the server fixture');
        }
        window.fixture.setUser('casey');
        await openFileProperties('shared/family', {
          name: 'family', directory: true, bytes: 0, modified_unix: null,
        });
        const propertyAclDenied = document.querySelector(
          '#file-properties-rules [role="alert"]',
        );
        const nonAdminCannotInspectAcl = propertyAclDenied?.textContent.includes(
          'only administrators can inspect or change its permission rules',
        ) && document.activeElement === propertyAclDenied;
        document.querySelector('#file-properties-dialog').close();
        window.fixture.setUser('admin');
        await saveRule('family-private-deny', 'group', 'family', 'file:/shared/family/private/*', 'files.read', 'deny');
        await saveRule('outsider-user-list', 'user', 'outsider', 'users', 'users.manage', 'allow');
        await saveRule('outsider-user-records', 'user', 'outsider', 'user:*', 'users.manage', 'allow');
        await saveRule('family-photos-open-deny', 'group', 'family', 'app:photos', 'app.open', 'deny');

        const aclForm = document.querySelector('#create-acl-rule-form');
        set(aclForm, 'id', 'family-partial-save');
        set(aclForm, 'priority', '100');
        set(aclForm, 'subject_kind', 'group');
        set(aclForm, 'subject_value', 'family');
        set(aclForm, 'resource', 'app:photos');
        set(aclForm, 'action', 'app.view');
        set(aclForm, 'effect', 'allow');
        const aclDialog = document.querySelector('#create-acl-rule-dialog');
        const priorToastCount = toastMessages.length;
        aclDialog.showModal();
        window.fixture.simulateAclHttpErrorAfterCommit(true);
        await submit('create-acl-rule-form');
        const aclRulePersistedAfterHttpFailure = state.rules.some((rule) => rule.id === 'family-partial-save');
        const aclErrorKeepsRuleDialogOpen = document.querySelector('#create-acl-rule-dialog').open;
        const aclErrorIsActionable = document.querySelector('#create-acl-rule-error').textContent.includes('audit record failure');
        const aclHttpFailureNotReportedAsSuccess = !toastMessages.slice(priorToastCount).includes('Access rule saved');

        window.fixture.setUser('casey');
        const app = await window.fixture.json('/api/v1/apps/photos');
        let appOpenStatus = 0;
        try { await window.fixture.json('/api/v1/apps/photos/open'); }
        catch (error) { appOpenStatus = error.status || 0; }
        const file = await window.fixture.json('/api/v1/files/shared/family/readme.txt');
        let privateFileStatus = 0;
        try { await window.fixture.json('/api/v1/files/shared/family/private/notes.txt'); }
        catch (error) { privateFileStatus = error.status || 0; }
        window.fixture.setUser('outsider');
        const caseyGroupsBeforeRestrictedMutation = [...state.users.find((user) => user.username === 'casey').groups];
        const familyRuleCountBeforeRestrictedMutation = state.rules.filter((rule) => rule.id === 'restricted-rule-attempt').length;
        let membershipReplaceStatus = 0;
        let membershipUpdateStatus = 0;
        let policyMutationStatus = 0;
        for (const [url, body, statusKey] of [
          ['/api/v1/users/casey/groups', {groups: []}, 'membershipReplace'],
          ['/api/v1/groups/family/members', {username: 'casey', member: false}, 'membershipUpdate'],
          ['/api/v1/policy/rules', {id: 'restricted-rule-attempt', priority: 100, subject: {user: 'outsider'}, resource: 'file:/shared/family/*', action: 'files.read', effect: 'allow'}, 'policyMutation'],
        ]) {
          try {
            await window.fixture.json(url, {method: statusKey === 'policyMutation' ? 'POST' : statusKey === 'membershipReplace' ? 'PUT' : 'POST', body: JSON.stringify(body)});
          } catch (error) {
            if (statusKey === 'membershipReplace') membershipReplaceStatus = error.status || 0;
            else if (statusKey === 'membershipUpdate') membershipUpdateStatus = error.status || 0;
            else policyMutationStatus = error.status || 0;
          }
        }
        const restrictedMutationDenied = membershipReplaceStatus === 403
          && membershipUpdateStatus === 403
          && policyMutationStatus === 403
          && JSON.stringify(state.users.find((user) => user.username === 'casey').groups) === JSON.stringify(caseyGroupsBeforeRestrictedMutation)
          && state.rules.filter((rule) => rule.id === 'restricted-rule-attempt').length === familyRuleCountBeforeRestrictedMutation;
        let outsiderStatus = 0;
        try { await window.fixture.json('/api/v1/apps/photos'); }
        catch (error) { outsiderStatus = error.status || 0; }

        window.fixture.setUser('admin');
        await refreshServerDirectory();
        const adminRow = [...document.querySelectorAll('#server-users .setting-row')]
          .find((row) => row.dataset.username === 'admin');
        const demoteFinalAdmin = [...adminRow.querySelectorAll('button')]
          .find((button) => button.textContent === 'Remove administrator');
        await demoteFinalAdmin.onclick();
        const finalAdminProtected = state.users.find((user) => user.username === 'admin')
          .roles.includes('administrator') && toastMessages.some((message) => /final enabled administrator/i.test(message));

        window.fixture.setUser('outsider');
        const outsiderRow = [...document.querySelectorAll('#server-users .setting-row')]
          .find((row) => row.dataset.username === 'outsider');
        const selfPromote = [...outsiderRow.querySelectorAll('button')]
          .find((button) => button.textContent === 'Make administrator');
        await selfPromote.onclick();
        const roleGrantDenied = !state.users.find((user) => user.username === 'outsider')
          .roles.includes('administrator') && toastMessages.some((message) => /No matching allow rule/.test(message));
        const partialDirectory = await refreshServerDirectory();
        const refreshedOutsiderRow = [...document.querySelectorAll('#server-users .setting-row')]
          .find((row) => row.dataset.username === 'outsider');
        const groupsAction = [...refreshedOutsiderRow.querySelectorAll('button')]
          .find((button) => button.textContent === 'Groups');
        const userCanManageGroups = !partialDirectory.groupsAccess && groupsAction.disabled &&
          document.querySelector('#server-groups').textContent.includes('permission to manage group management');
        const disableAccount = [...refreshedOutsiderRow.querySelectorAll('button')]
          .find((button) => button.textContent === 'Disable');
        window.fixture.simulatePatchHttpErrorAfterCommit(true);
        await disableAccount.onclick();
        const committedUserUpdateStillReportsHttpFailure = !state.users.find((user) => user.username === 'outsider').enabled &&
          toastMessages.includes('Simulated session revocation failed after user update') &&
          !toastMessages.includes('User disabled');
        const checks = {
          createdUserAndGroup: state.users.some((user) => user.username === 'casey') && state.groups.some((group) => group.name === 'family'),
          committedUserResponseLossRecovered: window.fixture.lostResponses.user && userCreateRecovered,
          committedGroupResponseLossRecovered: window.fixture.lostResponses.group && groupCreateRecovered,
          duplicateUserConflictIsNotReportedAsSuccess: duplicateUserNotReportedAsCreated,
          duplicateGroupConflictIsNotReportedAsSuccess: duplicateGroupNotReportedAsCreated,
          membershipSaved: state.users.find((user) => user.username === 'casey')?.groups.includes('family'),
          aclRulePersistedAfterHttpFailure,
          aclErrorKeepsRuleDialogOpen,
          aclErrorIsActionable,
          aclHttpFailureNotReportedAsSuccess,
          appAllowedByApi: app.status === 200,
          appOpenHasSeparateAuthorization: app.status === 200 && appOpenAllowedBeforeDeny.status === 200,
          appOpenDenyAppliedSeparately: appOpenStatus === 403,
          samePriorityAppOpenDenyWins: state.rules.some((rule) => rule.id === 'family-photos-open' && rule.priority === 100 && rule.effect === 'allow') &&
            state.rules.some((rule) => rule.id === 'family-photos-open-deny' && rule.priority === 100 && rule.effect === 'deny'),
          managedFileAllowedByApi: file.status === 200,
          fileRuleCreatedFromProperties,
          nonAdminCannotInspectAcl,
          explicitSamePriorityDenyReturns403: privateFileStatus === 403,
          nonMemberDeniedByApi: outsiderStatus === 403,
          appVisibleOnlyToGrantedGroup: app.status === 200 && outsiderStatus === 403,
          finalEnabledAdministratorCannotBeDemoted: finalAdminProtected,
          restrictedUserCannotGrantSelfAdministrator: roleGrantDenied,
          restrictedUserCannotChangeMembershipOrPolicy: restrictedMutationDenied,
          userManagerWorksWithoutGroupManagerPermission: partialDirectory.usersAccess && committedUserUpdateStillReportsHttpFailure,
          unavailableGroupToolsAreDisabled: userCanManageGroups,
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
  <dialog id="file-properties-dialog"><h2 id="file-properties-title"></h2>
    <p id="file-properties-path"></p><section id="file-properties-rules"></section></dialog>
  <main id="server-users"></main><main id="server-groups"></main><main id="fixture-result"></main><script>${browserScript}</script></body></html>`;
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
    `Admin browser journey did not pass: ${journeyResult?.[1] || `stderr=${result.stderr.slice(-1000)} stdout=${result.stdout.slice(-2000)}`}`,
  );
  console.log(
    'Admin Chromium fixture verified user/group management, role restrictions, final-admin safety, app visibility/open ACLs, folder Properties ACL creation, denied non-admin ACL inspection, and file allow/deny.',
  );
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
