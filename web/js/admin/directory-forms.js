// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderAclRules, subjectLabel } from './acl.js';
import { refreshServerDirectory } from './directory-tables.js';
import {
  focusAdminError,
  openGroupMembersEditor,
  openMembershipEditor,
} from './directory-users.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { errorMessage, toast } from '../shell/router.js';

export function wireDirectoryForms() {
  document.querySelectorAll('[data-action="close-create-user"]').forEach((button) => {
    button.onclick = () => document.querySelector('#create-user-dialog').close();
  });

  document.querySelector('#create-user-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#create-user-error');
    // AuthService stores portable account IDs in lowercase; keep the form's retry/readback key in
    // the same canonical form when a POST commits but its response is lost.
    const username = form.get('username').trim().toLowerCase();
    const displayName = form.get('display_name').trim();
    if (form.get('password') !== form.get('password_confirmation')) {
      error.textContent = 'Passwords do not match.';
      error.hidden = false;
      focusAdminError(error);
      return;
    }
    const alreadyListed = state.serverUsers.some((user) => user.username === username);
    error.hidden = true;
    try {
      let mutationError = null;
      try {
        await json('/api/v1/users', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            username,
            display_name: displayName,
            password: form.get('password'),
            administrator: form.get('administrator') === 'on',
          }),
        });
      } catch (reason) {
        mutationError = reason;
      }
      if (mutationError) {
        try {
          const directory = await refreshServerDirectory();
          if (
            !alreadyListed &&
            directory.users.some(
              (user) => user.username === username && user.display_name === displayName,
            )
          ) {
            document.querySelector('#create-user-dialog').close();
            toast('User created');
            return;
          }
        } catch {
          // Preserve the POST error if the confirmation read also fails.
        }
        throw mutationError;
      }
      document.querySelector('#create-user-dialog').close();
      await refreshServerDirectory();
      toast('User created');
    } catch (reason) {
      error.textContent = errorMessage(reason, 'The user could not be created.');
      error.hidden = false;
      focusAdminError(error);
    }
  };

  document.querySelectorAll('[data-action="close-create-group"]').forEach((button) => {
    button.onclick = () => document.querySelector('#create-group-dialog').close();
  });

  document.querySelector('#create-group-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#create-group-error');
    // Group IDs use the same lowercase canonicalization as AuthService.
    const name = form.get('name').trim().toLowerCase();
    const displayName = form.get('display_name').trim();
    const alreadyListed = state.serverGroups.some((group) => group.name === name);
    error.hidden = true;
    try {
      let mutationError = null;
      try {
        await json('/api/v1/groups', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ name, display_name: displayName }),
        });
      } catch (reason) {
        mutationError = reason;
      }
      if (mutationError) {
        try {
          const directory = await refreshServerDirectory();
          if (
            !alreadyListed &&
            directory.groups.some(
              (group) => group.name === name && group.display_name === displayName,
            )
          ) {
            document.querySelector('#create-group-dialog').close();
            toast('Group created');
            return;
          }
        } catch {
          // Preserve the POST error if the confirmation read also fails.
        }
        throw mutationError;
      }
      document.querySelector('#create-group-dialog').close();
      await refreshServerDirectory();
      toast('Group created');
    } catch (reason) {
      error.textContent = errorMessage(reason, 'The group could not be created.');
      error.hidden = false;
      focusAdminError(error);
    }
  };

  document.querySelectorAll('[data-action="close-membership"]').forEach((button) => {
    button.onclick = () => document.querySelector('#group-membership-dialog').close();
  });

  document.querySelector('#group-membership-form').onsubmit = async (event) => {
    event.preventDefault();
    const dialog = document.querySelector('#group-membership-dialog');
    const formElement = event.currentTarget || document.querySelector('#group-membership-form');
    if (dialog.dataset.saving === 'true') return;
    dialog.dataset.saving = 'true';
    const controls = [...(formElement.querySelectorAll?.('input, button') || [])];
    const previousDisabledState = controls.map((control) => control.disabled);
    const error = document.querySelector('#group-membership-error');
    error.hidden = true;
    formElement.setAttribute?.('aria-busy', 'true');
    controls.forEach((control) => {
      control.disabled = true;
    });
    try {
      const groups = state.serverGroups
        .filter(
          (group) =>
            document.querySelector(
              `#group-membership-options input[name="${CSS.escape(group.name)}"]`,
            ).checked,
        )
        .map((group) => group.name);
      let mutationError = null;
      try {
        await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}/groups`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ groups }),
        });
      } catch (reason) {
        mutationError = reason;
      }
      let directory;
      try {
        directory = await refreshServerDirectory();
      } catch (reason) {
        throw mutationError || reason;
      }
      if (mutationError) {
        const currentUser = directory.users.find(
          (user) => user.username === dialog.dataset.username,
        );
        const expected = [...groups].sort();
        const actual = [...(currentUser?.groups || [])].sort();
        if (currentUser && JSON.stringify(actual) === JSON.stringify(expected)) {
          dialog.close();
          if (mutationError.status) {
            openMembershipEditor(currentUser);
            error.textContent = `${errorMessage(mutationError, 'Group membership could not be saved.')} The refreshed account shows the requested memberships, but the server reported a failure. Check the audit status before retrying.`;
            error.hidden = false;
            focusAdminError(error);
            return;
          }
          toast('Group membership saved');
          return;
        }
        if (currentUser) {
          dialog.close();
          openMembershipEditor(currentUser);
          error.textContent = `${errorMessage(mutationError, 'Group membership could not be saved.')} Current memberships have been reloaded; review the selections and retry.`;
          error.hidden = false;
          focusAdminError(error);
          return;
        }
        dialog.close();
        toast('The user no longer exists; group membership was not changed.');
        return;
      }
      dialog.close();
      toast('Group membership saved');
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Group membership could not be saved.');
      error.hidden = false;
      focusAdminError(error);
    } finally {
      controls.forEach((control, index) => {
        control.disabled = previousDisabledState[index];
      });
      formElement.removeAttribute?.('aria-busy');
      delete dialog.dataset.saving;
    }
  };

  document.querySelectorAll('[data-action="close-manage-group-members"]').forEach((button) => {
    button.onclick = () => document.querySelector('#manage-group-members-dialog').close();
  });

  document.querySelector('#manage-group-members-form').onsubmit = async (event) => {
    event.preventDefault();
    const dialog = document.querySelector('#manage-group-members-dialog');
    const error = document.querySelector('#manage-group-members-error');
    const controls = [...event.currentTarget.querySelectorAll('input, button')];
    const previousDisabledState = controls.map((control) => control.disabled);
    const group = dialog.dataset.group;
    error.hidden = true;
    controls.forEach((control) => {
      control.disabled = true;
    });
    try {
      const changes = state.serverUsers.filter((user) => {
        const input = document.querySelector(
          `#manage-group-members-options input[name="${CSS.escape(user.username)}"]`,
        );
        return input && input.checked !== user.groups.includes(group);
      });
      const results = await Promise.allSettled(
        changes.map((user) => {
          const input = document.querySelector(
            `#manage-group-members-options input[name="${CSS.escape(user.username)}"]`,
          );
          return json(`/api/v1/groups/${encodeURIComponent(group)}/members`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ username: user.username, member: input.checked }),
          });
        }),
      );
      const failedChanges = results.filter((result) => result.status === 'rejected');
      if (failedChanges.length) {
        const { groups } = await refreshServerDirectory();
        const latestGroup = groups.find((entry) => entry.name === group);
        dialog.close();
        if (latestGroup) {
          openGroupMembersEditor(latestGroup);
          error.textContent = `${failedChanges.length} membership change${failedChanges.length === 1 ? '' : 's'} could not be saved. Current memberships have been reloaded; review the selections and retry.`;
          error.hidden = false;
          focusAdminError(error);
        } else {
          toast('Some memberships could not be saved; the group no longer exists.');
        }
        return;
      }
      await refreshServerDirectory();
      dialog.close();
      toast(changes.length ? 'Group members saved' : 'No membership changes');
    } catch (reason) {
      error.textContent = errorMessage(reason, 'Group membership could not be saved.');
      error.hidden = false;
      focusAdminError(error);
    } finally {
      controls.forEach((control, index) => {
        control.disabled = previousDisabledState[index];
      });
    }
  };

  document.querySelectorAll('[data-action="close-acl-rule"]').forEach((button) => {
    button.onclick = () => document.querySelector('#create-acl-rule-dialog').close();
  });

  document.querySelector('#create-acl-rule-form').onsubmit = async (event) => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    const error = document.querySelector('#create-acl-rule-error');
    error.hidden = true;
    const subjectKind = form.get('subject_kind');
    const subjectValue = String(form.get('subject_value') ?? '').trim();
    const subjectKey = String(form.get('subject_key') ?? '').trim();
    if (subjectKind !== 'everyone' && !subjectValue) {
      error.textContent = 'A subject value is required for this rule.';
      error.hidden = false;
      focusAdminError(error);
      return;
    }
    if (subjectKind === 'context' && !subjectKey) {
      error.textContent = 'A trusted context key is required for this rule.';
      error.hidden = false;
      focusAdminError(error);
      return;
    }
    const priorityInput = String(form.get('priority') ?? '').trim();
    const priority = Number(priorityInput);
    if (
      !priorityInput ||
      !Number.isInteger(priority) ||
      priority < -2147483648 ||
      priority > 2147483647
    ) {
      error.textContent = 'Priority must be a whole number between -2147483648 and 2147483647.';
      error.hidden = false;
      focusAdminError(error);
      return;
    }
    let rule = null;
    let editingId = '';
    let ruleSaveAttempted = false;
    try {
      rule = {
        id: form.get('id').trim(),
        priority,
        subject:
          subjectKind === 'everyone'
            ? 'everyone'
            : subjectKind === 'context'
              ? { context: { key: subjectKey, value: subjectValue } }
              : { [subjectKind]: subjectValue },
        resource: form.get('resource').trim(),
        action: form.get('action').trim(),
        effect: form.get('effect'),
      };
      editingId = formElement.dataset?.editing === 'true' ? rule.id : '';
      ruleSaveAttempted = true;
      await json(
        editingId
          ? `/api/v1/policy/rules/${encodeURIComponent(editingId)}`
          : '/api/v1/policy/rules',
        {
          method: editingId ? 'PUT' : 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(rule),
        },
      );
      if (formElement.dataset.ensureAppsWorkspace === 'true') {
        const rules = await json('/api/v1/policy/rules');
        const hasWorkspaceAccess = rules.some(
          (existing) =>
            subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
            existing.resource === 'plugin:apps.core' &&
            existing.action === 'plugin.view' &&
            existing.effect === 'allow',
        );
        if (!hasWorkspaceAccess) {
          const workspaceIdStem = `${subjectKind}-${subjectValue}-apps-core-view`
            .replace(/[^A-Za-z0-9._-]/g, '-')
            .slice(0, 112);
          const ruleIds = new Set(rules.map((existing) => existing.id));
          let workspaceId = workspaceIdStem;
          for (let suffix = 1; ruleIds.has(workspaceId); suffix += 1) {
            const suffixText = `-${suffix}`;
            workspaceId = `${workspaceIdStem.slice(0, 128 - suffixText.length)}${suffixText}`;
          }
          await json('/api/v1/policy/rules', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              id: workspaceId,
              priority: rule.priority,
              subject: rule.subject,
              resource: 'plugin:apps.core',
              action: 'plugin.view',
              effect: 'allow',
            }),
          });
        }
      }
      document.querySelector('#create-acl-rule-dialog').close();
      renderAclRules(await json('/api/v1/policy/rules'));
      toast(editingId ? 'Access rule updated' : 'Access rule saved');
    } catch (reason) {
      let message = errorMessage(reason, 'The access rule could not be saved.');
      if (ruleSaveAttempted) {
        try {
          const currentRules = await json('/api/v1/policy/rules');
          renderAclRules(currentRules);
          const appRulePersisted = currentRules.some(
            (existing) =>
              existing.id === rule.id &&
              subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
              existing.priority === rule.priority &&
              existing.resource === rule.resource &&
              existing.action === rule.action &&
              existing.effect === rule.effect,
          );
          const workspaceAccessPersisted = currentRules.some(
            (existing) =>
              subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
              existing.resource === 'plugin:apps.core' &&
              existing.action === 'plugin.view' &&
              existing.effect === 'allow',
          );
          if (
            appRulePersisted &&
            (formElement.dataset.ensureAppsWorkspace !== 'true' || workspaceAccessPersisted)
          ) {
            if (reason?.status) {
              // A server-side HTTP error may describe a partial failure after policy persistence
              // (for example, the audit record failed). Do not label that operation successful;
              // the refreshed rule list is useful evidence, but the caller still needs the error.
              message = `${errorMessage(reason, 'The server reported a failure while saving the rule.')} Current ACL rules were reloaded; verify the rule and audit status before retrying.`;
            } else {
              document.querySelector('#create-acl-rule-dialog').close();
              toast(editingId ? 'Access rule updated' : 'Access rule saved');
              return;
            }
          }
          if (
            formElement.dataset.ensureAppsWorkspace === 'true' &&
            appRulePersisted &&
            !workspaceAccessPersisted
          ) {
            message = `App access was saved, but Apps workspace access was not. The ACL list was reloaded; this user or group cannot see the app until workspace access is saved. Retry to complete it. (${message})`;
          } else {
            message = `${message} Current ACL rules were reloaded.`;
          }
        } catch {
          // Preserve the original save error when current policy cannot be fetched.
        }
      }
      error.textContent = message;
      error.hidden = false;
      focusAdminError(error);
    }
  };
}
