// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { deleteDirectoryRecordAndConfirm, refreshServerDirectory } from './directory-tables.js';
import { clearHostFilesystemElevation } from './security.js';
import { json } from '../core/api.js';
import { csrfKey, key, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { showLogin } from '../shell/auth.js';
import { errorMessage, toast } from '../shell/router.js';
import { resetWorkspaceForSession, setCurrentSubject } from '../shell/session.js';

export function focusAdminRowAction(root, index, preferredLabel) {
  const rows = [...root.querySelectorAll('.setting-row')];
  const selected = rows[Math.max(0, Math.min(index, rows.length - 1))];
  const buttons = [...(selected?.querySelectorAll('.setting-row-actions button') || [])];
  const target =
    buttons.find((button) => button.getAttribute('aria-label') === preferredLabel) ||
    buttons[0] ||
    root.querySelector('.section-title button');
  target?.focus();
}

export function focusAdminNamedAction(root, datasetKey, value, label) {
  const rows = [...root.querySelectorAll('.setting-row')];
  const index = rows.findIndex((row) => row.dataset[datasetKey] === value);
  focusAdminRowAction(root, index, label);
}

export async function patchUserAndConfirm(username, patch, matchesPatch) {
  let mutationError = null;
  try {
    await json(`/api/v1/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(patch),
    });
  } catch (error) {
    mutationError = error;
  }

  const directory = await refreshServerDirectory();
  if (mutationError) {
    // An HTTP error can report a partial server-side failure even when the requested field
    // changed (for example, the account update committed but session revocation failed). Keep
    // the refreshed directory visible, but preserve that actionable failure for the caller.
    // Only a transport error with no HTTP status can be resolved from a matching readback.
    if (!directory.usersAccess || mutationError.status) throw mutationError;
    const updatedUser = directory.users.find((user) => user.username === username);
    if (!updatedUser || !matchesPatch(updatedUser)) throw mutationError;
  }
}

export function focusAdminError(error) {
  error.setAttribute('tabindex', '-1');
  error.focus();
}

export function renderServerUsers(users, root = document.querySelector('#server-users')) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Local accounts';
  const create = document.createElement('button');
  create.className = 'ui-button ui-button--primary';
  create.type = 'button';
  create.textContent = '+ Create user';
  create.onclick = () => {
    document.querySelector('#create-user-error').hidden = true;
    document.querySelector('#create-user-form').reset();
    document.querySelector('#create-user-dialog').showModal();
  };
  heading.append(title, create);
  root.append(heading);
  for (const user of users) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    row.dataset.username = user.username;
    row.setAttribute('role', 'group');
    row.setAttribute(
      'aria-label',
      `User ${user.display_name}, ${user.username}${user.enabled ? '' : ', disabled'}${user.roles.includes('administrator') ? ', administrator' : ''}`,
    );
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = user.display_name;
    const status = document.createElement('span');
    status.textContent = `${user.username}${user.enabled ? '' : ' · disabled'}${user.roles.includes('administrator') ? ' · administrator' : ''}`;
    details.append(name, status);
    const actions = document.createElement('div');
    actions.className = 'ui-inline setting-row-actions';
    const membership = document.createElement('button');
    membership.className = 'ui-button ui-button--ghost';
    membership.type = 'button';
    membership.textContent = 'Groups';
    membership.disabled = !state.serverDirectoryAccess.groups;
    if (membership.disabled) membership.title = 'Group management permission is required.';
    membership.setAttribute('aria-label', `Manage groups for ${user.username}`);
    membership.onclick = () => openMembershipEditor(user);
    const password = document.createElement('button');
    password.className = 'ui-button ui-button--ghost';
    password.type = 'button';
    password.textContent = 'Reset password';
    password.setAttribute('aria-label', `Reset password for ${user.username}`);
    password.onclick = () => openPasswordReset(user);
    const enabled = document.createElement('button');
    enabled.className = 'ui-button ui-button--ghost';
    enabled.type = 'button';
    enabled.textContent = user.enabled ? 'Disable' : 'Enable';
    enabled.setAttribute(
      'aria-label',
      `${user.enabled ? 'Disable' : 'Enable'} user ${user.username}`,
    );
    enabled.onclick = async () => {
      if (
        user.enabled &&
        !window.confirm(`Disable ${user.username}? This immediately revokes that user's access.`)
      ) {
        return;
      }
      try {
        const nextEnabled = !user.enabled;
        await patchUserAndConfirm(
          user.username,
          { enabled: nextEnabled },
          (updatedUser) => updatedUser.enabled === nextEnabled,
        );
        focusAdminNamedAction(
          root,
          'username',
          user.username,
          `${user.enabled ? 'Enable' : 'Disable'} user ${user.username}`,
        );
        toast(user.enabled ? 'User disabled' : 'User enabled');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be updated.'));
      }
    };
    const administrator = user.roles.includes('administrator');
    const administratorRole = document.createElement('button');
    administratorRole.className = 'ui-button ui-button--ghost';
    administratorRole.type = 'button';
    administratorRole.textContent = administrator ? 'Remove administrator' : 'Make administrator';
    administratorRole.setAttribute(
      'aria-label',
      `${administrator ? 'Remove administrator role from' : 'Grant administrator role to'} ${user.username}`,
    );
    administratorRole.onclick = async () => {
      const nextAdministrator = !administrator;
      const message = nextAdministrator
        ? `Grant ${user.username} full administrator access to HomeKhelper?`
        : `Remove administrator access from ${user.username}?`;
      if (!window.confirm(message)) return;
      try {
        await patchUserAndConfirm(
          user.username,
          { administrator: nextAdministrator },
          (updatedUser) => updatedUser.roles.includes('administrator') === nextAdministrator,
        );
        focusAdminNamedAction(
          root,
          'username',
          user.username,
          `${nextAdministrator ? 'Remove administrator role from' : 'Grant administrator role to'} ${user.username}`,
        );
        toast(nextAdministrator ? 'Administrator access granted' : 'Administrator access removed');
      } catch (error) {
        toast(errorMessage(error, 'The administrator role could not be changed.'));
      }
    };
    const editName = document.createElement('button');
    editName.className = 'ui-button ui-button--ghost';
    editName.type = 'button';
    editName.textContent = 'Edit name';
    editName.setAttribute('aria-label', `Edit display name for ${user.username}`);
    editName.onclick = () =>
      openDirectoryDisplayNameEditor('user', user.username, user.display_name);
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.setAttribute('aria-label', `Delete user ${user.username}`);
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${user.username}? This immediately revokes that user's access.`,
      );
      if (!confirmed) return;
      try {
        const rowIndex = [...root.querySelectorAll('.setting-row')].indexOf(row);
        await deleteDirectoryRecordAndConfirm('user', user.username);
        focusAdminRowAction(root, rowIndex);
        toast('User deleted');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be deleted.'));
      }
    };
    actions.append(membership, password, enabled, administratorRole, editName, remove);
    row.append(details, actions);
    root.append(row);
  }
}

export function openPasswordReset(user) {
  const dialog = document.querySelector('#reset-user-password-dialog');
  const form = document.querySelector('#reset-user-password-form');
  form.reset();
  dialog.dataset.username = user.username;
  document.querySelector('#reset-user-password-title').textContent =
    `Reset password · ${user.username}`;
  document.querySelector('#reset-user-password-error').hidden = true;
  dialog.showModal();
}

export function clearResetPasswordForm() {
  const dialog = document.querySelector('#reset-user-password-dialog');
  document.querySelector('#reset-user-password-form').reset();
  document.querySelector('#reset-user-password-error').hidden = true;
  delete dialog.dataset.username;
}

export function openDirectoryDisplayNameEditor(kind, identifier, displayName) {
  const dialog = document.querySelector('#edit-directory-label-dialog');
  const input = document.querySelector('#directory-label-input');
  const error = document.querySelector('#directory-label-error');
  const title = document.querySelector('#directory-label-title');
  const label = document.querySelector('#directory-label-field-label');
  dialog.dataset.kind = kind;
  dialog.dataset.identifier = identifier;
  input.value = displayName;
  error.hidden = true;
  title.textContent = kind === 'user' ? `Edit user · ${identifier}` : `Edit group · ${identifier}`;
  label.textContent = kind === 'user' ? 'Display name' : 'Group display name';
  dialog.showModal();
  input.focus();
  input.select();
}

export async function submitDirectoryDisplayNameEdit(event) {
  event.preventDefault();
  const dialog = document.querySelector('#edit-directory-label-dialog');
  const input = document.querySelector('#directory-label-input');
  const error = document.querySelector('#directory-label-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  const kind = dialog.dataset.kind;
  const identifier = dialog.dataset.identifier;
  const resourceKey = kind === 'user' ? 'username' : 'groupName';
  const root = document.querySelector(kind === 'user' ? '#server-users' : '#server-groups');
  const expectedDisplayName = input.value.trim();
  const actionLabel =
    kind === 'user'
      ? `Edit display name for ${identifier}`
      : `Edit display name for group ${identifier}`;
  error.hidden = true;
  submit.disabled = true;
  try {
    let mutationError = null;
    try {
      await json(
        `/api/v1/${kind === 'user' ? 'users' : 'groups'}/${encodeURIComponent(identifier)}`,
        {
          method: 'PATCH',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ display_name: expectedDisplayName }),
        },
      );
    } catch (reason) {
      mutationError = reason;
    }
    if (mutationError) {
      // PATCH may commit before a dropped response. Read the directory back so the user sees
      // success when the requested name is already durable, while retaining the editor on a
      // genuine failure.
      try {
        const directory = await refreshServerDirectory();
        if (kind === 'user' ? !directory.usersAccess : !directory.groupsAccess) {
          throw mutationError;
        }
        const records = kind === 'user' ? directory.users : directory.groups;
        const key = kind === 'user' ? 'username' : 'name';
        if (
          Array.isArray(records) &&
          records.some(
            (record) => record?.[key] === identifier && record.display_name === expectedDisplayName,
          )
        ) {
          dialog.close();
          focusAdminNamedAction(root, resourceKey, identifier, actionLabel);
          toast(kind === 'user' ? 'User name updated' : 'Group name updated');
          return;
        }
      } catch {
        // Keep the mutation error if the verification read also fails.
      }
      throw mutationError;
    }
    dialog.close();
    await refreshServerDirectory();
    focusAdminNamedAction(root, resourceKey, identifier, actionLabel);
    toast(kind === 'user' ? 'User name updated' : 'Group name updated');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The display name could not be updated.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    submit.disabled = false;
  }
}

export function renderAuditLog(records, root = document.querySelector('#server-audit')) {
  root.replaceChildren();
  const title = document.createElement('h2');
  title.textContent = 'Recent audit events';
  root.append(title);
  for (const record of records.slice(0, 20)) {
    const row = document.createElement('div');
    row.className = 'audit-row';
    const details = document.createElement('div');
    const action = document.createElement('strong');
    action.textContent = `${record.subject} · ${record.action}`;
    const metadata = document.createElement('span');
    const time = new Date(record.timestamp_unix * 1000).toLocaleString();
    metadata.textContent = `${time} · ${record.resource} · ${record.reason}`;
    details.append(action, metadata);
    const result = document.createElement('span');
    result.className = `audit-result ${record.allowed ? 'allowed' : 'denied'}`;
    result.textContent = record.allowed ? 'Allowed' : 'Denied';
    row.append(details, result);
    root.append(row);
  }
}

export function openMembershipEditor(user) {
  if (!state.serverDirectoryAccess.groups) return;
  const dialog = document.querySelector('#group-membership-dialog');
  const options = document.querySelector('#group-membership-options');
  document.querySelector('#group-membership-title').textContent = `Groups · ${user.username}`;
  document.querySelector('#group-membership-error').hidden = true;
  options.replaceChildren();
  for (const group of state.serverGroups) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const name = document.createElement('span');
    name.textContent = group.display_name;
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = group.name;
    input.checked = user.groups.includes(group.name);
    row.append(name, input);
    options.append(row);
  }
  dialog.dataset.username = user.username;
  dialog.showModal();
}

export function renderServerGroups(groups, root = document.querySelector('#server-groups')) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Groups';
  const create = document.createElement('button');
  create.className = 'ui-button ui-button--primary';
  create.type = 'button';
  create.textContent = '+ Create group';
  create.onclick = () => {
    document.querySelector('#create-group-error').hidden = true;
    document.querySelector('#create-group-form').reset();
    document.querySelector('#create-group-dialog').showModal();
  };
  heading.append(title, create);
  root.append(heading);
  for (const group of groups) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    row.dataset.groupName = group.name;
    const members = state.serverUsers.filter((user) => user.groups.includes(group.name));
    row.setAttribute('role', 'group');
    row.setAttribute(
      'aria-label',
      `Group ${group.display_name}, ${group.name}, ${members.length} member${members.length === 1 ? '' : 's'}`,
    );
    const avatar = document.createElement('span');
    avatar.className = 'directory-avatar';
    avatar.style.backgroundColor = group.color || '';
    if (group.photo_data_url) {
      avatar.classList.add('has-profile-photo');
      avatar.style.backgroundImage = `url("${group.photo_data_url}")`;
    } else {
      avatar.append(icon(group.icon || 'users'));
    }
    const name = document.createElement('span');
    name.textContent = group.display_name;
    const id = document.createElement('strong');
    id.textContent = group.name;
    const memberSummary = document.createElement('small');
    memberSummary.className = 'group-members-summary';
    memberSummary.textContent = !state.serverDirectoryAccess.users
      ? 'Member list unavailable'
      : members.length
        ? `${members.length} member${members.length === 1 ? '' : 's'} · ${members
            .map((user) => user.username)
            .join(', ')}`
        : 'No members yet';
    const manageMembers = document.createElement('button');
    manageMembers.className = 'ui-button ui-button--ghost';
    manageMembers.type = 'button';
    manageMembers.textContent = 'Members';
    manageMembers.disabled = !state.serverDirectoryAccess.users;
    if (manageMembers.disabled) manageMembers.title = 'User listing permission is required.';
    manageMembers.setAttribute('aria-label', `Manage members of ${group.display_name}`);
    manageMembers.onclick = () => openGroupMembersEditor(group);
    const editName = document.createElement('button');
    editName.className = 'ui-button ui-button--ghost';
    editName.type = 'button';
    editName.textContent = 'Edit name';
    editName.setAttribute('aria-label', `Edit display name for group ${group.name}`);
    editName.onclick = () =>
      openDirectoryDisplayNameEditor('group', group.name, group.display_name);
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.setAttribute('aria-label', `Delete group ${group.display_name}`);
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${group.display_name}? This also removes the group from every user.`,
      );
      if (!confirmed) return;
      try {
        const rowIndex = [...root.querySelectorAll('.setting-row')].indexOf(row);
        await deleteDirectoryRecordAndConfirm('group', group.name);
        focusAdminRowAction(root, rowIndex);
        toast('Group deleted');
      } catch (error) {
        toast(errorMessage(error, 'The group could not be deleted.'));
      }
    };
    const details = document.createElement('div');
    details.className = 'directory-identity';
    const labels = document.createElement('span');
    labels.append(name, memberSummary);
    details.append(avatar, labels);
    const actions = document.createElement('div');
    actions.className = 'ui-inline setting-row-actions';
    const identifier = document.createElement('span');
    identifier.className = 'ui-badge';
    identifier.textContent = id.textContent;
    actions.append(identifier, manageMembers, editName, remove);
    row.append(details, actions);
    root.append(row);
  }
}

export function openGroupMembersEditor(group) {
  if (!state.serverDirectoryAccess.users) return;
  const dialog = document.querySelector('#manage-group-members-dialog');
  const options = document.querySelector('#manage-group-members-options');
  document.querySelector('#manage-group-members-title').textContent =
    `Members · ${group.display_name}`;
  document.querySelector('#manage-group-members-error').hidden = true;
  options.replaceChildren();
  for (const user of state.serverUsers) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = user.display_name;
    const username = document.createElement('span');
    username.textContent = `${user.username}${user.enabled ? '' : ' · disabled'}`;
    details.append(name, username);
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = user.username;
    input.checked = user.groups.includes(group.name);
    row.append(details, input);
    options.append(row);
  }
  dialog.dataset.group = group.name;
  dialog.showModal();
}

export function showDirectoryContextMenu(event, actions) {
  event.preventDefault();
  document.querySelector('.directory-context-menu')?.remove();
  const menu = document.createElement('div');
  menu.className = 'directory-context-menu';
  menu.setAttribute('role', 'menu');
  for (const action of actions) {
    const button = ui.button(action.label, {
      variant: action.danger ? 'danger' : 'ghost',
      onClick: () => {
        menu.remove();
        action.run();
      },
    });
    button.setAttribute('role', 'menuitem');
    menu.append(button);
  }
  document.body.append(menu);
  const bounds = menu.getBoundingClientRect();
  menu.style.left = `${Math.max(8, Math.min(event.clientX, innerWidth - bounds.width - 8))}px`;
  menu.style.top = `${Math.max(8, Math.min(event.clientY, innerHeight - bounds.height - 8))}px`;
  const close = (pointerEvent) => {
    if (!menu.contains(pointerEvent.target)) menu.remove();
  };
  document.addEventListener('pointerdown', close, { once: true });
  menu.addEventListener('keydown', (keyEvent) => {
    if (keyEvent.key === 'Escape') menu.remove();
  });
  menu.querySelector('button')?.focus();
}

export function createDirectorySearch(root, noun, onSearch) {
  const search = ui.textField(`Search ${noun}`, `directory-${noun}-search`, {
    type: 'search',
    placeholder: `Search ${noun}…`,
  });
  search.classList.add('admin-directory-search');
  search.querySelector('input').oninput = (event) => onSearch(event.currentTarget.value);
  root.append(search);
  return search;
}

export function setDirectoryTableFilter(table, query) {
  const normalized = query.trim().toLocaleLowerCase();
  for (const row of table.tBodies[0]?.rows || []) {
    row.hidden = normalized && !row.textContent.toLocaleLowerCase().includes(normalized);
  }
}

export function makeDirectoryPill(label, title, action) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'directory-pill';
  button.textContent = label;
  button.title = title;
  button.onclick = action;
  return button;
}

export function wireDirectoryUsers() {
  document
    .querySelector('#reset-user-password-dialog')
    .addEventListener('close', clearResetPasswordForm);

  document.querySelectorAll('[data-action="close-directory-label"]').forEach((button) => {
    button.onclick = () => document.querySelector('#edit-directory-label-dialog').close();
  });

  document.querySelector('#edit-directory-label-form').onsubmit = submitDirectoryDisplayNameEdit;

  document.querySelectorAll('[data-action="close-reset-password"]').forEach((button) => {
    button.onclick = () => {
      clearResetPasswordForm();
      document.querySelector('#reset-user-password-dialog').close();
    };
  });

  document.querySelector('#reset-user-password-form').onsubmit = async (event) => {
    event.preventDefault();
    const dialog = document.querySelector('#reset-user-password-dialog');
    const username = dialog.dataset.username;
    const isCurrentUser = state.currentSubject?.username === username;
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#reset-user-password-error');
    const submit = event.currentTarget.querySelector('[type="submit"]');
    error.hidden = true;
    submit.disabled = true;
    try {
      if (form.get('password') !== form.get('password_confirmation')) {
        throw new Error('Passwords do not match.');
      }
      await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ password: form.get('password') }),
      });
      clearResetPasswordForm();
      dialog.close();
      if (isCurrentUser) {
        // The reset revokes this browser session too. Clear its local CSRF/elevation state and
        // return to sign-in immediately instead of leaving the admin on a stale authenticated UI.
        sessionStorage.removeItem(csrfKey);
        clearHostFilesystemElevation();
        state.preferencesLoaded = false;
        resetWorkspaceForSession();
        setCurrentSubject(null);
        document.querySelector('#login-username').value = username;
        showLogin();
        toast('Password reset. Sign in again with your new password.');
      } else {
        toast('Password reset and existing sessions revoked.');
      }
    } catch (reason) {
      error.textContent = errorMessage(reason, 'The password could not be reset.');
      error.hidden = false;
      focusAdminError(error);
    } finally {
      submit.disabled = false;
    }
  };
}
