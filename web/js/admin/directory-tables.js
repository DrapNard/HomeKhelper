// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { quickAccessRuleId } from './acl.js';
import {
  createDirectorySearch,
  makeDirectoryPill,
  openDirectoryDisplayNameEditor,
  openGroupMembersEditor,
  openMembershipEditor,
  openPasswordReset,
  patchUserAndConfirm,
  renderServerGroups,
  renderServerUsers,
  setDirectoryTableFilter,
  showDirectoryContextMenu,
} from './directory-users.js';
import { renderSettingsSectionFailure } from './settings-sections.js';
import { managerTextField } from '../apps/stack-membership.js';
import { pluginOperation } from '../apps/runtime.js';
import { appendOperationResult, renderPluginComponentTree } from '../plugins/components.js';
import { json } from '../core/api.js';
import { key, state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';
import { save } from '../shell/session.js';

export async function openSubjectAccessEditor(kind, value, displayName) {
  document.querySelector('.subject-access-dialog')?.remove();
  const subject = { [kind]: value };
  const label = `${kind === 'user' ? 'User' : 'Group'} · ${displayName}`;
  const dialog = document.createElement('dialog');
  dialog.className = 'ui-dialog subject-access-dialog';
  dialog.setAttribute('aria-label', `Permissions · ${displayName}`);
  const shell = document.createElement('div');
  shell.className = 'manager-editor';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `Permissions · ${displayName}`;
  const close = ui.button('Close', { variant: 'ghost', onClick: () => dialog.close() });
  heading.append(title, close);
  const note = ui.alert(
    'These rules are enforced by the server. A deny wins when priorities are equal; higher priority rules are evaluated first.',
    { variant: 'info', icon: 'shield' },
  );
  const search = ui.textField('Search permissions', `permissions-${kind}-search`, {
    type: 'search',
    placeholder: 'Search resource or action…',
  });
  search.classList.add('admin-directory-search');
  const tableWrap = document.createElement('div');
  tableWrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', 'Subject access rules');
  table.innerHTML =
    '<thead><tr><th scope="col">Effect</th><th scope="col">Resource</th><th scope="col">Action</th><th scope="col">Priority</th><th scope="col">Actions</th></tr></thead><tbody></tbody>';
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const form = document.createElement('form');
  form.className = 'manager-form subject-access-form';
  const formTitle = document.createElement('h3');
  const resource = managerTextField('Resource', 'resource', '', {
    required: true,
    placeholder: 'app:jellyfin, file:/photos, plugin:backup.core',
    maxLength: 512,
  });
  const action = managerTextField('Permission', 'action', '', {
    required: true,
    placeholder: 'app.open, file.read, backup.manage',
    maxLength: 256,
  });
  const resourceOptions = document.createElement('datalist');
  resourceOptions.id = `permission-resources-${kind}`;
  const resourceValues = new Set([
    'file:/',
    'share:',
    'system:power',
    ...state.installedApps.map((app) => `app:${app.id}`),
    ...[...(state.visiblePluginIds || [])].map((plugin) => `plugin:${plugin}`),
  ]);
  for (const resourceValue of resourceValues) resourceOptions.append(new Option('', resourceValue));
  resource.querySelector('input').setAttribute('list', resourceOptions.id);
  const actionOptions = document.createElement('datalist');
  actionOptions.id = `permission-actions-${kind}`;
  for (const actionValue of [
    'app.view',
    'app.open',
    'app.restart',
    'plugin.view',
    'plugin.operate',
    'file.read',
    'file.write',
    'share.connect',
    'backup.manage',
    'vpn.manage',
    'network.manage',
    'system.power',
  ])
    actionOptions.append(new Option('', actionValue));
  action.querySelector('input').setAttribute('list', actionOptions.id);
  const effectLabel = document.createElement('label');
  effectLabel.className = 'ui-field';
  effectLabel.append(document.createTextNode('Effect'));
  const effect = document.createElement('select');
  effect.className = 'ui-field-control';
  effect.add(new Option('Allow', 'allow'));
  effect.add(new Option('Deny', 'deny'));
  effectLabel.append(effect);
  const priority = managerTextField('Priority', 'priority', '100', {
    required: true,
    type: 'number',
    min: '-2147483648',
    max: '2147483647',
  });
  const formActions = document.createElement('div');
  formActions.className = 'dialog-actions';
  const cancelEdit = ui.button('Cancel edit', {
    variant: 'ghost',
    onClick: () => resetForm(),
  });
  cancelEdit.hidden = true;
  const save = ui.button('Add permission', { variant: 'primary', type: 'submit' });
  formActions.append(cancelEdit, save);
  form.append(formTitle, resource, action, effectLabel, priority, feedback, formActions);
  let rules = [];
  let editing = null;
  const rowMatchesSubject = (rule) => {
    if (!rule.subject || typeof rule.subject !== 'object') return false;
    const entries = Object.entries(rule.subject);
    return entries.length === 1 && entries[0][0] === kind && entries[0][1] === value;
  };
  const resetForm = () => {
    editing = null;
    form.reset();
    formTitle.textContent = 'Add a permission';
    priority.querySelector('input').value = '100';
    save.textContent = 'Add permission';
    cancelEdit.hidden = true;
    cancelEdit.hidden = true;
    feedback.hidden = true;
  };
  const renderRules = () => {
    const body = table.tBodies[0];
    body.replaceChildren();
    const query = search.querySelector('input').value.trim().toLocaleLowerCase();
    const filtered = rules
      .filter(rowMatchesSubject)
      .filter((rule) =>
        `${rule.effect} ${rule.resource} ${rule.action} ${rule.priority}`
          .toLocaleLowerCase()
          .includes(query),
      );
    for (const rule of filtered) {
      const row = body.insertRow();
      row.insertCell().textContent = rule.effect === 'deny' ? 'Denied' : 'Allowed';
      row.insertCell().textContent = rule.resource;
      row.insertCell().textContent = rule.action;
      row.insertCell().textContent = String(rule.priority);
      const controls = row.insertCell();
      controls.append(
        ui.button('Edit', {
          variant: 'ghost',
          onClick: () => {
            editing = rule;
            formTitle.textContent = 'Edit permission';
            resource.querySelector('input').value = rule.resource;
            action.querySelector('input').value = rule.action;
            effect.value = rule.effect;
            priority.querySelector('input').value = String(rule.priority);
            save.textContent = 'Save permission';
            cancelEdit.hidden = false;
            cancelEdit.hidden = false;
            feedback.hidden = true;
            resource.querySelector('input').focus();
          },
        }),
        ui.button('Remove', {
          variant: 'danger',
          onClick: async () => {
            if (
              !window.confirm(
                `Remove this ${rule.effect} rule for ${rule.resource} · ${rule.action}?`,
              )
            )
              return;
            try {
              await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {
                method: 'DELETE',
              });
              rules = await json('/api/v1/policy/rules');
              renderRules();
              toast('Permission removed');
            } catch (error) {
              feedback.textContent = errorMessage(error, 'Permission could not be removed.');
              feedback.hidden = false;
            }
          },
        }),
      );
    }
    if (!filtered.length) {
      const row = body.insertRow();
      const cell = row.insertCell();
      cell.colSpan = 5;
      cell.className = 'table-empty-state';
      cell.textContent = query
        ? 'No matching permissions.'
        : 'No direct permissions for this subject yet.';
    }
  };
  search.querySelector('input').oninput = renderRules;
  form.onsubmit = async (event) => {
    event.preventDefault();
    const resourceValue = resource.querySelector('input').value.trim();
    const actionValue = action.querySelector('input').value.trim();
    const priorityValue = Number(priority.querySelector('input').value);
    if (!resourceValue || !actionValue || !Number.isInteger(priorityValue)) return;
    save.disabled = true;
    feedback.hidden = true;
    try {
      const selected = { kind, value };
      const currentMatch = rules.find(
        (rule) =>
          rowMatchesSubject(rule) &&
          rule.resource === resourceValue &&
          rule.action === actionValue &&
          rule.effect === effect.value,
      );
      const targetRule = editing || currentMatch;
      const isEditing = Boolean(targetRule);
      const id =
        targetRule?.id ||
        quickAccessRuleId(
          kind,
          value,
          {
            id: resourceValue.replace(/[^A-Za-z0-9._-]/g, '-'),
            resource: resourceValue,
            action: actionValue,
          },
          effect.value,
        );
      const rule = {
        id,
        priority: priorityValue,
        subject,
        resource: resourceValue,
        action: actionValue,
        effect: effect.value,
      };
      await json(
        isEditing ? `/api/v1/policy/rules/${encodeURIComponent(id)}` : '/api/v1/policy/rules',
        {
          method: isEditing ? 'PUT' : 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(rule),
        },
      );
      rules = await json('/api/v1/policy/rules');
      renderRules();
      resetForm();
      toast(isEditing ? 'Permission updated' : 'Permission added');
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Permission could not be saved.');
      feedback.hidden = false;
    } finally {
      save.disabled = false;
    }
  };
  resetForm();
  shell.append(heading, note, search, tableWrap, resourceOptions, actionOptions, form);
  tableWrap.append(table);
  dialog.append(shell);
  document.body.append(dialog);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.showModal();
  try {
    rules = await json('/api/v1/policy/rules');
    renderRules();
  } catch (error) {
    feedback.textContent = errorMessage(error, `Could not load permissions for ${label}.`);
    feedback.hidden = false;
    renderRules();
  }
}

export function renderDirectoryUsersTable(host, users) {
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Users';
  const create = ui.button('+ Add user', {
    variant: 'primary',
    onClick: () => {
      document.querySelector('#create-user-error').hidden = true;
      document.querySelector('#create-user-form').reset();
      document.querySelector('#create-user-dialog').showModal();
    },
  });
  create.disabled = !state.serverDirectoryAccess.users;
  heading.append(title, create);
  host.append(heading);
  const wrap = document.createElement('div');
  wrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', 'Users');
  table.innerHTML =
    '<thead><tr><th scope="col">User</th><th scope="col">Groups</th><th scope="col">Access</th></tr></thead><tbody></tbody>';
  const body = table.tBodies[0];
  for (const user of users) {
    const row = body.insertRow();
    row.dataset.username = user.username;
    row.setAttribute('aria-label', `${user.display_name}, ${user.username}`);
    const account = row.insertCell();
    const identity = document.createElement('div');
    identity.className = 'directory-identity';
    const avatar = document.createElement('span');
    avatar.className = 'directory-avatar';
    if (user.profile_photo) {
      avatar.classList.add('has-profile-photo');
      avatar.style.backgroundImage = `url("${user.profile_photo}")`;
    } else {
      avatar.textContent = user.display_name.slice(0, 1).toUpperCase();
    }
    const labels = document.createElement('span');
    const name = document.createElement('strong');
    name.textContent = user.display_name;
    const username = document.createElement('small');
    username.textContent = user.username;
    labels.append(name, username);
    identity.append(avatar, labels);
    account.append(identity);
    const groups = row.insertCell();
    const pills = document.createElement('div');
    pills.className = 'directory-pills';
    for (const groupName of [...user.groups].slice(0, 4)) {
      const group = state.serverGroups.find((candidate) => candidate.name === groupName);
      pills.append(
        makeDirectoryPill(group?.display_name || groupName, 'Change this user’s groups', () =>
          openMembershipEditor(user),
        ),
      );
    }
    if (user.groups.length > 4) {
      pills.append(
        makeDirectoryPill(`+${user.groups.length - 4}`, 'View all groups', () =>
          openMembershipEditor(user),
        ),
      );
    }
    if (!user.groups.length) {
      pills.append(
        makeDirectoryPill('+ Add group', 'Choose groups for this user', () =>
          openMembershipEditor(user),
        ),
      );
    }
    groups.append(pills);
    const access = row.insertCell();
    const badges = document.createElement('div');
    badges.className = 'directory-pills';
    const status = document.createElement('span');
    status.className = 'ui-badge';
    status.textContent = user.enabled ? 'Active' : 'Disabled';
    badges.append(status);
    if (user.roles.includes('administrator')) {
      const role = document.createElement('span');
      role.className = 'ui-badge';
      role.textContent = 'Administrator';
      badges.append(role);
    }
    badges.append(
      ui.button('Permissions', {
        variant: 'ghost',
        icon: 'shield',
        onClick: () => openSubjectAccessEditor('user', user.username, user.display_name),
      }),
    );
    const userExtensions = state.pluginUi.filter(
      ([, item]) => item.type === 'directory_user_extension',
    );
    const openUserExtension = async (pluginId, ext) => {
      const dialog = document.createElement('dialog');
      dialog.className = 'ui-dialog';
      dialog.setAttribute('aria-label', `${ext.title} — ${user.username}`);
      const card = document.createElement('div');
      card.className = 'manager-editor';
      const head = document.createElement('div');
      head.className = 'section-title';
      const title = document.createElement('h2');
      title.textContent = `${ext.title} · ${user.username}`;
      const closeBtn = ui.button('Close', {
        variant: 'ghost',
        onClick: () => dialog.close(),
      });
      head.append(title, closeBtn);
      const intro = document.createElement('p');
      intro.className = 'workspace-intro';
      intro.textContent = ext.description;
      const bodyHost = document.createElement('div');
      const status = document.createElement('p');
      status.className = 'hint';
      status.textContent = 'Loading…';
      bodyHost.append(status);
      card.append(head, intro, bodyHost);
      dialog.append(card);
      dialog.addEventListener('close', () => dialog.remove(), { once: true });
      document.body.append(dialog);
      dialog.showModal();
      try {
        const result = await pluginOperation(pluginId, ext.operation, {
          username: user.username,
          user_id: user.id,
        });
        bodyHost.replaceChildren();
        if (result?.component_tree) {
          renderPluginComponentTree(pluginId, ext.title, result.component_tree, bodyHost);
        } else {
          appendOperationResult(bodyHost, result);
        }
      } catch (err) {
        bodyHost.replaceChildren(
          ui.alert(errorMessage(err, `Could not load ${ext.title}.`), {
            variant: 'danger',
            icon: 'warning',
          }),
        );
      }
    };
    for (const [pluginId, ext] of userExtensions) {
      badges.append(
        ui.button(ext.title, {
          variant: 'ghost',
          icon: 'plug',
          onClick: () => void openUserExtension(pluginId, ext),
        }),
      );
    }
    const userActions = [
      {
        label: 'Grant folder / volume ACL',
        run: async () => {
          const picked = await ui.pickFile({
            mode: 'folder',
            title: `Grant ${user.username} access to folder or volume`,
          });
          if (!picked) return;
          const write = await ui.confirm(
            'Access level',
            `Allow ${user.username} to write (create/edit/delete) inside ${picked.path}? Cancel for read-only.`,
            { confirmLabel: 'Read & write', cancelLabel: 'Read-only' },
          );
          const actionsToGrant = write ? ['files.read', 'files.write'] : ['files.read'];
          try {
            for (const act of actionsToGrant) {
              await json('/api/v1/policy/rules', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  id: `user-${user.username}-${act}-${Date.now()}`.slice(0, 120),
                  priority: 100,
                  subject: { user: user.username },
                  resource: `file:${picked.path}`,
                  action: act,
                  effect: 'allow',
                }),
              });
            }
            toast(`Granted ${user.username} access to ${picked.path}`);
          } catch (err) {
            toast(errorMessage(err, 'Failed to grant folder ACL.'));
          }
        },
      },
      {
        label: 'Set storage quota',
        run: async () => {
          const picked = await ui.pickFile({
            mode: 'folder',
            title: `Select volume or folder for ${user.username} quota`,
          });
          if (!picked) return;
          const gibRaw = window.prompt(
            `Storage quota in GiB for ${user.username} on ${picked.path}:`,
            '20',
          );
          const gib = Number(gibRaw);
          if (!Number.isFinite(gib) || gib <= 0) return;
          try {
            await json('/api/v1/storage/quotas', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                subject_kind: 'user',
                subject_value: user.username,
                path: picked.path,
                quota_bytes: Math.round(gib * 1024 * 1024 * 1024),
              }),
            });
            toast(`Set ${gib} GiB quota for ${user.username} on ${picked.path}`);
          } catch (err) {
            toast(errorMessage(err, 'Failed to set quota.'));
          }
        },
      },
      { label: 'Manage groups', run: () => openMembershipEditor(user) },
      { label: 'Reset password', run: () => openPasswordReset(user) },
      {
        label: user.enabled ? 'Disable account' : 'Enable account',
        run: async () => {
          if (
            user.enabled &&
            !(await ui.confirm(
              'Disable account',
              `Disable ${user.username} and revoke its sessions?`,
              {
                confirmLabel: 'Disable account',
                danger: true,
              },
            ))
          )
            return;
          try {
            const nextEnabled = !user.enabled;
            await patchUserAndConfirm(
              user.username,
              { enabled: nextEnabled },
              (updated) => updated.enabled === nextEnabled,
            );
            toast(nextEnabled ? 'User enabled' : 'User disabled');
          } catch (error) {
            toast(errorMessage(error, 'The account could not be updated.'));
          }
        },
      },
      {
        label: user.roles.includes('administrator') ? 'Remove administrator' : 'Make administrator',
        run: async () => {
          const next = !user.roles.includes('administrator');
          if (
            !(await ui.confirm(
              next ? 'Grant administrator access' : 'Remove administrator access',
              `${next ? 'Grant' : 'Remove'} administrator access ${next ? 'to' : 'from'} ${user.username}?`,
              { confirmLabel: next ? 'Grant access' : 'Remove access', danger: !next },
            ))
          )
            return;
          try {
            await patchUserAndConfirm(
              user.username,
              { administrator: next },
              (updated) => updated.roles.includes('administrator') === next,
            );
            toast(next ? 'Administrator access granted' : 'Administrator access removed');
          } catch (error) {
            toast(errorMessage(error, 'The role could not be changed.'));
          }
        },
      },
      {
        label: 'Edit display name',
        run: () => openDirectoryDisplayNameEditor('user', user.username, user.display_name),
      },
      {
        label: 'Delete user',
        danger: true,
        run: async () => {
          if (
            !(await ui.confirm(
              'Delete user',
              `Delete ${user.username}? This immediately revokes the account’s access.`,
              { confirmLabel: 'Delete user', danger: true },
            ))
          )
            return;
          try {
            await deleteDirectoryRecordAndConfirm('user', user.username);
            toast('User deleted');
          } catch (error) {
            toast(errorMessage(error, 'The user could not be deleted.'));
          }
        },
      },
    ];
    const more = document.createElement('details');
    more.className = 'apps-more-actions directory-row-actions';
    const moreSummary = document.createElement('summary');
    moreSummary.className = 'ui-button ui-button--ghost ui-button--small';
    moreSummary.textContent = 'Actions';
    const moreMenu = document.createElement('div');
    moreMenu.className = 'apps-more-menu';
    moreMenu.setAttribute('role', 'menu');
    for (const item of userActions) {
      const btn = ui.button(item.label, {
        variant: item.danger ? 'danger' : 'ghost',
        size: 'small',
        onClick: () => {
          more.open = false;
          void item.run();
        },
      });
      btn.setAttribute('role', 'menuitem');
      moreMenu.append(btn);
    }
    more.append(moreSummary, moreMenu);
    badges.append(more);
    access.append(badges);
    row.oncontextmenu = (event) => showDirectoryContextMenu(event, userActions);
  }
  wrap.append(table);
  host.append(wrap);
  return table;
}

export function renderDirectoryGroupsTable(host, groups) {
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Groups';
  const create = ui.button('+ Add group', {
    variant: 'primary',
    onClick: () => {
      document.querySelector('#create-group-error').hidden = true;
      document.querySelector('#create-group-form').reset();
      document.querySelector('#create-group-dialog').showModal();
    },
  });
  create.disabled = !state.serverDirectoryAccess.groups;
  heading.append(title, create);
  host.append(heading);
  const wrap = document.createElement('div');
  wrap.className = 'admin-table-wrap';
  const table = document.createElement('table');
  table.className = 'admin-table';
  table.setAttribute('aria-label', 'Groups');
  table.innerHTML =
    '<thead><tr><th scope="col">Group</th><th scope="col">Members</th><th scope="col">Actions</th></tr></thead><tbody></tbody>';
  const body = table.tBodies[0];
  for (const group of groups) {
    const row = body.insertRow();
    row.dataset.groupName = group.name;
    const groupCell = row.insertCell();
    const identity = document.createElement('div');
    identity.className = 'directory-identity';
    const avatar = document.createElement('span');
    avatar.className = 'directory-avatar';
    avatar.style.backgroundColor = group.color || '';
    if (group.photo_data_url) {
      avatar.classList.add('has-profile-photo');
      avatar.style.backgroundImage = `url("${group.photo_data_url}")`;
    } else {
      avatar.append(icon(group.icon || 'users'));
    }
    const labels = document.createElement('span');
    const name = document.createElement('strong');
    name.textContent = group.display_name;
    const key = document.createElement('small');
    key.textContent = group.name;
    labels.append(name, key);
    identity.append(avatar, labels);
    groupCell.append(identity);
    const membersCell = row.insertCell();
    const memberAvatars = document.createElement('div');
    memberAvatars.className = 'directory-avatar-stack';
    memberAvatars.setAttribute('role', 'group');
    memberAvatars.setAttribute('aria-label', `Members of ${group.display_name}`);
    const members = state.serverUsers.filter((user) => user.groups.includes(group.name));
    for (const member of members.slice(0, 6)) {
      const avatar = ui.button('', {
        variant: 'ghost',
        onClick: () => openGroupMembersEditor(group),
      });
      avatar.classList.add('directory-member-avatar');
      avatar.title = member.display_name;
      avatar.setAttribute('aria-label', `Manage ${member.display_name} in ${group.display_name}`);
      if (member.profile_photo) {
        avatar.classList.add('has-profile-photo');
        avatar.style.backgroundImage = `url("${member.profile_photo}")`;
      } else {
        avatar.textContent = member.display_name.slice(0, 1).toUpperCase();
      }
      memberAvatars.append(avatar);
    }
    if (members.length > 6) {
      memberAvatars.append(
        makeDirectoryPill(`+${members.length - 6}`, 'View all members', () =>
          openGroupMembersEditor(group),
        ),
      );
    }
    if (!members.length) {
      memberAvatars.append(
        makeDirectoryPill('+ Add user', 'Choose members of this group', () =>
          openGroupMembersEditor(group),
        ),
      );
    }
    membersCell.append(memberAvatars);
    const actions = row.insertCell();
    actions.append(
      ui.button('Permissions', {
        variant: 'ghost',
        icon: 'shield',
        onClick: () => openSubjectAccessEditor('group', group.name, group.display_name),
      }),
      ui.button('Appearance', {
        variant: 'ghost',
        icon: 'settings',
        onClick: () => openGroupAppearanceEditor(group),
      }),
    );
    const groupActions = [
      {
        label: 'Grant folder / volume ACL',
        run: async () => {
          const picked = await ui.pickFile({
            mode: 'folder',
            title: `Grant group ${group.name} access to folder or volume`,
          });
          if (!picked) return;
          const write = await ui.confirm(
            'Access level',
            `Allow group ${group.name} to write inside ${picked.path}?`,
            { confirmLabel: 'Read & write', cancelLabel: 'Read-only' },
          );
          const actionsToGrant = write ? ['files.read', 'files.write'] : ['files.read'];
          try {
            for (const act of actionsToGrant) {
              await json('/api/v1/policy/rules', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  id: `group-${group.name}-${act}-${Date.now()}`.slice(0, 120),
                  priority: 100,
                  subject: { group: group.name },
                  resource: `file:${picked.path}`,
                  action: act,
                  effect: 'allow',
                }),
              });
            }
            toast(`Granted group ${group.name} access to ${picked.path}`);
          } catch (err) {
            toast(errorMessage(err, 'Failed to grant folder ACL.'));
          }
        },
      },
      {
        label: 'Set storage quota',
        run: async () => {
          const picked = await ui.pickFile({
            mode: 'folder',
            title: `Select volume or folder for group ${group.name} quota`,
          });
          if (!picked) return;
          const gibRaw = window.prompt(
            `Storage quota in GiB for group ${group.name} on ${picked.path}:`,
            '50',
          );
          const gib = Number(gibRaw);
          if (!Number.isFinite(gib) || gib <= 0) return;
          try {
            await json('/api/v1/storage/quotas', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                subject_kind: 'group',
                subject_value: group.name,
                path: picked.path,
                quota_bytes: Math.round(gib * 1024 * 1024 * 1024),
              }),
            });
            toast(`Set ${gib} GiB quota for group ${group.name} on ${picked.path}`);
          } catch (err) {
            toast(errorMessage(err, 'Failed to set quota.'));
          }
        },
      },
      { label: 'Manage members', run: () => openGroupMembersEditor(group) },
      {
        label: 'Edit display name',
        run: () => openDirectoryDisplayNameEditor('group', group.name, group.display_name),
      },
      { label: 'Edit icon, photo and color', run: () => openGroupAppearanceEditor(group) },
      {
        label: 'Delete group',
        danger: true,
        run: async () => {
          if (
            !(await ui.confirm(
              'Delete group',
              `Delete ${group.display_name}? Its membership and group access rules will be removed.`,
              { confirmLabel: 'Delete group', danger: true },
            ))
          )
            return;
          try {
            await deleteDirectoryRecordAndConfirm('group', group.name);
            toast('Group deleted');
          } catch (error) {
            toast(errorMessage(error, 'The group could not be deleted.'));
          }
        },
      },
    ];
    const groupMore = document.createElement('details');
    groupMore.className = 'apps-more-actions directory-row-actions';
    const groupSummary = document.createElement('summary');
    groupSummary.className = 'ui-button ui-button--ghost ui-button--small';
    groupSummary.textContent = 'Actions';
    const groupMenu = document.createElement('div');
    groupMenu.className = 'apps-more-menu';
    groupMenu.setAttribute('role', 'menu');
    for (const item of groupActions) {
      const btn = ui.button(item.label, {
        variant: item.danger ? 'danger' : 'ghost',
        size: 'small',
        onClick: () => {
          groupMore.open = false;
          void item.run();
        },
      });
      btn.setAttribute('role', 'menuitem');
      groupMenu.append(btn);
    }
    groupMore.append(groupSummary, groupMenu);
    actions.append(groupMore);
    row.oncontextmenu = (event) => showDirectoryContextMenu(event, groupActions);
  }
  wrap.append(table);
  host.append(wrap);
  return table;
}

export async function openGroupAppearanceEditor(group) {
  document.querySelector('#group-appearance-dialog')?.remove();
  const dialog = document.createElement('dialog');
  dialog.id = 'group-appearance-dialog';
  dialog.className = 'ui-dialog group-appearance-dialog';
  dialog.setAttribute('aria-label', `Group appearance · ${group.display_name}`);
  const form = document.createElement('form');
  form.className = 'manager-form';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `Group appearance · ${group.display_name}`;
  const close = ui.button('Close', { variant: 'ghost', onClick: () => dialog.close() });
  heading.append(title, close);

  const preview = document.createElement('span');
  preview.className = 'directory-avatar group-appearance-preview';
  preview.style.backgroundColor = group.color || '';
  if (group.photo_data_url) {
    preview.classList.add('has-profile-photo');
    preview.style.backgroundImage = `url("${group.photo_data_url}")`;
  } else {
    preview.append(icon(group.icon || 'users'));
  }

  const iconLabel = document.createElement('label');
  iconLabel.className = 'ui-field';
  iconLabel.append(document.createTextNode('Group icon'));
  const iconSelect = document.createElement('select');
  iconSelect.className = 'ui-field-control';
  for (const name of [
    'users',
    'home',
    'folder',
    'grid',
    'shield',
    'network',
    'server',
    'archive',
    'globe',
  ]) {
    iconSelect.add(new Option(name, name));
  }
  iconSelect.value = group.icon || 'users';
  iconLabel.append(iconSelect);

  const colorLabel = document.createElement('label');
  colorLabel.className = 'ui-field';
  colorLabel.append(document.createTextNode('Group color'));
  const color = document.createElement('input');
  color.type = 'color';
  color.name = 'color';
  color.value = group.color || '#7771e8';
  colorLabel.append(color);

  const photoLabel = document.createElement('label');
  photoLabel.className = 'ui-field';
  photoLabel.append(document.createTextNode('Or choose a group photo'));
  const photo = document.createElement('input');
  photo.type = 'file';
  photo.accept = 'image/png,image/jpeg,image/webp';
  photoLabel.append(photo);
  let photoData = group.photo_data_url || null;
  const updatePreview = () => {
    preview.style.backgroundColor = color.value;
    preview.style.backgroundImage = photoData ? `url("${photoData}")` : '';
    preview.classList.toggle('has-profile-photo', Boolean(photoData));
    preview.replaceChildren(photoData ? document.createElement('span') : icon(iconSelect.value));
  };
  photo.onchange = async () => {
    const file = photo.files?.[0];
    if (!file) return;
    if (
      !['image/jpeg', 'image/png', 'image/webp'].includes(file.type) ||
      file.size > 8 * 1024 * 1024
    ) {
      toast('Choose a JPG, PNG or WebP image smaller than 8 MiB.');
      photo.value = '';
      return;
    }
    try {
      const bitmap = await createImageBitmap(file);
      const canvas = document.createElement('canvas');
      const scale = Math.min(1, 320 / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      bitmap.close();
      photoData = canvas.toDataURL('image/jpeg', 0.82);
      if (photoData.length > 180 * 1024) throw new Error('The resized photo is still too large.');
      updatePreview();
    } catch (error) {
      toast(errorMessage(error, 'Could not process this group photo.'));
    }
  };
  iconSelect.onchange = updatePreview;
  color.oninput = updatePreview;

  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const removePhoto = ui.button('Use icon instead', {
    variant: 'ghost',
    onClick: () => {
      photoData = null;
      photo.value = '';
      updatePreview();
    },
  });
  const save = ui.button('Save appearance', { variant: 'primary', type: 'submit' });
  actions.append(removePhoto, save);
  form.append(heading, preview, iconLabel, colorLabel, photoLabel, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    save.disabled = true;
    feedback.hidden = true;
    try {
      const updated = await json(`/api/v1/groups/${encodeURIComponent(group.name)}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          display_name: group.display_name,
          icon: iconSelect.value,
          color: color.value,
          photo_data_url: photoData,
        }),
      });
      state.serverGroups = state.serverGroups.map((candidate) =>
        candidate.name === updated.name ? updated : candidate,
      );
      document.querySelector('#server-groups') && renderServerGroups(state.serverGroups);
      if (state.activeDirectoryRoot?.isConnected)
        renderDirectoryWorkspace(state.activeDirectoryRoot, state.serverUsers, state.serverGroups);
      dialog.close();
      toast('Group appearance saved');
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Group appearance could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  dialog.append(form);
  document.body.append(dialog);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.showModal();
}

export function renderDirectoryWorkspace(root, users, groups) {
  if (!root) return;
  root.replaceChildren();
  const toolbar = document.createElement('div');
  toolbar.className = 'admin-directory-toolbar';
  const tabs = document.createElement('div');
  tabs.className = 'admin-directory-switch';
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', 'User and group views');
  if (typeof ui !== 'undefined') ui.wireTablistKeyboard?.(tabs);
  const content = document.createElement('div');
  let search = '';
  const render = () => {
    const tableHost = document.createElement('div');
    const table =
      state.activeDirectoryView === 'users'
        ? renderDirectoryUsersTable(tableHost, users)
        : renderDirectoryGroupsTable(tableHost, groups);
    setDirectoryTableFilter(table, search);
    content.replaceChildren(tableHost);
  };
  for (const [view, label] of [
    ['users', 'Users'],
    ['groups', 'Groups'],
  ]) {
    const button = ui.button(label, { variant: 'ghost' });
    button.setAttribute('role', 'tab');
    button.setAttribute('aria-pressed', String(state.activeDirectoryView === view));
    button.onclick = () => {
      state.activeDirectoryView = view;
      tabs
        .querySelectorAll('button')
        .forEach((tab) => tab.setAttribute('aria-pressed', String(tab === button)));
      search = '';
      render();
      const field = toolbar.querySelector('.admin-directory-search');
      const input = field?.querySelector('input');
      if (input) {
        input.value = '';
        input.name = `directory-${view}-search`;
        input.placeholder = `Search ${view}…`;
        field.firstChild.textContent = `Search ${view}`;
      }
    };
    tabs.append(button);
  }
  toolbar.append(tabs);
  createDirectorySearch(toolbar, state.activeDirectoryView, (value) => {
    search = value;
    const table = content.querySelector('table');
    if (table) setDirectoryTableFilter(table, search);
  });
  root.append(toolbar, content);
  state.activeDirectoryRoot = root;
  render();
}

export async function refreshServerDirectory() {
  const [usersResult, groupsResult] = await Promise.allSettled([
    json('/api/v1/users'),
    json('/api/v1/groups'),
  ]);
  state.serverDirectoryAccess = {
    users: usersResult.status === 'fulfilled',
    groups: groupsResult.status === 'fulfilled',
  };
  state.serverUsers = state.serverDirectoryAccess.users ? usersResult.value : [];
  state.serverGroups = state.serverDirectoryAccess.groups ? groupsResult.value : [];
  if (state.serverDirectoryAccess.users) renderServerUsers(state.serverUsers);
  else
    renderSettingsSectionFailure(
      document.querySelector('#server-users'),
      'user management',
      usersResult.reason,
    );
  if (state.serverDirectoryAccess.groups) renderServerGroups(state.serverGroups);
  else
    renderSettingsSectionFailure(
      document.querySelector('#server-groups'),
      'group management',
      groupsResult.reason,
    );
  if (
    state.activeDirectoryRoot?.isConnected &&
    state.activeView === 'management' &&
    state.activeWorkspaceSection.management === 'users-groups'
  ) {
    renderDirectoryWorkspace(state.activeDirectoryRoot, state.serverUsers, state.serverGroups);
  }
  return {
    users: state.serverUsers,
    groups: state.serverGroups,
    usersAccess: state.serverDirectoryAccess.users,
    groupsAccess: state.serverDirectoryAccess.groups,
    usersError: usersResult.status === 'rejected' ? usersResult.reason : null,
    groupsError: groupsResult.status === 'rejected' ? groupsResult.reason : null,
  };
}

export async function deleteDirectoryRecordAndConfirm(kind, identifier) {
  const collection = kind === 'user' ? 'users' : 'groups';
  let mutationError = null;
  try {
    await json(`/api/v1/${collection}/${encodeURIComponent(identifier)}`, { method: 'DELETE' });
  } catch (error) {
    mutationError = error;
  }

  let directory;
  try {
    directory = await refreshServerDirectory();
  } catch (error) {
    throw mutationError || error;
  }
  const accessAvailable = kind === 'user' ? directory.usersAccess : directory.groupsAccess;
  if (!accessAvailable) {
    if (mutationError) throw mutationError;
    return;
  }
  const records = directory[collection];
  const stillExists = records.some((record) =>
    kind === 'user' ? record.username === identifier : record.name === identifier,
  );
  if (stillExists) {
    throw mutationError || new Error(`The ${kind} still exists on the server.`);
  }
  // A real HTTP error may describe a partial server-side deletion (for example, the identity
  // was removed but stale ACL rules could not be cleaned up). Readback confirms that the record
  // is gone, but must not hide that actionable failure. A transport error has no HTTP status;
  // in that case, the readback is the only available way to resolve a lost response.
  if (mutationError?.status) throw mutationError;
}
