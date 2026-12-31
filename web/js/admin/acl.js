// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { focusAdminRowAction } from './directory-users.js';
import { renderQuickAccess } from './quick-access.js';
import { json, optionalJson } from '../core/api.js';
import { openContextMenu } from '../core/context-menu-kit.js';
import { state } from '../core/state.js';
import { displayBytes } from '../files/core.js';
import { attachPathPickerButton } from '../files/picker.js';
import { errorMessage, toast } from '../shell/router.js';

export function subjectLabel(subject) {
  if (subject === 'everyone') return 'everyone';
  const [[kind, value]] = Object.entries(subject);
  if (kind === 'context' && value && typeof value === 'object') {
    return `context:${value.key}=${value.value}`;
  }
  return `${kind}:${value}`;
}

export function updateAclSubjectFields(form = document.querySelector('#create-acl-rule-form')) {
  const kind = form.elements.subject_kind.value;
  const contextField = document.querySelector('#acl-subject-key-field');
  const valueLabel = document.querySelector('#acl-subject-value-label');
  contextField.hidden = kind !== 'context';
  valueLabel.textContent = kind === 'context' ? 'Context value' : 'Subject value';
}

export function renderAclRules(rules) {
  const root = document.querySelector('#server-acl');
  root.replaceChildren();
  const intro = document.createElement('p');
  intro.className = 'access-intro';
  intro.textContent =
    'Grant access to people or groups by resource. A deny rule wins when priorities are equal; every decision is enforced by the API.';
  root.append(intro, renderQuickAccess());
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Access rules';
  const create = document.createElement('button');
  create.className = 'ui-button ui-button--primary';
  create.type = 'button';
  create.textContent = '+ Create rule';
  create.onclick = () => openRuleDialog();
  heading.append(title, create);
  root.append(heading);
  for (const rule of rules) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    row.dataset.ruleId = rule.id;
    const description = document.createElement('span');
    description.textContent = `${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.resource} · ${rule.action}`;
    row.setAttribute('role', 'group');
    row.setAttribute('aria-label', `Access rule ${rule.id}: ${description.textContent}`);
    const edit = document.createElement('button');
    edit.className = 'ui-button ui-button--ghost';
    edit.type = 'button';
    edit.textContent = 'Edit';
    edit.setAttribute('aria-label', `Edit access rule ${rule.id}`);
    edit.onclick = () => {
      const [kind, value] =
        rule.subject === 'everyone' ? ['everyone', ''] : Object.entries(rule.subject)[0];
      openRuleDialog({
        editing: true,
        id: rule.id,
        priority: rule.priority,
        subjectKind: kind,
        subjectValue: kind === 'context' ? value.value : value,
        subjectKey: kind === 'context' ? value.key : '',
        resource: rule.resource,
        action: rule.action,
        effect: rule.effect,
      });
    };
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', `Remove access rule ${rule.id}`);
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Remove access rule ${rule.id}? This takes effect immediately and may change who can access ${rule.resource}.`,
      );
      if (!confirmed) return;
      try {
        const rowIndex = [...root.querySelectorAll('.setting-row')].indexOf(row);
        let mutationError = null;
        try {
          await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, { method: 'DELETE' });
        } catch (error) {
          mutationError = error;
        }
        let currentRules;
        try {
          currentRules = await json('/api/v1/policy/rules');
        } catch (error) {
          throw mutationError || error;
        }
        renderAclRules(currentRules);
        if (currentRules.some((current) => current.id === rule.id)) {
          throw mutationError || new Error('The access rule still exists on the server.');
        }
        focusAdminRowAction(root, rowIndex);
        toast('Access rule removed');
      } catch (error) {
        toast(errorMessage(error, 'The access rule could not be removed.'));
      }
    };
    const actions = document.createElement('div');
    actions.className = 'ui-inline setting-row-actions';
    actions.append(edit, remove);
    row.oncontextmenu = (event) => {
      openContextMenu(
        event,
        [
          { label: 'Edit rule', icon: 'edit', onSelect: () => edit.click() },
          { label: 'Remove rule', icon: 'trash', danger: true, onSelect: () => remove.click() },
        ],
        { label: rule.id, invoker: row },
      );
    };
    row.append(description, actions);
    root.append(row);
  }

  const quotaSection = document.createElement('section');
  quotaSection.className = 'storage-quotas-section';
  root.append(quotaSection);
  void renderStorageQuotasSection(quotaSection);
}

async function renderStorageQuotasSection(container) {
  const quotas = await optionalJson('/api/v1/storage/quotas', []);
  container.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Storage quotas (volumes & folders)';
  heading.append(title);
  container.append(heading);

  const form = document.createElement('form');
  form.className = 'ui-inline setting-row';
  const kind = document.createElement('select');
  kind.className = 'ui-field-control';
  kind.innerHTML = '<option value="user">user</option><option value="group">group</option>';
  const subjectInput = document.createElement('input');
  subjectInput.className = 'ui-field-control';
  subjectInput.placeholder = 'username or group';
  subjectInput.required = true;
  const pathInput = document.createElement('input');
  pathInput.className = 'ui-field-control';
  pathInput.placeholder = '/mnt/avali/GTA';
  pathInput.required = true;
  const gibInput = document.createElement('input');
  gibInput.className = 'ui-field-control';
  gibInput.type = 'number';
  gibInput.min = '1';
  gibInput.step = '1';
  gibInput.placeholder = 'GiB';
  gibInput.required = true;
  const saveBtn = document.createElement('button');
  saveBtn.type = 'submit';
  saveBtn.className = 'ui-button ui-button--primary';
  saveBtn.textContent = 'Set quota';
  form.append(kind, subjectInput, pathInput, gibInput, saveBtn);
  attachPathPickerButton(pathInput, {
    mode: 'folder',
    title: 'Select volume or folder for quota',
  });
  form.onsubmit = async (e) => {
    e.preventDefault();
    const gib = Number(gibInput.value);
    if (!Number.isFinite(gib) || gib <= 0) return;
    try {
      await json('/api/v1/storage/quotas', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          subject_kind: kind.value,
          subject_value: subjectInput.value.trim(),
          path: pathInput.value.trim(),
          quota_bytes: Math.round(gib * 1024 * 1024 * 1024),
        }),
      });
      toast('Storage quota saved');
      await renderStorageQuotasSection(container);
    } catch (err) {
      toast(errorMessage(err, 'Failed to save quota.'));
    }
  };
  container.append(form);

  for (const quota of Array.isArray(quotas) ? quotas : []) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const [[qKind, qVal]] = Object.entries(quota.subject || {});
    const label = document.createElement('span');
    label.textContent = `${qKind}:${qVal} · ${quota.path} · ${displayBytes(quota.quota_bytes)}`;
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'ui-button ui-button--danger';
    del.textContent = 'Remove';
    del.onclick = async () => {
      try {
        await json(`/api/v1/storage/quotas/${encodeURIComponent(quota.id)}`, { method: 'DELETE' });
        toast('Quota removed');
        await renderStorageQuotasSection(container);
      } catch (err) {
        toast(errorMessage(err, 'Failed to remove quota.'));
      }
    };
    row.oncontextmenu = (event) => {
      openContextMenu(
        event,
        [{ label: 'Remove quota', icon: 'trash', danger: true, onSelect: () => del.click() }],
        { label: `${qKind}:${qVal} · ${quota.path}`, invoker: row },
      );
    };
    row.append(label, del);
    container.append(row);
  }
}

export function accessSubjects() {
  const localGroupNames = new Set(state.serverGroups.map((group) => group.name));
  const externalGroupNames = new Set(
    state.serverUsers
      .flatMap((user) => user.groups || [])
      .filter((group) => group.startsWith('oidc:')),
  );
  return [
    ...state.serverGroups.map((group) => ({
      label: `Group · ${group.display_name}`,
      kind: 'group',
      value: group.name,
    })),
    ...[...externalGroupNames]
      .filter((group) => !localGroupNames.has(group))
      .sort((left, right) => left.localeCompare(right))
      .map((group) => ({
        label: `External group · ${group}`,
        kind: 'group',
        value: group,
      })),
    ...state.serverUsers.map((user) => ({
      label: `User · ${user.display_name}`,
      kind: 'user',
      value: user.username,
    })),
  ];
}

export function installedNetworkProviders() {
  const names = {
    'vpn.openvpn': 'OpenVPN',
    'vpn.wireguard': 'WireGuard',
    'vpn.tailnet': 'Tailscale / Headscale',
  };
  return Object.entries(names)
    .filter(([id]) => state.visiblePluginIds?.has(id))
    .map(([id, name]) => ({ id, name }));
}

export function openRuleDialog(seed = {}) {
  const dialog = document.querySelector('#create-acl-rule-dialog');
  const form = document.querySelector('#create-acl-rule-form');
  form.reset();
  const editing = seed.editing === true;
  form.dataset.editing = editing ? 'true' : '';
  form.elements.id.readOnly = editing;
  document.querySelector('#acl-rule-dialog-title').textContent = editing
    ? 'Edit ACL rule'
    : 'Create ACL rule';
  // The Apps listing is a separate, deliberately narrow plugin boundary.  Quick access creates
  // this prerequisite alongside an app-specific allow rule, so an administrator does not need
  // to discover an unrelated plugin ACL before a family account can see its permitted launcher.
  form.dataset.ensureAppsWorkspace = seed.ensureAppsWorkspace ? 'true' : '';
  form.elements.id.value = seed.id || '';
  form.elements.priority.value = String(seed.priority ?? 100);
  form.elements.subject_kind.value = seed.subjectKind || 'group';
  form.elements.subject_value.value = seed.subjectValue || '';
  form.elements.subject_key.value = seed.subjectKey || '';
  form.elements.resource.value = seed.resource || '';
  form.elements.action.value = seed.action || 'plugin.view';
  form.elements.effect.value = seed.effect || 'allow';
  form.elements.subject_kind.onchange = () => updateAclSubjectFields(form);
  updateAclSubjectFields(form);
  document.querySelector('#create-acl-rule-error').hidden = true;
  dialog.showModal();
}

export async function openAccessRuleForResource({ id, resource, action, label }) {
  const selected = accessSubjects()[0];
  if (!selected) {
    toast('Create a user or group before assigning access.');
    return;
  }
  let rules;
  try {
    rules = await json('/api/v1/policy/rules');
  } catch (error) {
    toast(errorMessage(error, 'Could not check existing access rules.'));
    return;
  }
  if (!Array.isArray(rules)) {
    toast('Could not check existing access rules.');
    return;
  }
  const existingRules = rules
    .filter((rule) => {
      const entries = Object.entries(rule.subject || {});
      return (
        entries.length === 1 &&
        entries[0][0] === selected.kind &&
        entries[0][1] === selected.value &&
        rule.resource === resource &&
        rule.action === action
      );
    })
    .sort(
      (left, right) =>
        right.priority - left.priority ||
        Number(right.effect === 'deny') - Number(left.effect === 'deny'),
    );
  const existing = existingRules[0];
  const baseId = `${selected.kind}-${selected.value}-${id}-allow`.replace(/[^A-Za-z0-9._-]/g, '-');
  let safeId = baseId.slice(0, 128);
  if (!existing && rules.some((rule) => rule.id === safeId)) {
    const stem = baseId.slice(0, 112);
    let suffix = 2;
    do {
      safeId = `${stem}-${suffix}`;
      suffix += 1;
    } while (rules.some((rule) => rule.id === safeId));
  }
  openRuleDialog({
    editing: Boolean(existing),
    id: existing?.id || safeId,
    priority: existing?.priority,
    subjectKind: selected.kind,
    subjectValue: selected.value,
    resource,
    action,
    effect: existing?.effect || 'allow',
    ensureAppsWorkspace: resource.startsWith('app:') && action === 'app.view',
  });
  toast(
    existing
      ? `Edit the existing ${existing.effect} rule for ${label}.`
      : `Choose the subject and access effect for ${label}.`,
  );
}

export function quickAccessRuleId(kind, value, selected, effect) {
  const legacyId = `${kind}-${value}-${selected.id}-${effect}`.replace(/[^A-Za-z0-9._-]/g, '-');
  if (legacyId.length <= 128) return legacyId;

  // Keep a stable identity hash inside the policy ID budget. The effect stays outside the hash
  // and at the end so an allow and deny can never collapse to the same ID when long names are
  // truncated. Two independent 32-bit lanes make accidental/adversarial prefix collisions
  // impractical while keeping this helper synchronous and dependency-free in the browser.
  const identity = JSON.stringify([kind, value, selected.id, selected.resource, selected.action]);
  let hashA = 0x811c9dc5;
  let hashB = 0x9e3779b9;
  for (let index = 0; index < identity.length; index += 1) {
    const code = identity.charCodeAt(index);
    hashA = Math.imul(hashA ^ code, 0x01000193);
    hashB = Math.imul(hashB ^ (code + index), 0x85ebca6b);
  }
  hashA = Math.imul(hashA ^ (hashA >>> 16), 0x85ebca6b);
  hashB = Math.imul(hashB ^ (hashB >>> 13), 0xc2b2ae35);
  const hash = `${(hashA >>> 0).toString(16).padStart(8, '0')}${(hashB >>> 0).toString(16).padStart(8, '0')}`;
  const suffix = `-${hash}-${effect}`;
  return `${legacyId.slice(0, 128 - suffix.length)}${suffix}`;
}
