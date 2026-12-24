// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { accessSubjects, quickAccessRuleId } from '../admin/acl.js';
import { refreshServerDirectory } from '../admin/directory-tables.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { icon } from '../core/ui-kit.js';
import { refresh } from './dashboard.js';
import { errorMessage, toast } from '../shell/router.js';

export async function openAppDialog(app = null) {
  const dialog = document.querySelector('#add-app-dialog');
  const form = document.querySelector('#add-app-form');
  document.querySelector('#add-app-error').hidden = true;
  form.reset();
  const access = document.querySelector('#app-access-assignment');
  const subject = form.elements.access_subject;
  const accessHelp = document.querySelector('#app-access-help');
  access.hidden = true;
  accessHelp.textContent = '';
  subject.disabled = false;
  subject.replaceChildren(new Option('Set access later', ''));
  const id = form.elements.id;
  id.readOnly = Boolean(app);
  if (app) {
    form.elements.id.value = app.id;
    form.elements.name.value = app.name;
    form.elements.url.value = app.url;
    form.elements.embed_url.value = app.embed_url || '';
    form.elements.icon.value = app.icon || '';
    form.elements.enabled.checked = app.enabled;
  }
  if (state.currentSubject?.roles?.includes('administrator')) {
    try {
      await refreshServerDirectory();
      for (const candidate of accessSubjects()) {
        subject.add(new Option(candidate.label, `${candidate.kind}:${candidate.value}`));
      }
      access.hidden = false;
      accessHelp.textContent =
        'The selected person or group receives an app-specific rule. Existing deny rules still take precedence.';
    } catch (error) {
      accessHelp.textContent = errorMessage(error, 'Access assignment is unavailable right now.');
      access.hidden = false;
      subject.disabled = true;
    }
  }
  dialog.showModal();
}

export async function saveAppAccessAssignment(appId, selected, accessLevel) {
  if (!['user', 'group'].includes(selected.kind) || !selected.value) {
    throw new Error('Choose a user or group for the app access rule.');
  }
  if (!['view', 'open'].includes(accessLevel)) {
    throw new Error('Choose a valid app permission.');
  }
  const desired = [
    { resource: 'plugin:apps.core', action: 'plugin.view' },
    { resource: `app:${appId}`, action: 'app.view' },
    ...(accessLevel === 'open' ? [{ resource: `app:${appId}`, action: 'app.open' }] : []),
  ];
  await saveAccessRulesForSubject(selected, desired);
}

export async function saveAccessRulesForSubject(selected, desired) {
  const rules = await json('/api/v1/policy/rules');
  const subject = { [selected.kind]: selected.value };
  for (const target of desired) {
    const matches = rules
      .filter(
        (rule) =>
          JSON.stringify(rule.subject) === JSON.stringify(subject) &&
          rule.resource === target.resource &&
          rule.action === target.action,
      )
      .sort((left, right) => right.priority - left.priority);
    const topPriority = matches[0]?.priority;
    const winningDeny = matches.find(
      (rule) => rule.priority === topPriority && rule.effect === 'deny',
    );
    if (winningDeny) {
      throw new Error(
        `Access was not granted: the existing deny rule “${winningDeny.id}” still takes precedence for ${target.resource}.`,
      );
    }
    const existing = matches.find((rule) => rule.effect === 'allow');
    const rule = {
      id:
        existing?.id ||
        quickAccessRuleId(
          selected.kind,
          selected.value,
          {
            id: target.resource.replace(/[^A-Za-z0-9._-]/g, '-'),
            resource: target.resource,
            action: target.action,
          },
          'allow',
        ),
      priority: existing?.priority ?? 100,
      subject,
      ...target,
      effect: 'allow',
    };
    await json(
      existing ? `/api/v1/policy/rules/${encodeURIComponent(existing.id)}` : '/api/v1/policy/rules',
      {
        method: existing ? 'PUT' : 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(rule),
      },
    );
  }
}

export function wireAppDialog() {
  document.querySelector('[data-action="add-app"]').onclick = () => openAppDialog();

  document.querySelectorAll('[data-action="close-add-app"]').forEach((button) => {
    button.onclick = () => document.querySelector('#add-app-dialog').close();
  });

  document.querySelector('#add-app-form').onsubmit = async (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const error = document.querySelector('#add-app-error');
    error.hidden = true;
    const icon = form.get('icon').trim();
    const accessSubject = form.get('access_subject');
    const accessLevel = form.get('access_level');
    let launcherSaved = false;
    try {
      await json('/api/v1/plugins/apps.core/operations/upsert', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id: form.get('id').trim(),
          name: form.get('name').trim(),
          url: form.get('url').trim(),
          embed_url: form.get('embed_url').trim() || null,
          icon: icon || null,
          enabled: form.get('enabled') === 'on',
        }),
      });
      launcherSaved = true;
      if (accessSubject) {
        const separator = accessSubject.indexOf(':');
        const selected = {
          kind: accessSubject.slice(0, separator),
          value: accessSubject.slice(separator + 1),
        };
        await saveAppAccessAssignment(form.get('id').trim(), selected, accessLevel);
      }
      document.querySelector('#add-app-dialog').close();
      toast('Application launcher saved');
      await refresh();
    } catch (reason) {
      error.textContent = launcherSaved
        ? `The launcher was saved, but its access rule could not be completed: ${errorMessage(reason, 'access assignment failed.')}`
        : errorMessage(reason, 'The application launcher could not be saved.');
      error.hidden = false;
    }
  };
}
