// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import {
  accessSubjects,
  installedNetworkProviders,
  openRuleDialog,
  quickAccessRuleId,
} from './acl.js';
import { state } from '../core/state.js';

export function renderQuickAccess() {
  const section = document.createElement('section');
  section.className = 'access-catalog';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Quick access';
  const hint = document.createElement('span');
  hint.className = 'hint';
  hint.textContent = 'Create a clear resource rule';
  heading.append(title, hint);
  section.append(heading);
  const subject = document.createElement('select');
  subject.className = 'access-subject';
  for (const candidate of accessSubjects()) {
    const option = document.createElement('option');
    option.value = `${candidate.kind}:${candidate.value}`;
    option.textContent = candidate.label;
    subject.append(option);
  }
  if (!subject.options.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'Create a user or group before assigning access.';
    section.append(empty);
    return section;
  }
  const subjectRow = document.createElement('label');
  subjectRow.className = 'access-subject-row';
  subjectRow.append(document.createTextNode('Assign access to'), subject);
  section.append(subjectRow);
  const cards = document.createElement('div');
  cards.className = 'access-cards';
  const addCard = (titleText, description, resources) => {
    if (!resources.length) return;
    const card = document.createElement('article');
    card.className = 'access-card';
    const title = document.createElement('h3');
    title.textContent = titleText;
    const detail = document.createElement('p');
    detail.textContent = description;
    const resource = document.createElement('select');
    resource.setAttribute('aria-label', `Choose a ${titleText} resource`);
    for (const item of resources) {
      const option = document.createElement('option');
      option.value = JSON.stringify(item);
      option.textContent = item.label;
      resource.append(option);
    }
    const allow = document.createElement('button');
    allow.type = 'button';
    allow.className = 'soft-button';
    allow.textContent = 'Allow';
    allow.setAttribute('aria-label', `Allow ${titleText} access for the selected subject`);
    const deny = document.createElement('button');
    deny.type = 'button';
    deny.className = 'link-button danger-button';
    deny.textContent = 'Deny';
    deny.setAttribute('aria-label', `Deny ${titleText} access for the selected subject`);
    const updateActionNames = () => {
      const selected = resources.find((item) => JSON.stringify(item) === resource.value);
      const target = selected?.label || `${titleText} resource`;
      allow.setAttribute('aria-label', `Allow ${target} for the selected subject`);
      deny.setAttribute('aria-label', `Deny ${target} for the selected subject`);
    };
    resource.onchange = updateActionNames;
    const open = (effect) => {
      const separator = subject.value.indexOf(':');
      const kind = subject.value.slice(0, separator);
      const value = subject.value.slice(separator + 1);
      const selected = JSON.parse(resource.value);
      openRuleDialog({
        id: quickAccessRuleId(kind, value, selected, effect),
        subjectKind: kind,
        subjectValue: value,
        resource: selected.resource,
        action: selected.action,
        effect,
        ensureAppsWorkspace:
          effect === 'allow' &&
          selected.resource.startsWith('app:') &&
          selected.action === 'app.view',
      });
    };
    allow.onclick = () => open('allow');
    deny.onclick = () => open('deny');
    updateActionNames();
    const controls = document.createElement('div');
    controls.className = 'access-card-controls';
    controls.append(allow, deny);
    card.append(title, detail, resource, controls);
    cards.append(card);
  };
  addCard(
    'Apps',
    'Visibility and opening are controlled per application.',
    state.installedApps.map((app) => ({
      id: `app-${app.id}`,
      label: app.name,
      resource: `app:${app.id}`,
      action: 'app.view',
    })),
  );
  addCard(
    'VPN & mesh identity',
    'These rules control HomeKhelper access to installed VPN and Tailnet providers. Network identity remains an additional policy context.',
    installedNetworkProviders().map((provider) => ({
      id: provider.id,
      label: provider.name,
      resource: `plugin:${provider.id}`,
      action: 'plugin.view',
    })),
  );
  addCard(
    'Managed files',
    'Folder-specific permissions are best set from a file or folder’s Properties menu.',
    [
      {
        id: 'managed-files',
        label: 'All managed files',
        resource: 'file:/*',
        action: 'files.read',
      },
    ],
  );
  section.append(cards);
  return section;
}
