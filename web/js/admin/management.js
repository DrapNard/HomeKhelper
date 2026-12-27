// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderHostFilesystemElevation } from './security.js';
import { renderHostAccessPolicy, renderServerPower } from './settings-sections.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { errorMessage, toast } from '../shell/router.js';
import { refreshSetupAssistantAvailability } from '../shell/setup-assistant.js';

export function renderManagementWorkspace(root) {
  root.replaceChildren();
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Server administration at a glance. Choose a section on the left to work with its settings here.';
  if (state.currentSubject?.roles?.includes('administrator')) {
    const setupButton = ui.button('Run setup assistant', {
      variant: 'secondary',
      icon: 'settings',
      onClick: async () => {
        document.querySelector('#setup-assistant-dialog').showModal();
        await refreshSetupAssistantAvailability();
      },
    });
    setupButton.classList.add('management-setup-launch');
    root.append(intro, setupButton);
  } else {
    root.append(intro);
  }
  const grid = document.createElement('div');
  grid.className = 'management-overview-grid';
  const entries = [
    ['Accounts', '/api/v1/users', 'configured user accounts'],
    ['Groups', '/api/v1/groups', 'configured groups'],
    ['Installed plugins', '/api/v1/plugins', 'active & disabled plugins'],
    ['Recent audit events', '/api/v1/audit', 'recorded audit entries'],
  ];
  for (const [title, endpoint, noun] of entries) {
    const card = ui.card([], { className: 'management-overview-card' });
    const label = document.createElement('span');
    label.textContent = title;
    const value = document.createElement('strong');
    value.textContent = 'Loading';
    const detail = document.createElement('small');
    detail.textContent = noun;
    card.append(label, value, detail);
    grid.append(card);
    json(endpoint)
      .then((result) => {
        value.textContent = Array.isArray(result) ? String(result.length) : 'Available';
        detail.textContent = Array.isArray(result) ? noun : 'Status available';
      })
      .catch(() => {
        value.textContent = 'Restricted';
        detail.textContent = 'Your access policy does not expose this information.';
      });
  }
  root.append(grid);
}

export async function renderManagementSystem(root) {
  const heading = document.createElement('h2');
  heading.textContent = 'System status';
  root.append(heading);
  try {
    const health = await json('/api/v1/health');
    const status = document.createElement('section');
    status.className = 'settings-list';
    for (const [label, value] of [
      ['Platform', `${health.platform.os} · ${health.platform.architecture}`],
      ['Secret store', health.platform.secret_store],
      ['Snapshot filesystem', health.platform.snapshot_fs],
    ]) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      row.append(document.createTextNode(label));
      const content = document.createElement('strong');
      content.textContent = value || 'Unavailable';
      row.append(content);
      status.append(row);
    }
    root.append(status);
  } catch (error) {
    root.append(
      ui.alert(errorMessage(error, 'System information could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }

  const power = document.createElement('section');
  power.className = 'settings-list';
  await renderServerPower(power);
  if (power.childElementCount) root.append(power);
}

export async function renderManagementSecurity(root) {
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = 'Manage temporary elevation for protected host files.';
  root.append(description);

  if (state.currentSubject?.roles?.includes('administrator')) {
    const hostSecurity = document.createElement('section');
    hostSecurity.className = 'settings-list';
    await renderHostAccessPolicy(hostSecurity);
    renderHostFilesystemElevation(hostSecurity);
    root.append(hostSecurity);
  }
}

export async function renderGlobalThemeSettings(root) {
  root.replaceChildren();
  const heading = document.createElement('h2');
  heading.textContent = 'Global theme packages';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Import data-only themes for the server. CSS, scripts and remote resources are rejected.';
  const input = document.createElement('input');
  input.type = 'file';
  input.className = 'ui-file-input';
  input.accept = 'application/json,.json,.hktheme';
  input.setAttribute('aria-label', 'Import global theme package');
  input.onchange = async () => {
    const file = input.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      toast('Theme package must be 1 MiB or smaller.');
      input.value = '';
      return;
    }
    try {
      const packageData = JSON.parse(await file.text());
      await json('/api/v1/themes/global', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(packageData),
      });
      toast('Global theme imported');
      await renderGlobalThemeSettings(root);
    } catch (error) {
      toast(errorMessage(error, 'Theme package could not be imported.'));
      input.value = '';
    }
  };
  root.append(heading, description, input);
  try {
    const themes = await json('/api/v1/themes/global');
    if (!themes.length) {
      root.append(ui.emptyState('No global themes imported', 'Import a JSON theme package above.'));
      return;
    }
    const list = document.createElement('section');
    list.className = 'settings-list';
    for (const theme of themes) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      const name = document.createElement('strong');
      name.textContent = theme.name;
      const id = document.createElement('span');
      id.textContent = theme.id;
      row.append(name, id);
      list.append(row);
    }
    root.append(list);
  } catch (error) {
    root.append(
      ui.alert(errorMessage(error, 'Global themes could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}
