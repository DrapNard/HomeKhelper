// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderHostFilesystemElevation } from './security.js';
import { renderHostAccessPolicy, renderServerPower } from './settings-sections.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { errorMessage, selectWorkspaceSection, toast } from '../shell/router.js';
import { refreshSetupAssistantAvailability } from '../shell/setup-assistant.js';

export function renderManagementWorkspace(root) {
  root.replaceChildren();
  const ribbon = document.createElement('div');
  ribbon.className = 'explorer-ribbon';
  const ribbonActions = document.createElement('div');
  ribbonActions.className = 'explorer-ribbon-actions';
  if (state.currentSubject?.roles?.includes('administrator')) {
    ribbonActions.append(
      ui.button('Run setup assistant', {
        variant: 'secondary',
        size: 'small',
        icon: 'settings',
        onClick: async () => {
          document.querySelector('#setup-assistant-dialog').showModal();
          await refreshSetupAssistantAvailability();
        },
      }),
    );
  }
  ribbonActions.append(
    ui.button('System status', {
      variant: 'ghost',
      size: 'small',
      icon: 'server',
      onClick: () => selectWorkspaceSection('management', 'system', 'System'),
    }),
    ui.button('Users & groups', {
      variant: 'ghost',
      size: 'small',
      icon: 'users',
      onClick: () => selectWorkspaceSection('management', 'users-groups', 'Users & groups'),
    }),
    ui.button('Security & ACL', {
      variant: 'ghost',
      size: 'small',
      icon: 'warning',
      onClick: () => selectWorkspaceSection('management', 'security', 'Security'),
    }),
    ui.button('Refresh', {
      variant: 'ghost',
      size: 'small',
      icon: 'refresh',
      onClick: () => renderManagementWorkspace(root),
    }),
  );
  ribbon.append(ribbonActions);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Server administration at a glance. Choose a section on the left or click a card below to jump directly to its settings.';
  root.append(ribbon, intro);
  const grid = document.createElement('div');
  grid.className = 'management-overview-grid';
  const entries = [
    [
      'Accounts',
      '/api/v1/users',
      'configured user accounts',
      'users-groups',
      'Users & groups',
      'users',
    ],
    ['Groups', '/api/v1/groups', 'configured groups', 'users-groups', 'Users & groups', 'users'],
    [
      'Installed plugins',
      '/api/v1/plugins',
      'active & disabled plugins',
      'plugins',
      'Plugins & updates',
      'plug',
    ],
    ['Recent audit events', '/api/v1/audit', 'recorded audit entries', 'logs', 'Logs', 'document'],
  ];
  for (const [title, endpoint, noun, targetSection, targetTitle, cardIcon] of entries) {
    const card = ui.card([], { className: 'ui-card--interactive management-overview-card' });
    card.tabIndex = 0;
    const label = document.createElement('span');
    label.className = 'ui-inline';
    label.append(icon(cardIcon), document.createTextNode(title));
    const value = document.createElement('strong');
    value.textContent = 'Loading';
    const detail = document.createElement('small');
    detail.textContent = noun;
    card.append(label, value, detail);
    card.onclick = () => selectWorkspaceSection('management', targetSection, targetTitle);
    card.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        card.click();
      }
    };
    card.oncontextmenu = (event) => {
      ui.contextMenu.open(
        event,
        [
          {
            label: `Open ${targetTitle}`,
            icon: cardIcon,
            onSelect: () => selectWorkspaceSection('management', targetSection, targetTitle),
          },
          {
            label: 'Refresh overview',
            icon: 'refresh',
            onSelect: () => renderManagementWorkspace(root),
          },
        ],
        { label: title, invoker: card },
      );
    };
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
