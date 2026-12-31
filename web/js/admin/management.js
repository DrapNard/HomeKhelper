// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderAclRules } from './acl.js';
import { renderHostFilesystemElevation } from './security.js';
import { renderHostAccessPolicy, renderServerPower } from './settings-sections.js';
import { json } from '../core/api.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { errorMessage, selectWorkspaceSection, toast } from '../shell/router.js';

export function renderManagementWorkspace(root) {
  root.replaceChildren();
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Server administration at a glance. Choose a section on the left or click a card below to jump directly to its settings.';
  root.append(intro);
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
    ['System', '/api/v1/health', 'host platform & health', 'system', 'System', 'server'],
    [
      'Security & ACL',
      '/api/v1/policy/rules',
      'access rules & elevation',
      'security',
      'Security & ACL',
      'warning',
    ],
    ['OIDC', '/api/v1/oidc/provider/clients', 'registered OIDC clients', 'oidc', 'OIDC', 'shield'],
    [
      'Global theme',
      '/api/v1/themes/global',
      'imported theme packages',
      'appearance',
      'Global theme',
      'image',
    ],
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
        if (Array.isArray(result)) {
          value.textContent = String(result.length);
          detail.textContent = noun;
        } else if (result?.platform?.os) {
          value.textContent = result.platform.os;
          detail.textContent = `${result.platform.architecture || 'host'} · ${result.platform.snapshot_fs || 'ready'}`;
        } else {
          value.textContent = 'Available';
          detail.textContent = 'Status available';
        }
      })
      .catch(() => {
        value.textContent = targetSection === 'oidc' ? 'Disabled' : 'Restricted';
        detail.textContent =
          targetSection === 'oidc'
            ? 'Local OIDC provider is not enabled'
            : 'Your access policy does not expose this information.';
      });
  }
  const maintCard = ui.card([], { className: 'ui-card--interactive management-overview-card' });
  maintCard.tabIndex = 0;
  const maintLabel = document.createElement('span');
  maintLabel.className = 'ui-inline';
  maintLabel.append(icon('settings'), document.createTextNode('Packages & maintenance'));
  const maintVal = document.createElement('strong');
  maintVal.textContent = 'APT';
  const maintDet = document.createElement('small');
  maintDet.textContent = 'system packages & maintenance';
  maintCard.append(maintLabel, maintVal, maintDet);
  maintCard.onclick = () =>
    selectWorkspaceSection('management', 'maintenance', 'Packages & maintenance');
  maintCard.onkeydown = (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      maintCard.click();
    }
  };
  grid.append(maintCard);
  root.append(grid);
}

export async function renderManagementSystem(root) {
  const statusGroup = document.createElement('details');
  statusGroup.className = 'explorer-group';
  statusGroup.open = true;
  const statusSummary = document.createElement('summary');
  statusSummary.textContent = 'System status';
  statusGroup.append(statusSummary);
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
    statusGroup.append(status);
  } catch (error) {
    statusGroup.append(
      ui.alert(errorMessage(error, 'System information could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
  root.append(statusGroup);

  const power = document.createElement('section');
  power.className = 'settings-list';
  await renderServerPower(power);
  if (power.childElementCount) {
    const powerGroup = document.createElement('details');
    powerGroup.className = 'explorer-group';
    powerGroup.open = true;
    const powerSummary = document.createElement('summary');
    powerSummary.textContent = 'Power & maintenance';
    powerGroup.append(powerSummary, power);
    root.append(powerGroup);
  }
}

export async function renderManagementSecurity(root) {
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Manage host elevation, access control rules, and per-user/group storage quotas.';
  root.append(description);

  if (state.currentSubject?.roles?.includes('administrator')) {
    const hostSecurity = document.createElement('section');
    hostSecurity.className = 'settings-list';
    await renderHostAccessPolicy(hostSecurity);
    renderHostFilesystemElevation(hostSecurity);
    root.append(hostSecurity);

    const aclHost = document.createElement('section');
    aclHost.id = 'server-acl';
    aclHost.className = 'settings-list';
    root.append(aclHost);
    try {
      const rules = await json('/api/v1/policy/rules');
      renderAclRules(Array.isArray(rules) ? rules : []);
    } catch (error) {
      aclHost.append(
        ui.alert(errorMessage(error, 'Access rules could not be loaded.'), {
          variant: 'warning',
          icon: 'warning',
        }),
      );
    }
  }
}

export async function renderGlobalThemeSettings(root) {
  root.replaceChildren();
  const group = document.createElement('details');
  group.className = 'explorer-group';
  group.open = true;
  const summary = document.createElement('summary');
  summary.textContent = 'Global theme packages';
  const uploadCard = ui.card([], { className: 'theme-upload-card' });
  const description = document.createElement('p');
  description.className = 'hint';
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
  uploadCard.append(description, input);
  group.append(summary, uploadCard);
  root.append(group);
  try {
    const themes = await json('/api/v1/themes/global');
    if (!themes.length) {
      group.append(
        ui.emptyState('No global themes imported', 'Import a JSON theme package above.'),
      );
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
    group.append(list);
  } catch (error) {
    group.append(
      ui.alert(errorMessage(error, 'Global themes could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}
