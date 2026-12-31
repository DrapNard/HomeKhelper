// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { openRuleDialog } from './acl.js';
import { refreshServerDirectory, renderDirectoryWorkspace } from './directory-tables.js';
import { renderAuditLog } from './directory-users.js';
import {
  renderGlobalThemeSettings,
  renderManagementSecurity,
  renderManagementSystem,
  renderManagementWorkspace,
} from './management.js';
import { renderExternalPlugins, renderOidcProvider } from './settings-sections.js';
import { renderBackupsManager } from '../backup/manager.js';
import { renderRemovableBackupsManager } from '../backup/removable.js';
import { renderSftpBackupsManager } from '../backup/sftp.js';
import { json } from '../core/api.js';
import { stopRemovableBackupEventStream } from '../core/backup-events.js';
import { state } from '../core/state.js';
import { icon, ui } from '../core/ui-kit.js';
import { renderHostFileBrowser } from '../files/host-browser.js';
import { renderExternalExposureWorkspace } from '../network/external-exposure.js';
import { renderGenerationJobs } from '../plugins/install.js';
import {
  mountDolphinSidebar,
  pluginPages,
  pluginSectionForEntry,
  renderWorkspaceSections,
  workspaceGroupForPlugin,
  workspaceSectionsFor,
} from '../plugins/nav.js';
import { renderPluginWorkspace } from '../plugins/workspace.js';
import { renderNav } from '../shell/account-nav.js';
import { errorMessage, selectView, selectWorkspaceSection } from '../shell/router.js';
import { refreshSetupAssistantAvailability } from '../shell/setup-assistant.js';
import { openWorkspaceTab, renderWorkspaceTabs } from '../shell/workspace-tabs.js';
import { renderRaidWorkspace } from '../storage/raid.js';
import { renderSystemPackageManager } from '../system/packages.js';

export async function renderManagementSection(section, root) {
  root.replaceChildren();
  root.classList.add('file-workspace-page');
  const paneHost = mountDolphinSidebar(root, 'management', section, 'Management sections');
  const sectionTitle =
    workspaceSectionsFor('management').find((item) => item.id === section)?.title || 'Overview';

  const ribbon = document.createElement('div');
  ribbon.className = 'explorer-ribbon';
  const ribbonActions = document.createElement('div');
  ribbonActions.className = 'explorer-ribbon-actions';
  if (state.currentSubject?.roles?.includes('administrator')) {
    ribbonActions.append(
      ui.button('Setup assistant', {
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
  if (section === 'security') {
    ribbonActions.append(
      ui.button('Add access rule', {
        variant: 'primary',
        size: 'small',
        icon: 'plus',
        onClick: () => openRuleDialog(),
      }),
    );
  }
  ribbonActions.append(
    ui.button('Refresh', {
      variant: 'ghost',
      size: 'small',
      icon: 'refresh',
      onClick: () => void renderManagementSection(section, root),
    }),
  );

  const addressBar = document.createElement('div');
  addressBar.className = 'explorer-address-bar';
  const crumb = document.createElement('div');
  crumb.className = 'explorer-address-crumb';
  crumb.append(icon('settings'), document.createTextNode(`Management › ${sectionTitle}`));
  addressBar.append(crumb);

  if (['users-groups', 'security', 'logs', 'plugins', 'maintenance'].includes(section)) {
    const search = document.createElement('input');
    search.type = 'search';
    search.className = 'ui-field-control explorer-address-search';
    search.placeholder = `Filter ${sectionTitle.toLowerCase()}…`;
    search.setAttribute('aria-label', `Filter ${sectionTitle}`);
    search.oninput = () => {
      const q = search.value.trim().toLowerCase();
      for (const item of paneHost.querySelectorAll(
        '.setting-row, .management-overview-card, .ui-card, tbody tr',
      )) {
        item.hidden = Boolean(q && !(item.textContent || '').toLowerCase().includes(q));
      }
    };
    addressBar.append(search);
  }
  ribbon.append(ribbonActions, addressBar);
  paneHost.append(ribbon);

  const panel = document.createElement('div');
  panel.className = 'management-inline-panel';
  paneHost.append(panel);
  if (section === 'overview') return renderManagementWorkspace(panel);
  try {
    if (section === 'system') {
      await renderManagementSystem(panel);
    } else if (section === 'security') {
      await renderManagementSecurity(panel);
    } else if (section === 'appearance') {
      await renderGlobalThemeSettings(panel);
    } else if (section === 'users-groups') {
      const directory = await refreshServerDirectory();
      renderDirectoryWorkspace(panel, directory.users, directory.groups);
      if (!directory.usersAccess || !directory.groupsAccess) {
        const notice = ui.alert(
          'Some directory details are hidden because your account does not have permission to view both users and groups.',
          { variant: 'warning', icon: 'warning' },
        );
        panel.prepend(notice);
      }
    } else if (section === 'oidc') {
      await renderOidcProvider(panel);
    } else if (section === 'logs') {
      renderAuditLog(await json('/api/v1/audit'), panel);
    } else if (section === 'plugins') {
      const [externalPlugins, generationJobs, allPlugins] = await Promise.all([
        json('/api/v1/plugins/external'),
        json('/api/v1/generations/jobs'),
        json('/api/v1/plugins'),
      ]);
      const installed = document.createElement('section');
      const builds = document.createElement('section');
      const builtinGroup = document.createElement('details');
      builtinGroup.className = 'explorer-group';
      builtinGroup.open = true;
      const builtinSummary = document.createElement('summary');
      const pluginList = Array.isArray(allPlugins) ? allPlugins : [];
      builtinSummary.textContent = `Installed plugins (${pluginList.length})`;
      const builtinList = document.createElement('div');
      builtinList.className = 'settings-list';
      for (const plugin of pluginList) {
        const row = document.createElement('div');
        row.className = 'setting-row';
        const info = document.createElement('span');
        info.textContent = `${plugin.name || plugin.id} (${plugin.id}) · v${plugin.version || '0.0.0'}`;
        const badge = document.createElement('small');
        badge.className = 'hint';
        const statusLabel = plugin.enabled === false ? 'disabled' : 'enabled';
        badge.textContent = `${plugin.tier || 'builtin'} · ${statusLabel}`;
        row.append(info, badge);
        builtinList.append(row);
      }
      builtinGroup.append(builtinSummary, builtinList);
      panel.append(installed, builds, builtinGroup);
      renderExternalPlugins(installed, externalPlugins);
      renderGenerationJobs(builds, generationJobs);
    } else if (section === 'maintenance') {
      const operations = await json('/api/v1/plugins/system.core/operations');
      const packages = document.createElement('section');
      panel.append(packages);
      await renderSystemPackageManager(operations, packages);
    }
  } catch (error) {
    renderPluginError(panel, error);
  }
}

export async function selectPluginPage(
  pluginId,
  title,
  tabId = `plugin:${pluginId}`,
  contribution = null,
) {
  if (pluginId !== 'backup.removable') stopRemovableBackupEventStream();
  state.activeView = tabId;
  openWorkspaceTab(tabId, `plugin:${pluginId}`, title);
  const workspace = workspaceGroupForPlugin(pluginId);
  const selectedContribution =
    contribution ||
    pluginPages().find(([plugin, item]) => plugin === pluginId && item.title === title)?.[1];
  const section = pluginSectionForEntry(pluginId, selectedContribution || { type: 'page' });
  if (workspaceSectionsFor(workspace).some((item) => item.id === section)) {
    state.activeWorkspaceSection[workspace] = section;
    renderWorkspaceSections(workspace);
  } else {
    document.querySelector('#workspace-sections').hidden = true;
  }
  document.querySelector('#page-title').textContent = title;
  document.querySelector('#page-kicker').textContent = 'Installed plugin';
  document.querySelector('#main-content').classList.remove('file-mode');
  document.querySelector('#dashboard-content').hidden = true;
  const page = document.querySelector('#plugin-page');
  page.classList.remove('file-workspace-page');
  page.hidden = false;
  renderNav();
  renderWorkspaceTabs();
  try {
    if (pluginId === 'storage.raid') {
      await renderRaidWorkspace(page);
      return;
    }
    if (pluginId === 'backup.core') {
      await renderBackupsManager(page);
      return;
    }
    if (pluginId === 'backup.sftp') {
      await renderSftpBackupsManager(page);
      return;
    }
    if (pluginId === 'backup.removable') {
      await renderRemovableBackupsManager(page);
      return;
    }
    if (pluginId === 'network.external-exposure') {
      await renderExternalExposureWorkspace(page);
      return;
    }
    if (pluginId === 'files.host') {
      await renderHostFileBrowser(page);
      return;
    }
    await renderPluginWorkspace(pluginId, title, page);
  } catch (error) {
    renderPluginError(page, error);
  }
}

export function renderPluginError(target, error) {
  target.replaceChildren();
  if (error.status === 403) {
    const restricted = document.createElement('section');
    restricted.className = 'access-restricted';
    const eyebrow = document.createElement('div');
    eyebrow.className = 'eyebrow';
    eyebrow.textContent = 'Access restricted';
    const title = document.createElement('h2');
    title.textContent = 'This workspace is not available to your account';
    const detail = document.createElement('p');
    detail.textContent =
      'HomeKhelper kept this item out of reach because your server policy does not grant the required permission.';
    const home = document.createElement('button');
    home.type = 'button';
    home.className = 'soft-button';
    home.textContent = 'Back to Home';
    home.onclick = () => selectView('home', 'Home');
    restricted.append(eyebrow, title, detail, home);
    target.append(restricted);
    return;
  }
  const message = document.createElement('p');
  message.className = 'login-error';
  message.setAttribute('role', 'alert');
  message.textContent = errorMessage(error, 'The plugin page could not be loaded.');
  target.append(message);
}
