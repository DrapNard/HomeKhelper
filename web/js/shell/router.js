// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { renderManagementSection, renderPluginError } from '../admin/management-sections.js';
import { renderAppsManager } from '../apps/manager.js';
import { stopRemovableBackupEventStream } from '../core/backup-events.js';
import { csrfKey, fileTabStates, prefs, state } from '../core/state.js';
import { hydrateBlooms, hydrateStaticIcons } from '../core/ui-kit.js';
import { renderFileBrowser } from '../files/browser.js';
import { refresh } from '../home/dashboard.js';
import { renderPluginCategoryWorkspace, renderWorkspaceSections } from '../plugins/nav.js';
import { renderNav } from './account-nav.js';
import {
  loadOidcProvider,
  loadPasskeyAvailability,
  setPasskeyLoginVisibility,
  showBootstrap,
  showLogin,
} from './auth.js';
import {
  applySidebarState,
  applyTheme,
  loadPreferences,
  resetWorkspaceForSession,
  save,
  setCurrentSubject,
} from './session.js';
import { homeKicker, openWorkspaceTab, renderWorkspaceTabs } from './workspace-tabs.js';
import { renderSshTerminalWorkspace } from '../terminal/ssh-terminal.js';

export function selectView(id, label, tabId = id) {
  stopRemovableBackupEventStream();
  state.activeView = tabId;
  openWorkspaceTab(tabId, id, label);
  if (id === 'files') {
    const state = fileTabStates.get(tabId) || { path: '', query: '', view: 'list' };
    state.fileBrowserPath = state.path;
    state.fileBrowserQuery = state.query;
    state.fileBrowserView = state.view;
  }
  document.querySelector('#page-title').textContent = label;
  document.querySelector('#page-kicker').textContent =
    id === 'home' ? homeKicker() : `Workspace · ${label}`;
  document.querySelector('#main-content').classList.toggle('file-mode', id === 'files');
  const sectionNav = document.querySelector('#workspace-sections');
  if (['files', 'apps', 'network', 'management'].includes(id)) {
    state.activeWorkspaceSection[id] =
      id === 'files'
        ? 'file'
        : id === 'apps'
          ? 'apps'
          : state.activeWorkspaceSection[id] || 'overview';
    renderWorkspaceSections(id);
  } else {
    sectionNav.hidden = true;
    sectionNav.replaceChildren();
  }
  renderNav();
  const dashboard = document.querySelector('#dashboard-content');
  const page = document.querySelector('#plugin-page');
  page.classList.remove('file-workspace-page');
  if (id === 'apps' && state.visiblePluginIds === null) {
    dashboard.hidden = true;
    page.hidden = false;
    const loading = document.createElement('p');
    loading.className = 'workspace-intro';
    loading.textContent = 'Loading available application tools…';
    page.replaceChildren(loading);
    state.pluginVisibilityReady.then(() => {
      if (state.activeView !== tabId) return;
      if (state.visiblePluginIds === null) {
        renderPluginError(
          page,
          new Error('Application access could not be loaded. Refresh and try again.'),
        );
        return;
      }
      renderAppsManager(page).catch((error) => renderPluginError(page, error));
    });
    return;
  }
  if (id === 'files') {
    dashboard.hidden = true;
    page.hidden = false;
    renderFileBrowser(page).catch((error) => renderPluginError(page, error));
    return;
  }
  if (id === 'apps') {
    dashboard.hidden = true;
    page.hidden = false;
    renderAppsManager(page).catch((error) => renderPluginError(page, error));
    return;
  }
  if (id === 'terminal') {
    dashboard.hidden = true;
    page.hidden = false;
    void renderSshTerminalWorkspace(page);
    return;
  }
  if (id === 'network') {
    dashboard.hidden = true;
    page.hidden = false;
    renderPluginCategoryWorkspace('network', 'overview', page);
    return;
  }
  if (id === 'management') {
    dashboard.hidden = true;
    page.hidden = false;
    void renderManagementSection(state.activeWorkspaceSection.management || 'overview', page);
    return;
  }
  dashboard.hidden = false;
  page.hidden = true;
}

export function selectWorkspaceSection(workspace, section, label) {
  state.activeWorkspaceSection[workspace] = section;
  renderWorkspaceSections(workspace);
  if (workspace === 'management') {
    state.activeView = workspace;
    openWorkspaceTab(workspace, workspace, 'Management');
    document.querySelector('#page-title').textContent = label || section;
    document.querySelector('#page-kicker').textContent = 'Workspace · Management';
    document.querySelector('#main-content').classList.remove('file-mode');
    document.querySelector('#dashboard-content').hidden = true;
    const page = document.querySelector('#plugin-page');
    page.hidden = false;
    renderWorkspaceSections(workspace);
    renderNav();
    renderWorkspaceTabs();
    void renderManagementSection(section, page);
    return;
  }
  if (workspace === 'files' && section === 'file') {
    selectView('files', 'Files');
    return;
  }
  if (workspace === 'apps' && section === 'apps') {
    selectView('apps', 'Apps');
    return;
  }
  state.activeView = workspace;
  openWorkspaceTab(workspace, workspace, workspace[0].toUpperCase() + workspace.slice(1));
  const heading = label || section;
  document.querySelector('#page-title').textContent = heading;
  document.querySelector('#page-kicker').textContent =
    `Workspace · ${workspace[0].toUpperCase()}${workspace.slice(1)}`;
  document.querySelector('#main-content').classList.toggle('file-mode', workspace === 'files');
  document.querySelector('#dashboard-content').hidden = true;
  const page = document.querySelector('#plugin-page');
  page.classList.remove('file-workspace-page');
  page.hidden = false;
  renderWorkspaceSections(workspace);
  renderNav();
  renderWorkspaceTabs();
  if (workspace === 'apps') renderPluginCategoryWorkspace('apps', section, page);
  else renderPluginCategoryWorkspace(workspace, section, page);
}

export function toast(message) {
  const node = document.querySelector('#toast');
  node.textContent = message;
  node.classList.add('visible');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove('visible'), 3200);
}

export function errorMessage(reason, fallback) {
  const message = String(reason.message || reason);
  if (!message || message === '[object Object]') return fallback;
  return message.replace(/^\"|\"$/g, '');
}

export function compareReleaseVersions(left, right) {
  const parse = (value) => {
    const match = String(value).match(/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
    return match
      ? [Number(match[1]), Number(match[2]), Number(match[3]), match[4] || '']
      : [0, 0, 0, ''];
  };
  const a = parse(left);
  const b = parse(right);
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] < b[index] ? -1 : 1;
  }
  if (a[3] === b[3]) return 0;
  if (!a[3]) return 1;
  if (!b[3]) return -1;
  return a[3].localeCompare(b[3], undefined, { numeric: true });
}

export async function initialize() {
  const response = await fetch('/api/v1/auth/session', { credentials: 'same-origin' });
  if (response.ok) {
    const session = await response.json();
    sessionStorage.setItem(csrfKey, session.csrf_token);
    resetWorkspaceForSession();
    setCurrentSubject(session.subject);
    await loadPasskeyAvailability();
    await loadPreferences();
    await refresh();
    return;
  }
  try {
    const status = await fetch('/api/v1/auth/status', { credentials: 'same-origin' });
    if (!status.ok) throw new Error('Could not load authentication status');
    const authentication = await status.json();
    state.passkeysConfigured = authentication.passkeys_configured === true;
    if (!authentication.has_users) {
      showBootstrap();
      return;
    }
    setPasskeyLoginVisibility();
    await loadOidcProvider();
  } catch (error) {
    toast(errorMessage(error, 'Could not start authentication.'));
  }
  showLogin();
}

export function wireRouter() {
  applyTheme();

  applySidebarState();

  hydrateStaticIcons();

  hydrateBlooms();

  document.querySelectorAll('.login-error').forEach((node) => node.setAttribute('role', 'alert'));

  document.querySelector('#sidebar-collapse').onclick = () => {
    prefs.sidebarCollapsed = !prefs.sidebarCollapsed;
    applySidebarState();
    save();
  };

  document.querySelector('#page-kicker').textContent = homeKicker();

  renderNav();
}
