// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { json, optionalJson } from '../core/api.js';
import { stopRemovableBackupEventStream } from '../core/backup-events.js';
import { fileTabStates, key, prefs, state } from '../core/state.js';
import { icon, navDefaults } from '../core/ui-kit.js';
import { renderNav } from './account-nav.js';
import { errorMessage, toast } from './router.js';
import { homeKicker, renderWorkspaceTabs } from './workspace-tabs.js';

export function save() {
  localStorage.setItem(key, JSON.stringify(prefs));
  if (!state.preferencesLoaded) return;
  clearTimeout(state.preferenceSaveTimer);
  state.preferenceSaveTimer = setTimeout(() => {
    persistPreferences().catch((error) =>
      toast(errorMessage(error, 'Could not save preferences.')),
    );
  }, 250);
}

export async function loadPreferences() {
  const stored = await json('/api/v1/ui/preferences');
  prefs.nav = {
    ...Object.fromEntries(navDefaults.map(([id]) => [id, true])),
    ...(stored.nav || {}),
  };
  prefs.navOrder = [
    ...new Set([...(stored.nav_order || []), ...navDefaults.map(([id]) => id)]),
  ].filter((id) => navDefaults.some(([candidate]) => candidate === id));
  const widgetIds = ['load', 'memory', 'uptime', 'platform'];
  prefs.widgetOrder = [
    ...new Set([
      ...(stored.widget_order || []).filter((id) => widgetIds.includes(id)),
      ...widgetIds,
    ]),
  ];
  prefs.widgetVisibility = Object.fromEntries(
    widgetIds.map((id) => [id, stored.widget_visibility?.[id] ?? true]),
  );
  prefs.theme = stored.theme;
  prefs.accent = stored.accent ?? 'violet';
  prefs.motion = stored.motion ?? 'full';
  prefs.profilePhoto = stored.profile_photo ?? null;
  prefs.customWidgets = Array.isArray(stored.custom_widgets) ? stored.custom_widgets : [];
  const globalWidgets = await optionalJson('/api/v1/widgets/global', null);
  if (globalWidgets && typeof globalWidgets === 'object') {
    state.forcedWidgets = Array.isArray(globalWidgets.forced_widgets)
      ? globalWidgets.forced_widgets
      : [];
    state.widgetAcl = {
      canCreateLocal: globalWidgets.can_create_local !== false,
      canManageGlobal: Boolean(globalWidgets.can_manage_global),
    };
  }
  localStorage.setItem(key, JSON.stringify(prefs));
  state.preferencesLoaded = true;
  applyTheme();
  applyProfilePhoto();
  renderNav();
}

export async function persistPreferences() {
  const persistedNavIds = ['home', 'network', 'files', 'apps', 'management'];
  const nav = Object.fromEntries(persistedNavIds.map((id) => [id, prefs.nav?.[id] ?? true]));
  const navOrder = [
    ...new Set([
      ...(prefs.navOrder || []).filter((id) => persistedNavIds.includes(id)),
      ...persistedNavIds,
    ]),
  ];
  await json('/api/v1/ui/preferences', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      nav,
      nav_order: navOrder,
      widget_order: prefs.widgetOrder,
      widget_visibility: prefs.widgetVisibility,
      theme: prefs.theme,
      accent: prefs.accent,
      motion: prefs.motion,
      profile_photo: prefs.profilePhoto ?? null,
      custom_widgets: Array.isArray(prefs.customWidgets) ? prefs.customWidgets : [],
    }),
  });
}

export function applyTheme() {
  document.documentElement.dataset.theme = prefs.theme;
  document.documentElement.dataset.accent = prefs.accent;
  document.documentElement.dataset.motion = prefs.motion;
  if (prefs.colors.accent)
    document.documentElement.style.setProperty('--accent', prefs.colors.accent);
  if (prefs.colors.surface)
    document.documentElement.style.setProperty('--surface', prefs.colors.surface);
  document.body.style.backgroundColor = prefs.colors.background || '';
  document.body.style.backgroundImage = prefs.wallpaper
    ? `linear-gradient(rgba(20, 21, 31, 0.72), rgba(20, 21, 31, 0.78)), url("${prefs.wallpaper}")`
    : '';
  document.body.style.backgroundSize = prefs.wallpaper ? 'cover' : '';
  document.body.style.backgroundAttachment = prefs.wallpaper ? 'fixed' : '';
  const themeIcon = document.querySelector('#theme-toggle-icon');
  if (themeIcon) {
    themeIcon.replaceWith(icon(prefs.theme === 'dark' ? 'sun' : 'moon'));
    document.querySelector('[data-action="theme"] .ui-icon').id = 'theme-toggle-icon';
  }
  document.querySelector('[data-action="theme"] span:last-child').textContent =
    prefs.theme === 'dark' ? 'Light' : 'Dark';
}

export function applySidebarState() {
  document.body.classList.toggle('sidebar-collapsed', prefs.sidebarCollapsed);
  const button = document.querySelector('#sidebar-collapse');
  if (button) {
    const label = prefs.sidebarCollapsed ? 'Expand navigation' : 'Collapse navigation';
    button.title = label;
    button.setAttribute('aria-label', label);
    const srLabel = button.querySelector('.sr-only');
    if (srLabel) srLabel.textContent = label;
  }
}

export function applyProfilePhoto() {
  const username = state.currentSubject?.username || '';
  const photo = prefs.profilePhoto;
  for (const avatar of [
    document.querySelector('.account-nav-avatar'),
    document.querySelector('#account-avatar'),
  ]) {
    if (!avatar) continue;
    avatar.textContent = photo ? '' : (username || '?').slice(0, 1).toUpperCase();
    avatar.style.backgroundImage = photo ? `url("${photo}")` : '';
    avatar.classList.toggle('has-profile-photo', Boolean(photo));
  }
  const remove = document.querySelector('#profile-photo-remove');
  if (remove) remove.hidden = !photo;
}

export function fileFavoritesStorageKey(subject = state.currentSubject) {
  return subject?.id ? `homekhelper.file-favorites:${subject.id}` : 'homekhelper.file-favorites';
}

export function setCurrentSubject(subject) {
  if (state.currentSubject?.id !== subject?.id) {
    state.sshTerminalPermissionGeneration += 1;
    state.sshTerminalPermission = false;
    state.sshTerminalPermissionChecked = false;
    state.sshTerminalPermissionCheck = null;
    state.sshTerminalUsername = '';
    try {
      state.fileFavorites = subject
        ? JSON.parse(localStorage.getItem(fileFavoritesStorageKey(subject)) || '[]')
        : [];
    } catch {
      state.fileFavorites = [];
    }
  }
  state.currentSubject = subject;
  const account = document.querySelector('#logout');
  account.title = subject ? `Account: ${subject.username}` : 'Account';
  account.setAttribute('aria-label', account.title);
  applyProfilePhoto();
  account.querySelector('span:last-child').textContent = subject?.username || 'Account';
  renderNav();
}

export function resetPluginVisibilityReady() {
  state.pluginVisibilityReady = new Promise((resolve) => {
    state.resolvePluginVisibilityReady = resolve;
  });
}

export function finishPluginVisibilityReady() {
  state.resolvePluginVisibilityReady?.();
  state.resolvePluginVisibilityReady = null;
}

export function resetWorkspaceForSession() {
  stopRemovableBackupEventStream();
  state.pluginUi = [];
  state.installedApps = [];
  state.visiblePluginIds = null;
  if (state.resolvePluginVisibilityReady === null) resetPluginVisibilityReady();
  state.latestDashboard = null;
  fileTabStates.clear();
  state.activeView = 'home';
  state.activeWorkspaceSection = {
    files: 'file',
    apps: 'apps',
    network: 'overview',
    management: 'overview',
  };
  state.workspaceTabs = [{ id: 'home', route: 'home', label: 'Home', closable: false }];
  prefs.nav = Object.fromEntries(navDefaults.map(([id]) => [id, true]));
  prefs.navOrder = navDefaults.map(([id]) => id);
  prefs.widgetOrder = ['load', 'memory', 'uptime', 'platform'];
  prefs.widgetVisibility = Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));
  prefs.theme = 'light';
  prefs.accent = 'violet';
  prefs.motion = 'full';
  applyTheme();
  const pluginPage = document.querySelector('#plugin-page');
  pluginPage.replaceChildren();
  pluginPage.hidden = true;
  document.querySelector('#workspace-sections').hidden = true;
  document.querySelector('#dashboard-content').hidden = false;
  document.querySelector('#page-title').textContent = 'Home';
  document.querySelector('#page-kicker').textContent = homeKicker();
  document.querySelector('#apps').replaceChildren();
  document.querySelector('#widgets').replaceChildren();
  renderNav();
  renderWorkspaceTabs();
}
