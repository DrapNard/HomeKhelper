// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { navDefaults } from './ui-kit.js';

export const state = {};

state.bloomInstance = 0;

state.pluginUi = [];

state.serverGroups = [];

state.serverUsers = [];

state.serverDirectoryAccess = { users: false, groups: false };

state.activeDirectoryRoot = null;

state.activeDirectoryView = 'users';

state.installedApps = [];

state.catalogEntries = [];

state.forcedWidgets = [];

state.widgetAcl = { canCreateLocal: true, canManageGlobal: false };

state.commandSelection = 0;

state.fileBrowserPath = '';

state.activeVolumeRoot = null;

state.activeVolumeLabel = null;

state.fileBrowserQuery = '';

state.fileBrowserView = 'list';

state.fileShowHidden = false;

state.fileSort = { field: 'name', ascending: true };

export const fileTabStates = new Map();

state.fileContextInvoker = null;

state.openVsCodeReadiness = { ready: false, reason: 'checking' };

state.openVsCodeSessionState = (() => {
  try {
    return JSON.parse(sessionStorage.getItem('homekhelper.openvscode-session') || 'null');
  } catch {
    return null;
  }
})();

state.fileFavorites = JSON.parse(localStorage.getItem('homekhelper.file-favorites') || '[]');

state.hostFileBrowserPath = '/';

state.appsUnavailable = false;

state.visiblePluginIds = null;

state.sshTerminalPermission = false;

state.sshTerminalPermissionChecked = false;

state.sshTerminalPermissionCheck = null;

state.sshTerminalUsername = '';

state.sshTerminalPermissionGeneration = 0;

state.resolvePluginVisibilityReady = undefined;

state.pluginVisibilityReady = new Promise((resolve) => {
  state.resolvePluginVisibilityReady = resolve;
});

state.currentSubject = null;

state.latestDashboard = null;

export const key = 'homekhelper.bootstrap.layout';

export const prefs = JSON.parse(localStorage.getItem(key) || '{}');

export const csrfKey = 'homekhelper.csrf';

state.browserRecoveryCsrfToken = null;

export const hostAccessTokenKey = 'homekhelper.host-access-token';

export const hostAccessExpiryKey = 'homekhelper.host-access-expiry';

state.preferencesLoaded = false;

state.preferenceSaveTimer = undefined;

state.passkeysConfigured = false;

state.activeContainerDeviceGrantRequest = null;

state.activeView = 'home';

state.workspaceTabs = [{ id: 'home', route: 'home', label: 'Home', closable: false }];

state.activeWorkspaceSection = {
  files: 'file',
  apps: 'apps',
  network: 'overview',
  management: 'overview',
};

state.removableBackupEventGeneration = 0;

state.removableBackupEventSocket = null;

state.removableBackupEventRetryTimer = null;

state.removableBackupEventRefreshTimer = null;

state.removableBackupEventRetryAttempt = 0;

export const REMOVABLE_BACKUP_EVENT_MAX_RETRIES = 8;

state.sshTerminalAssetsPromise = undefined;

export function wireState() {
  prefs.nav ??= {};

  for (const [id] of navDefaults) prefs.nav[id] ??= true;

  prefs.navOrder = [
    ...new Set([...(prefs.navOrder || []), ...navDefaults.map(([id]) => id)]),
  ].filter((id) => navDefaults.some(([candidate]) => candidate === id));

  prefs.widgetOrder ??= ['load', 'memory', 'uptime', 'platform'];

  prefs.widgetVisibility ??= Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));

  prefs.theme ??= 'light';

  prefs.accent ??= 'violet';

  prefs.motion ??= 'full';

  prefs.sidebarCollapsed ??= false;

  prefs.colors ??= {};

  prefs.wallpaper ??= '';
}
