const navDefaults = [
  ['home', 'home', 'Home'],
  ['files', 'folder', 'Files'],
  ['apps', 'grid', 'Apps'],
];
const icons = {
  home: '<path d="m3 11 9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>',
  folder: '<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  file: '<path d="M6 3h8l4 4v14H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M14 3v5h5"/>',
  grid: '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="m20 20-4-4"/>',
  moon: '<path d="M20 15.5A8.5 8.5 0 0 1 8.5 4 8.5 8.5 0 1 0 20 15.5z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  settings:
    '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.1 2.1-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5v.2h-3v-.2a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1-2.1-2.1.1-.1A1.7 1.7 0 0 0 7 15a1.7 1.7 0 0 0-1.5-1H5.3v-3h.2A1.7 1.7 0 0 0 7 10a1.7 1.7 0 0 0-.3-1.9l-.1-.1 2.1-2.1.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5v-.2h3v.2a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1 2.1 2.1-.1.1A1.7 1.7 0 0 0 19.4 10a1.7 1.7 0 0 0 1.5 1h.2v3h-.2a1.7 1.7 0 0 0-1.5 1z"/>',
  sliders:
    '<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h10M18 18h2"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="16" cy="18" r="2"/>',
  more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
  arrowUp: '<path d="m5 12 7-7 7 7M12 5v14"/>',
  upload: '<path d="m12 16V3M7 8l5-5 5 5M5 21h14a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2"/>',
  download: '<path d="M12 3v13M7 11l5 5 5-5M5 21h14a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2"/>',
  image:
    '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9" r="1.5"/><path d="m21 15-5-5L5 20"/>',
  code: '<path d="m8 9-3 3 3 3M16 9l3 3-3 3M14 5l-4 14"/>',
  archive: '<path d="M4 4h16v4H4zM6 8h12v12H6zM10 12h4"/>',
  document: '<path d="M6 3h8l4 4v14H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM14 3v5h5M8 13h8M8 17h6"/>',
  panel: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
  plug: '<path d="M8 3v6M16 3v6M7 9h10v3a5 5 0 0 1-10 0zM12 17v4"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  warning: '<path d="m12 3 10 18H2z"/><path d="M12 9v5M12 17h.01"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  network:
    '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="m10.4 6.2-4 10M13.6 6.2l4 10M7 18h10"/>',
  server:
    '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
};

function icon(name, label = '') {
  const node = document.createElement('span');
  node.className = 'ui-icon';
  if (label) node.setAttribute('aria-label', label);
  else node.setAttribute('aria-hidden', 'true');
  node.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icons[name] || icons.grid}</svg>`;
  return node;
}

let bloomInstance = 0;
function createBloom({ state = 'idle', label = '', progress } = {}) {
  const namespace = 'http://www.w3.org/2000/svg';
  const instanceId = `homekhelper-bloom-${++bloomInstance}`;
  const progressValue = Number.isFinite(progress) ? Math.min(100, Math.max(0, progress)) : null;
  const svg = document.createElementNS(namespace, 'svg');
  svg.classList.add('bloom-symbol', `bloom--${state}`);
  svg.setAttribute('viewBox', '0 0 140 140');
  svg.setAttribute('focusable', 'false');
  if (label) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  if (progressValue !== null) {
    svg.classList.remove(`bloom--${state}`);
    svg.classList.add('bloom--progress');
    svg.setAttribute('role', 'progressbar');
    svg.setAttribute('aria-label', label || 'Operation progress');
    svg.setAttribute('aria-valuemin', '0');
    svg.setAttribute('aria-valuemax', '100');
    svg.setAttribute('aria-valuenow', String(progressValue));
    svg.style.setProperty('--bloom-progress', `${progressValue}%`);
  }

  const definitions = document.createElementNS(namespace, 'defs');
  const gradient = document.createElementNS(namespace, 'linearGradient');
  gradient.id = `${instanceId}-gradient`;
  gradient.setAttribute('gradientUnits', 'userSpaceOnUse');
  gradient.setAttribute('x1', '19');
  gradient.setAttribute('y1', '19');
  gradient.setAttribute('x2', '121');
  gradient.setAttribute('y2', '121');
  for (const [offset, color] of [
    ['0%', 'var(--bloom-start)'],
    ['50%', 'var(--bloom-middle)'],
    ['100%', 'var(--bloom-end)'],
  ]) {
    const stop = document.createElementNS(namespace, 'stop');
    stop.setAttribute('offset', offset);
    stop.style.stopColor = color;
    gradient.append(stop);
  }
  definitions.append(gradient);
  svg.append(definitions);

  const center = document.createElementNS(namespace, 'g');
  center.setAttribute('transform', 'translate(70 70)');
  const rotor = document.createElementNS(namespace, 'g');
  rotor.classList.add('bloom-rotor');
  rotor.setAttribute('fill', `url(#${gradient.id})`);
  const petals = [
    'M -8 -8 V -38 Q -8 -51 5 -51 H 18 Q 31 -51 31 -38 V -23 Q 31 -8 16 -8 Z',
    'M 8 -8 H 38 Q 51 -8 51 5 V 18 Q 51 31 38 31 H 23 Q 8 31 8 16 Z',
    'M 8 8 V 38 Q 8 51 -5 51 H -18 Q -31 51 -31 38 V 23 Q -31 8 -16 8 Z',
    'M -8 8 H -38 Q -51 8 -51 -5 V -18 Q -51 -31 -38 -31 H -23 Q -8 -31 -8 -16 Z',
  ];
  for (const [index, pathData] of petals.entries()) {
    const petal = document.createElementNS(namespace, 'path');
    petal.id = `${instanceId}-petal-${index}`;
    petal.classList.add('bloom-petal', `bloom-petal--${index}`);
    petal.setAttribute('d', pathData);
    if (progressValue !== null) {
      const progressInPetal = Math.min(1, Math.max(0, (progressValue - index * 25) / 25));
      petal.style.opacity = String(0.2 + progressInPetal * 0.8);
    }
    rotor.append(petal);
  }
  center.append(rotor);
  svg.append(center);
  return svg;
}

function hydrateBlooms() {
  document.querySelectorAll('[data-bloom-mark]').forEach((root) => {
    root.replaceChildren(createBloom());
  });
  document.querySelectorAll('[data-bloom-status]').forEach((root) => {
    const state = root.dataset.state || 'loading';
    const bloom = createBloom({ state });
    bloom.dataset.state = state;
    root.replaceChildren(bloom);
  });
}

function setServerBloomState(state) {
  const bloom = document.querySelector('[data-bloom-status] .bloom-symbol');
  if (!bloom) return;
  const previousState = bloom.dataset.state || 'idle';
  const nextState = state === 'loading' && previousState === 'error' ? 'retry' : state;
  bloom.setAttribute('class', `bloom-symbol bloom--${nextState}`);
  bloom.dataset.state = nextState;
  if (nextState === 'retry') {
    clearTimeout(setServerBloomState.retryTimer);
    setServerBloomState.retryTimer = setTimeout(() => {
      if (bloom.isConnected) {
        bloom.setAttribute('class', 'bloom-symbol bloom--loading');
        bloom.dataset.state = 'loading';
      }
    }, 750);
  }
  if (state === 'success') {
    clearTimeout(setServerBloomState.successTimer);
    setServerBloomState.successTimer = setTimeout(() => {
      if (bloom.isConnected) {
        bloom.setAttribute('class', 'bloom-symbol bloom--idle');
        bloom.dataset.state = 'idle';
      }
    }, 1100);
  }
}

function hydrateStaticIcons() {
  document.querySelectorAll('[data-icon]').forEach((node) => {
    node.replaceChildren(icon(node.dataset.icon));
  });
}

// Small, dependency-free design-system primitives.  Plugin integrations stay declarative and
// the shell owns the resulting DOM, focus behavior, accent color, and motion.  Keeping these
// factories here avoids every workspace inventing subtly different buttons, fields, empty
// states, and alerts.
const ui = {
  element(tag, className, children = []) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children.filter(Boolean));
    return node;
  },
  button(label, { variant = 'default', icon: iconName, type = 'button', onClick, title } = {}) {
    const button = document.createElement('button');
    button.type = type;
    button.className = `ui-button${variant === 'default' ? '' : ` ui-button--${variant}`}`;
    if (iconName) button.append(icon(iconName));
    button.append(document.createTextNode(label));
    if (title) button.title = title;
    if (onClick) button.onclick = onClick;
    return button;
  },
  iconButton(iconName, label, { onClick, title = label } = {}) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'ui-icon-button';
    button.setAttribute('aria-label', label);
    button.title = title;
    button.append(icon(iconName));
    if (onClick) button.onclick = onClick;
    return button;
  },
  card(children = [], { interactive = false, className = '' } = {}) {
    return ui.element(
      'article',
      `ui-card${interactive ? ' ui-card--interactive' : ''} ${className}`.trim(),
      children,
    );
  },
  badge(label) {
    return ui.element('span', 'ui-badge', [document.createTextNode(label)]);
  },
  alert(message, { variant = 'info', icon: iconName = 'info' } = {}) {
    const node = ui.element('div', `ui-alert${variant === 'info' ? '' : ` ui-alert--${variant}`}`, [
      icon(iconName),
      document.createTextNode(message),
    ]);
    node.setAttribute('role', variant === 'danger' ? 'alert' : 'status');
    return node;
  },
  emptyState(title, detail, { icon: iconName = 'folder' } = {}) {
    const heading = document.createElement('strong');
    heading.textContent = title;
    const description = document.createElement('span');
    description.textContent = detail;
    return ui.element('div', 'ui-empty-state ui-card ui-animate-in', [
      icon(iconName),
      heading,
      description,
    ]);
  },
  textField(label, name, { type = 'text', value = '', placeholder = '', required = false } = {}) {
    const field = ui.element('label', 'ui-field');
    field.append(document.createTextNode(label));
    const input = document.createElement('input');
    input.name = name;
    input.type = type;
    input.value = value;
    input.placeholder = placeholder;
    input.required = required;
    input.className = 'ui-field-control';
    field.append(input);
    return field;
  },
  selectField(label, name, options, { value = '' } = {}) {
    const field = ui.element('label', 'ui-field');
    field.append(document.createTextNode(label));
    const select = document.createElement('select');
    select.name = name;
    select.className = 'ui-field-control';
    for (const [optionValue, optionLabel] of options) {
      const option = document.createElement('option');
      option.value = optionValue;
      option.textContent = optionLabel;
      option.selected = optionValue === value;
      select.append(option);
    }
    field.append(select);
    return field;
  },
};
let pluginUi = [];
let serverGroups = [];
let serverUsers = [];
let serverDirectoryAccess = { users: false, groups: false };
let installedApps = [];
let commandSelection = 0;
let fileBrowserPath = '';
let fileBrowserQuery = '';
let fileBrowserView = 'list';
let fileShowHidden = false;
let fileSort = { field: 'name', ascending: true };
const fileTabStates = new Map();
let fileContextInvoker = null;
let openVsCodeReadiness = { ready: false, reason: 'checking' };
let openVsCodeSessionState = (() => {
  try {
    return JSON.parse(sessionStorage.getItem('homekhelper.openvscode-session') || 'null');
  } catch {
    return null;
  }
})();
let fileFavorites = JSON.parse(localStorage.getItem('homekhelper.file-favorites') || '[]');
let hostFileBrowserPath = '/';
let appsUnavailable = false;
let visiblePluginIds = null;
let resolvePluginVisibilityReady;
let pluginVisibilityReady = new Promise((resolve) => {
  resolvePluginVisibilityReady = resolve;
});
let currentSubject = null;
let latestDashboard = null;
const key = 'homekhelper.bootstrap.layout';
const prefs = JSON.parse(localStorage.getItem(key) || '{}');
const csrfKey = 'homekhelper.csrf';
let browserRecoveryCsrfToken = null;
const hostAccessTokenKey = 'homekhelper.host-access-token';
const hostAccessExpiryKey = 'homekhelper.host-access-expiry';
let preferencesLoaded = false;
let preferenceSaveTimer;
let passkeysConfigured = false;
let activeContainerDeviceGrantRequest = null;
prefs.nav ??= Object.fromEntries(navDefaults.map(([id]) => [id, true]));
prefs.navOrder ??= navDefaults.map(([id]) => id);
prefs.widgetOrder ??= ['platform', 'plugins', 'performance', 'security', 'filesystem'];
prefs.widgetVisibility ??= Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));
prefs.theme ??= 'light';
prefs.accent ??= 'violet';
prefs.motion ??= 'full';
prefs.sidebarCollapsed ??= false;
prefs.colors ??= {};
prefs.wallpaper ??= '';
let activeView = 'home';
let workspaceTabs = [{ id: 'home', route: 'home', label: 'Home', closable: false }];
let removableBackupEventGeneration = 0;
let removableBackupEventSocket = null;
let removableBackupEventRetryTimer = null;
let removableBackupEventRefreshTimer = null;
let removableBackupEventRetryAttempt = 0;
const REMOVABLE_BACKUP_EVENT_MAX_RETRIES = 8;

function stopRemovableBackupEventStream() {
  removableBackupEventGeneration += 1;
  removableBackupEventRetryAttempt = 0;
  window.clearTimeout(removableBackupEventRetryTimer);
  window.clearTimeout(removableBackupEventRefreshTimer);
  removableBackupEventRetryTimer = null;
  removableBackupEventRefreshTimer = null;
  if (removableBackupEventSocket) {
    removableBackupEventSocket.onclose = null;
    removableBackupEventSocket.onerror = null;
    removableBackupEventSocket.onmessage = null;
    removableBackupEventSocket.close();
    removableBackupEventSocket = null;
  }
}

function startRemovableBackupEventStream(root) {
  stopRemovableBackupEventStream();
  if (typeof window.WebSocket !== 'function') return;
  const generation = removableBackupEventGeneration;
  let connectionAttempted = false;

  const connect = () => {
    if (
      generation !== removableBackupEventGeneration ||
      activeWorkspaceRoute() !== 'plugin:backup.removable'
    ) {
      return;
    }
    const reconnecting = connectionAttempted;
    connectionAttempted = true;
    const url = new URL('/api/v1/events', window.location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    let socket;
    try {
      socket = new window.WebSocket(url);
    } catch {
      scheduleReconnect();
      return;
    }
    removableBackupEventSocket = socket;
    socket.onopen = () => {
      if (
        generation !== removableBackupEventGeneration ||
        activeWorkspaceRoute() !== 'plugin:backup.removable'
      ) {
        socket.close();
        return;
      }
      removableBackupEventRetryAttempt = 0;
      if (reconnecting) {
        window.clearTimeout(removableBackupEventRefreshTimer);
        removableBackupEventRefreshTimer = window.setTimeout(() => {
          if (
            generation === removableBackupEventGeneration &&
            activeWorkspaceRoute() === 'plugin:backup.removable'
          ) {
            renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error));
          }
        }, 0);
      }
    };
    socket.onmessage = (message) => {
      if (
        generation !== removableBackupEventGeneration ||
        activeWorkspaceRoute() !== 'plugin:backup.removable'
      ) {
        return;
      }
      let event;
      try {
        event = JSON.parse(message.data);
      } catch {
        return;
      }
      if (
        event?.topic !== 'backup.removable.media.changed' &&
        event?.topic !== 'storage.mount.changed'
      )
        return;
      window.clearTimeout(removableBackupEventRefreshTimer);
      removableBackupEventRefreshTimer = window.setTimeout(() => {
        if (
          generation === removableBackupEventGeneration &&
          activeWorkspaceRoute() === 'plugin:backup.removable'
        ) {
          renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error));
        }
      }, 250);
    };
    socket.onclose = () => {
      if (removableBackupEventSocket === socket) removableBackupEventSocket = null;
      scheduleReconnect();
    };
    socket.onerror = () => socket.close();
  };

  function scheduleReconnect() {
    if (
      generation !== removableBackupEventGeneration ||
      activeWorkspaceRoute() !== 'plugin:backup.removable' ||
      removableBackupEventRetryTimer !== null ||
      removableBackupEventRetryAttempt >= REMOVABLE_BACKUP_EVENT_MAX_RETRIES
    ) {
      return;
    }
    const delay = Math.min(30_000, 1_000 * 2 ** Math.min(removableBackupEventRetryAttempt, 5));
    removableBackupEventRetryAttempt += 1;
    removableBackupEventRetryTimer = window.setTimeout(() => {
      removableBackupEventRetryTimer = null;
      connect();
    }, delay);
  }

  connect();
}

function activeWorkspaceRoute() {
  return workspaceTabs.find((tab) => tab.id === activeView)?.route || activeView;
}

function renderWorkspaceTabs() {
  const root = document.querySelector('#workspace-tabs');
  root.replaceChildren();
  for (const tab of workspaceTabs) {
    const shell = document.createElement('div');
    shell.className = `workspace-tab-shell${tab.id === activeView ? ' active' : ''}`;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'workspace-tab';
    if (tab.id === activeView) button.setAttribute('aria-current', 'page');
    button.append(icon(tab.route === 'files' ? 'folder' : tab.route === 'apps' ? 'grid' : 'plug'));
    const label = document.createElement('span');
    label.textContent = tab.label;
    button.append(label);
    button.onclick = () => {
      if (tab.route.startsWith('plugin:')) selectPluginPage(tab.route.slice(7), tab.label, tab.id);
      else selectView(tab.route, tab.label, tab.id);
    };
    if (tab.closable) {
      const close = document.createElement('button');
      close.type = 'button';
      close.className = 'workspace-tab-close';
      close.textContent = '×';
      close.setAttribute('aria-label', `Close ${tab.label} tab`);
      close.title = `Close ${tab.label}`;
      close.onclick = (event) => {
        event.stopPropagation();
        workspaceTabs = workspaceTabs.filter((candidate) => candidate.id !== tab.id);
        fileTabStates.delete(tab.id);
        if (activeView === tab.id) {
          const next = workspaceTabs.at(-1);
          if (next.route.startsWith('plugin:'))
            selectPluginPage(next.route.slice(7), next.label, next.id);
          else selectView(next.route, next.label, next.id);
        } else {
          renderWorkspaceTabs();
        }
      };
      shell.append(button, close);
    } else {
      shell.append(button);
    }
    root.append(shell);
  }
}

function tabDestination(index, count, key) {
  if (!count) return undefined;
  if (key === 'ArrowRight') return (index + 1) % count;
  if (key === 'ArrowLeft') return (index - 1 + count) % count;
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return undefined;
}

function menuFocusDestination(index, count, key) {
  if (!count) return undefined;
  if (key === 'ArrowDown') return (index + 1) % count;
  if (key === 'ArrowUp') return (index - 1 + count) % count;
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return undefined;
}

function openWorkspaceTab(id, route, label) {
  const existing = workspaceTabs.find((tab) => tab.id === id);
  if (existing) existing.label = label;
  else workspaceTabs.push({ id, route, label, closable: route !== 'home' });
  renderWorkspaceTabs();
}
function homeKicker() {
  const now = new Date();
  const hour = now.getHours();
  const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
  const date = new Intl.DateTimeFormat(undefined, {
    weekday: 'long',
    month: 'long',
    day: 'numeric',
  }).format(now);
  return `${greeting} · ${date}`;
}
function save() {
  localStorage.setItem(key, JSON.stringify(prefs));
  if (!preferencesLoaded) return;
  clearTimeout(preferenceSaveTimer);
  preferenceSaveTimer = setTimeout(() => {
    persistPreferences().catch((error) =>
      toast(errorMessage(error, 'Could not save preferences.')),
    );
  }, 250);
}
async function loadPreferences() {
  const stored = await json('/api/v1/ui/preferences');
  prefs.nav = stored.nav;
  prefs.navOrder = stored.nav_order ?? navDefaults.map(([id]) => id);
  prefs.widgetOrder = stored.widget_order;
  prefs.widgetVisibility =
    stored.widget_visibility ?? Object.fromEntries(stored.widget_order.map((id) => [id, true]));
  prefs.theme = stored.theme;
  prefs.accent = stored.accent ?? 'violet';
  prefs.motion = stored.motion ?? 'full';
  localStorage.setItem(key, JSON.stringify(prefs));
  preferencesLoaded = true;
  applyTheme();
  renderNav();
}
async function persistPreferences() {
  await json('/api/v1/ui/preferences', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      nav: prefs.nav,
      nav_order: prefs.navOrder,
      widget_order: prefs.widgetOrder,
      widget_visibility: prefs.widgetVisibility,
      theme: prefs.theme,
      accent: prefs.accent,
      motion: prefs.motion,
    }),
  });
}
function applyTheme() {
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
function applySidebarState() {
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
function setCurrentSubject(subject) {
  currentSubject = subject;
  const account = document.querySelector('#logout');
  account.title = subject ? `Account: ${subject.username}` : 'Account';
  account.setAttribute('aria-label', account.title);
  account.querySelector('.account-nav-avatar').textContent = (subject?.username || '?')
    .slice(0, 1)
    .toUpperCase();
  account.querySelector('span:last-child').textContent = subject?.username || 'Account';
}
function resetPluginVisibilityReady() {
  pluginVisibilityReady = new Promise((resolve) => {
    resolvePluginVisibilityReady = resolve;
  });
}
function finishPluginVisibilityReady() {
  resolvePluginVisibilityReady?.();
  resolvePluginVisibilityReady = null;
}
function resetWorkspaceForSession() {
  stopRemovableBackupEventStream();
  pluginUi = [];
  installedApps = [];
  visiblePluginIds = null;
  if (resolvePluginVisibilityReady === null) resetPluginVisibilityReady();
  latestDashboard = null;
  fileTabStates.clear();
  activeView = 'home';
  workspaceTabs = [{ id: 'home', route: 'home', label: 'Home', closable: false }];
  prefs.nav = Object.fromEntries(navDefaults.map(([id]) => [id, true]));
  prefs.navOrder = navDefaults.map(([id]) => id);
  prefs.widgetOrder = ['platform', 'plugins', 'performance', 'security', 'filesystem'];
  prefs.widgetVisibility = Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));
  prefs.theme = 'light';
  prefs.accent = 'violet';
  prefs.motion = 'full';
  applyTheme();
  const pluginPage = document.querySelector('#plugin-page');
  pluginPage.replaceChildren();
  pluginPage.hidden = true;
  document.querySelector('#dashboard-content').hidden = false;
  document.querySelector('#page-title').textContent = 'Home';
  document.querySelector('#page-kicker').textContent = homeKicker();
  document.querySelector('#apps').replaceChildren();
  document.querySelector('#widgets').replaceChildren();
  document.querySelector('#plugin-tools').replaceChildren();
  document.querySelector('#plugin-tools-section').hidden = true;
  renderNav();
  renderWorkspaceTabs();
}
function openAccountMenu() {
  if (!currentSubject) return;
  document.querySelector('#account-avatar').textContent = currentSubject.username
    .slice(0, 1)
    .toUpperCase();
  document.querySelector('#account-name').textContent = currentSubject.username;
  document.querySelector('#account-detail').textContent = currentSubject.roles.includes(
    'administrator',
  )
    ? 'Administrator account'
    : 'HomeKhelper account';
  document.querySelector('#account-dialog').showModal();
  void renderAccountOidcConsents();
}
async function renderAccountOidcConsents() {
  const section = document.querySelector('#account-oidc-consents');
  const list = document.querySelector('#account-oidc-consent-list');
  section.hidden = true;
  list.replaceChildren();
  if (!currentSubject) return;
  try {
    const consents = await json('/api/v1/oidc/provider/consents');
    section.hidden = false;
    if (!consents.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.setAttribute('role', 'status');
      empty.textContent = 'No connected apps have access to your HomeKhelper account.';
      list.append(empty);
      return;
    }
    for (const consent of consents) {
      const row = document.createElement('div');
      row.className = 'account-consent-row';
      const details = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = consent.client?.name || consent.client?.id || 'Connected app';
      const scopes = document.createElement('span');
      scopes.textContent = `Access: ${(consent.scopes || []).join(', ')}`;
      details.append(name, scopes);
      const revoke = document.createElement('button');
      revoke.type = 'button';
      revoke.className = 'link-button';
      revoke.textContent = 'Revoke';
      revoke.setAttribute(
        'aria-label',
        `Revoke HomeKhelper account access for ${name.textContent}`,
      );
      revoke.onclick = async () => {
        revoke.disabled = true;
        try {
          await json(`/api/v1/oidc/provider/consents/${encodeURIComponent(consent.client.id)}`, {
            method: 'DELETE',
          });
          toast(`Access for ${name.textContent} was revoked.`);
          await renderAccountOidcConsents();
        } catch (error) {
          revoke.disabled = false;
          toast(errorMessage(error, 'Could not revoke connected app access.'));
        }
      };
      row.append(details, revoke);
      list.append(row);
    }
  } catch (error) {
    if (error.status === 404) return;
    section.hidden = false;
    const message = document.createElement('p');
    message.className = 'hint';
    message.setAttribute('role', 'status');
    message.textContent =
      error.status === 403
        ? 'Your account is not permitted to view connected app access.'
        : errorMessage(error, 'Could not load connected app access.');
    list.append(message);
  }
}
function renderNav() {
  const root = document.querySelector('#nav');
  root.innerHTML = '';
  for (const [id, iconName, label] of orderedNavDefaults()) {
    if (!prefs.nav[id] || !defaultNavIsAvailable(id)) continue;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'nav-item' + (id === activeWorkspaceRoute() ? ' active' : '');
    const text = document.createElement('span');
    text.textContent = label;
    b.title = label;
    b.setAttribute('aria-label', label);
    b.append(icon(iconName), text);
    b.onclick = () => selectView(id, label);
    b.onauxclick = (event) => {
      if (event.button !== 1) return;
      event.preventDefault();
      selectView(id, label, `${id}:${crypto.randomUUID()}`);
    };
    root.append(b);
  }
}
function defaultNavIsAvailable(id) {
  if (!visiblePluginIds) return true;
  const plugin = { files: 'files.core', apps: 'apps.core' }[id];
  return !plugin || visiblePluginIds.has(plugin);
}
function orderedNavDefaults() {
  return prefs.navOrder
    .map((id) => navDefaults.find(([candidate]) => candidate === id))
    .filter(Boolean);
}
function renderSettings(
  themeOnly = false,
  root = document.querySelector('#nav-settings'),
  showTheme = true,
) {
  root.innerHTML = '';
  for (const [id, , label] of orderedNavDefaults()) {
    if (!defaultNavIsAvailable(id)) continue;
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    row.innerHTML = `<span>${label}</span><input type="checkbox" ${prefs.nav[id] ? 'checked' : ''}>`;
    row.querySelector('input').onchange = (e) => {
      prefs.nav[id] = e.target.checked;
      save();
      renderNav();
    };
    const order = document.createElement('span');
    order.className = 'customize-order';
    for (const [offset, text, title] of [
      [-1, '↑', 'Move up'],
      [1, '↓', 'Move down'],
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ui-icon-button';
      button.textContent = text;
      button.title = title;
      button.setAttribute('aria-label', `${title} ${label}`);
      const position = prefs.navOrder.indexOf(id);
      button.disabled = position + offset < 0 || position + offset >= prefs.navOrder.length;
      button.onclick = () => {
        const target = position + offset;
        [prefs.navOrder[position], prefs.navOrder[target]] = [
          prefs.navOrder[target],
          prefs.navOrder[position],
        ];
        save();
        renderNav();
        renderSettings(false, undefined, false);
      };
      order.append(button);
    }
    row.append(order);
    root.append(row);
  }
  const widgetsHeading = document.createElement('h3');
  widgetsHeading.className = 'customize-heading';
  widgetsHeading.textContent = 'Dashboard widgets';
  root.append(widgetsHeading);
  const widgetLabels = {
    platform: 'Platform',
    plugins: 'Plugins',
    performance: 'Core budget',
    security: 'Security',
    filesystem: 'SnapshotFS',
  };
  for (const id of prefs.widgetOrder) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const label = document.createElement('span');
    label.textContent = widgetLabels[id];
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.checked = prefs.widgetVisibility[id] !== false;
    input.onchange = () => {
      prefs.widgetVisibility[id] = input.checked;
      save();
      if (latestDashboard) {
        renderWidgets(latestDashboard.health, latestDashboard.plugins, latestDashboard.performance);
      }
    };
    row.append(label, input);
    root.append(row);
  }
  if (themeOnly) root.replaceChildren();
  if (!showTheme) return;
  const displayHeading = document.createElement('h3');
  displayHeading.className = 'customize-heading';
  displayHeading.textContent = 'Display';
  root.append(displayHeading);
  const themeRow = document.createElement('label');
  themeRow.className = 'setting-row setting-row--control';
  const themeLabel = document.createElement('span');
  themeLabel.textContent = 'Theme';
  const theme = document.createElement('select');
  theme.className = 'ui-field-control';
  for (const [value, label] of [
    ['light', 'Light'],
    ['dark', 'Dark'],
  ]) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    option.selected = prefs.theme === value;
    theme.append(option);
  }
  theme.onchange = () => {
    prefs.theme = theme.value;
    save();
    applyTheme();
  };
  themeRow.append(themeLabel, theme);
  root.append(themeRow);
  const accentRow = document.createElement('label');
  accentRow.className = 'setting-row setting-row--control';
  const accentLabel = document.createElement('span');
  accentLabel.textContent = 'Accent';
  const accent = document.createElement('select');
  accent.className = 'ui-field-control';
  for (const [value, label] of [
    ['violet', 'Violet'],
    ['blue', 'Blue'],
    ['emerald', 'Emerald'],
    ['rose', 'Rose'],
    ['amber', 'Amber'],
  ]) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    option.selected = prefs.accent === value;
    accent.append(option);
  }
  accent.onchange = () => {
    prefs.accent = accent.value;
    save();
    applyTheme();
  };
  accentRow.append(accentLabel, accent);
  root.append(accentRow);
  const motionRow = document.createElement('label');
  motionRow.className = 'setting-row setting-row--control';
  const motionLabel = document.createElement('span');
  motionLabel.textContent = 'Motion';
  const motion = document.createElement('select');
  motion.className = 'ui-field-control';
  for (const [value, label] of [
    ['full', 'Subtle animations'],
    ['reduced', 'Reduced motion'],
    ['off', 'No animations'],
  ]) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    option.selected = prefs.motion === value;
    motion.append(option);
  }
  motion.onchange = () => {
    prefs.motion = motion.value;
    save();
    applyTheme();
  };
  motionRow.append(motionLabel, motion);
  root.append(motionRow);
  const colors = [
    ['accent', 'Accent color', prefs.colors.accent || '#6e6be8'],
    ['surface', 'Surface color', prefs.colors.surface || '#1d1f2a'],
    ['background', 'Background color', prefs.colors.background || '#15161e'],
  ];
  for (const [key, label, value] of colors) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const text = document.createElement('span');
    text.textContent = label;
    const input = document.createElement('input');
    input.type = 'color';
    input.className = 'ui-color-input';
    input.value = value;
    input.oninput = () => {
      prefs.colors[key] = input.value;
      save();
      applyTheme();
    };
    row.append(text, input);
    root.append(row);
  }
  const wallpaperRow = document.createElement('label');
  wallpaperRow.className = 'setting-row setting-row--control';
  wallpaperRow.append(document.createTextNode('Wallpaper'));
  const wallpaper = document.createElement('input');
  wallpaper.type = 'file';
  wallpaper.className = 'ui-file-input';
  wallpaper.accept = 'image/png,image/jpeg,image/webp';
  wallpaper.onchange = () => {
    const image = wallpaper.files?.[0];
    if (!image) return;
    if (image.size > 1024 * 1024) {
      toast('Wallpaper must be 1 MiB or smaller.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      prefs.wallpaper = String(reader.result);
      save();
      applyTheme();
    };
    reader.readAsDataURL(image);
  };
  const clearWallpaper = document.createElement('button');
  clearWallpaper.type = 'button';
  clearWallpaper.className = 'ui-button ui-button--ghost';
  clearWallpaper.textContent = 'Clear';
  clearWallpaper.onclick = () => {
    prefs.wallpaper = '';
    save();
    applyTheme();
  };
  wallpaperRow.append(wallpaper, clearWallpaper);
  root.append(wallpaperRow);
}
async function json(url, options = {}, onRequestProgress = null) {
  const headers = new Headers(options.headers || {});
  const csrf = sessionStorage.getItem(csrfKey);
  if (csrf) headers.set('x-csrf-token', csrf);
  const r = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  onRequestProgress?.(`HTTP ${r.status} response received`);
  if (r.status === 401) {
    showLogin();
    throw new Error('Sign in required');
  }
  if (!r.ok) {
    const body = await r.text();
    let message = body;
    try {
      const payload = JSON.parse(body);
      if (typeof payload.error === 'string') message = payload.error;
    } catch {
      // Some proxy and static-server errors are plain text; keep those messages readable.
    }
    const error = new Error(message || `Request failed (${r.status})`);
    error.status = r.status;
    throw error;
  }
  const payload = await r.json();
  onRequestProgress?.('response decoded');
  return payload;
}

async function optionalJson(url, fallback, options = {}) {
  try {
    return await json(url, options);
  } catch (error) {
    // A normal family/guest account may legitimately have no permission for Apps or a plugin
    // page. That must not make the entire Home workspace look offline.
    if (error.status === 403 || error.status === 404) return fallback;
    throw error;
  }
}

async function dashboardApps() {
  try {
    appsUnavailable = false;
    return await json('/api/v1/plugins/apps.core/operations/list', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
  } catch (error) {
    if (error.status === 403 || error.status === 404) {
      appsUnavailable = true;
      return [];
    }
    throw error;
  }
}

async function refresh() {
  setServerBloomState('loading');
  try {
    const [health, plugins, performance, ui, apps, editorStatus] = await Promise.all([
      json('/api/v1/health'),
      json('/api/v1/plugins'),
      json('/api/v1/performance'),
      optionalJson('/api/v1/ui/contributions', []),
      dashboardApps(),
      optionalJson('/api/v1/openvscode/status', { ready: false, reason: 'unavailable' }),
    ]);
    openVsCodeReadiness = editorStatus;
    pluginUi = ui;
    visiblePluginIds = new Set(plugins.map((plugin) => plugin.id));
    finishPluginVisibilityReady();
    installedApps = apps.filter((app) => app.enabled);
    latestDashboard = { health, plugins, performance };
    setServerBloomState('online');
    document.querySelector('#server-status').textContent = 'Server online';
    document.querySelector('#server-meta').textContent =
      `${health.platform.os} · ${health.platform.architecture} · ${plugins.length} plugin${plugins.length === 1 ? '' : 's'}`;
    renderApps(apps);
    renderWidgets(health, plugins, performance);
    renderPluginTools();
  } catch (e) {
    if (visiblePluginIds === null) finishPluginVisibilityReady();
    setServerBloomState('offline');
    document.querySelector('#server-status').textContent = 'Daemon unavailable';
    document.querySelector('#server-meta').textContent = e.message;
    const message = document.createElement('div');
    message.className = 'dashboard-error';
    const title = document.createElement('strong');
    title.textContent = 'Dashboard data could not be loaded.';
    const detail = document.createElement('span');
    detail.textContent = 'Check your connection, then try again.';
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.className = 'soft-button';
    retry.textContent = 'Try again';
    retry.onclick = refresh;
    message.append(title, detail, retry);
    document.querySelector('#apps').replaceChildren(message);
    document.querySelector('#widgets').replaceChildren();
  }
}
function renderApps(apps) {
  const root = document.querySelector('#apps');
  const add = document.querySelector('[data-action="add-app"]');
  // Launcher creation is an administrative catalogue action.  App-specific ACLs may grant a
  // household user visibility/opening rights, but must not leave a misleading create control in
  // their dashboard (the API independently enforces this too).
  add.hidden = appsUnavailable || !currentSubject?.roles?.includes('administrator');
  root.replaceChildren();
  const enabled = apps.filter((app) => app.enabled);
  if (!enabled.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-app';
    const title = document.createElement('strong');
    title.textContent = appsUnavailable
      ? 'Applications are not available for this account.'
      : 'No applications installed yet.';
    const description = document.createElement('div');
    description.className = 'app-sub';
    description.textContent = appsUnavailable
      ? 'Ask an administrator to grant app access if you need it.'
      : 'Add an application launcher from an authorized app runtime.';
    empty.append(title, description);
    root.append(empty);
    return;
  }
  for (const app of enabled) {
    const card = document.createElement('article');
    card.className = 'app-card';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = (app.icon || app.name).slice(0, 1).toUpperCase();
    const details = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'app-name';
    name.textContent = app.name;
    const status = document.createElement('div');
    status.className = 'app-sub';
    status.textContent = app.embed_url ? 'Open or embed application' : 'Open application';
    details.append(name, status);
    const actions = document.createElement('div');
    actions.className = 'app-actions';
    const open = document.createElement('button');
    open.type = 'button';
    open.className = 'link-button';
    open.textContent = 'Open';
    open.onclick = () => openApplication(app);
    actions.append(open);
    if (app.embed_url) {
      const embed = document.createElement('button');
      embed.className = 'link-button';
      embed.type = 'button';
      embed.textContent = 'Embed';
      embed.onclick = () => openEmbeddedApp(app);
      actions.append(embed);
    }
    card.append(icon, details, actions);
    root.append(card);
  }
}

async function requestAppOpen(app) {
  return await json(`/api/v1/apps/${encodeURIComponent(app.id)}/open`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  });
}

function submitAppHandoff(targetWindow, redemptionUrl, handoff) {
  const destination = new URL(redemptionUrl, window.location.href);
  if (destination.protocol !== 'https:') throw new Error('Node redemption requires HTTPS.');
  const doc = targetWindow.document;
  doc.open();
  doc.write(
    '<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Opening app…</title><body></body>',
  );
  doc.close();
  const form = doc.createElement('form');
  form.method = 'post';
  form.action = destination.href;
  const payload = doc.createElement('input');
  payload.type = 'hidden';
  payload.name = 'handoff';
  payload.value = JSON.stringify(handoff);
  form.append(payload);
  doc.body.append(form);
  targetWindow.opener = null;
  form.submit();
}

async function openApplication(app) {
  const destination = window.open('about:blank', '_blank');
  if (destination) destination.opener = null;
  try {
    const result = await requestAppOpen(app);
    if (result.mode === 'handoff') {
      submitAppHandoff(destination || window, result.redemption_url, result.handoff);
      return;
    }
    const targetUrl = new URL(result.url, window.location.href);
    if (!['http:', 'https:'].includes(targetUrl.protocol)) throw new Error('Unsupported app URL.');
    if (destination) destination.location.replace(targetUrl.href);
    else window.location.assign(targetUrl.href);
  } catch (error) {
    destination?.close();
    toast(errorMessage(error, 'Could not open this application.'));
  }
}

async function openEmbeddedApp(app) {
  const dialog = document.querySelector('#embed-app-dialog');
  document.querySelector('#embed-app-title').textContent = app.name;
  const frame = document.querySelector('#embed-app-frame');
  try {
    const result = await requestAppOpen(app);
    if (result.mode === 'handoff') {
      toast('This application is hosted on another node and will open in a new tab.');
      const destination = window.open('about:blank', '_blank');
      if (destination) submitAppHandoff(destination, result.redemption_url, result.handoff);
      else submitAppHandoff(window, result.redemption_url, result.handoff);
      return;
    }
    const embedUrl = new URL(app.embed_url, window.location.href);
    if (!['http:', 'https:'].includes(embedUrl.protocol)) throw new Error('Unsupported embed URL.');
    frame.src = embedUrl.href;
    dialog.showModal();
  } catch (error) {
    toast(errorMessage(error, 'Could not open this application.'));
  }
}
document.querySelector('#embed-app-dialog').addEventListener('close', () => {
  document.querySelector('#embed-app-frame').src = 'about:blank';
});
document.querySelector('[data-action="close-embed-app"]').onclick = () =>
  document.querySelector('#embed-app-dialog').close();
function renderWidgets(health, plugins, performance) {
  const data = {
    platform: ['Platform', health.platform.os, health.platform.architecture],
    plugins: ['Plugins', String(plugins.length), 'Loaded by the core runtime'],
    performance: [
      'Core budget',
      `< ${performance.budget.daemon_idle_rss_mib} MiB RAM`,
      `${performance.background_metric_pollers} idle metric pollers`,
    ],
    security: ['Security', 'Policy API', 'Server-side enforcement'],
    filesystem: ['SnapshotFS', health.platform.snapshot_fs, 'Required system filesystem'],
  };
  const root = document.querySelector('#widgets');
  root.innerHTML = '';
  const visibleWidgets = prefs.widgetOrder.filter((id) => prefs.widgetVisibility[id] !== false);
  if (!visibleWidgets.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-app';
    empty.textContent = 'No dashboard widgets selected. Use Customize to show one.';
    root.append(empty);
  }
  for (const id of visibleWidgets) {
    const [label, value, detail] = data[id];
    const el = document.createElement('article');
    el.className = 'widget';
    el.draggable = true;
    el.dataset.id = id;
    el.innerHTML = `<div class="widget-label">${label}</div><div class="widget-value">${value}</div><div class="widget-detail">${detail}</div>`;
    root.append(el);
  }
  wireDrag();
}
function wireDrag() {
  let dragging;
  document.querySelectorAll('.widget').forEach((el) => {
    el.addEventListener('dragstart', () => {
      dragging = el;
      el.classList.add('dragging');
    });
    el.addEventListener('dragend', () => {
      el.classList.remove('dragging');
      prefs.widgetOrder = [...document.querySelectorAll('.widget')].map((x) => x.dataset.id);
      save();
    });
    el.addEventListener('dragover', (e) => {
      e.preventDefault();
      if (!dragging || dragging === el) return;
      const box = el.getBoundingClientRect();
      const after = e.clientY > box.top + box.height / 2;
      el.parentNode.insertBefore(dragging, after ? el.nextSibling : el);
    });
  });
}
document.querySelector('[data-action="customize"]').onclick = () => {
  renderSettings(false, undefined, false);
  renderSettings(true, document.querySelector('#customize-theme'));
  selectCustomizeTab('layout');
  document.querySelector('#customize-dialog').showModal();
};
function selectCustomizeTab(name) {
  document.querySelectorAll('[data-customize-tab]').forEach((tab) => {
    const selected = tab.dataset.customizeTab === name;
    tab.classList.toggle('active', selected);
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll('[data-customize-section]').forEach((section) => {
    section.hidden = section.dataset.customizeSection !== name;
  });
}
document.querySelectorAll('[data-customize-tab]').forEach((tab) => {
  tab.onclick = () => selectCustomizeTab(tab.dataset.customizeTab);
  tab.onkeydown = (event) => {
    const tabs = [...document.querySelectorAll('[data-customize-tab]')];
    const index = tabs.indexOf(tab);
    const destination = tabDestination(index, tabs.length, event.key);
    if (destination === undefined) return;
    event.preventDefault();
    const next = tabs[destination];
    selectCustomizeTab(next.dataset.customizeTab);
    next.focus();
  };
});
document.querySelector('[data-action="reset-customization"]').onclick = () => {
  if (!window.confirm('Reset your navigation, dashboard widgets, and theme to their defaults?')) {
    return;
  }
  prefs.nav = Object.fromEntries(navDefaults.map(([id]) => [id, true]));
  prefs.navOrder = navDefaults.map(([id]) => id);
  prefs.widgetOrder = ['platform', 'plugins', 'performance', 'security', 'filesystem'];
  prefs.widgetVisibility = Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));
  prefs.theme = 'light';
  prefs.accent = 'violet';
  prefs.motion = 'full';
  save();
  applyTheme();
  renderNav();
  renderSettings(false, undefined, false);
  if (latestDashboard) {
    renderWidgets(latestDashboard.health, latestDashboard.plugins, latestDashboard.performance);
  }
  toast('Personalization reset');
};
document.querySelector('#refresh').onclick = refresh;
document.querySelector('[data-action="theme"]').onclick = () => {
  prefs.theme = prefs.theme === 'dark' ? 'light' : 'dark';
  save();
  applyTheme();
  toast(`${prefs.theme[0].toUpperCase() + prefs.theme.slice(1)} theme enabled`);
};
function commandEntries() {
  const entries = orderedNavDefaults()
    .filter(([id]) => prefs.nav[id] && defaultNavIsAvailable(id))
    .map(([id, iconName, label]) => ({
      kind: 'Page',
      icon: iconName,
      label,
      detail: 'HomeKhelper workspace',
      open: () => selectView(id, label),
    }));
  for (const app of installedApps) {
    entries.push({
      kind: 'App',
      icon: (app.icon || app.name).slice(0, 1).toUpperCase(),
      label: app.name,
      detail: app.embed_url ? 'Open or embed application' : 'Open application',
      open: () => openApplication(app),
    });
  }
  for (const [plugin, item] of pluginUi) {
    if (item.type !== 'page' && item.type !== 'workspace_page') continue;
    entries.push({
      kind: 'Plugin',
      icon: 'plug',
      label: item.title,
      detail: item.workspace_title || plugin,
      open: () => selectPluginPage(plugin, item.title),
    });
  }
  // The mobile bar intentionally keeps only primary pages visible. Its More button
  // opens this palette, so personal and account actions stay reachable on touch screens.
  entries.push(
    {
      kind: 'Workspace',
      icon: 'sliders',
      label: 'Customize',
      detail: 'Personal layout and theme',
      open: () => document.querySelector('[data-action="customize"]').click(),
    },
    {
      kind: 'Workspace',
      icon: prefs.theme === 'dark' ? 'sun' : 'moon',
      label: prefs.theme === 'dark' ? 'Use light theme' : 'Use dark theme',
      detail: 'Personal appearance',
      open: () => document.querySelector('[data-action="theme"]').click(),
    },
    {
      kind: 'Account',
      icon: 'grid',
      label: 'Account',
      detail: currentSubject?.username || 'Signed-in account',
      open: openAccountMenu,
    },
  );
  if (currentSubject?.roles?.includes('administrator')) {
    entries.push({
      kind: 'Workspace',
      icon: 'settings',
      label: 'Server settings',
      detail: 'Users, access, extensions, and audit',
      open: () => document.querySelector('[data-action="settings"]').click(),
    });
  }
  return entries;
}

function filteredCommandEntries() {
  const query = document.querySelector('#command-query').value.trim().toLocaleLowerCase();
  return commandEntries().filter((entry) => {
    if (!query) return true;
    return `${entry.label} ${entry.detail} ${entry.kind}`.toLocaleLowerCase().includes(query);
  });
}

function renderCommandResults() {
  const root = document.querySelector('#command-results');
  const entries = filteredCommandEntries();
  commandSelection = Math.min(commandSelection, Math.max(0, entries.length - 1));
  root.replaceChildren();
  if (!entries.length) {
    const empty = document.createElement('p');
    empty.className = 'command-empty';
    empty.textContent = 'No apps, pages, or installed plugins match this search.';
    root.append(empty);
    document.querySelector('#command-query').setAttribute('aria-activedescendant', '');
    return entries;
  }
  entries.forEach((entry, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'command-result' + (index === commandSelection ? ' selected' : '');
    button.setAttribute('role', 'option');
    button.setAttribute('aria-selected', String(index === commandSelection));
    button.id = `command-result-${index}`;
    const iconWrap = document.createElement('span');
    iconWrap.className = 'command-icon';
    if (icons[entry.icon]) iconWrap.append(icon(entry.icon));
    else iconWrap.textContent = entry.icon;
    const text = document.createElement('span');
    const label = document.createElement('strong');
    label.textContent = entry.label;
    const detail = document.createElement('small');
    detail.textContent = `${entry.kind} · ${entry.detail}`;
    text.append(label, detail);
    button.append(iconWrap, text);
    button.onclick = () => openCommandEntry(entry);
    button.onmousemove = () => {
      if (commandSelection !== index) {
        commandSelection = index;
        renderCommandResults();
      }
    };
    root.append(button);
  });
  if (document.querySelector('#command-dialog').open) {
    document
      .querySelector('#command-query')
      .setAttribute('aria-activedescendant', `command-result-${commandSelection}`);
  }
  return entries;
}

function openCommandEntry(entry) {
  document.querySelector('#command-dialog').close();
  entry.open();
}

function openCommandPalette() {
  const dialog = document.querySelector('#command-dialog');
  if (!dialog.open) dialog.showModal();
  const query = document.querySelector('#command-query');
  query.value = '';
  commandSelection = 0;
  renderCommandResults();
  const selected = document.querySelector(`#command-result-${commandSelection}`);
  query.setAttribute('aria-activedescendant', selected?.id || '');
  query.focus();
}

document.querySelector('[data-action="search"]').onclick = openCommandPalette;
document.querySelector('#mobile-more').onclick = openCommandPalette;
document.querySelector('#command-query').oninput = () => {
  commandSelection = 0;
  renderCommandResults();
};
document.querySelector('#command-query').onkeydown = (event) => {
  const entries = filteredCommandEntries();
  if (event.key === 'ArrowDown') {
    event.preventDefault();
    commandSelection = Math.min(commandSelection + 1, Math.max(0, entries.length - 1));
    renderCommandResults();
  } else if (event.key === 'ArrowUp') {
    event.preventDefault();
    commandSelection = Math.max(commandSelection - 1, 0);
    renderCommandResults();
  } else if (event.key === 'Enter' && entries[commandSelection]) {
    event.preventDefault();
    openCommandEntry(entries[commandSelection]);
  }
};
document.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLocaleLowerCase() === 'k') {
    event.preventDefault();
    openCommandPalette();
  }
});
function openAppDialog(app = null) {
  const dialog = document.querySelector('#add-app-dialog');
  const form = document.querySelector('#add-app-form');
  document.querySelector('#add-app-error').hidden = true;
  form.reset();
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
  dialog.showModal();
}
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
    document.querySelector('#add-app-dialog').close();
    toast('Application launcher saved');
    await refresh();
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The application launcher could not be saved.');
    error.hidden = false;
  }
};
function selectSettingsTab(name) {
  document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
    const selected = tab.dataset.settingsTab === name;
    tab.classList.toggle('active', selected);
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll('[data-settings-section]').forEach((section) => {
    section.hidden = section.dataset.settingsSection !== name;
  });
}
document.querySelectorAll('[data-settings-tab]').forEach((tab) => {
  tab.onclick = () => selectSettingsTab(tab.dataset.settingsTab);
  tab.onkeydown = (event) => {
    const tabs = [...document.querySelectorAll('[data-settings-tab]')];
    const index = tabs.indexOf(tab);
    const destination = tabDestination(index, tabs.length, event.key);
    if (destination === undefined) return;
    event.preventDefault();
    const next = tabs[destination];
    selectSettingsTab(next.dataset.settingsTab);
    next.focus();
  };
});
async function renderServerPower(root) {
  root.replaceChildren();
  const nodeMode = visiblePluginIds?.has('nodes.core');
  if (!nodeMode && !visiblePluginIds?.has('system.core')) return;

  const section = document.createElement('section');
  section.className = 'settings-card';
  const title = document.createElement('h2');
  title.textContent = 'Power management';
  const description = document.createElement('p');
  description.textContent = nodeMode
    ? 'Restart or shut down an enrolled node with a configured secure transport.'
    : 'Restart or shut down the HomeKhelper host.';
  section.append(title, description);

  if (nodeMode) {
    let status;
    try {
      status = await pluginOperation('nodes.core', 'status', {});
    } catch (error) {
      const notice = document.createElement('p');
      notice.className = 'ui-alert';
      notice.textContent = errorMessage(error, 'Node power controls are unavailable.');
      section.append(notice);
      root.append(section);
      return;
    }

    const peers = Array.isArray(status?.peers) ? status.peers : [];
    const transports = Array.isArray(status?.transports) ? status.transports : [];
    const configuredTransports = new Set(
      transports
        .filter((transport) => transport?.configured === true && transport?.revoked !== true)
        .map((transport) => transport.node_id)
        .filter((nodeId) => typeof nodeId === 'string' && nodeId.length > 0),
    );
    const localNodeId = status?.configuration?.local_node_id;
    const targets = peers.filter(
      (peer) =>
        typeof peer?.node_id === 'string' &&
        peer.node_id.length > 0 &&
        peer.node_id !== localNodeId &&
        peer.revoked !== true &&
        configuredTransports.has(peer.node_id),
    );

    if (!targets.length) {
      const notice = document.createElement('p');
      notice.className = 'hint';
      notice.textContent = 'No enrolled node has an active configured transport.';
      section.append(notice);
      root.append(section);
      return;
    }

    const targetLabel = document.createElement('label');
    targetLabel.textContent = 'Target node';
    const targetSelect = document.createElement('select');
    targetSelect.className = 'ui-input';
    targetSelect.setAttribute('aria-label', 'Target node');
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'Choose a node';
    targetSelect.append(placeholder);
    for (const peer of targets) {
      const option = document.createElement('option');
      option.value = peer.node_id;
      option.textContent = peer.node_id;
      targetSelect.append(option);
    }
    targetLabel.append(targetSelect);

    const controls = document.createElement('div');
    controls.className = 'ui-inline';
    const actions = [
      ['remote_reboot', 'Restart node', 'REBOOT NODE', 'power.reboot', 'reboot'],
      ['remote_shutdown', 'Shut down node', 'SHUT DOWN NODE', 'power.shutdown', 'poweroff'],
    ];
    for (const [operation, label, confirmationPrefix, capability, scheduledAction] of actions) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className =
        operation === 'remote_shutdown' ? 'ui-button ui-button--danger' : 'ui-button';
      button.textContent = label;
      button.disabled = true;
      button.dataset.requiredCapability = capability;
      button.onclick = async () => {
        const nodeId = targetSelect.value;
        if (!targets.some((peer) => peer.node_id === nodeId)) {
          toast('Choose an enrolled node with a configured transport.');
          return;
        }
        const confirmation = `${confirmationPrefix} ${nodeId}`;
        const typed = window.prompt(`Type ${confirmation} to continue:`, '');
        if (typed !== confirmation) {
          if (typed !== null) toast('Confirmation did not match; no action was sent.');
          return;
        }

        button.disabled = true;
        try {
          const requestId =
            typeof crypto.randomUUID === 'function'
              ? crypto.randomUUID()
              : (() => {
                  const bytes = crypto.getRandomValues(new Uint8Array(16));
                  bytes[6] = (bytes[6] & 0x0f) | 0x40;
                  bytes[8] = (bytes[8] & 0x3f) | 0x80;
                  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0'));
                  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10).join('')}`;
                })();
          await pluginOperation('nodes.core', operation, {
            node_id: nodeId,
            request_id: requestId,
            confirmation,
          });
          toast(`${nodeId}: ${scheduledAction === 'reboot' ? 'restart' : 'shutdown'} scheduled`);
        } catch (error) {
          toast(errorMessage(error, `${label} was denied or could not be scheduled.`));
        } finally {
          button.disabled = false;
        }
      };
      controls.append(button);
    }
    targetSelect.onchange = () => {
      for (const button of controls.children) button.disabled = !targetSelect.value;
    };
    section.append(targetLabel, controls);
    root.append(section);
    return;
  }

  let descriptors;
  try {
    descriptors = await json('/api/v1/plugins/system.core/operations');
  } catch (error) {
    const notice = document.createElement('p');
    notice.className = 'ui-alert';
    notice.textContent = errorMessage(error, 'Power controls are unavailable.');
    section.append(notice);
    root.append(section);
    return;
  }

  const capabilities = new Map(
    (Array.isArray(descriptors) ? descriptors : []).map(({ operation }) => [
      operation?.id,
      operation?.capability,
    ]),
  );
  const actions = [
    ['reboot', 'Restart server', 'REBOOT THIS HOST', 'power.reboot'],
    ['poweroff', 'Shut down server', 'POWER OFF THIS HOST', 'power.shutdown'],
  ].filter(([operation, , , capability]) => capabilities.get(operation) === capability);
  if (!actions.length) {
    const unavailable = document.createElement('p');
    unavailable.className = 'hint';
    unavailable.textContent = 'Power controls are disabled for this server.';
    section.append(unavailable);
    root.append(section);
    return;
  }

  const controls = document.createElement('div');
  controls.className = 'ui-inline';
  for (const [operation, label, confirmation, capability] of actions) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = operation === 'poweroff' ? 'ui-button ui-button--danger' : 'ui-button';
    button.textContent = label;
    button.onclick = async () => {
      const typed = window.prompt(`Type ${confirmation} to continue:`, '');
      if (typed !== confirmation) {
        if (typed !== null) toast('Confirmation did not match; no action was sent.');
        return;
      }
      button.disabled = true;
      try {
        await pluginOperation('system.core', operation, { confirmation });
        toast(operation === 'reboot' ? 'Server restart scheduled' : 'Server shutdown scheduled');
      } catch (error) {
        toast(errorMessage(error, `${label} was denied or could not be scheduled.`));
        button.disabled = false;
      }
    };
    button.dataset.requiredCapability = capability;
    controls.append(button);
  }
  section.append(controls);
  root.append(section);
}

function renderSettingsSectionFailure(root, label, error) {
  root.replaceChildren();
  const notice = document.createElement('p');
  notice.className = error?.status === 403 ? 'hint' : 'ui-alert';
  notice.textContent =
    error?.status === 403
      ? `You do not have permission to manage ${label}.`
      : `${label} could not be loaded: ${errorMessage(error, 'Request failed.')}`;
  root.append(notice);
}

async function loadSettingsSection(root, label, load, render) {
  try {
    render(await load());
  } catch (error) {
    renderSettingsSectionFailure(root, label, error);
  }
}

document.querySelector('[data-action="settings"]').onclick = async () => {
  const root = document.querySelector('#server-settings');
  const powerRoot = document.querySelector('#server-power');
  const usersRoot = document.querySelector('#server-users');
  const groupsRoot = document.querySelector('#server-groups');
  const aclRoot = document.querySelector('#server-acl');
  const auditRoot = document.querySelector('#server-audit');
  const tokenRoot = document.querySelector('#server-api-token');
  const pluginsRoot = document.querySelector('#server-plugins');
  const generationsRoot = document.querySelector('#server-generations');
  const themeRoot = document.querySelector('#server-theme');
  const appsRoot = document.querySelector('#server-apps');
  const networkRoot = document.querySelector('#server-network');
  const oidcProviderRoot = document.querySelector('#server-oidc-provider');
  const securityRoot = document.querySelector('#server-security');
  powerRoot.replaceChildren();
  const isAdministrator = currentSubject?.roles?.includes('administrator') === true;
  document.querySelector('[data-settings-tab="security"]').hidden = !isAdministrator;
  root.textContent = 'Loading server information…';
  usersRoot.replaceChildren();
  groupsRoot.replaceChildren();
  aclRoot.replaceChildren();
  auditRoot.replaceChildren();
  pluginsRoot.replaceChildren();
  generationsRoot.replaceChildren();
  themeRoot.replaceChildren();
  appsRoot.replaceChildren();
  networkRoot.replaceChildren();
  oidcProviderRoot.replaceChildren();
  securityRoot.replaceChildren();
  const globalThemeNotice = document.createElement('p');
  globalThemeNotice.className = 'ui-alert';
  globalThemeNotice.textContent =
    'Import a data-only JSON theme package. CSS, scripts and remote resources are intentionally rejected.';
  const importInput = document.createElement('input');
  importInput.type = 'file';
  importInput.className = 'ui-file-input';
  importInput.accept = 'application/json,.json,.hktheme';
  importInput.onchange = async () => {
    const file = importInput.files?.[0];
    if (!file) return;
    if (file.size > 1024 * 1024) {
      toast('Theme package must be 1 MiB or smaller.');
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
      document.querySelector('[data-action="settings"]').click();
      selectSettingsTab('theme');
    } catch (error) {
      toast(errorMessage(error, 'Theme package could not be imported.'));
    }
  };
  themeRoot.append(globalThemeNotice, importInput);
  try {
    const packages = await json('/api/v1/themes/global');
    for (const packageData of packages) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      const details = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = packageData.name;
      const identifier = document.createElement('span');
      identifier.textContent = packageData.id;
      details.append(name, identifier);
      row.append(details, document.createTextNode('Available'));
      themeRoot.append(row);
    }
  } catch (error) {
    themeRoot.append(document.createTextNode(errorMessage(error, 'Could not load global themes.')));
  }
  renderApiToken(tokenRoot);
  selectSettingsTab('overview');
  document.querySelector('#server-settings-dialog').showModal();
  await renderServerPower(powerRoot);
  try {
    const health = await json('/api/v1/health');
    root.innerHTML = `<div class="setting-row"><span>Platform</span><strong>${health.platform.os} · ${health.platform.architecture}</strong></div><div class="setting-row"><span>Secret store</span><strong>${health.platform.secret_store}</strong></div><div class="setting-row"><span>Snapshot filesystem</span><strong>${health.platform.snapshot_fs}</strong></div>`;
    await renderPasskeyRegistration(root);
    renderHostFilesystemElevation(root);
  } catch (error) {
    root.textContent = error.message;
  }
  await refreshServerDirectory();
  await Promise.all([
    loadSettingsSection(
      aclRoot,
      'access rules',
      () => json('/api/v1/policy/rules'),
      renderAclRules,
    ),
    loadSettingsSection(auditRoot, 'audit log', () => json('/api/v1/audit'), renderAuditLog),
    loadSettingsSection(
      pluginsRoot,
      'plugin management',
      () => json('/api/v1/plugins/external'),
      (plugins) => renderExternalPlugins(pluginsRoot, plugins),
    ),
    loadSettingsSection(
      generationsRoot,
      'generation management',
      () => json('/api/v1/generations/jobs'),
      (jobs) => renderGenerationJobs(generationsRoot, jobs),
    ),
    loadSettingsSection(
      appsRoot,
      'application management',
      () => renderServerApps(appsRoot),
      () => {},
    ),
    loadSettingsSection(
      networkRoot,
      'network provider settings',
      () => renderServerNetwork(networkRoot),
      () => {},
    ),
    loadSettingsSection(
      oidcProviderRoot,
      'OIDC provider settings',
      () => renderOidcProvider(oidcProviderRoot),
      () => {},
    ),
  ]);
  if (isAdministrator) await renderHostAccessPolicy(securityRoot);
};

async function renderHostAccessPolicy(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Sensitive file access';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Set how long a verified elevation lasts and whether a passkey is required for protected system files.';
  heading.append(title, description);
  root.append(heading);

  const form = document.createElement('form');
  form.className = 'settings-create-form';
  const ttl = ui.textField('Elevation duration (seconds)', 'elevation_ttl_seconds', {
    type: 'number',
    value: '300',
    required: true,
  });
  const ttlInput = ttl.querySelector('input');
  ttlInput.min = '30';
  ttlInput.max = '900';
  ttlInput.step = '1';

  const factorRow = document.createElement('label');
  factorRow.className = 'setting-row setting-row--control';
  const factorLabel = document.createElement('span');
  factorLabel.textContent = 'Require passkey verification';
  const factor = document.createElement('input');
  factor.type = 'checkbox';
  factor.name = 'require_second_factor';
  factorRow.append(factorLabel, factor);

  const verifierStatus = document.createElement('p');
  verifierStatus.className = 'hint';
  verifierStatus.setAttribute('role', 'status');
  const warning = ui.alert(
    'When required, elevation stays unavailable until a passkey is registered and the server can verify it.',
    { variant: 'warning', icon: 'info' },
  );
  const feedback = document.createElement('p');
  feedback.className = 'hint';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;
  const submit = ui.button('Save security policy', { type: 'submit', variant: 'primary' });
  form.append(ttl, factorRow, warning, verifierStatus, feedback, submit);
  root.append(form);

  const load = async () => {
    const policy = await json('/api/v1/server/settings/host-access');
    ttlInput.value = String(policy.elevation_ttl_seconds);
    factor.checked = policy.require_second_factor === true;
    verifierStatus.textContent = policy.passkey_verifier_configured
      ? 'A passkey verifier is configured on this server.'
      : 'No passkey verifier is configured on this server.';
    return policy;
  };
  try {
    await load();
  } catch (error) {
    form.querySelectorAll('input, button').forEach((control) => (control.disabled = true));
    feedback.textContent = errorMessage(error, 'Could not load the security policy.');
    feedback.hidden = false;
    return;
  }
  form.onsubmit = async (event) => {
    event.preventDefault();
    feedback.hidden = true;
    submit.disabled = true;
    try {
      const policy = await json('/api/v1/server/settings/host-access', {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          elevation_ttl_seconds: Number(ttlInput.value),
          require_second_factor: factor.checked,
        }),
      });
      ttlInput.value = String(policy.elevation_ttl_seconds);
      factor.checked = policy.require_second_factor === true;
      verifierStatus.textContent = policy.passkey_verifier_configured
        ? 'A passkey verifier is configured on this server.'
        : 'No passkey verifier is configured on this server.';
      feedback.textContent = 'Security policy saved.';
      feedback.hidden = false;
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Security policy could not be saved.');
      feedback.hidden = false;
    } finally {
      submit.disabled = false;
    }
  };
}

async function renderOidcProvider(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'OIDC provider';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Register relying parties for HomeKhelper local accounts. Each user must explicitly consent before a client receives an authorization code.';
  heading.append(title);
  root.append(heading, description);
  let clients;
  try {
    clients = await json('/api/v1/oidc/provider/clients');
  } catch (error) {
    const unavailable = document.createElement('p');
    unavailable.className = 'hint';
    unavailable.textContent =
      'The local OIDC provider is not enabled for this server. Configure an HTTPS issuer before registering clients.';
    root.append(unavailable);
    return;
  }
  const create = document.createElement('div');
  create.className = 'settings-list settings-create-form';
  const name = document.createElement('input');
  name.className = 'ui-field-control';
  name.placeholder = 'Client name';
  name.maxLength = 128;
  const clientId = document.createElement('input');
  clientId.className = 'ui-field-control';
  clientId.placeholder = 'Client ID';
  clientId.maxLength = 128;
  const redirect = document.createElement('input');
  redirect.className = 'ui-field-control';
  redirect.placeholder = 'HTTPS redirect URI';
  redirect.type = 'url';
  const add = settingsLaunchButton('Register client', async () => {
    const id = clientId.value.trim();
    const redirectUri = redirect.value.trim();
    if (!id || !name.value.trim() || !redirectUri) {
      toast('Client name, ID, and redirect URI are required.');
      return;
    }
    add.disabled = true;
    try {
      await json('/api/v1/oidc/provider/clients', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          id,
          name: name.value.trim(),
          redirect_uris: [redirectUri],
          allowed_scopes: ['openid', 'profile'],
        }),
      });
      toast('OIDC client registered.');
      await renderOidcProvider(root);
    } catch (error) {
      toast(errorMessage(error, 'OIDC client was rejected.'));
    } finally {
      add.disabled = false;
    }
  });
  create.append(name, clientId, redirect, add);
  root.append(create);
  if (!clients.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No relying parties are registered.';
    root.append(empty);
    return;
  }
  for (const client of clients) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const label = document.createElement('strong');
    label.textContent = client.name;
    const metadata = document.createElement('span');
    metadata.textContent = `${client.id} · ${[...client.redirect_uris].join(', ')}`;
    details.append(label, metadata);
    const remove = settingsLaunchButton('Remove', async () => {
      remove.disabled = true;
      try {
        await json(`/api/v1/oidc/provider/clients/${encodeURIComponent(client.id)}`, {
          method: 'DELETE',
        });
        toast('OIDC client and outstanding consent removed.');
        await renderOidcProvider(root);
      } catch (error) {
        remove.disabled = false;
        toast(errorMessage(error, 'OIDC client could not be removed.'));
      }
    });
    remove.classList.add('danger-button');
    row.append(details, remove);
    root.append(row);
  }
}

function renderExternalPlugins(root, plugins) {
  if (!plugins.length) return;
  const heading = document.createElement('h3');
  heading.textContent = 'Generation plugins';
  root.append(heading);
  for (const plugin of plugins) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = plugin.name;
    const description = document.createElement('span');
    const dependencies = Array.isArray(plugin.dependencies) ? plugin.dependencies : [];
    const enabledDependents = Array.isArray(plugin.enabled_dependents)
      ? plugin.enabled_dependents
      : [];
    const state = plugin.loaded
      ? 'loaded'
      : plugin.enabled
        ? 'enabled · waiting for dependencies'
        : 'unloaded';
    const dependencySummary = dependencies.length
      ? ` · requires ${dependencies.join(', ')}${plugin.dependencies_ready ? '' : ' (not ready)'}`
      : '';
    const dependentSummary = enabledDependents.length
      ? ` · required by ${enabledDependents.join(', ')}`
      : '';
    description.textContent = `${plugin.id} · ${plugin.kind} · v${plugin.version} · ${state}${dependencySummary}${dependentSummary}`;
    details.append(name, description);
    const button = document.createElement('button');
    button.className =
      plugin.enabled && plugin.loaded
        ? 'ui-button ui-button--ghost'
        : 'ui-button ui-button--primary';
    button.type = 'button';
    button.textContent =
      plugin.enabled && plugin.loaded ? 'Disable' : plugin.enabled ? 'Retry load' : 'Enable';
    const blockedByDependency =
      !plugin.loaded && dependencies.length > 0 && !plugin.dependencies_ready;
    const blockedByDependent = plugin.enabled && enabledDependents.length > 0;
    button.disabled = Boolean(blockedByDependency || blockedByDependent);
    if (blockedByDependency) {
      button.title = `Enable its dependencies first: ${dependencies.join(', ')}`;
    } else if (blockedByDependent) {
      button.title = `Enabled plugins depend on this plugin: ${enabledDependents.join(', ')}`;
    }
    button.onclick = async () => {
      button.disabled = true;
      try {
        await json(`/api/v1/plugins/${encodeURIComponent(plugin.id)}/enabled`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ enabled: !(plugin.enabled && plugin.loaded) }),
        });
        toast(`${plugin.name} ${plugin.enabled ? 'disabled' : 'enabled'}.`);
        const updated = await json('/api/v1/plugins/external');
        root.replaceChildren();
        renderExternalPlugins(root, updated);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Plugin lifecycle change failed.'));
        button.disabled = false;
      }
    };
    row.append(details, button);
    root.append(row);
  }
}

function bytesToBase64(bytes) {
  let output = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    output += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(output);
}

function pendingPluginInstallJobs() {
  try {
    const stored = JSON.parse(sessionStorage.getItem('homekhelper.pendingPluginInstall') || 'null');
    const jobs = Array.isArray(stored) ? stored : stored ? [stored] : [];
    return jobs.filter((job) => job && typeof job.id === 'string');
  } catch {
    return [];
  }
}

function rememberPendingPluginInstall(job) {
  try {
    const jobs = pendingPluginInstallJobs().filter((entry) => entry.id !== job.id);
    jobs.push(job);
    sessionStorage.setItem('homekhelper.pendingPluginInstall', JSON.stringify(jobs.slice(-32)));
    return true;
  } catch {
    // Browser storage can be disabled by privacy settings or quota. It must not block a
    // server-side generation request; the daemon remains the source of job status.
    return false;
  }
}

function forgetPendingPluginInstall(jobId) {
  try {
    const jobs = pendingPluginInstallJobs().filter((job) => job.id !== jobId);
    if (jobs.length) {
      sessionStorage.setItem('homekhelper.pendingPluginInstall', JSON.stringify(jobs));
    } else {
      sessionStorage.removeItem('homekhelper.pendingPluginInstall');
    }
  } catch {
    // Job completion is already persisted by the daemon; browser cleanup is best effort.
  }
}

function isTerminalGenerationJob(job) {
  return Boolean(job && ['completed', 'failed'].includes(job.state));
}

function isActiveGenerationJob(job) {
  return Boolean(job && ['building', 'installing'].includes(job.state));
}

async function retryPluginGenerationJob(root, job, retryButton) {
  if (!job?.plugin_id || !['install', 'remove'].includes(job.plugin_operation)) return;

  retryButton.disabled = true;
  const requiresFreshJob = /stale base generation|different active generation/i.test(
    job.message || '',
  );
  const jobId = requiresFreshJob ? crypto.randomUUID() : job.id;
  const request =
    job.plugin_operation === 'remove'
      ? {
          job_id: jobId,
          plugin_id: job.plugin_id,
          confirmation: `REMOVE PLUGIN ${job.plugin_id}`,
        }
      : {
          job_id: jobId,
          plugin_id: job.plugin_id,
          version_requirement: job.version_requirement || '*',
        };
  const endpoint =
    job.plugin_operation === 'remove'
      ? '/api/v1/generations/plugins/remove'
      : '/api/v1/generations/plugins/install';

  rememberPendingPluginInstall({
    id: jobId,
    plugin_id: job.plugin_id,
    operation: job.plugin_operation,
    version_requirement: job.version_requirement || '*',
  });
  try {
    const retriedJob = await json(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(request),
    });
    toast(
      `${job.plugin_operation === 'remove' ? 'Plugin removal' : 'Plugin installation'} ${retriedJob.state || 'resumed'}.`,
    );
    const refreshed = await refreshGenerationJobsAfterSubmission(
      root,
      'The plugin request was accepted, but its status could not be refreshed.',
    );
    if (!refreshed) retryButton.disabled = false;
  } catch (error) {
    await handlePluginSubmissionFailure(root, jobId, error, 'Plugin operation retry failed.');
    retryButton.disabled = false;
  }
}

function watchGenerationJobStatus(root, notice, jobId) {
  const dialog = document.querySelector('#server-settings-dialog');
  let delayMs = 2000;

  const poll = async () => {
    if (!notice.isConnected || !dialog?.open) return;

    try {
      const jobs = await json('/api/v1/generations/jobs');
      if (!notice.isConnected || !dialog.open) return;

      const job = jobs.find((candidate) => candidate.id === jobId);
      if (isTerminalGenerationJob(job)) {
        renderGenerationJobs(root, jobs);
        return;
      }

      notice.textContent = job
        ? `System generation deployment is ${job.state}${job.message ? `: ${job.message}` : '.'}`
        : 'System generation deployment status is not available yet; checking again.';
      delayMs = job ? 2000 : Math.min(delayMs * 2, 30_000);
    } catch (error) {
      if (!notice.isConnected || !dialog.open) return;
      notice.textContent =
        `Deployment status check failed; retrying. ${errorMessage(error, '')}`.trim();
      delayMs = Math.min(delayMs * 2, 30_000);
    }

    if (notice.isConnected && dialog.open) window.setTimeout(poll, delayMs);
  };

  window.setTimeout(poll, delayMs);
}

function watchPluginInstallStatus(root, notice, jobId) {
  const dialog = document.querySelector('#server-settings-dialog');
  let delayMs = 2000;

  const poll = async () => {
    if (!notice.isConnected || !dialog?.open) return;

    try {
      const jobs = await json('/api/v1/generations/jobs');
      if (!notice.isConnected || !dialog.open) return;

      const job = jobs.find((candidate) => candidate.id === jobId);
      if (isTerminalGenerationJob(job)) {
        forgetPendingPluginInstall(jobId);
        renderGenerationJobs(root, jobs);
        return;
      }

      const verb = job?.plugin_operation === 'remove' ? 'removal' : 'install';
      notice.textContent = job
        ? `Plugin ${verb} ${job.plugin_id || 'request'} is ${job.state}; checking automatically.`
        : 'Plugin generation is waiting for the builder; checking automatically.';
      delayMs = 2000;
    } catch (error) {
      if (!notice.isConnected || !dialog.open) return;
      notice.textContent =
        `Install status check failed; retrying automatically. ${errorMessage(error, '')}`.trim();
      delayMs = Math.min(delayMs * 2, 30_000);
    }

    if (notice.isConnected && dialog.open) window.setTimeout(poll, delayMs);
  };

  window.setTimeout(poll, delayMs);
}

async function refreshGenerationJobsAfterSubmission(root, acceptedMessage) {
  try {
    renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
    return true;
  } catch (error) {
    toast(`${acceptedMessage} ${errorMessage(error, 'The status list is unavailable.')}`.trim());
    return false;
  }
}

async function handlePluginSubmissionFailure(root, jobId, error, fallbackMessage) {
  try {
    const jobs = await json('/api/v1/generations/jobs');
    const serverJobExists = jobs.some((job) => job.id === jobId);
    const definitiveRejectionStatuses = new Set([400, 401, 403, 404, 409, 422]);
    if (!serverJobExists && definitiveRejectionStatuses.has(error?.status)) {
      // A proxy can return 5xx while the daemon continues processing the request. Only clear
      // an optimistic entry after a definitive client-error response and a successful status
      // lookup confirms that the daemon did not persist the job.
      forgetPendingPluginInstall(jobId);
    }
    renderGenerationJobs(root, jobs);
  } catch {
    // If status reconciliation also fails, preserve the ID. The original request may have
    // succeeded and only its response may have been lost.
  }
  toast(errorMessage(error, fallbackMessage));
}

function renderGenerationJobs(root, jobs) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Generation updates';
  const intro = document.createElement('p');
  intro.className = 'access-intro';
  intro.textContent =
    'Import a generation folder. HomeKhelper copies it into protected staging and verifies every payload hash before activation.';
  heading.append(title);
  root.append(heading, intro);
  renderPluginBuilderInstall(root);

  const pendingPluginJobs = pendingPluginInstallJobs();
  for (const pendingPluginJob of pendingPluginJobs) {
    const recovered = jobs.find((job) => job.id === pendingPluginJob.id);
    const notice = document.createElement('p');
    notice.className = 'hint';
    const operation = pendingPluginJob.operation === 'remove' ? 'removal' : 'install';
    notice.textContent = recovered
      ? `Recovered plugin ${operation} ${recovered.plugin_id || pendingPluginJob.plugin_id}: ${recovered.state}.`
      : `Plugin ${operation} ${pendingPluginJob.plugin_id} is waiting for a status update.`;
    root.append(notice);
    if (isTerminalGenerationJob(recovered)) {
      forgetPendingPluginInstall(pendingPluginJob.id);
    } else {
      watchPluginInstallStatus(root, notice, pendingPluginJob.id);
      const refresh = settingsLaunchButton('Check install status', async () => {
        try {
          renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
        } catch (error) {
          toast(errorMessage(error, 'Generation status is unavailable.'));
        }
      });
      root.append(refresh);
    }
  }

  const activateLabel = document.createElement('label');
  activateLabel.className = 'checkbox-label';
  const activate = document.createElement('input');
  activate.type = 'checkbox';
  activate.checked = true;
  activateLabel.append(activate, document.createTextNode(' Activate after verification'));
  const input = document.createElement('input');
  input.type = 'file';
  input.className = 'ui-file-input';
  input.multiple = true;
  input.setAttribute('webkitdirectory', '');
  input.setAttribute('directory', '');
  input.setAttribute('aria-label', 'Generation folder');
  const upload = settingsLaunchButton('Import generation', async () => {
    const selected = [...(input.files || [])];
    if (!selected.length) {
      toast('Choose a generation folder first.');
      return;
    }
    const total = selected.reduce((sum, file) => sum + file.size, 0);
    if (selected.length > 4096 || total > 64 * 1024 * 1024) {
      toast(
        'The selected generation exceeds the browser import limit. Use the CLI/off-device transfer for larger artifacts.',
      );
      return;
    }
    upload.disabled = true;
    try {
      const job = await json('/api/v1/generations/jobs', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ activate: activate.checked }),
      });
      const files = await Promise.all(
        selected.map(async (file) => {
          const path =
            (file.webkitRelativePath || file.name).split('/').slice(1).join('/') || file.name;
          return { path, data_base64: bytesToBase64(new Uint8Array(await file.arrayBuffer())) };
        }),
      );
      await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/artifact`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ files }),
      });
      const started = await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
        method: 'POST',
      });
      toast(
        started.state === 'completed'
          ? 'Generation deployment completed.'
          : `Generation deployment ${started.state || 'started'}; checking its health status.`,
      );
      await refreshGenerationJobsAfterSubmission(
        root,
        'The deployment was accepted, but its status could not be refreshed.',
      );
    } catch (error) {
      toast(errorMessage(error, 'Generation deployment failed.'));
      try {
        renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
      } catch {
        // Preserve the deployment error if the status refresh is unavailable.
      }
    } finally {
      upload.disabled = false;
    }
  });
  root.append(activateLabel, input, upload);
  const locallyTrackedPluginJobs = new Set(pendingPluginJobs.map((job) => job.id));
  if (!jobs.length) {
    root.append(
      ui.emptyState(
        'No generation deployments have been submitted.',
        'A verified generation artifact will appear here after it is staged.',
      ),
    );
    return;
  }
  for (const job of jobs) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const id = document.createElement('strong');
    id.textContent = job.generation_id || job.id;
    const status = document.createElement('span');
    status.textContent = `${job.state}${job.activate ? ' · activation requested' : ' · install only'}${job.message ? ` · ${job.message}` : ''}`;
    details.append(id, status);
    if (job.plugin_operation == null && isActiveGenerationJob(job)) {
      const progress = document.createElement('span');
      progress.className = 'muted-copy';
      progress.setAttribute('role', 'status');
      progress.textContent = 'Waiting for deployment and health verification…';
      details.append(progress);
      watchGenerationJobStatus(root, progress, job.id);
    } else if (job.plugin_operation && isActiveGenerationJob(job)) {
      if (!locallyTrackedPluginJobs.has(job.id)) {
        const progress = document.createElement('span');
        progress.className = 'muted-copy';
        progress.setAttribute('role', 'status');
        progress.textContent = `Plugin ${job.plugin_operation === 'remove' ? 'removal' : 'install'} is ${job.state}; checking automatically.`;
        details.append(progress);
        watchPluginInstallStatus(root, progress, job.id);
      }
    }
    row.append(details);
    if (job.state === 'installing') {
      const resume = settingsLaunchButton('Resume deployment', async () => {
        resume.disabled = true;
        try {
          await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
            method: 'POST',
          });
          renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
        } catch (error) {
          resume.disabled = false;
          toast(errorMessage(error, 'Deployment could not be resumed.'));
        }
      });
      resume.setAttribute('aria-label', `Resume deployment ${job.id}`);
      row.append(resume);
    }
    if (job.plugin_operation && job.state === 'failed') {
      const retry = settingsLaunchButton(
        /stale base generation|different active generation/i.test(job.message || '')
          ? 'Rebuild from current generation'
          : 'Retry plugin operation',
        () => retryPluginGenerationJob(root, job, retry),
      );
      retry.setAttribute('aria-label', `Retry ${job.plugin_operation} for ${job.plugin_id}`);
      retry.title = /stale base generation|different active generation/i.test(job.message || '')
        ? 'Create a new job based on the current active generation.'
        : 'Retry this persisted plugin job using the same request ID.';
      row.append(retry);
    }
    root.append(row);
  }
}

function settingsLaunchButton(label, callback) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'ui-button';
  button.textContent = label;
  button.onclick = callback;
  return button;
}

function renderPluginBuilderInstall(root) {
  const section = ui.card([], { className: 'settings-section' });
  const heading = document.createElement('h3');
  heading.textContent = 'Install a plugin';
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Plugin packages are checked against their pinned public GitHub source and Release asset digest before installation.';
  const state = document.createElement('p');
  state.className = 'muted-copy';
  state.textContent = 'Checking plugin installation…';
  section.append(heading, description, state);
  root.append(section);

  json('/api/v1/generations/plugin-builder')
    .then(async (builder) => {
      if (!builder.configured) {
        state.textContent =
          'Remote installation is unavailable until a GitHub-verified local plugin build service is configured.';
        return;
      }
      const installedPlugins = await json('/api/v1/plugins/external');
      if (!Array.isArray(installedPlugins)) {
        throw new Error('The installed plugin inventory is malformed.');
      }
      state.remove();
      const form = document.createElement('form');
      form.className = 'settings-form';
      const updateLabel = document.createElement('label');
      updateLabel.textContent = 'Update an installed plugin';
      const updatePlugin = document.createElement('select');
      updatePlugin.className = 'ui-field-control';
      const noUpdate = document.createElement('option');
      noUpdate.value = '';
      noUpdate.textContent = 'Install a new plugin';
      updatePlugin.append(noUpdate);
      const installedPluginIds = new Set(
        installedPlugins.map((plugin) => plugin.id).filter((id) => typeof id === 'string'),
      );
      for (const plugin of installedPlugins) {
        if (typeof plugin.id !== 'string') continue;
        const option = document.createElement('option');
        option.value = plugin.id;
        option.textContent = `${plugin.name} (${plugin.id} · v${plugin.version})`;
        updatePlugin.append(option);
      }
      updateLabel.append(updatePlugin);
      const pluginLabel = document.createElement('label');
      pluginLabel.textContent = 'Plugin ID';
      const pluginId = document.createElement('input');
      pluginId.required = true;
      pluginId.maxLength = 128;
      pluginId.pattern = '[A-Za-z0-9._-]+';
      pluginId.placeholder = 'example.notify';
      pluginLabel.append(pluginId);
      const versionLabel = document.createElement('label');
      versionLabel.textContent = 'Version requirement';
      const version = document.createElement('input');
      version.required = true;
      version.maxLength = 128;
      version.value = '*';
      version.placeholder = '^1.2.0';
      versionLabel.append(version);
      const install = document.createElement('button');
      install.type = 'submit';
      install.className = 'ui-button ui-button--primary';
      install.textContent = 'Build and install';
      const syncActionLabel = () => {
        const isUpdate = installedPluginIds.has(pluginId.value.trim());
        install.textContent = isUpdate ? 'Build plugin update' : 'Build and install';
      };
      updatePlugin.addEventListener('change', () => {
        pluginId.value = updatePlugin.value;
        syncActionLabel();
      });
      pluginId.addEventListener('input', () => {
        if (pluginId.value.trim() !== updatePlugin.value) updatePlugin.value = '';
        syncActionLabel();
      });
      form.append(updateLabel, pluginLabel, versionLabel, install);
      form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (!form.reportValidity()) return;
        install.disabled = true;
        const jobId = crypto.randomUUID();
        const installRequest = {
          id: jobId,
          plugin_id: pluginId.value.trim(),
          version_requirement: version.value.trim(),
        };
        rememberPendingPluginInstall(installRequest);
        try {
          const job = await json('/api/v1/generations/plugins/install', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              job_id: jobId,
              plugin_id: pluginId.value.trim(),
              version_requirement: version.value.trim(),
            }),
          });
          toast(
            `Plugin ${installedPluginIds.has(installRequest.plugin_id) ? 'update' : 'installation'} ${job.state}: ${job.generation_id || ''}`.trim(),
          );
          await refreshGenerationJobsAfterSubmission(
            root,
            'The plugin request was accepted, but its status could not be refreshed.',
          );
        } catch (error) {
          await handlePluginSubmissionFailure(root, jobId, error, 'Plugin installation failed.');
        } finally {
          install.disabled = false;
        }
      });
      section.append(form);

      if (installedPlugins.length) {
        const removal = document.createElement('form');
        removal.className = 'settings-form';
        const removeHeading = document.createElement('h4');
        removeHeading.textContent = 'Remove an installed plugin';
        const removeDescription = document.createElement('p');
        removeDescription.className = 'muted-copy';
        removeDescription.textContent =
          'Removal builds a new generation. The active and previous generations remain available for rollback.';
        const removeLabel = document.createElement('label');
        removeLabel.textContent = 'Plugin';
        const removePlugin = document.createElement('select');
        removePlugin.className = 'ui-field-control';
        removePlugin.required = true;
        const choosePlugin = document.createElement('option');
        choosePlugin.value = '';
        choosePlugin.textContent = 'Choose an installed plugin';
        removePlugin.append(choosePlugin);
        const removeBlocks = new Map();
        for (const plugin of installedPlugins) {
          if (typeof plugin.id !== 'string') continue;
          const dependents = installedPlugins
            .filter(
              (candidate) =>
                Array.isArray(candidate.dependencies) && candidate.dependencies.includes(plugin.id),
            )
            .map((candidate) => candidate.id);
          const option = document.createElement('option');
          option.value = plugin.id;
          option.textContent = `${plugin.name} (${plugin.id} · v${plugin.version})${dependents.length ? ` — required by ${dependents.join(', ')}` : ''}`;
          option.disabled = dependents.length > 0;
          removePlugin.append(option);
          if (dependents.length) removeBlocks.set(plugin.id, dependents);
        }
        removeLabel.append(removePlugin);
        const removeWarning = document.createElement('p');
        removeWarning.className = 'hint';
        removeWarning.setAttribute('role', 'status');
        const removeButton = document.createElement('button');
        removeButton.type = 'submit';
        removeButton.className = 'ui-button ui-button--danger';
        removeButton.textContent = 'Build removal generation';
        removeButton.disabled = true;
        removePlugin.addEventListener('change', () => {
          const dependents = removeBlocks.get(removePlugin.value);
          removeWarning.textContent = dependents
            ? `Remove dependent plugins first: ${dependents.join(', ')}.`
            : 'The previous generation remains available for rollback.';
          removeButton.disabled = !removePlugin.value || Boolean(dependents);
        });
        removal.append(removeHeading, removeDescription, removeLabel, removeWarning, removeButton);
        removal.addEventListener('submit', async (event) => {
          event.preventDefault();
          const pluginIdToRemove = removePlugin.value;
          if (!pluginIdToRemove || !removal.reportValidity()) return;
          if (
            !window.confirm(
              `Remove ${pluginIdToRemove} from the next generation? The current generation remains available for rollback.`,
            )
          )
            return;
          removeButton.disabled = true;
          const jobId = crypto.randomUUID();
          rememberPendingPluginInstall({
            id: jobId,
            plugin_id: pluginIdToRemove,
            operation: 'remove',
          });
          try {
            const job = await json('/api/v1/generations/plugins/remove', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({
                job_id: jobId,
                plugin_id: pluginIdToRemove,
                confirmation: `REMOVE PLUGIN ${pluginIdToRemove}`,
              }),
            });
            toast(`Plugin removal ${job.state}: ${job.generation_id || ''}`.trim());
            await refreshGenerationJobsAfterSubmission(
              root,
              'The plugin removal was accepted, but its status could not be refreshed.',
            );
          } catch (error) {
            await handlePluginSubmissionFailure(root, jobId, error, 'Plugin removal failed.');
          } finally {
            removeButton.disabled = !removePlugin.value;
          }
        });
        section.append(removal);
      }
    })
    .catch((error) => {
      state.textContent = errorMessage(
        error,
        'Plugin installation is unavailable while generated artifacts lack independent verification.',
      );
    });
}

async function renderServerApps(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Application administration';
  heading.append(
    title,
    settingsLaunchButton('Open Apps workspace', () => {
      document.querySelector('#server-settings-dialog').close();
      selectView('apps', 'Apps');
    }),
  );
  const description = document.createElement('p');
  description.className = 'access-intro';
  description.textContent =
    'Manage launchers, Compose stacks, catalog imports, runtime networks and visibility from one workspace. The list includes disabled apps you can manage; launcher visibility still follows each user’s app.view rule.';
  root.append(heading, description);
  let apps;
  try {
    apps = await pluginOperation('apps.core', 'list_managed', {});
  } catch (error) {
    root.append(
      ui.alert(
        error.status === 403
          ? 'App administration requires app.manage access for the Apps workspace and each managed app.'
          : errorMessage(error, 'Could not load manageable applications.'),
        { variant: error.status === 403 ? 'warning' : 'danger', icon: 'warning' },
      ),
    );
    return;
  }
  if (!apps.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No applications are manageable with the current app.manage policy.';
    root.append(empty);
    return;
  }
  for (const app of apps.slice().sort((left, right) => left.name.localeCompare(right.name))) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = app.name;
    const summary = document.createElement('span');
    summary.textContent = `${app.enabled ? 'Enabled' : 'Disabled'} · app:${app.id}`;
    details.append(name, summary);
    const open = settingsLaunchButton('Manage', () => {
      document.querySelector('#server-settings-dialog').close();
      selectView('apps', 'Apps');
    });
    const access = settingsLaunchButton('Access', () =>
      openAccessRuleForResource({
        id: `app-${app.id}`,
        resource: `app:${app.id}`,
        action: 'app.view',
        label: `${app.name} launcher visibility`,
      }),
    );
    access.setAttribute('aria-label', `Manage launcher visibility for ${app.name}`);
    const appOpenAccess = settingsLaunchButton('Open access', () =>
      openAccessRuleForResource({
        id: `app-${app.id}-open`,
        resource: `app:${app.id}`,
        action: 'app.open',
        label: `${app.name} launch access`,
      }),
    );
    appOpenAccess.setAttribute('aria-label', `Manage open access for ${app.name}`);
    row.append(details, access, appOpenAccess, open);
    root.append(row);
  }
}

async function renderServerNetwork(root) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Network and node providers';
  heading.append(title);
  const intro = document.createElement('p');
  intro.className = 'access-intro';
  intro.textContent =
    'Open only installed providers. Provider pages expose their declarative plans and privileged apply actions through the same server-side policy checks.';
  root.append(heading, intro);
  if (visiblePluginIds?.has('network.external-exposure')) {
    const firewall = document.createElement('section');
    firewall.className = 'firewall-provider-settings';
    const firewallHeading = document.createElement('h3');
    firewallHeading.textContent = 'Linux host firewall';
    const firewallDescription = document.createElement('p');
    firewallDescription.className = 'hint';
    firewallDescription.textContent =
      'Choose which provider HomeKhelper will use for future external HTTPS rules. Saving only selects the provider; host firewall rules change only after a separate, explicitly confirmed apply action.';
    firewall.append(firewallHeading, firewallDescription);
    try {
      const status = await pluginOperation('network.external-exposure', 'firewall_status', {});
      const selected = status.provider?.split('.').at(-1);
      const statusLine = document.createElement('p');
      statusLine.className = 'hint';
      statusLine.textContent = `Current provider: ${selected || 'unconfigured'}${status.environment_override ? ' (fixed by daemon environment)' : ''}.`;
      firewall.append(statusLine);
      if (currentSubject?.roles?.includes('administrator') && status.configurable) {
        const controls = document.createElement('div');
        controls.className = 'ui-inline';
        const provider = document.createElement('select');
        provider.className = 'ui-select';
        provider.setAttribute('aria-label', 'Linux host firewall provider');
        for (const [value, label] of [
          ['disabled', 'Disabled'],
          ['iptables', 'iptables'],
          ['nftables', 'nftables'],
        ]) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = label;
          provider.append(option);
        }
        provider.value = ['disabled', 'iptables', 'nftables'].includes(selected)
          ? selected
          : 'disabled';
        const save = document.createElement('button');
        save.type = 'button';
        save.className = 'ui-button';
        save.textContent = 'Save provider';
        save.onclick = async () => {
          if (
            !window.confirm(
              `Select ${provider.value} as the host firewall provider? This does not apply or remove host rules. Disable external HTTPS publications, then successfully run “Remove managed firewall rules” on the current provider before switching.`,
            )
          )
            return;
          save.disabled = true;
          try {
            const result = await pluginOperation(
              'network.external-exposure',
              'configure_firewall',
              {
                provider: provider.value,
              },
            );
            toast(`Firewall provider saved: ${result.provider}. No host rules were changed.`);
            await renderServerNetwork(root);
          } catch (error) {
            toast(errorMessage(error, 'Firewall provider could not be saved.'));
            save.disabled = false;
          }
        };
        controls.append(provider, save);
        firewall.append(controls);
      } else if (status.environment_override) {
        const override = document.createElement('p');
        override.className = 'hint';
        override.textContent =
          'Provider selection is fixed by HOMEKHELPER_EXTERNAL_FIREWALL in the daemon environment.';
        firewall.append(override);
      } else if (!status.configurable) {
        const unavailable = document.createElement('p');
        unavailable.className = 'hint';
        unavailable.textContent =
          'Provider selection is unavailable because the privileged firewall provider is not configured on this host.';
        firewall.append(unavailable);
      }
    } catch (error) {
      const unavailable = document.createElement('p');
      unavailable.className = error?.status === 403 ? 'hint' : 'ui-alert';
      unavailable.textContent =
        error?.status === 403
          ? 'You do not have permission to view firewall settings.'
          : `Firewall settings are unavailable: ${errorMessage(error, 'Request failed.')}`;
      firewall.append(unavailable);
    }
    root.append(firewall);
  }
  const providerNames = {
    'vpn.tailnet': 'Tailscale / Headscale',
    'vpn.wireguard': 'WireGuard',
    'vpn.openvpn': 'OpenVPN',
    'vpn.dns': 'VPN DNS',
    'vpn.reverse-proxy.caddy': 'Caddy reverse proxy',
    'nodes.core': 'Nodes',
    'nodes.mesh': 'Mesh nodes',
    'nodes.primary-secondary': 'Primary-secondary nodes',
  };
  const installed = Object.entries(providerNames).filter(([id]) => visiblePluginIds?.has(id));
  if (!installed.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No network provider is installed for this generation.';
    root.append(empty);
    return;
  }
  for (const [id, name] of installed) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const label = document.createElement('strong');
    label.textContent = name;
    const identity = document.createElement('span');
    identity.textContent = id;
    details.append(label, identity);
    const open = settingsLaunchButton('Open provider', () => {
      document.querySelector('#server-settings-dialog').close();
      selectPluginPage(id, name);
    });
    const access = settingsLaunchButton('Access', () =>
      openAccessRuleForResource({
        id,
        resource: `plugin:${id}`,
        action: 'plugin.view',
        label: name,
      }),
    );
    row.append(details, access, open);
    root.append(row);
  }
}

async function renderPasskeyRegistration(root) {
  if (!passkeysConfigured || !window.PublicKeyCredential) return;
  root.querySelectorAll('.passkey-row').forEach((row) => row.remove());
  const row = document.createElement('div');
  row.className = 'setting-row passkey-row';
  const text = document.createElement('div');
  const label = document.createElement('strong');
  label.textContent = 'Passkeys';
  const description = document.createElement('span');
  description.textContent = 'Add a passkey to this signed-in account.';
  text.append(label, description);
  const button = document.createElement('button');
  button.className = 'ui-button ui-button--primary';
  button.type = 'button';
  button.textContent = 'Add passkey';
  button.onclick = async () => {
    button.disabled = true;
    try {
      await registerPasskey();
      toast('Passkey registered.');
      await renderPasskeyRegistration(root);
    } catch (error) {
      toast(errorMessage(error, 'Passkey registration was rejected.'));
    } finally {
      button.disabled = false;
    }
  };
  row.append(text, button);
  root.append(row);
  try {
    const registered = await json('/api/v1/auth/passkeys');
    for (const passkey of registered) {
      const item = document.createElement('div');
      item.className = 'setting-row passkey-row';
      const title = document.createElement('span');
      title.textContent = 'Registered passkey';
      const remove = document.createElement('button');
      remove.className = 'ui-button ui-button--ghost';
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.onclick = async () => {
        remove.disabled = true;
        try {
          await json(`/api/v1/auth/passkeys/${encodeURIComponent(passkey.id)}`, {
            method: 'DELETE',
          });
          await renderPasskeyRegistration(root);
          toast('Passkey removed.');
        } catch (error) {
          toast(errorMessage(error, 'Could not remove passkey.'));
          remove.disabled = false;
        }
      };
      item.append(title, remove);
      root.append(item);
    }
  } catch (error) {
    toast(errorMessage(error, 'Could not load passkeys.'));
  }
}

function renderApiToken(root) {
  root.replaceChildren();
  const label = document.createElement('strong');
  label.textContent = 'API token';
  const description = document.createElement('span');
  description.textContent = 'Create an opaque token for homectl or automation. It is shown once.';
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'ui-button ui-button--primary';
  button.textContent = 'Create API token';
  const output = document.createElement('code');
  output.tabIndex = -1;
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = 'ui-button ui-button--ghost';
  copy.textContent = 'Copy token';
  copy.hidden = true;
  copy.onclick = async () => {
    const value = output.textContent;
    try {
      if (!value || !navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(value);
      toast('API token copied. Store it securely.');
    } catch {
      output.focus();
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(output);
      selection?.removeAllRanges();
      selection?.addRange(range);
      toast('Select and copy the token manually.');
    }
  };
  button.onclick = async () => {
    button.disabled = true;
    try {
      const token = await json('/api/v1/auth/tokens', { method: 'POST', body: '{}' });
      output.textContent = token.token;
      copy.hidden = false;
      toast('Copy the API token now; it will not be shown again.');
    } catch (error) {
      output.textContent = errorMessage(error, 'Could not create API token.');
    } finally {
      button.disabled = false;
    }
  };
  const row = document.createElement('div');
  row.className = 'setting-row';
  const text = document.createElement('div');
  text.append(label, description);
  row.append(text, button);
  root.append(row, output, copy);
}

function clearHostFilesystemElevation() {
  sessionStorage.removeItem(hostAccessTokenKey);
  sessionStorage.removeItem(hostAccessExpiryKey);
}

function hostFilesystemElevationActive() {
  const expiry = Number(sessionStorage.getItem(hostAccessExpiryKey));
  if (
    !sessionStorage.getItem(hostAccessTokenKey) ||
    !Number.isFinite(expiry) ||
    expiry <= Date.now() / 1000
  ) {
    clearHostFilesystemElevation();
    return false;
  }
  return true;
}

function renderHostFilesystemElevation(root) {
  if (!currentSubject?.roles?.includes('administrator')) return;
  root.querySelector('.host-access-row')?.remove();
  const row = document.createElement('div');
  row.className = 'setting-row host-access-row';
  const text = document.createElement('div');
  const label = document.createElement('strong');
  label.textContent = 'Host filesystem';
  const description = document.createElement('span');
  description.textContent = hostFilesystemElevationActive()
    ? 'Protected host filesystem access is temporarily unlocked in this browser.'
    : 'Requires a fresh password confirmation before protected paths can be opened.';
  text.append(label, description);
  const button = document.createElement('button');
  button.type = 'button';
  button.className = hostFilesystemElevationActive()
    ? 'ui-button ui-button--danger'
    : 'ui-button ui-button--primary';
  button.textContent = hostFilesystemElevationActive() ? 'Lock now' : 'Unlock protected files';
  button.onclick = async () => {
    if (hostFilesystemElevationActive()) {
      button.disabled = true;
      try {
        await json('/api/v1/auth/host-access-token', {
          method: 'DELETE',
          headers: {
            'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
          },
        });
        clearHostFilesystemElevation();
        renderHostFilesystemElevation(root);
        if (activeWorkspaceRoute() === 'plugin:files.host') {
          const page = document.querySelector('#plugin-page');
          if (!page.hidden) await renderHostFileBrowser(page);
        }
        toast('Protected host filesystem access is locked.');
      } catch (error) {
        if (
          error.status === 403 &&
          /invalid or expired host filesystem elevation token/i.test(error.message || '')
        ) {
          clearHostFilesystemElevation();
          renderHostFilesystemElevation(root);
          toast('The elevation expired or was already locked; protected files are locked.');
        } else {
          toast(errorMessage(error, 'Could not lock protected host filesystem access.'));
        }
      } finally {
        button.disabled = false;
      }
    } else {
      document.querySelector('#host-access-error').hidden = true;
      document.querySelector('#host-access-form').reset();
      document.querySelector('#host-access-dialog').showModal();
    }
  };
  row.append(text, button);
  root.append(row);
}

document.querySelectorAll('[data-action="close-host-access"]').forEach((button) => {
  button.onclick = () => document.querySelector('#host-access-dialog').close();
});
document.querySelector('#host-access-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#host-access-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  error.hidden = true;
  submit.disabled = true;
  try {
    const challenge = await json('/api/v1/auth/host-access-token/challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: form.get('password') }),
    });
    let result = challenge;
    if (challenge.requires_passkey) {
      if (!challenge.ceremony_id || !challenge.public_key || !navigator.credentials?.get) {
        throw new Error('A supported passkey is required to unlock protected system access.');
      }
      const credential = await navigator.credentials.get({
        publicKey: publicKeyOptionsFromJson(challenge.public_key),
      });
      if (!credential) throw new Error('No passkey was selected.');
      result = await json('/api/v1/auth/host-access-token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ceremony_id: challenge.ceremony_id,
          credential: credentialToJson(credential),
        }),
      });
    }
    if (!result.token || !Number.isFinite(result.expires_at_unix)) {
      throw new Error('The server did not return a valid elevation token.');
    }
    sessionStorage.setItem(hostAccessTokenKey, result.token);
    sessionStorage.setItem(hostAccessExpiryKey, String(result.expires_at_unix));
    document.querySelector('#host-access-dialog').close();
    toast('Protected host filesystem access is unlocked for the duration set by server policy.');
    if (activeWorkspaceRoute() === 'plugin:files.host') {
      renderHostFileBrowser(document.querySelector('#plugin-page')).catch((reason) =>
        renderPluginError(document.querySelector('#plugin-page'), reason),
      );
    }
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Host filesystem access could not be unlocked.');
    error.hidden = false;
  } finally {
    submit.disabled = false;
  }
};

document.querySelectorAll('[data-action="close-container-device-access"]').forEach((button) => {
  button.onclick = () => document.querySelector('#container-device-access-dialog').close();
});
document.querySelector('#container-device-access-form').onsubmit = async (event) => {
  event.preventDefault();
  const request = activeContainerDeviceGrantRequest;
  if (!request) return;
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#container-device-access-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  error.hidden = true;
  submit.disabled = true;
  try {
    const challenge = await json('/api/v1/auth/container-device-grant/challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        password: form.get('password'),
        app_id: request.appId,
        devices: request.devices,
      }),
    });
    let result = challenge;
    if (challenge.requires_passkey) {
      if (!challenge.ceremony_id || !challenge.public_key || !navigator.credentials?.get) {
        throw new Error('A supported passkey is required to approve container device access.');
      }
      const credential = await navigator.credentials.get({
        publicKey: publicKeyOptionsFromJson(challenge.public_key),
      });
      if (!credential) throw new Error('No passkey was selected.');
      result = await json('/api/v1/auth/container-device-grant', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ceremony_id: challenge.ceremony_id,
          app_id: request.appId,
          devices: request.devices,
          credential: credentialToJson(credential),
        }),
      });
    }
    if (!result.token || !Number.isFinite(result.expires_at_unix)) {
      throw new Error('The server did not return a valid scoped device grant.');
    }
    request.settled = true;
    request.resolve(result.token);
    activeContainerDeviceGrantRequest = null;
    document.querySelector('#container-device-access-dialog').close();
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Device access could not be confirmed.');
    error.hidden = false;
  } finally {
    submit.disabled = false;
  }
};

function requestContainerDeviceGrant(appId, devices) {
  if (!currentSubject?.roles?.includes('administrator')) {
    return Promise.reject(
      new Error('Container device access requires administrator confirmation.'),
    );
  }
  if (!Array.isArray(devices) || !devices.length || devices.length > 16) {
    return Promise.reject(new Error('Choose between one and sixteen exact device paths.'));
  }
  const dialog = document.querySelector('#container-device-access-dialog');
  const form = document.querySelector('#container-device-access-form');
  const requestDevices = devices.map((device) => ({
    host_path: String(device.host_path || ''),
    read_only: device.read_only !== false,
  }));
  if (
    requestDevices.some(
      (device) =>
        !/^\/dev\/[A-Za-z0-9._/-]+$/.test(device.host_path) || device.host_path.includes('..'),
    )
  ) {
    return Promise.reject(new Error('Only exact device paths below /dev are supported.'));
  }
  if (activeContainerDeviceGrantRequest) {
    return Promise.reject(new Error('Another device confirmation is already open.'));
  }
  form.reset();
  document.querySelector('#container-device-access-error').hidden = true;
  document.querySelector('#container-device-access-scope').textContent =
    `Application: ${appId}. Devices: ${requestDevices.map((device) => `${device.host_path} (${device.read_only ? 'read-only' : 'read/write'})`).join(', ')}.`;
  return new Promise((resolve, reject) => {
    const request = { appId, devices: requestDevices, resolve, reject, settled: false };
    activeContainerDeviceGrantRequest = request;
    dialog.addEventListener(
      'close',
      () => {
        if (!request.settled) {
          request.settled = true;
          if (activeContainerDeviceGrantRequest === request)
            activeContainerDeviceGrantRequest = null;
          reject(new Error('Container device access confirmation was cancelled.'));
        }
      },
      { once: true },
    );
    dialog.showModal();
  });
}

function focusAdminRowAction(root, index, preferredLabel) {
  const rows = [...root.querySelectorAll('.setting-row')];
  const selected = rows[Math.max(0, Math.min(index, rows.length - 1))];
  const buttons = [...(selected?.querySelectorAll('.setting-row-actions button') || [])];
  const target =
    buttons.find((button) => button.getAttribute('aria-label') === preferredLabel) ||
    buttons[0] ||
    root.querySelector('.section-title button');
  target?.focus();
}

function focusAdminNamedAction(root, datasetKey, value, label) {
  const rows = [...root.querySelectorAll('.setting-row')];
  const index = rows.findIndex((row) => row.dataset[datasetKey] === value);
  focusAdminRowAction(root, index, label);
}

async function patchUserAndConfirm(username, patch, matchesPatch) {
  let mutationError = null;
  try {
    await json(`/api/v1/users/${encodeURIComponent(username)}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(patch),
    });
  } catch (error) {
    mutationError = error;
  }

  const directory = await refreshServerDirectory();
  if (mutationError) {
    // An HTTP error can report a partial server-side failure even when the requested field
    // changed (for example, the account update committed but session revocation failed). Keep
    // the refreshed directory visible, but preserve that actionable failure for the caller.
    // Only a transport error with no HTTP status can be resolved from a matching readback.
    if (!directory.usersAccess || mutationError.status) throw mutationError;
    const updatedUser = directory.users.find((user) => user.username === username);
    if (!updatedUser || !matchesPatch(updatedUser)) throw mutationError;
  }
}

function focusAdminError(error) {
  error.setAttribute('tabindex', '-1');
  error.focus();
}

function renderServerUsers(users) {
  const root = document.querySelector('#server-users');
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Local accounts';
  const create = document.createElement('button');
  create.className = 'ui-button ui-button--primary';
  create.type = 'button';
  create.textContent = '+ Create user';
  create.onclick = () => {
    document.querySelector('#create-user-error').hidden = true;
    document.querySelector('#create-user-form').reset();
    document.querySelector('#create-user-dialog').showModal();
  };
  heading.append(title, create);
  root.append(heading);
  for (const user of users) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    row.dataset.username = user.username;
    row.setAttribute('role', 'group');
    row.setAttribute(
      'aria-label',
      `User ${user.display_name}, ${user.username}${user.enabled ? '' : ', disabled'}${user.roles.includes('administrator') ? ', administrator' : ''}`,
    );
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = user.display_name;
    const status = document.createElement('span');
    status.textContent = `${user.username}${user.enabled ? '' : ' · disabled'}${user.roles.includes('administrator') ? ' · administrator' : ''}`;
    details.append(name, status);
    const actions = document.createElement('div');
    actions.className = 'ui-inline setting-row-actions';
    const membership = document.createElement('button');
    membership.className = 'ui-button ui-button--ghost';
    membership.type = 'button';
    membership.textContent = 'Groups';
    membership.disabled = !serverDirectoryAccess.groups;
    if (membership.disabled) membership.title = 'Group management permission is required.';
    membership.setAttribute('aria-label', `Manage groups for ${user.username}`);
    membership.onclick = () => openMembershipEditor(user);
    const password = document.createElement('button');
    password.className = 'ui-button ui-button--ghost';
    password.type = 'button';
    password.textContent = 'Reset password';
    password.setAttribute('aria-label', `Reset password for ${user.username}`);
    password.onclick = () => openPasswordReset(user);
    const enabled = document.createElement('button');
    enabled.className = 'ui-button ui-button--ghost';
    enabled.type = 'button';
    enabled.textContent = user.enabled ? 'Disable' : 'Enable';
    enabled.setAttribute(
      'aria-label',
      `${user.enabled ? 'Disable' : 'Enable'} user ${user.username}`,
    );
    enabled.onclick = async () => {
      if (
        user.enabled &&
        !window.confirm(`Disable ${user.username}? This immediately revokes that user's access.`)
      ) {
        return;
      }
      try {
        const nextEnabled = !user.enabled;
        await patchUserAndConfirm(
          user.username,
          { enabled: nextEnabled },
          (updatedUser) => updatedUser.enabled === nextEnabled,
        );
        focusAdminNamedAction(
          root,
          'username',
          user.username,
          `${user.enabled ? 'Enable' : 'Disable'} user ${user.username}`,
        );
        toast(user.enabled ? 'User disabled' : 'User enabled');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be updated.'));
      }
    };
    const administrator = user.roles.includes('administrator');
    const administratorRole = document.createElement('button');
    administratorRole.className = 'ui-button ui-button--ghost';
    administratorRole.type = 'button';
    administratorRole.textContent = administrator ? 'Remove administrator' : 'Make administrator';
    administratorRole.setAttribute(
      'aria-label',
      `${administrator ? 'Remove administrator role from' : 'Grant administrator role to'} ${user.username}`,
    );
    administratorRole.onclick = async () => {
      const nextAdministrator = !administrator;
      const message = nextAdministrator
        ? `Grant ${user.username} full administrator access to HomeKhelper?`
        : `Remove administrator access from ${user.username}?`;
      if (!window.confirm(message)) return;
      try {
        await patchUserAndConfirm(
          user.username,
          { administrator: nextAdministrator },
          (updatedUser) => updatedUser.roles.includes('administrator') === nextAdministrator,
        );
        focusAdminNamedAction(
          root,
          'username',
          user.username,
          `${nextAdministrator ? 'Remove administrator role from' : 'Grant administrator role to'} ${user.username}`,
        );
        toast(nextAdministrator ? 'Administrator access granted' : 'Administrator access removed');
      } catch (error) {
        toast(errorMessage(error, 'The administrator role could not be changed.'));
      }
    };
    const editName = document.createElement('button');
    editName.className = 'ui-button ui-button--ghost';
    editName.type = 'button';
    editName.textContent = 'Edit name';
    editName.setAttribute('aria-label', `Edit display name for ${user.username}`);
    editName.onclick = () =>
      openDirectoryDisplayNameEditor('user', user.username, user.display_name);
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.setAttribute('aria-label', `Delete user ${user.username}`);
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${user.username}? This immediately revokes that user's access.`,
      );
      if (!confirmed) return;
      try {
        const rowIndex = [...root.querySelectorAll('.setting-row')].indexOf(row);
        await deleteDirectoryRecordAndConfirm('user', user.username);
        focusAdminRowAction(root, rowIndex);
        toast('User deleted');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be deleted.'));
      }
    };
    actions.append(membership, password, enabled, administratorRole, editName, remove);
    row.append(details, actions);
    root.append(row);
  }
}

function openPasswordReset(user) {
  const dialog = document.querySelector('#reset-user-password-dialog');
  const form = document.querySelector('#reset-user-password-form');
  form.reset();
  dialog.dataset.username = user.username;
  document.querySelector('#reset-user-password-title').textContent =
    `Reset password · ${user.username}`;
  document.querySelector('#reset-user-password-error').hidden = true;
  dialog.showModal();
}

function clearResetPasswordForm() {
  const dialog = document.querySelector('#reset-user-password-dialog');
  document.querySelector('#reset-user-password-form').reset();
  document.querySelector('#reset-user-password-error').hidden = true;
  delete dialog.dataset.username;
}

document
  .querySelector('#reset-user-password-dialog')
  .addEventListener('close', clearResetPasswordForm);

function openDirectoryDisplayNameEditor(kind, identifier, displayName) {
  const dialog = document.querySelector('#edit-directory-label-dialog');
  const input = document.querySelector('#directory-label-input');
  const error = document.querySelector('#directory-label-error');
  const title = document.querySelector('#directory-label-title');
  const label = document.querySelector('#directory-label-field-label');
  dialog.dataset.kind = kind;
  dialog.dataset.identifier = identifier;
  input.value = displayName;
  error.hidden = true;
  title.textContent = kind === 'user' ? `Edit user · ${identifier}` : `Edit group · ${identifier}`;
  label.textContent = kind === 'user' ? 'Display name' : 'Group display name';
  dialog.showModal();
  input.focus();
  input.select();
}

document.querySelectorAll('[data-action="close-directory-label"]').forEach((button) => {
  button.onclick = () => document.querySelector('#edit-directory-label-dialog').close();
});
async function submitDirectoryDisplayNameEdit(event) {
  event.preventDefault();
  const dialog = document.querySelector('#edit-directory-label-dialog');
  const input = document.querySelector('#directory-label-input');
  const error = document.querySelector('#directory-label-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  const kind = dialog.dataset.kind;
  const identifier = dialog.dataset.identifier;
  const resourceKey = kind === 'user' ? 'username' : 'groupName';
  const root = document.querySelector(kind === 'user' ? '#server-users' : '#server-groups');
  const expectedDisplayName = input.value.trim();
  const actionLabel =
    kind === 'user'
      ? `Edit display name for ${identifier}`
      : `Edit display name for group ${identifier}`;
  error.hidden = true;
  submit.disabled = true;
  try {
    let mutationError = null;
    try {
      await json(
        `/api/v1/${kind === 'user' ? 'users' : 'groups'}/${encodeURIComponent(identifier)}`,
        {
          method: 'PATCH',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ display_name: expectedDisplayName }),
        },
      );
    } catch (reason) {
      mutationError = reason;
    }
    if (mutationError) {
      // PATCH may commit before a dropped response. Read the directory back so the user sees
      // success when the requested name is already durable, while retaining the editor on a
      // genuine failure.
      try {
        const directory = await refreshServerDirectory();
        if (kind === 'user' ? !directory.usersAccess : !directory.groupsAccess) {
          throw mutationError;
        }
        const records = kind === 'user' ? directory.users : directory.groups;
        const key = kind === 'user' ? 'username' : 'name';
        if (
          Array.isArray(records) &&
          records.some(
            (record) => record?.[key] === identifier && record.display_name === expectedDisplayName,
          )
        ) {
          dialog.close();
          focusAdminNamedAction(root, resourceKey, identifier, actionLabel);
          toast(kind === 'user' ? 'User name updated' : 'Group name updated');
          return;
        }
      } catch {
        // Keep the mutation error if the verification read also fails.
      }
      throw mutationError;
    }
    dialog.close();
    await refreshServerDirectory();
    focusAdminNamedAction(root, resourceKey, identifier, actionLabel);
    toast(kind === 'user' ? 'User name updated' : 'Group name updated');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The display name could not be updated.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    submit.disabled = false;
  }
}
document.querySelector('#edit-directory-label-form').onsubmit = submitDirectoryDisplayNameEdit;

document.querySelectorAll('[data-action="close-reset-password"]').forEach((button) => {
  button.onclick = () => {
    clearResetPasswordForm();
    document.querySelector('#reset-user-password-dialog').close();
  };
});
document.querySelector('#reset-user-password-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#reset-user-password-dialog');
  const username = dialog.dataset.username;
  const isCurrentUser = currentSubject?.username === username;
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#reset-user-password-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  error.hidden = true;
  submit.disabled = true;
  try {
    if (form.get('password') !== form.get('password_confirmation')) {
      throw new Error('Passwords do not match.');
    }
    await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: form.get('password') }),
    });
    clearResetPasswordForm();
    dialog.close();
    if (isCurrentUser) {
      // The reset revokes this browser session too. Clear its local CSRF/elevation state and
      // return to sign-in immediately instead of leaving the admin on a stale authenticated UI.
      sessionStorage.removeItem(csrfKey);
      clearHostFilesystemElevation();
      preferencesLoaded = false;
      resetWorkspaceForSession();
      setCurrentSubject(null);
      document.querySelector('#login-username').value = username;
      showLogin();
      toast('Password reset. Sign in again with your new password.');
    } else {
      toast('Password reset and existing sessions revoked.');
    }
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The password could not be reset.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    submit.disabled = false;
  }
};

function renderAuditLog(records) {
  const root = document.querySelector('#server-audit');
  root.replaceChildren();
  const title = document.createElement('h2');
  title.textContent = 'Recent audit events';
  root.append(title);
  for (const record of records.slice(0, 20)) {
    const row = document.createElement('div');
    row.className = 'audit-row';
    const details = document.createElement('div');
    const action = document.createElement('strong');
    action.textContent = `${record.subject} · ${record.action}`;
    const metadata = document.createElement('span');
    const time = new Date(record.timestamp_unix * 1000).toLocaleString();
    metadata.textContent = `${time} · ${record.resource} · ${record.reason}`;
    details.append(action, metadata);
    const result = document.createElement('span');
    result.className = `audit-result ${record.allowed ? 'allowed' : 'denied'}`;
    result.textContent = record.allowed ? 'Allowed' : 'Denied';
    row.append(details, result);
    root.append(row);
  }
}

function openMembershipEditor(user) {
  if (!serverDirectoryAccess.groups) return;
  const dialog = document.querySelector('#group-membership-dialog');
  const options = document.querySelector('#group-membership-options');
  document.querySelector('#group-membership-title').textContent = `Groups · ${user.username}`;
  document.querySelector('#group-membership-error').hidden = true;
  options.replaceChildren();
  for (const group of serverGroups) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const name = document.createElement('span');
    name.textContent = group.display_name;
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = group.name;
    input.checked = user.groups.includes(group.name);
    row.append(name, input);
    options.append(row);
  }
  dialog.dataset.username = user.username;
  dialog.showModal();
}

function renderServerGroups(groups) {
  const root = document.querySelector('#server-groups');
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Groups';
  const create = document.createElement('button');
  create.className = 'ui-button ui-button--primary';
  create.type = 'button';
  create.textContent = '+ Create group';
  create.onclick = () => {
    document.querySelector('#create-group-error').hidden = true;
    document.querySelector('#create-group-form').reset();
    document.querySelector('#create-group-dialog').showModal();
  };
  heading.append(title, create);
  root.append(heading);
  for (const group of groups) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    row.dataset.groupName = group.name;
    const members = serverUsers.filter((user) => user.groups.includes(group.name));
    row.setAttribute('role', 'group');
    row.setAttribute(
      'aria-label',
      `Group ${group.display_name}, ${group.name}, ${members.length} member${members.length === 1 ? '' : 's'}`,
    );
    const name = document.createElement('span');
    name.textContent = group.display_name;
    const id = document.createElement('strong');
    id.textContent = group.name;
    const memberSummary = document.createElement('small');
    memberSummary.className = 'group-members-summary';
    memberSummary.textContent = !serverDirectoryAccess.users
      ? 'Member list unavailable'
      : members.length
        ? `${members.length} member${members.length === 1 ? '' : 's'} · ${members
            .map((user) => user.username)
            .join(', ')}`
        : 'No members yet';
    const manageMembers = document.createElement('button');
    manageMembers.className = 'ui-button ui-button--ghost';
    manageMembers.type = 'button';
    manageMembers.textContent = 'Members';
    manageMembers.disabled = !serverDirectoryAccess.users;
    if (manageMembers.disabled) manageMembers.title = 'User listing permission is required.';
    manageMembers.setAttribute('aria-label', `Manage members of ${group.display_name}`);
    manageMembers.onclick = () => openGroupMembersEditor(group);
    const editName = document.createElement('button');
    editName.className = 'ui-button ui-button--ghost';
    editName.type = 'button';
    editName.textContent = 'Edit name';
    editName.setAttribute('aria-label', `Edit display name for group ${group.name}`);
    editName.onclick = () =>
      openDirectoryDisplayNameEditor('group', group.name, group.display_name);
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.setAttribute('aria-label', `Delete group ${group.display_name}`);
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${group.display_name}? This also removes the group from every user.`,
      );
      if (!confirmed) return;
      try {
        const rowIndex = [...root.querySelectorAll('.setting-row')].indexOf(row);
        await deleteDirectoryRecordAndConfirm('group', group.name);
        focusAdminRowAction(root, rowIndex);
        toast('Group deleted');
      } catch (error) {
        toast(errorMessage(error, 'The group could not be deleted.'));
      }
    };
    const details = document.createElement('div');
    details.append(name, memberSummary);
    const actions = document.createElement('div');
    actions.className = 'ui-inline setting-row-actions';
    const identifier = document.createElement('span');
    identifier.className = 'ui-badge';
    identifier.textContent = id.textContent;
    actions.append(identifier, manageMembers, editName, remove);
    row.append(details, actions);
    root.append(row);
  }
}

function openGroupMembersEditor(group) {
  if (!serverDirectoryAccess.users) return;
  const dialog = document.querySelector('#manage-group-members-dialog');
  const options = document.querySelector('#manage-group-members-options');
  document.querySelector('#manage-group-members-title').textContent =
    `Members · ${group.display_name}`;
  document.querySelector('#manage-group-members-error').hidden = true;
  options.replaceChildren();
  for (const user of serverUsers) {
    const row = document.createElement('label');
    row.className = 'setting-row setting-row--control';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = user.display_name;
    const username = document.createElement('span');
    username.textContent = `${user.username}${user.enabled ? '' : ' · disabled'}`;
    details.append(name, username);
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.name = user.username;
    input.checked = user.groups.includes(group.name);
    row.append(details, input);
    options.append(row);
  }
  dialog.dataset.group = group.name;
  dialog.showModal();
}

async function refreshServerDirectory() {
  const [usersResult, groupsResult] = await Promise.allSettled([
    json('/api/v1/users'),
    json('/api/v1/groups'),
  ]);
  serverDirectoryAccess = {
    users: usersResult.status === 'fulfilled',
    groups: groupsResult.status === 'fulfilled',
  };
  serverUsers = serverDirectoryAccess.users ? usersResult.value : [];
  serverGroups = serverDirectoryAccess.groups ? groupsResult.value : [];
  if (serverDirectoryAccess.users) renderServerUsers(serverUsers);
  else
    renderSettingsSectionFailure(
      document.querySelector('#server-users'),
      'user management',
      usersResult.reason,
    );
  if (serverDirectoryAccess.groups) renderServerGroups(serverGroups);
  else
    renderSettingsSectionFailure(
      document.querySelector('#server-groups'),
      'group management',
      groupsResult.reason,
    );
  return {
    users: serverUsers,
    groups: serverGroups,
    usersAccess: serverDirectoryAccess.users,
    groupsAccess: serverDirectoryAccess.groups,
    usersError: usersResult.status === 'rejected' ? usersResult.reason : null,
    groupsError: groupsResult.status === 'rejected' ? groupsResult.reason : null,
  };
}

async function deleteDirectoryRecordAndConfirm(kind, identifier) {
  const collection = kind === 'user' ? 'users' : 'groups';
  let mutationError = null;
  try {
    await json(`/api/v1/${collection}/${encodeURIComponent(identifier)}`, { method: 'DELETE' });
  } catch (error) {
    mutationError = error;
  }

  let directory;
  try {
    directory = await refreshServerDirectory();
  } catch (error) {
    throw mutationError || error;
  }
  const accessAvailable = kind === 'user' ? directory.usersAccess : directory.groupsAccess;
  if (!accessAvailable) {
    if (mutationError) throw mutationError;
    return;
  }
  const records = directory[collection];
  const stillExists = records.some((record) =>
    kind === 'user' ? record.username === identifier : record.name === identifier,
  );
  if (stillExists) {
    throw mutationError || new Error(`The ${kind} still exists on the server.`);
  }
  // A real HTTP error may describe a partial server-side deletion (for example, the identity
  // was removed but stale ACL rules could not be cleaned up). Readback confirms that the record
  // is gone, but must not hide that actionable failure. A transport error has no HTTP status;
  // in that case, the readback is the only available way to resolve a lost response.
  if (mutationError?.status) throw mutationError;
}

function subjectLabel(subject) {
  if (subject === 'everyone') return 'everyone';
  const [[kind, value]] = Object.entries(subject);
  if (kind === 'context' && value && typeof value === 'object') {
    return `context:${value.key}=${value.value}`;
  }
  return `${kind}:${value}`;
}

function updateAclSubjectFields(form = document.querySelector('#create-acl-rule-form')) {
  const kind = form.elements.subject_kind.value;
  const contextField = document.querySelector('#acl-subject-key-field');
  const valueLabel = document.querySelector('#acl-subject-value-label');
  contextField.hidden = kind !== 'context';
  valueLabel.textContent = kind === 'context' ? 'Context value' : 'Subject value';
}

function renderAclRules(rules) {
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
    row.append(description, actions);
    root.append(row);
  }
}

function accessSubjects() {
  const localGroupNames = new Set(serverGroups.map((group) => group.name));
  const externalGroupNames = new Set(
    serverUsers.flatMap((user) => user.groups || []).filter((group) => group.startsWith('oidc:')),
  );
  return [
    ...serverGroups.map((group) => ({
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
    ...serverUsers.map((user) => ({
      label: `User · ${user.display_name}`,
      kind: 'user',
      value: user.username,
    })),
  ];
}

function installedNetworkProviders() {
  const names = {
    'vpn.openvpn': 'OpenVPN',
    'vpn.wireguard': 'WireGuard',
    'vpn.tailnet': 'Tailscale / Headscale',
  };
  return Object.entries(names)
    .filter(([id]) => visiblePluginIds?.has(id))
    .map(([id, name]) => ({ id, name }));
}

function openRuleDialog(seed = {}) {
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

async function openAccessRuleForResource({ id, resource, action, label }) {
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

function quickAccessRuleId(kind, value, selected, effect) {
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

function renderQuickAccess() {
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
    installedApps.map((app) => ({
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

document.querySelectorAll('[data-action="close-create-user"]').forEach((button) => {
  button.onclick = () => document.querySelector('#create-user-dialog').close();
});
document.querySelector('#create-user-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#create-user-error');
  // AuthService stores portable account IDs in lowercase; keep the form's retry/readback key in
  // the same canonical form when a POST commits but its response is lost.
  const username = form.get('username').trim().toLowerCase();
  const displayName = form.get('display_name').trim();
  if (form.get('password') !== form.get('password_confirmation')) {
    error.textContent = 'Passwords do not match.';
    error.hidden = false;
    focusAdminError(error);
    return;
  }
  const alreadyListed = serverUsers.some((user) => user.username === username);
  error.hidden = true;
  try {
    let mutationError = null;
    try {
      await json('/api/v1/users', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          username,
          display_name: displayName,
          password: form.get('password'),
          administrator: form.get('administrator') === 'on',
        }),
      });
    } catch (reason) {
      mutationError = reason;
    }
    if (mutationError) {
      try {
        const directory = await refreshServerDirectory();
        if (
          !alreadyListed &&
          directory.users.some(
            (user) => user.username === username && user.display_name === displayName,
          )
        ) {
          document.querySelector('#create-user-dialog').close();
          toast('User created');
          return;
        }
      } catch {
        // Preserve the POST error if the confirmation read also fails.
      }
      throw mutationError;
    }
    document.querySelector('#create-user-dialog').close();
    await refreshServerDirectory();
    toast('User created');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The user could not be created.');
    error.hidden = false;
    focusAdminError(error);
  }
};

document.querySelectorAll('[data-action="close-create-group"]').forEach((button) => {
  button.onclick = () => document.querySelector('#create-group-dialog').close();
});
document.querySelector('#create-group-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#create-group-error');
  // Group IDs use the same lowercase canonicalization as AuthService.
  const name = form.get('name').trim().toLowerCase();
  const displayName = form.get('display_name').trim();
  const alreadyListed = serverGroups.some((group) => group.name === name);
  error.hidden = true;
  try {
    let mutationError = null;
    try {
      await json('/api/v1/groups', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name, display_name: displayName }),
      });
    } catch (reason) {
      mutationError = reason;
    }
    if (mutationError) {
      try {
        const directory = await refreshServerDirectory();
        if (
          !alreadyListed &&
          directory.groups.some(
            (group) => group.name === name && group.display_name === displayName,
          )
        ) {
          document.querySelector('#create-group-dialog').close();
          toast('Group created');
          return;
        }
      } catch {
        // Preserve the POST error if the confirmation read also fails.
      }
      throw mutationError;
    }
    document.querySelector('#create-group-dialog').close();
    await refreshServerDirectory();
    toast('Group created');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The group could not be created.');
    error.hidden = false;
    focusAdminError(error);
  }
};

document.querySelectorAll('[data-action="close-membership"]').forEach((button) => {
  button.onclick = () => document.querySelector('#group-membership-dialog').close();
});
document.querySelector('#group-membership-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#group-membership-dialog');
  const formElement = event.currentTarget || document.querySelector('#group-membership-form');
  if (dialog.dataset.saving === 'true') return;
  dialog.dataset.saving = 'true';
  const controls = [...(formElement.querySelectorAll?.('input, button') || [])];
  const previousDisabledState = controls.map((control) => control.disabled);
  const error = document.querySelector('#group-membership-error');
  error.hidden = true;
  formElement.setAttribute?.('aria-busy', 'true');
  controls.forEach((control) => {
    control.disabled = true;
  });
  try {
    const groups = serverGroups
      .filter(
        (group) =>
          document.querySelector(
            `#group-membership-options input[name="${CSS.escape(group.name)}"]`,
          ).checked,
      )
      .map((group) => group.name);
    let mutationError = null;
    try {
      await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}/groups`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ groups }),
      });
    } catch (reason) {
      mutationError = reason;
    }
    let directory;
    try {
      directory = await refreshServerDirectory();
    } catch (reason) {
      throw mutationError || reason;
    }
    if (mutationError) {
      const currentUser = directory.users.find((user) => user.username === dialog.dataset.username);
      const expected = [...groups].sort();
      const actual = [...(currentUser?.groups || [])].sort();
      if (currentUser && JSON.stringify(actual) === JSON.stringify(expected)) {
        dialog.close();
        if (mutationError.status) {
          openMembershipEditor(currentUser);
          error.textContent = `${errorMessage(mutationError, 'Group membership could not be saved.')} The refreshed account shows the requested memberships, but the server reported a failure. Check the audit status before retrying.`;
          error.hidden = false;
          focusAdminError(error);
          return;
        }
        toast('Group membership saved');
        return;
      }
      if (currentUser) {
        dialog.close();
        openMembershipEditor(currentUser);
        error.textContent = `${errorMessage(mutationError, 'Group membership could not be saved.')} Current memberships have been reloaded; review the selections and retry.`;
        error.hidden = false;
        focusAdminError(error);
        return;
      }
      dialog.close();
      toast('The user no longer exists; group membership was not changed.');
      return;
    }
    dialog.close();
    toast('Group membership saved');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Group membership could not be saved.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    controls.forEach((control, index) => {
      control.disabled = previousDisabledState[index];
    });
    formElement.removeAttribute?.('aria-busy');
    delete dialog.dataset.saving;
  }
};
document.querySelectorAll('[data-action="close-manage-group-members"]').forEach((button) => {
  button.onclick = () => document.querySelector('#manage-group-members-dialog').close();
});
document.querySelector('#manage-group-members-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#manage-group-members-dialog');
  const error = document.querySelector('#manage-group-members-error');
  const controls = [...event.currentTarget.querySelectorAll('input, button')];
  const previousDisabledState = controls.map((control) => control.disabled);
  const group = dialog.dataset.group;
  error.hidden = true;
  controls.forEach((control) => {
    control.disabled = true;
  });
  try {
    const changes = serverUsers.filter((user) => {
      const input = document.querySelector(
        `#manage-group-members-options input[name="${CSS.escape(user.username)}"]`,
      );
      return input && input.checked !== user.groups.includes(group);
    });
    const results = await Promise.allSettled(
      changes.map((user) => {
        const input = document.querySelector(
          `#manage-group-members-options input[name="${CSS.escape(user.username)}"]`,
        );
        return json(`/api/v1/groups/${encodeURIComponent(group)}/members`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ username: user.username, member: input.checked }),
        });
      }),
    );
    const failedChanges = results.filter((result) => result.status === 'rejected');
    if (failedChanges.length) {
      const { groups } = await refreshServerDirectory();
      const latestGroup = groups.find((entry) => entry.name === group);
      dialog.close();
      if (latestGroup) {
        openGroupMembersEditor(latestGroup);
        error.textContent = `${failedChanges.length} membership change${failedChanges.length === 1 ? '' : 's'} could not be saved. Current memberships have been reloaded; review the selections and retry.`;
        error.hidden = false;
        focusAdminError(error);
      } else {
        toast('Some memberships could not be saved; the group no longer exists.');
      }
      return;
    }
    await refreshServerDirectory();
    dialog.close();
    toast(changes.length ? 'Group members saved' : 'No membership changes');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Group membership could not be saved.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    controls.forEach((control, index) => {
      control.disabled = previousDisabledState[index];
    });
  }
};
document.querySelectorAll('[data-action="close-acl-rule"]').forEach((button) => {
  button.onclick = () => document.querySelector('#create-acl-rule-dialog').close();
});
document.querySelector('#create-acl-rule-form').onsubmit = async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  const error = document.querySelector('#create-acl-rule-error');
  error.hidden = true;
  const subjectKind = form.get('subject_kind');
  const subjectValue = String(form.get('subject_value') ?? '').trim();
  const subjectKey = String(form.get('subject_key') ?? '').trim();
  if (subjectKind !== 'everyone' && !subjectValue) {
    error.textContent = 'A subject value is required for this rule.';
    error.hidden = false;
    focusAdminError(error);
    return;
  }
  if (subjectKind === 'context' && !subjectKey) {
    error.textContent = 'A trusted context key is required for this rule.';
    error.hidden = false;
    focusAdminError(error);
    return;
  }
  const priorityInput = String(form.get('priority') ?? '').trim();
  const priority = Number(priorityInput);
  if (
    !priorityInput ||
    !Number.isInteger(priority) ||
    priority < -2147483648 ||
    priority > 2147483647
  ) {
    error.textContent = 'Priority must be a whole number between -2147483648 and 2147483647.';
    error.hidden = false;
    focusAdminError(error);
    return;
  }
  let rule = null;
  let editingId = '';
  let ruleSaveAttempted = false;
  try {
    rule = {
      id: form.get('id').trim(),
      priority,
      subject:
        subjectKind === 'everyone'
          ? 'everyone'
          : subjectKind === 'context'
            ? { context: { key: subjectKey, value: subjectValue } }
            : { [subjectKind]: subjectValue },
      resource: form.get('resource').trim(),
      action: form.get('action').trim(),
      effect: form.get('effect'),
    };
    editingId = formElement.dataset?.editing === 'true' ? rule.id : '';
    ruleSaveAttempted = true;
    await json(
      editingId ? `/api/v1/policy/rules/${encodeURIComponent(editingId)}` : '/api/v1/policy/rules',
      {
        method: editingId ? 'PUT' : 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(rule),
      },
    );
    if (formElement.dataset.ensureAppsWorkspace === 'true') {
      const rules = await json('/api/v1/policy/rules');
      const hasWorkspaceAccess = rules.some(
        (existing) =>
          subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
          existing.resource === 'plugin:apps.core' &&
          existing.action === 'plugin.view' &&
          existing.effect === 'allow',
      );
      if (!hasWorkspaceAccess) {
        const workspaceIdStem = `${subjectKind}-${subjectValue}-apps-core-view`
          .replace(/[^A-Za-z0-9._-]/g, '-')
          .slice(0, 112);
        const ruleIds = new Set(rules.map((existing) => existing.id));
        let workspaceId = workspaceIdStem;
        for (let suffix = 1; ruleIds.has(workspaceId); suffix += 1) {
          const suffixText = `-${suffix}`;
          workspaceId = `${workspaceIdStem.slice(0, 128 - suffixText.length)}${suffixText}`;
        }
        await json('/api/v1/policy/rules', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            id: workspaceId,
            priority: rule.priority,
            subject: rule.subject,
            resource: 'plugin:apps.core',
            action: 'plugin.view',
            effect: 'allow',
          }),
        });
      }
    }
    document.querySelector('#create-acl-rule-dialog').close();
    renderAclRules(await json('/api/v1/policy/rules'));
    toast(editingId ? 'Access rule updated' : 'Access rule saved');
  } catch (reason) {
    let message = errorMessage(reason, 'The access rule could not be saved.');
    if (ruleSaveAttempted) {
      try {
        const currentRules = await json('/api/v1/policy/rules');
        renderAclRules(currentRules);
        const appRulePersisted = currentRules.some(
          (existing) =>
            existing.id === rule.id &&
            subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
            existing.priority === rule.priority &&
            existing.resource === rule.resource &&
            existing.action === rule.action &&
            existing.effect === rule.effect,
        );
        const workspaceAccessPersisted = currentRules.some(
          (existing) =>
            subjectLabel(existing.subject) === subjectLabel(rule.subject) &&
            existing.resource === 'plugin:apps.core' &&
            existing.action === 'plugin.view' &&
            existing.effect === 'allow',
        );
        if (
          appRulePersisted &&
          (formElement.dataset.ensureAppsWorkspace !== 'true' || workspaceAccessPersisted)
        ) {
          if (reason?.status) {
            // A server-side HTTP error may describe a partial failure after policy persistence
            // (for example, the audit record failed). Do not label that operation successful;
            // the refreshed rule list is useful evidence, but the caller still needs the error.
            message = `${errorMessage(reason, 'The server reported a failure while saving the rule.')} Current ACL rules were reloaded; verify the rule and audit status before retrying.`;
          } else {
            document.querySelector('#create-acl-rule-dialog').close();
            toast(editingId ? 'Access rule updated' : 'Access rule saved');
            return;
          }
        }
        if (
          formElement.dataset.ensureAppsWorkspace === 'true' &&
          appRulePersisted &&
          !workspaceAccessPersisted
        ) {
          message = `App access was saved, but Apps workspace access was not. The ACL list was reloaded; this user or group cannot see the app until workspace access is saved. Retry to complete it. (${message})`;
        } else {
          message = `${message} Current ACL rules were reloaded.`;
        }
      } catch {
        // Preserve the original save error when current policy cannot be fetched.
      }
    }
    error.textContent = message;
    error.hidden = false;
    focusAdminError(error);
  }
};
function selectView(id, label, tabId = id) {
  stopRemovableBackupEventStream();
  activeView = tabId;
  openWorkspaceTab(tabId, id, label);
  if (id === 'files') {
    const state = fileTabStates.get(tabId) || { path: '', query: '', view: 'list' };
    fileBrowserPath = state.path;
    fileBrowserQuery = state.query;
    fileBrowserView = state.view;
  }
  document.querySelector('#page-title').textContent = label;
  document.querySelector('#page-kicker').textContent =
    id === 'home' ? homeKicker() : `Workspace · ${label}`;
  document.querySelector('#main-content').classList.toggle('file-mode', id === 'files');
  renderNav();
  const dashboard = document.querySelector('#dashboard-content');
  const page = document.querySelector('#plugin-page');
  page.classList.remove('file-workspace-page');
  if (id === 'apps' && visiblePluginIds === null) {
    dashboard.hidden = true;
    page.hidden = false;
    const loading = document.createElement('p');
    loading.className = 'workspace-intro';
    loading.textContent = 'Loading available application tools…';
    page.replaceChildren(loading);
    pluginVisibilityReady.then(() => {
      if (activeView !== tabId) return;
      if (visiblePluginIds === null) {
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
  dashboard.hidden = false;
  page.hidden = true;
}
function toast(message) {
  const node = document.querySelector('#toast');
  node.textContent = message;
  node.classList.add('visible');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove('visible'), 3200);
}
function errorMessage(reason, fallback) {
  const message = String(reason.message || reason);
  if (!message || message === '[object Object]') return fallback;
  return message.replace(/^\"|\"$/g, '');
}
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

async function initialize() {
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
    passkeysConfigured = authentication.passkeys_configured === true;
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

async function loadPasskeyAvailability() {
  const response = await fetch('/api/v1/auth/status', { credentials: 'same-origin' });
  if (!response.ok) return;
  passkeysConfigured = (await response.json()).passkeys_configured === true;
  setPasskeyLoginVisibility();
}

function setPasskeyLoginVisibility() {
  const button = document.querySelector('#passkey-login');
  button.hidden = !passkeysConfigured || !window.PublicKeyCredential;
}

function base64UrlToBytes(value) {
  const padded = value
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(value.length / 4) * 4, '=');
  const decoded = atob(padded);
  return Uint8Array.from(decoded, (character) => character.charCodeAt(0));
}

function bytesToBase64Url(bytes) {
  let binary = '';
  new Uint8Array(bytes).forEach((value) => {
    binary += String.fromCharCode(value);
  });
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function publicKeyOptionsFromJson(options) {
  const publicKey = structuredClone(options.publicKey || options);
  publicKey.challenge = base64UrlToBytes(publicKey.challenge);
  if (publicKey.user?.id) publicKey.user.id = base64UrlToBytes(publicKey.user.id);
  for (const collection of ['allowCredentials', 'excludeCredentials']) {
    for (const credential of publicKey[collection] || []) {
      credential.id = base64UrlToBytes(credential.id);
    }
  }
  return publicKey;
}

function credentialToJson(credential) {
  if (typeof credential.toJSON === 'function') return credential.toJSON();
  const response = credential.response;
  const serialized = {
    id: credential.id,
    rawId: bytesToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
    },
  };
  if (response.attestationObject) {
    serialized.response.attestationObject = bytesToBase64Url(response.attestationObject);
  } else {
    serialized.response.authenticatorData = bytesToBase64Url(response.authenticatorData);
    serialized.response.signature = bytesToBase64Url(response.signature);
    if (response.userHandle) serialized.response.userHandle = bytesToBase64Url(response.userHandle);
  }
  return serialized;
}

async function establishPasskeySession(username) {
  const start = await fetch('/api/v1/auth/passkeys/login/start', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username }),
  });
  if (!start.ok) throw new Error('Passkey sign-in could not be started.');
  const ceremony = await start.json();
  const credential = await navigator.credentials.get({
    publicKey: publicKeyOptionsFromJson(ceremony.public_key),
  });
  if (!credential) throw new Error('No passkey was selected.');
  const finish = await fetch('/api/v1/auth/passkeys/login/finish', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({
      ceremony_id: ceremony.ceremony_id,
      credential: credentialToJson(credential),
    }),
  });
  if (!finish.ok) throw new Error('Passkey sign-in was rejected.');
  const session = await finish.json();
  sessionStorage.setItem(csrfKey, session.csrf_token);
  resetWorkspaceForSession();
  setCurrentSubject(session.subject);
  await loadPreferences();
  await refresh();
}

async function registerPasskey() {
  const ceremony = await json('/api/v1/auth/passkeys/register/start', { method: 'POST' });
  const credential = await navigator.credentials.create({
    publicKey: publicKeyOptionsFromJson(ceremony.public_key),
  });
  if (!credential) throw new Error('No passkey was created.');
  await json('/api/v1/auth/passkeys/register/finish', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      ceremony_id: ceremony.ceremony_id,
      credential: credentialToJson(credential),
    }),
  });
}

async function establishBrowserSession(username, password) {
  const response = await fetch('/api/v1/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ username, password }),
  });
  if (!response.ok) throw new Error('Invalid username or password');
  const session = await response.json();
  sessionStorage.setItem(csrfKey, session.csrf_token);
  resetWorkspaceForSession();
  setCurrentSubject(session.subject);
  await loadPreferences();
  await refresh();
}

function showBootstrap() {
  const dialog = document.querySelector('#bootstrap-dialog');
  if (!dialog.open) dialog.showModal();
}

function showLogin() {
  const dialog = document.querySelector('#login-dialog');
  if (!dialog.open) dialog.showModal();
}

async function loadOidcProvider() {
  const link = document.querySelector('#oidc-login');
  link.hidden = true;
  try {
    const response = await fetch('/api/v1/auth/oidc/providers', { credentials: 'same-origin' });
    if (!response.ok) return;
    const providers = await response.json();
    if (providers.length !== 1) return;
    link.href = `/api/v1/auth/oidc/${encodeURIComponent(providers[0].id)}/start`;
    link.hidden = false;
  } catch {
    // Local password login remains available if the optional OIDC provider cannot be discovered.
  }
}

initialize();

document.querySelector('#bootstrap-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#bootstrap-error');
  error.hidden = true;
  const password = form.get('password');
  if (password !== form.get('password_confirmation')) {
    error.textContent = 'Passwords do not match.';
    error.hidden = false;
    return;
  }
  try {
    const response = await fetch('/api/v1/auth/bootstrap', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({
        username: form.get('username'),
        display_name: form.get('display_name'),
        password,
      }),
    });
    if (!response.ok) throw new Error('The administrator could not be created.');
    await establishBrowserSession(form.get('username'), password);
    document.querySelector('#bootstrap-dialog').close();
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The administrator could not be created.');
    error.hidden = false;
  }
};

document.querySelector('#login-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#login-error');
  error.hidden = true;
  try {
    await establishBrowserSession(form.get('username'), form.get('password'));
    document.querySelector('#login-dialog').close();
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Invalid username or password.');
    error.hidden = false;
  }
};

document.querySelector('#browser-recovery-open').onclick = () => {
  const username = document.querySelector('#login-username').value.trim();
  const form = document.querySelector('#browser-recovery-form');
  form.reset();
  form.elements.username.value = username;
  browserRecoveryCsrfToken = null;
  const error = document.querySelector('#browser-recovery-error');
  error.textContent = '';
  error.hidden = true;
  document.querySelector('#login-dialog').close();
  document.querySelector('#browser-recovery-dialog').showModal();
};

document.querySelector('#browser-recovery-cancel').onclick = () => {
  browserRecoveryCsrfToken = null;
  document.querySelector('#browser-recovery-form').reset();
  const error = document.querySelector('#browser-recovery-error');
  error.textContent = '';
  error.hidden = true;
  document.querySelector('#browser-recovery-dialog').close();
  showLogin();
};

document.querySelector('#browser-recovery-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  const error = document.querySelector('#browser-recovery-error');
  error.hidden = true;
  if (values.get('new_password') !== values.get('password_confirmation')) {
    error.textContent = 'Passwords do not match.';
    error.hidden = false;
    return;
  }

  try {
    if (!browserRecoveryCsrfToken) {
      const challengeResponse = await fetch('/api/v1/auth/recovery/challenge', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          username: values.get('username'),
          recovery_code: values.get('recovery_code'),
        }),
      });
      const challenge = await challengeResponse.json().catch(() => ({}));
      if (!challengeResponse.ok || typeof challenge.csrf_token !== 'string') {
        browserRecoveryCsrfToken = null;
        throw new Error(challenge.error || 'The recovery code could not be used.');
      }
      browserRecoveryCsrfToken = challenge.csrf_token;
    }

    const response = await fetch('/api/v1/auth/recovery/password', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-csrf-token': browserRecoveryCsrfToken,
      },
      credentials: 'same-origin',
      body: JSON.stringify({
        username: values.get('username'),
        recovery_code: values.get('recovery_code'),
        new_password: values.get('new_password'),
      }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(result.error || 'The recovery code could not be used.');
    }
    browserRecoveryCsrfToken = null;
    document.querySelector('#login-username').value = values.get('username');
    document.querySelector('#login-password').value = '';
    form.reset();
    document.querySelector('#browser-recovery-dialog').close();
    showLogin();
    toast('Password reset. Sign in with your new password.');
  } catch (reason) {
    browserRecoveryCsrfToken = null;
    error.textContent = errorMessage(reason, 'The password could not be reset.');
    error.hidden = false;
  }
};

document.querySelector('#passkey-login').onclick = async () => {
  const error = document.querySelector('#login-error');
  error.hidden = true;
  const username = document.querySelector('#login-username').value.trim();
  if (!username) {
    error.textContent = 'Enter your username before using a passkey.';
    error.hidden = false;
    return;
  }
  try {
    await establishPasskeySession(username);
    document.querySelector('#login-dialog').close();
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Passkey sign-in was rejected.');
    error.hidden = false;
  }
};

async function signOut() {
  try {
    await json('/api/v1/auth/logout', { method: 'POST' });
    sessionStorage.removeItem(csrfKey);
    clearHostFilesystemElevation();
    preferencesLoaded = false;
    resetWorkspaceForSession();
    setCurrentSubject(null);
    document.querySelector('#account-dialog').close();
    showLogin();
  } catch (error) {
    toast(errorMessage(error, 'Could not sign out.'));
  }
}
document.querySelector('#logout').onclick = openAccountMenu;
document.querySelector('#account-close').onclick = () =>
  document.querySelector('#account-dialog').close();
document.querySelector('#account-change-password').onclick = () => {
  document.querySelector('#account-dialog').close();
  document.querySelector('#change-own-password-form').reset();
  document.querySelector('#change-own-password-error').hidden = true;
  document.querySelector('#change-own-password-dialog').showModal();
  document.querySelector('#change-own-password-form').elements.current_password.focus();
};
document.querySelectorAll('[data-action="close-own-password"]').forEach((button) => {
  button.onclick = () => document.querySelector('#change-own-password-dialog').close();
});
document.querySelector('#change-own-password-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = new FormData(form);
  const error = document.querySelector('#change-own-password-error');
  const submit = form.querySelector('[type="submit"]');
  error.hidden = true;
  if (values.get('new_password') !== values.get('password_confirmation')) {
    error.textContent = 'New passwords do not match.';
    error.hidden = false;
    return;
  }
  const username = currentSubject?.username || '';
  submit.disabled = true;
  try {
    await json('/api/v1/auth/password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        current_password: values.get('current_password'),
        new_password: values.get('new_password'),
      }),
    });
    form.reset();
    document.querySelector('#change-own-password-dialog').close();
    sessionStorage.removeItem(csrfKey);
    clearHostFilesystemElevation();
    preferencesLoaded = false;
    resetWorkspaceForSession();
    setCurrentSubject(null);
    document.querySelector('#login-username').value = username;
    showLogin();
    toast('Password changed. Sign in again with your new password.');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The password could not be changed.');
    error.hidden = false;
    focusAdminError(error);
  } finally {
    submit.disabled = false;
  }
};
document.querySelector('#account-logout').onclick = signOut;

function renderPluginNav() {
  // Kept as a harmless compatibility shim for older callers. Plugin contributions are cards,
  // commands, or detachable pages — never permanent sidebar entries.
  renderPluginTools();
}

function pluginToolDescription(pluginId, title) {
  const descriptions = {
    'vpn.core': 'Private access and connected providers',
    'vpn.tailnet': 'Tailnet and Headscale access policy',
    'vpn.wireguard': 'Private tunnel configuration',
    'vpn.openvpn': 'OpenVPN server and client access',
    'vpn.dns': 'Private DNS for connected devices',
    'dns.core': 'Managed DNS records and resolver intent',
    'nodes.core': 'Connected HomeKhelper nodes',
    'nodes.mesh': 'Independent mesh connections',
    'nodes.primary-secondary': 'Primary and secondary node roles',
    'reverse-proxy.core': 'Internal and external application routes',
    'storage.core': 'Volumes and managed storage',
    'storage.apfs': 'Managed APFS workload volumes',
    'storage.format': 'Prepare an approved disk for use',
    'raid.core': 'Array health and attached storage',
    'lvm.core': 'Logical volumes and capacity',
    'zfs.core': 'ZFS pools and datasets',
    'smart.core': 'Drive health information',
    'backup.sftp': 'Pinned off-site backup destinations',
    'backup.smb': 'Backup destinations on approved SMB mounts',
    'backup.removable': 'Backups on mounted removable drives',
    'sync.core': 'Managed folder synchronization',
    'containers.docker': 'Docker workloads and networks',
    'containers.podman': 'Podman workloads and networks',
    'containers.apple': 'Apple Container workloads',
  };
  return descriptions[pluginId] || `${title} management`;
}

function renderPluginTools() {
  const section = document.querySelector('#plugin-tools-section');
  const root = document.querySelector('#plugin-tools');
  root.replaceChildren();
  const pages = pluginUi.filter(
    ([, item]) => item.type === 'page' || item.type === 'workspace_page',
  );
  section.hidden = !pages.length;
  const categoryFor = (plugin) => {
    if (
      plugin.startsWith('network.') ||
      plugin.startsWith('vpn.') ||
      plugin.startsWith('dns.') ||
      plugin.startsWith('nodes.') ||
      plugin.startsWith('reverse-proxy')
    )
      return { id: 'connectivity', title: 'Connectivity', icon: 'network', order: 10 };
    if (
      plugin.startsWith('storage.') ||
      plugin === 'files.host' ||
      ['devices.core', 'lvm.core', 'raid.core', 'smart.core', 'zfs.core'].includes(plugin)
    )
      return { id: 'storage', title: 'Storage', icon: 'folder', order: 20 };
    if (
      plugin.startsWith('apps.') ||
      plugin.includes('docker') ||
      plugin.includes('podman') ||
      plugin.includes('container') ||
      plugin.includes('openvscode')
    )
      return { id: 'apps', title: 'Applications', icon: 'grid', order: 30 };
    if (plugin.includes('backup') || plugin.includes('sync'))
      return { id: 'protection', title: 'Data protection', icon: 'archive', order: 40 };
    return { id: 'server', title: 'Server', icon: 'server', order: 50 };
  };
  const groups = new Map();
  for (const page of pages) {
    const [plugin, item] = page;
    // A plugin-owned workspace key takes precedence. The shell creates that category on the
    // fly, so plugin installation order cannot determine the information architecture.
    const workspace =
      item.type === 'workspace_page'
        ? {
            id: item.workspace_id,
            title: item.workspace_title,
            icon: item.workspace_icon,
          }
        : categoryFor(plugin);
    const group = groups.get(workspace.id) || { workspace, entries: [] };
    group.entries.push(page);
    groups.set(workspace.id, group);
  }
  const tabs = document.createElement('div');
  tabs.className = 'plugin-tool-tabs';
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', 'Application categories');
  tabs.setAttribute('aria-orientation', 'horizontal');
  const panes = document.createElement('div');
  panes.className = 'plugin-tool-panes';
  let first = true;
  const orderedGroups = [...groups.values()].sort(
    (left, right) => (left.workspace.order || 0) - (right.workspace.order || 0),
  );
  orderedGroups.forEach(({ workspace, entries }, index) => {
    entries.sort(([, left], [, right]) => left.title.localeCompare(right.title));
    const tab = document.createElement('button');
    tab.type = 'button';
    tab.className = 'plugin-tool-tab ui-segmented-button' + (first ? ' active' : '');
    tab.id = `plugin-category-tab-${index}`;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-selected', String(first));
    tab.setAttribute('aria-controls', `plugin-category-panel-${index}`);
    tab.tabIndex = first ? 0 : -1;
    tab.append(icon(workspace.icon), document.createTextNode(workspace.title));
    const pane = document.createElement('div');
    pane.className = 'plugin-tools-grid';
    pane.id = `plugin-category-panel-${index}`;
    pane.setAttribute('role', 'tabpanel');
    pane.setAttribute('aria-labelledby', tab.id);
    pane.tabIndex = 0;
    pane.hidden = !first;
    tab.onclick = () => {
      tabs.querySelectorAll('[role="tab"]').forEach((button) => {
        const selected = button === tab;
        button.classList.toggle('active', selected);
        button.setAttribute('aria-selected', String(selected));
        button.tabIndex = selected ? 0 : -1;
      });
      panes
        .querySelectorAll(':scope > div')
        .forEach((candidate) => (candidate.hidden = candidate !== pane));
    };
    tab.onkeydown = (event) => {
      const destination = tabDestination(index, orderedGroups.length, event.key);
      if (destination === undefined) return;
      event.preventDefault();
      const nextTab = tabs.querySelectorAll('[role="tab"]')[destination];
      nextTab.focus();
      nextTab.click();
    };
    tabs.append(tab);
    panes.append(pane);
    for (const [plugin, item] of entries) {
      const card = ui.card([], {
        interactive: true,
        className: 'plugin-tool-card ui-animate-in',
      });
      const iconWrap = document.createElement('div');
      iconWrap.className = 'plugin-tool-icon';
      iconWrap.append(icon(item.icon || 'plug'));
      const details = document.createElement('div');
      const title = document.createElement('h3');
      title.textContent = item.title;
      const description = document.createElement('p');
      description.textContent = pluginToolDescription(plugin, item.title);
      details.append(title, description);
      const open = ui.button('Open tool', {
        variant: 'ghost',
        icon: item.icon || 'plug',
        onClick: () => selectPluginPage(plugin, item.title),
      });
      open.onauxclick = (event) => {
        if (event.button !== 1) return;
        event.preventDefault();
        selectPluginPage(plugin, item.title, `plugin:${plugin}:${crypto.randomUUID()}`);
      };
      card.append(iconWrap, details, open);
      pane.append(card);
    }
    first = false;
  });
  root.append(tabs, panes);
}

async function selectPluginPage(pluginId, title, tabId = `plugin:${pluginId}`) {
  if (pluginId !== 'backup.removable') stopRemovableBackupEventStream();
  activeView = tabId;
  openWorkspaceTab(tabId, `plugin:${pluginId}`, title);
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
    if (pluginId === 'shares.core') {
      await renderSharesManager(page);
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

function renderPluginError(target, error) {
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

async function fileOperation(operation, input) {
  return json(`/api/v1/plugins/files.core/operations/${operation}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(input),
  });
}

function fileIconName(entry) {
  if (entry.directory) return 'folder';
  const extension = entry.name.split('.').pop()?.toLocaleLowerCase();
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg'].includes(extension)) return 'image';
  if (['zip', 'gz', 'xz', 'tar', '7z'].includes(extension)) return 'archive';
  if (
    ['rs', 'js', 'ts', 'json', 'toml', 'yaml', 'yml', 'html', 'css', 'py', 'sh'].includes(extension)
  )
    return 'code';
  if (
    [
      'txt',
      'md',
      'pdf',
      'doc',
      'docx',
      'csv',
      'tsv',
      'xls',
      'xlsx',
      'ppt',
      'pptx',
      'odt',
      'ods',
      'odp',
    ].includes(extension)
  )
    return 'document';
  return 'file';
}

function displayBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${bytes || 0} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes;
  let unit = -1;
  do {
    value /= 1024;
    unit += 1;
  } while (value >= 1024 && unit < units.length - 1);
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}

async function downloadManagedFile(path, name) {
  const chunkBytes = 1024 * 1024;
  const maximumBytes = 512 * 1024 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('Browser downloads are limited to 512 MiB.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('File size changed during download. Retry after the file stops changing.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid file chunk.');
    }
    if (offset < expectedSize && bytes.length === 0) {
      throw new Error('The file changed before the download finished.');
    }
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);

  const url = URL.createObjectURL(new Blob(chunks));
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
  toast(`Downloading ${name}`);
}

function downloadTextFile(name, text, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }
}

function uploadManagedFiles(root, files) {
  const selected = [...files].map((item) =>
    item.file ? item : { file: item, path: item.webkitRelativePath || item.name },
  );
  if (!selected.length) return;
  // Keep the destination bound to the directory where the user started the upload. The
  // transfer awaits a FileReader and one API call per file; navigating elsewhere mid-transfer
  // must not redirect the remaining files into the newly selected directory.
  const destinationDirectory = fileBrowserPath;
  const oversized = selected.find(({ file }) => file.size > 12 * 1024 * 1024);
  if (oversized) {
    toast(`${oversized.file.name} exceeds the current 12 MiB upload limit.`);
    return;
  }
  const upload = async () => {
    for (let index = 0; index < selected.length; index += 1) {
      const { file, path: relative } = selected[index];
      const path = filePath(destinationDirectory, relative);
      const encoded = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(reader.error || new Error('Could not read upload.'));
        reader.onload = () => resolve(String(reader.result).split(',')[1]);
        reader.readAsDataURL(file);
      });
      await fileOperation('write_binary', { path, base64: encoded });
      toast(`Uploading ${index + 1}/${selected.length}: ${relative}`);
    }
    toast(`${selected.length} file${selected.length === 1 ? '' : 's'} uploaded`);
    await renderFileBrowser(root);
  };
  upload().catch((error) => toast(errorMessage(error, 'Upload failed.')));
}

async function droppedManagedFiles(dataTransfer) {
  const output = [];
  const walk = async (entry, prefix = '') => {
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
      output.push({ file, path: `${prefix}${file.name}` });
      return;
    }
    if (!entry.isDirectory) return;
    const reader = entry.createReader();
    const children = [];
    let batch;
    do {
      batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      children.push(...batch);
    } while (batch.length);
    await Promise.all(children.map((child) => walk(child, `${prefix}${entry.name}/`)));
  };
  const entries = [...dataTransfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length) await Promise.all(entries.map((entry) => walk(entry)));
  return output.length ? output : [...dataTransfer.files];
}

async function hostFileOperation(operation, input) {
  const elevation = sessionStorage.getItem(hostAccessTokenKey);
  if (!hostFilesystemElevationActive() || !elevation) {
    throw new Error('Unlock protected host filesystem access first.');
  }
  return json(`/api/v1/plugins/files.host/operations/${operation}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-homekhelper-host-access-token': elevation,
    },
    body: JSON.stringify(input),
  });
}

function hostFilesystemElevationRejected(error) {
  if (error?.status !== 403) {
    return /unlock protected host filesystem access first/i.test(error?.message || '');
  }
  return /administrator elevation token required|valid administrator elevation required|administrator elevation belongs to a different session|invalid or expired host filesystem elevation token/i.test(
    error?.message || '',
  );
}

function hostFileBreadcrumb(root, path) {
  const nav = document.createElement('nav');
  nav.className = 'file-breadcrumb';
  const home = ui.button('Host', {
    variant: 'ghost',
    icon: 'server',
    onClick: () => {
      hostFileBrowserPath = '/';
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    },
  });
  nav.append(home);
  let accumulated = '';
  for (const part of path.split('/').filter(Boolean)) {
    accumulated += `/${part}`;
    const separator = document.createElement('span');
    separator.textContent = '/';
    const crumb = ui.button(part, { variant: 'ghost' });
    const destination = accumulated;
    crumb.onclick = () => {
      hostFileBrowserPath = destination;
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    nav.append(separator, crumb);
  }
  const edit = document.createElement('button');
  edit.type = 'button';
  edit.className = 'file-path-edit ui-button ui-button--ghost';
  edit.textContent = 'Edit path';
  edit.onclick = () => {
    const input = document.createElement('input');
    input.type = 'text';
    input.value = path;
    input.placeholder = 'Folder path, e.g. documents/projects';
    input.setAttribute('aria-label', 'Host folder path');
    const apply = () => {
      const target = input.value.trim().replace(/^\/+|\/+$/g, '');
      if (target.split('/').some((part) => part === '..')) {
        toast('Parent-directory paths are not allowed.');
        return;
      }
      hostFileBrowserPath = target ? `/${target}` : '/';
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    input.onkeydown = (event) => {
      if (event.key === 'Enter') apply();
      if (event.key === 'Escape') renderHostFileBrowser(root);
    };
    nav.replaceChildren(input);
    input.focus();
    input.select();
  };
  nav.append(edit);
  return nav;
}

async function renderHostFileBrowser(root) {
  const elevated = hostFilesystemElevationActive();
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = 'Protected host filesystem · administrator elevation';
  const h2 = document.createElement('h2');
  h2.textContent = 'System files';
  const warning = document.createElement('p');
  warning.className = 'hint';
  warning.textContent =
    'Server ACLs control which paths are visible. Every operation requires administrator elevation; kernel pseudo-filesystems are intentionally unavailable.';
  title.append(eyebrow, h2, warning);
  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  const file = ui.button('Create file', {
    variant: 'primary',
    icon: 'file',
    onClick: () => actions.after(hostTextFileCreationForm(root)),
  });
  if (elevated) actions.append(file);
  heading.append(title, actions);
  shell.append(heading, hostFileBreadcrumb(root, hostFileBrowserPath));
  if (!elevated) {
    const locked = ui.card([], { className: 'file-access-card ui-animate-in' });
    const heading = document.createElement('h3');
    heading.textContent = 'Protected system files are locked';
    const detail = document.createElement('p');
    detail.textContent =
      'Confirm your administrator password and, if required by server policy, a passkey to browse protected host files.';
    const unlock = ui.button('Unlock system files', {
      variant: 'primary',
      icon: 'warning',
      onClick: () => {
        document.querySelector('#host-access-error').hidden = true;
        document.querySelector('#host-access-form').reset();
        document.querySelector('#host-access-dialog').showModal();
      },
    });
    locked.append(heading, detail, unlock);
    shell.append(locked);
    root.append(shell);
    return;
  }
  const list = document.createElement('section');
  list.className = 'file-list';
  let result;
  try {
    result = await hostFileOperation('list', { path: hostFileBrowserPath });
  } catch (error) {
    if (!hostFilesystemElevationRejected(error)) throw error;
    clearHostFilesystemElevation();
    toast('Protected host access expired. Confirm your password again to continue.');
    await renderHostFileBrowser(root);
    return;
  }
  const entries = result.entries || [];
  entries.sort((left, right) => {
    if (left.kind !== right.kind) return left.kind === 'directory' ? -1 : 1;
    return left.name.localeCompare(right.name);
  });
  if (!entries.length) {
    const empty = ui.emptyState(
      'No visible entries',
      'This directory is empty, unavailable, or has no visible entries.',
      { icon: 'folder' },
    );
    list.append(empty);
  }
  for (const entry of entries) {
    const openers = entry.kind === 'file' ? hostFileOpeners(entry.name) : [];
    const textFile = entry.kind === 'file' && hostTextFileSupported(entry.name);
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
    row.title = entry.directory
      ? `Open folder ${entry.name}`
      : textFile
        ? `Edit ${entry.name} with the protected text editor`
        : openers.length
          ? `Preview ${entry.name} with ${openers[0][1].title}`
          : `No installed previewer supports ${entry.name}`;
    row.disabled = entry.kind !== 'directory' && !textFile && openers.length === 0;
    const iconWrap = document.createElement('span');
    iconWrap.className = 'file-row-icon';
    iconWrap.append(icon(entry.kind === 'directory' ? 'folder' : 'file'));
    const label = document.createElement('span');
    label.textContent = entry.name;
    const detail = document.createElement('small');
    detail.textContent = entry.kind === 'directory' ? 'Folder' : entry.kind;
    row.append(iconWrap, label, detail);
    row.onclick = () => {
      if (entry.kind === 'directory') {
        hostFileBrowserPath = entry.path;
        renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
      } else if (textFile) {
        openHostTextFile(root, entry.path, entry.name);
      } else if (openers.length) {
        openHostFileWith(entry.path, entry.name, openers[0][0], openers[0][1]);
      }
    };
    list.append(row);
  }
  shell.append(list);
  root.append(shell);
}

const hostTextFileExtensions = new Set([
  'c',
  'cfg',
  'conf',
  'csv',
  'css',
  'env',
  'go',
  'h',
  'html',
  'ini',
  'js',
  'json',
  'log',
  'list',
  'md',
  'properties',
  'py',
  'rs',
  'service',
  'sh',
  'sql',
  'toml',
  'ts',
  'txt',
  'xml',
  'yaml',
  'yml',
]);

const hostTextFileNames = new Set([
  '.bashrc',
  '.gitconfig',
  '.profile',
  '.zshrc',
  'fstab',
  'group',
  'hosts',
  'hostname',
  'passwd',
  'resolv.conf',
]);

function hostTextFileSupported(name) {
  const normalizedName = name.toLocaleLowerCase();
  const extension = normalizedName.includes('.') ? normalizedName.split('.').pop() : '';
  return hostTextFileNames.has(normalizedName) || hostTextFileExtensions.has(extension);
}

async function openHostTextFile(root, path, name) {
  if (!hostFilesystemElevationActive()) {
    toast('Unlock system files before opening this item.');
    return;
  }

  const dialog = document.querySelector('#file-editor-dialog');
  dialog.replaceChildren();
  const content = document.createElement('div');
  content.className = 'file-editor-content';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  const close = ui.button('Close', { variant: 'ghost' });
  heading.append(title, close);

  const location = document.createElement('p');
  location.className = 'hint';
  location.textContent = `Protected system file · ${path}`;
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.textContent =
    'Changes are written to the system file after administrator elevation. Review the contents before saving.';
  const editor = document.createElement('textarea');
  editor.className = 'host-file-editor-textarea';
  editor.maxLength = 128 * 1024;
  editor.spellcheck = false;
  editor.disabled = true;
  editor.setAttribute('aria-label', `Text contents of ${path}`);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.textContent = 'Loading protected text file…';
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  const save = ui.button('Save changes', { variant: 'primary' });
  save.disabled = true;
  actions.append(status, save);
  content.append(heading, location, warning, editor, actions);
  dialog.append(content);
  dialog.setAttribute('aria-labelledby', title.id);
  dialog.showModal();

  let dirty = false;
  dialog.oncancel = (event) => {
    if (dirty && !window.confirm('Discard unsaved changes to this system file?')) {
      event.preventDefault();
    }
  };
  close.onclick = () => {
    if (dirty && !window.confirm('Discard unsaved changes to this system file?')) return;
    dialog.close();
  };
  editor.oninput = () => {
    dirty = true;
    status.textContent = 'Unsaved changes';
  };

  try {
    const result = await hostFileOperation('read_text', { path });
    editor.value = result.content;
    editor.disabled = false;
    save.disabled = false;
    dirty = false;
    status.textContent = `${result.bytes} bytes · Loaded as UTF-8 text`;
    editor.focus();
  } catch (error) {
    editor.disabled = true;
    save.disabled = true;
    status.textContent = errorMessage(error, 'This file cannot be opened as UTF-8 text.');
    if (hostFilesystemElevationRejected(error)) {
      clearHostFilesystemElevation();
      toast('Protected host access expired. Confirm your password again to continue.');
      dialog.close();
      await renderHostFileBrowser(root);
    }
    return;
  }

  save.onclick = async () => {
    save.disabled = true;
    try {
      const result = await hostFileOperation('write_text', { path, content: editor.value });
      dirty = false;
      status.textContent = `${result.bytes} bytes saved`;
      toast('System file saved');
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not save this system file.');
      if (hostFilesystemElevationRejected(error)) {
        clearHostFilesystemElevation();
        toast('Protected host access expired. Confirm your password again to continue.');
        dialog.close();
        await renderHostFileBrowser(root);
      }
    } finally {
      save.disabled = false;
    }
  };
}

function hostTextFileCreationForm(root) {
  const form = document.createElement('form');
  form.className = 'file-create-form';
  const nameLabel = document.createElement('label');
  nameLabel.className = 'field-label';
  nameLabel.append(document.createTextNode('File name'));
  const name = document.createElement('input');
  name.type = 'text';
  name.name = 'filename';
  name.required = true;
  name.maxLength = 255;
  name.placeholder = 'File name';
  nameLabel.append(name);
  const contentLabel = document.createElement('label');
  contentLabel.className = 'field-label';
  contentLabel.append(document.createTextNode('File contents'));
  const content = document.createElement('textarea');
  content.name = 'content';
  content.required = true;
  content.maxLength = 512 * 1024;
  content.placeholder = 'Text file contents';
  contentLabel.append(content);
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => form.remove() });
  const submit = ui.button('Write file', { variant: 'primary', type: 'submit', icon: 'file' });
  form.append(nameLabel, contentLabel, cancel, submit);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const filename = name.value.trim();
    if (!filename || filename.includes('/') || filename === '.' || filename === '..') {
      toast('Choose a single safe file name.');
      return;
    }
    submit.disabled = true;
    const path =
      hostFileBrowserPath === '/' ? `/${filename}` : `${hostFileBrowserPath}/${filename}`;
    try {
      const result = await hostFileOperation('write_text', { path, content: content.value });
      toast(`${result.bytes} bytes written to ${path}`);
      await renderHostFileBrowser(root);
    } catch (error) {
      toast(errorMessage(error, 'Could not write this system file.'));
      submit.disabled = false;
    }
  };
  return form;
}

function filePath(parent, name) {
  return parent ? `${parent}/${name}` : name;
}

function fileBreadcrumb(root, path) {
  const nav = document.createElement('nav');
  nav.className = 'file-breadcrumb';
  const home = ui.button('Managed files', {
    variant: 'ghost',
    icon: 'folder',
    onClick: () => {
      fileBrowserPath = '';
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    },
  });
  nav.append(home);
  let accumulated = '';
  for (const part of path.split('/').filter(Boolean)) {
    accumulated = filePath(accumulated, part);
    const separator = document.createElement('span');
    separator.textContent = '/';
    const crumb = ui.button(part, { variant: 'ghost' });
    const destination = accumulated;
    crumb.onclick = () => {
      fileBrowserPath = destination;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    nav.append(separator, crumb);
  }
  const input = document.createElement('input');
  input.type = 'text';
  input.value = path;
  input.placeholder = 'Type a folder path…';
  input.setAttribute('aria-label', 'Managed folder path');
  input.onkeydown = (event) => {
    if (event.key !== 'Enter') return;
    const target = input.value.trim().replace(/^\/+|\/+$/g, '');
    if (target.split('/').some((part) => part === '..')) {
      toast('Parent-directory paths are not allowed.');
      return;
    }
    fileBrowserPath = target;
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
  };
  nav.append(input);
  return nav;
}

function fileCreationForm(root, kind) {
  const form = document.createElement('form');
  form.className = 'file-create-form';
  const input = document.createElement('input');
  input.required = true;
  input.autofocus = true;
  input.maxLength = 255;
  input.placeholder = kind === 'folder' ? 'Folder name' : 'File name, e.g. notes.txt';
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => form.remove() });
  const submit = ui.button(kind === 'folder' ? 'Create folder' : 'Create file', {
    variant: 'primary',
    type: 'submit',
    icon: kind === 'folder' ? 'folder' : 'file',
  });
  form.append(input, cancel, submit);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const name = input.value.trim();
    if (!name || name.includes('/') || name === '.' || name === '..') {
      toast('Choose a single safe file or folder name.');
      return;
    }
    submit.disabled = true;
    try {
      const path = filePath(fileBrowserPath, name);
      if (kind === 'folder') await fileOperation('mkdir', { path });
      else await fileOperation('write_text', { path, content: '' });
      toast(kind === 'folder' ? 'Folder created' : 'Empty text file created');
      await renderFileBrowser(root);
    } catch (error) {
      toast(errorMessage(error, 'Could not create this item.'));
      submit.disabled = false;
    }
  };
  return form;
}

function openFileRenameDialog(root, path, name) {
  const dialog = document.querySelector('#rename-file-dialog');
  dialog.renameRoot = root;
  dialog.dataset.path = path;
  document.querySelector('#rename-file-error').hidden = true;
  document.querySelector('#rename-file-name').value = name;
  dialog.showModal();
  document.querySelector('#rename-file-name').focus();
}

document.querySelectorAll('[data-action="close-rename-file"]').forEach((button) => {
  button.onclick = () => document.querySelector('#rename-file-dialog').close();
});

document.querySelector('#rename-file-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#rename-file-dialog');
  const error = document.querySelector('#rename-file-error');
  const name = document.querySelector('#rename-file-name').value.trim();
  error.hidden = true;
  if (!name || name.includes('/') || name === '.' || name === '..') {
    error.textContent = 'Choose a single safe file or folder name.';
    error.hidden = false;
    return;
  }
  const source = dialog.dataset.path;
  const parent = source.split('/').slice(0, -1).join('/');
  try {
    await fileOperation('rename', { path: source, destination: filePath(parent, name) });
    dialog.close();
    toast('Item renamed');
    await renderFileBrowser(dialog.renameRoot);
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Could not rename this item.');
    error.hidden = false;
  }
};

function closeFileContextMenu() {
  const menu = document.querySelector('#file-context-menu');
  menu.hidden = true;
  menu.replaceChildren();
  menu.onkeydown = null;
  menu.removeAttribute('aria-label');
  fileContextInvoker = null;
}

function managedFileOpeners(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  if (!extension) return [];
  return pluginUi.filter(
    ([, item]) =>
      item.type === 'file_opener' &&
      item.targets?.includes('managed') &&
      item.extensions?.some((value) => value.replace(/^\./, '').toLowerCase() === extension),
  );
}

function hostFileOpeners(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  if (!extension) return [];
  return pluginUi.filter(
    ([, item]) =>
      item.type === 'file_opener' &&
      item.targets?.includes('host') &&
      item.extensions?.some((value) => value.replace(/^\./, '').toLocaleLowerCase() === extension),
  );
}

function managedFileActions(entry) {
  const extension = entry.name.includes('.') ? entry.name.split('.').pop().toLocaleLowerCase() : '';
  return pluginUi.filter(
    ([, item]) =>
      item.type === 'file_action' &&
      item.targets?.includes('managed') &&
      (entry.directory ? item.directories : item.extensions?.includes(extension)),
  );
}

async function openManagedFileWith(root, path, openerPlugin, opener) {
  const editor = root.querySelector('#file-editor');
  editor.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = opener.title;
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close';
  close.onclick = () => editor.replaceChildren();
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.textContent = 'Opening…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path }),
      },
    );
    if (
      result &&
      typeof result === 'object' &&
      !Array.isArray(result) &&
      Object.hasOwn(result, 'component_tree')
    ) {
      appendOperationResult(output, result, openerPlugin);
    } else {
      const data = document.createElement('pre');
      data.textContent = JSON.stringify(result, null, 2);
      output.replaceChildren(data);
    }
  } catch (error) {
    output.textContent = errorMessage(error, 'The selected file opener could not open this file.');
  }
}

async function openHostFileWith(path, name, openerPlugin, opener) {
  if (!hostFilesystemElevationActive()) {
    toast('Unlock system files before opening this item.');
    return;
  }
  const editor = document.querySelector('#file-editor-dialog');
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'hint';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.setAttribute('role', 'status');
  output.setAttribute('aria-live', 'polite');
  output.textContent = 'Preparing a protected preview…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
        },
        body: JSON.stringify({ path }),
      },
    );
    appendOperationResult(output, result, openerPlugin);
    output.setAttribute('role', 'region');
    output.removeAttribute('aria-live');
  } catch (error) {
    output.textContent = errorMessage(error, 'The system file could not be previewed.');
  }
}

function saveOpenVsCodeSessionState() {
  if (openVsCodeSessionState) {
    sessionStorage.setItem(
      'homekhelper.openvscode-session',
      JSON.stringify(openVsCodeSessionState),
    );
  } else {
    sessionStorage.removeItem('homekhelper.openvscode-session');
  }
}

function renderOpenVsCodeSession(root, path, launchUrl = null) {
  const editor = root.querySelector('#file-editor');
  editor.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'OpenVSCode editor';
  heading.append(title);
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = `Editing a private copy of /${path}. Changes reach the managed file only when you publish them.`;
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  if (launchUrl) {
    const launch = document.createElement('a');
    launch.className = 'ui-button ui-button--primary';
    launch.href = launchUrl;
    launch.target = '_blank';
    launch.rel = 'noopener noreferrer';
    launch.textContent = 'Open editor in a new tab';
    actions.append(launch);
  } else {
    const unavailable = document.createElement('p');
    unavailable.textContent = 'The one-time launch link is no longer available.';
    const reopen = ui.button('Reopen editor', {
      variant: 'primary',
      onClick: async () => {
        const editorWindow = window.open('about:blank', '_blank');
        if (!editorWindow) {
          toast('Allow a new tab to reopen the editor.');
          return;
        }
        editorWindow.opener = null;
        reopen.disabled = true;
        try {
          const session = await json(
            `/api/v1/openvscode/sessions/${encodeURIComponent(openVsCodeSessionState.id)}/launch`,
            { method: 'POST' },
          );
          editorWindow.location.replace(session.launch_url);
        } catch (error) {
          editorWindow.close();
          toast(errorMessage(error, 'Could not reopen the editor session.'));
        } finally {
          reopen.disabled = false;
        }
      },
    });
    actions.append(unavailable, reopen);
  }
  const save = ui.button('Publish changes', {
    variant: 'primary',
    onClick: async () => {
      save.disabled = true;
      try {
        const result = await json(
          `/api/v1/openvscode/sessions/${encodeURIComponent(openVsCodeSessionState.id)}/commit`,
          { method: 'POST' },
        );
        toast(
          result.conflict
            ? 'The managed file changed after editing started. The editor copy is kept for manual recovery.'
            : 'Editor changes published to the managed file.',
        );
      } catch (error) {
        toast(errorMessage(error, 'Could not publish editor changes.'));
      } finally {
        save.disabled = false;
      }
    },
  });
  const stop = ui.button('Stop editor and discard its copy', {
    variant: 'ghost',
    onClick: async () => {
      stop.disabled = true;
      try {
        const result = await json(
          `/api/v1/openvscode/sessions/${encodeURIComponent(openVsCodeSessionState.id)}`,
          { method: 'DELETE' },
        );
        if (!result.stopped) throw new Error('This editor session has already expired.');
        openVsCodeSessionState = null;
        saveOpenVsCodeSessionState();
        editor.replaceChildren();
        toast('Editor stopped and its temporary copy removed.');
      } catch (error) {
        toast(errorMessage(error, 'Could not stop the editor session.'));
        stop.disabled = false;
      }
    },
  });
  actions.append(save, stop);
  editor.append(heading, description, actions);
}

async function startOpenVsCodeSession(root, path) {
  if (openVsCodeSessionState) {
    if (openVsCodeSessionState.path !== path) {
      toast('Stop the existing editor session before opening another file.');
      return;
    }
    renderOpenVsCodeSession(root, path);
    return;
  }
  renderOpenVsCodeSession(root, path, null);
  const editor = root.querySelector('#file-editor');
  const progress = document.createElement('p');
  progress.textContent = 'Checking file permissions and starting the private editor…';
  editor.append(progress);
  try {
    const session = await json('/api/v1/openvscode/sessions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ selected_file: path }),
    });
    openVsCodeSessionState = { id: session.id, path };
    saveOpenVsCodeSessionState();
    renderOpenVsCodeSession(root, path, session.launch_url);
  } catch (error) {
    editor.replaceChildren();
    toast(errorMessage(error, 'Could not start OpenVSCode for this file.'));
  }
}

function attachFileLongPressContextMenu(row, openMenu) {
  let timer = null;
  let startX = 0;
  let startY = 0;
  let suppressClick = false;
  let suppressNativeContextMenu = false;
  let contextMenuReset = null;

  const cancel = () => {
    if (timer !== null) window.clearTimeout(timer);
    timer = null;
  };

  row.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'mouse' || event.button !== 0 || event.isPrimary === false) return;
    cancel();
    startX = event.clientX;
    startY = event.clientY;
    timer = window.setTimeout(() => {
      timer = null;
      suppressClick = true;
      suppressNativeContextMenu = true;
      contextMenuReset = window.setTimeout(() => {
        suppressNativeContextMenu = false;
        contextMenuReset = null;
      }, 900);
      openMenu({ preventDefault() {}, clientX: startX, clientY: startY });
    }, 550);
  });
  row.addEventListener('pointermove', (event) => {
    if (timer !== null && Math.hypot(event.clientX - startX, event.clientY - startY) > 10) {
      cancel();
    }
  });
  row.addEventListener('pointerup', cancel);
  row.addEventListener('pointercancel', cancel);
  row.addEventListener('contextmenu', (event) => {
    if (timer !== null) cancel();
    if (!suppressNativeContextMenu) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    suppressNativeContextMenu = false;
    if (contextMenuReset !== null) window.clearTimeout(contextMenuReset);
    contextMenuReset = null;
  });

  return () => {
    if (!suppressClick) return false;
    suppressClick = false;
    return true;
  };
}

function openFileContextMenu(event, root, entry, path, invoker = null) {
  event.preventDefault();
  const menu = document.querySelector('#file-context-menu');
  fileContextInvoker = invoker;
  menu.setAttribute('aria-label', `Actions for ${entry.name}`);
  menu.replaceChildren();
  const action = (label, callback, dangerous = false, disabled = false) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    button.className = dangerous ? 'danger-button' : '';
    button.disabled = disabled;
    button.textContent = label;
    button.onclick = () => {
      closeFileContextMenu();
      callback();
    };
    menu.append(button);
  };
  action(entry.directory ? 'Open folder' : 'Open file', () => {
    if (entry.directory) {
      fileBrowserPath = path;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    } else {
      renderFileEditor(root, path, entry.name).catch((error) => renderPluginError(root, error));
    }
  });
  action('Rename', () => openFileRenameDialog(root, path, entry.name));
  if (!entry.directory) {
    action('Download', () =>
      downloadManagedFile(path, entry.name).catch((error) =>
        toast(errorMessage(error, 'Could not download this file.')),
      ),
    );
    if (openVsCodeSessionState?.id && openVsCodeSessionState.path === path) {
      action('Manage OpenVSCode session', () => renderOpenVsCodeSession(root, path));
    } else if (openVsCodeReadiness.ready) {
      action('Edit a private copy in OpenVSCode', () =>
        startOpenVsCodeSession(root, path).catch((error) =>
          toast(errorMessage(error, 'Could not start OpenVSCode.')),
        ),
      );
    } else {
      const unavailableReason =
        {
          checking: 'Checking OpenVSCode availability…',
          not_configured: 'OpenVSCode is not configured',
          permission_required: 'OpenVSCode is not enabled for this account',
          unavailable: 'OpenVSCode readiness is unavailable',
        }[openVsCodeReadiness.reason] || 'OpenVSCode is not ready';
      action(unavailableReason, () => {}, false, true);
    }
  }
  if (entry.directory) {
    const favorite = fileFavorites.includes(path);
    action(favorite ? 'Remove from favorites' : 'Add to favorites', () => {
      fileFavorites = favorite
        ? fileFavorites.filter((candidate) => candidate !== path)
        : [...fileFavorites, path];
      localStorage.setItem('homekhelper.file-favorites', JSON.stringify(fileFavorites));
      toast(favorite ? 'Removed from favorites' : 'Added to favorites');
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    });
  }
  action('Copy managed path', async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(`/${path}`);
      toast('Managed path copied');
    } catch {
      toast(`Managed path: /${path}`);
    }
  });
  for (const [plugin, opener] of managedFileOpeners(entry.name)) {
    action(`Open with ${opener.title}`, () =>
      openManagedFileWith(root, path, plugin, opener).catch((error) =>
        renderPluginError(root, error),
      ),
    );
  }
  for (const [plugin, contribution] of managedFileActions(entry)) {
    action(contribution.title, async () => {
      try {
        const result = await json(
          `/api/v1/plugins/${encodeURIComponent(plugin)}/operations/${encodeURIComponent(contribution.operation)}`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ path }),
          },
        );
        if (contribution.download_result_field) {
          const downloadPath = result[contribution.download_result_field];
          if (typeof downloadPath !== 'string' || !downloadPath || downloadPath.startsWith('/')) {
            throw new Error('The plugin returned an invalid managed download path.');
          }
          const downloadName = downloadPath.split('/').pop();
          if (!downloadName || downloadName === '.' || downloadName === '..') {
            throw new Error('The plugin returned an invalid managed download filename.');
          }
          await downloadManagedFile(downloadPath, downloadName);
        }
        toast(
          result.created
            ? `Created ${result.created}`
            : result.extracted_to
              ? `Extracted to ${result.extracted_to}`
              : `${contribution.title} completed`,
        );
        await renderFileBrowser(root);
      } catch (error) {
        toast(errorMessage(error, `${contribution.title} failed.`));
      }
    });
  }
  action('Properties & permissions', () => openFileProperties(path, entry));
  action(
    'Delete',
    async () => {
      if (!window.confirm(`Delete ${entry.name}? This cannot be undone.`)) return;
      try {
        await fileOperation('remove', { path });
        toast('Item deleted');
        await renderFileBrowser(root);
      } catch (error) {
        toast(errorMessage(error, 'Could not delete this item.'));
      }
    },
    true,
  );
  positionFileContextMenu(menu, event.clientX, event.clientY);
  menu.onkeydown = (keyEvent) => {
    if (keyEvent.key === 'Escape') {
      keyEvent.preventDefault();
      keyEvent.stopPropagation();
      const invokerToRestore = fileContextInvoker;
      closeFileContextMenu();
      if (invokerToRestore?.isConnected) invokerToRestore.focus();
      return;
    }
    const items = [...menu.querySelectorAll('[role="menuitem"]:not(:disabled)')];
    const index = items.indexOf(document.activeElement);
    const destination = menuFocusDestination(index, items.length, keyEvent.key);
    if (destination === undefined) return;
    keyEvent.preventDefault();
    items[destination].focus();
  };
  menu.querySelector('button')?.focus();
}

function positionFileContextMenu(menu, clientX, clientY) {
  menu.hidden = false;
  // Measure the fully rendered menu instead of assuming every file has the same number of
  // actions. A long menu near the bottom of a phone viewport must remain entirely reachable.
  const bounds = menu.getBoundingClientRect();
  const margin = 8;
  const maxX = Math.max(margin, window.innerWidth - bounds.width - margin);
  const maxY = Math.max(margin, window.innerHeight - bounds.height - margin);
  menu.style.left = `${Math.max(margin, Math.min(clientX, maxX))}px`;
  menu.style.top = `${Math.max(margin, Math.min(clientY, maxY))}px`;
}

function policyPatternMatches(pattern, resource) {
  const wildcard = pattern.indexOf('*');
  if (wildcard < 0) return pattern === resource;
  const prefix = pattern.slice(0, wildcard);
  const suffix = pattern.slice(wildcard + 1);
  return resource.startsWith(prefix) && resource.endsWith(suffix);
}

function filePolicyRuleApplies(rule, resource, directory) {
  if (policyPatternMatches(rule.resource, resource)) return true;
  if (!directory) return false;
  const subtreePrefix = `${resource}/`;
  return (
    rule.resource.startsWith(subtreePrefix) ||
    policyPatternMatches(rule.resource, `${subtreePrefix}__homekhelper_permission_probe__`)
  );
}

async function openFileProperties(path, entry) {
  const dialog = document.querySelector('#file-properties-dialog');
  const title = document.querySelector('#file-properties-title');
  const resource = `file:/${path}`;
  const scopedResource = entry.directory ? `${resource}/*` : resource;
  title.textContent = entry.name;
  document.querySelector('#file-properties-path').textContent =
    `${entry.directory ? 'Folder' : 'File'} · /${path} · ${entry.directory ? '—' : displayBytes(entry.bytes)} · ${entry.modified_unix ? new Date(entry.modified_unix * 1000).toLocaleString() : 'modified date unavailable'}${entry.readonly ? ' · read-only' : ''}`;
  const root = document.querySelector('#file-properties-rules');
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Loading applicable access rules…';
  root.replaceChildren(status);
  dialog.showModal();
  try {
    const rules = await json('/api/v1/policy/rules');
    const applicable = rules.filter((rule) =>
      filePolicyRuleApplies(rule, resource, entry.directory),
    );
    status.textContent = applicable.length
      ? `${applicable.length} access rule${applicable.length === 1 ? '' : 's'} apply to this item.`
      : 'No exact or inherited managed-file rules are configured.';
    for (const rule of applicable) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      row.setAttribute('role', 'group');
      const text = document.createElement('span');
      text.textContent = `${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.action}`;
      row.setAttribute(
        'aria-label',
        `Access rule ${rule.id}: ${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.action}`,
      );
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'link-button';
      remove.textContent = 'Remove';
      remove.setAttribute(
        'aria-label',
        `Remove ${rule.effect} ${rule.action} rule for ${subjectLabel(rule.subject)} on ${entry.name}`,
      );
      remove.onclick = async () => {
        remove.disabled = true;
        try {
          await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, {
            method: 'DELETE',
          });
          dialog.close();
          await openFileProperties(path, entry);
          toast('Permission rule removed');
        } catch (error) {
          remove.disabled = false;
          const feedback = document.createElement('p');
          feedback.className = 'ui-alert ui-alert--danger';
          feedback.setAttribute('role', 'alert');
          feedback.tabIndex = -1;
          feedback.textContent = errorMessage(error, 'Permission rule could not be removed.');
          root.append(feedback);
          feedback.focus();
          toast(feedback.textContent);
        }
      };
      row.append(text, remove);
      root.append(row);
    }
    const addPermissionRule = (action, label) => {
      const add = document.createElement('button');
      add.type = 'button';
      add.className = 'soft-button';
      add.textContent = label;
      add.setAttribute('aria-label', `${label} for ${entry.name}`);
      add.onclick = () => {
        dialog.close();
        const pathId = path.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 60) || 'root';
        openRuleDialog({
          id: `file-${pathId}-${crypto.randomUUID().replaceAll('-', '')}`,
          resource: scopedResource,
          action,
        });
      };
      root.append(add);
    };
    addPermissionRule('files.read', 'Add read access');
    addPermissionRule('files.write', 'Add write access');
  } catch (error) {
    status.className = 'ui-alert ui-alert--warning';
    status.setAttribute('role', 'alert');
    status.setAttribute('aria-live', 'assertive');
    status.tabIndex = -1;
    status.textContent =
      error.status === 403
        ? 'You can view this item, but only administrators can inspect or change its permission rules.'
        : errorMessage(error, 'Could not load access rules.');
    status.focus();
  }
}

document.addEventListener('click', (event) => {
  if (!event.target.closest('#file-context-menu')) closeFileContextMenu();
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') closeFileContextMenu();
});

async function renderFileEditor(root, path, name) {
  const editor = document.querySelector('#file-editor-dialog');
  editor.mediaPreviewToken = undefined;
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  if (['csv', 'tsv'].includes(extension)) {
    await renderManagedCsvPreview(editor, path, name, extension === 'tsv' ? '\t' : ',');
    return;
  }
  const officeOpener = managedFileOpeners(name).find(([pluginId]) => pluginId === 'office.preview');
  if (officeOpener) {
    await renderManagedOfficePreview(editor, path, name, officeOpener[0], officeOpener[1]);
    return;
  }
  if (['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp'].includes(extension)) {
    renderOfficeDocumentDownload(editor, path, name);
    return;
  }
  const media = managedMediaDescriptor(name);
  if (media) {
    await renderManagedMediaPreview(editor, path, name, media);
    return;
  }
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = name;
  title.id = 'file-editor-title';
  editor.setAttribute('aria-labelledby', title.id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close editor';
  close.onclick = () => editor.close();
  const content = document.createElement('textarea');
  content.className = 'file-editor-content';
  content.spellcheck = false;
  content.setAttribute('aria-label', `Editor for ${name}`);
  const language = name.includes('.') ? name.split('.').pop().toUpperCase() : 'TEXT';
  const editorMeta = document.createElement('span');
  editorMeta.className = 'editor-language';
  editorMeta.textContent = language;
  heading.append(title, editorMeta, close);
  const lineNumbers = document.createElement('pre');
  lineNumbers.className = 'file-editor-lines';
  lineNumbers.setAttribute('aria-hidden', 'true');
  const surface = document.createElement('div');
  surface.className = 'file-editor-surface';
  surface.append(lineNumbers, content);
  const actions = document.createElement('div');
  actions.className = 'file-editor-actions';
  const save = document.createElement('button');
  save.type = 'button';
  save.className = 'soft-button';
  save.textContent = 'Save changes';
  const rename = document.createElement('button');
  rename.type = 'button';
  rename.className = 'link-button';
  rename.textContent = 'Rename';
  rename.onclick = () => openFileRenameDialog(root, path, name);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'link-button danger-button';
  remove.textContent = 'Delete file';
  const status = document.createElement('span');
  status.className = 'hint';
  actions.append(status, rename, remove, save);
  editor.append(heading, surface, actions);
  const renderLineNumbers = () => {
    const count = Math.max(1, content.value.split('\n').length);
    lineNumbers.textContent = Array.from({ length: count }, (_, index) => index + 1).join('\n');
  };
  content.oninput = () => {
    renderLineNumbers();
    status.textContent = 'Unsaved changes';
  };
  content.onscroll = () => {
    lineNumbers.scrollTop = content.scrollTop;
  };
  try {
    const result = await fileOperation('read_text', { path });
    content.value = result.content;
    renderLineNumbers();
    status.textContent = 'Loaded from the managed data root';
  } catch (error) {
    content.disabled = true;
    save.disabled = true;
    status.textContent = errorMessage(error, 'This file cannot be opened as UTF-8 text.');
  }
  save.onclick = async () => {
    save.disabled = true;
    try {
      const result = await fileOperation('write_text', { path, content: content.value });
      status.textContent = `${result.bytes} bytes saved`;
      toast('File saved');
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not save this file.');
    } finally {
      save.disabled = false;
    }
  };
  content.onkeydown = (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
      event.preventDefault();
      save.click();
    }
  };
  remove.onclick = async () => {
    if (!window.confirm(`Delete ${name}? This cannot be undone.`)) return;
    remove.disabled = true;
    try {
      await fileOperation('remove', { path });
      toast('File deleted');
      await renderFileBrowser(root);
    } catch (error) {
      status.textContent = errorMessage(error, 'Could not delete this file.');
      remove.disabled = false;
    }
  };
}

function parseCsvPreview(source, maxRows = 1000, maxColumns = 100, delimiter = ',') {
  if (
    typeof delimiter !== 'string' ||
    delimiter.length !== 1 ||
    ['"', '\r', '\n'].includes(delimiter)
  ) {
    throw new Error('The spreadsheet delimiter is invalid.');
  }
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  let truncated = false;
  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (quoted) {
      if (character === '"' && source[index + 1] === '"') {
        cell += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        cell += character;
      }
      continue;
    }
    if (character === '"' && cell.length === 0) {
      quoted = true;
    } else if (character === delimiter) {
      if (row.length >= maxColumns - 1) {
        throw new Error(`CSV preview supports up to ${maxColumns} columns per row.`);
      }
      row.push(cell);
      cell = '';
    } else if (character === '\n' || character === '\r') {
      row.push(cell);
      cell = '';
      if (row.some((value) => value.length > 0)) rows.push(row);
      row = [];
      if (character === '\r' && source[index + 1] === '\n') index += 1;
      if (rows.length >= maxRows) {
        truncated = index + 1 < source.length;
        break;
      }
    } else {
      cell += character;
    }
  }
  if (quoted) throw new Error('This CSV file has an unclosed quoted field.');
  if (!truncated && (cell.length > 0 || row.length > 0)) {
    row.push(cell);
    if (row.some((value) => value.length > 0)) rows.push(row);
  }
  const columnCount = Math.min(maxColumns, Math.max(0, ...rows.map((values) => values.length)));
  return {
    rows: rows.map((values) => [
      ...values.slice(0, columnCount),
      ...Array(Math.max(0, columnCount - values.length)).fill(''),
    ]),
    truncated,
  };
}

async function readManagedCsvText(path) {
  const maximumBytes = 2 * 1024 * 1024;
  const chunkBytes = 256 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('CSV preview is limited to 2 MiB. Download the file to view it instead.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('The file changed while loading. Close the preview and retry.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid CSV preview chunk.');
    }
    if (offset < expectedSize && bytes.length === 0)
      throw new Error('The CSV file changed before loading finished.');
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);
  const bytes = new Uint8Array(offset);
  let cursor = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, cursor);
    cursor += chunk.length;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('This CSV file is not valid UTF-8 text.');
  }
}

async function renderManagedCsvPreview(editor, path, name, delimiter = ',') {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Loading a read-only spreadsheet preview…';
  const surface = document.createElement('div');
  surface.className = 'csv-preview';
  editor.append(heading, status, surface);
  try {
    const parsed = parseCsvPreview(await readManagedCsvText(path), 1000, 100, delimiter);
    if (!parsed.rows.length) {
      status.textContent = 'This CSV file has no rows.';
      return;
    }
    const table = document.createElement('table');
    table.className = 'csv-preview-table';
    const caption = document.createElement('caption');
    caption.textContent = `Read-only ${delimiter === '\t' ? 'TSV' : 'CSV'} spreadsheet preview of ${name}`;
    table.append(caption);
    const head = document.createElement('thead');
    const headerRow = document.createElement('tr');
    for (const value of parsed.rows[0]) {
      const cell = document.createElement('th');
      cell.scope = 'col';
      cell.textContent = value;
      headerRow.append(cell);
    }
    head.append(headerRow);
    table.append(head);
    const body = document.createElement('tbody');
    for (const values of parsed.rows.slice(1)) {
      const row = document.createElement('tr');
      for (const value of values) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      body.append(row);
    }
    table.append(body);
    surface.replaceChildren(table);
    status.textContent = `${parsed.rows.length} row(s) shown${parsed.truncated ? ' · preview limited to the first 1,000 rows' : ''}. This view is read-only.`;
  } catch (error) {
    status.textContent = errorMessage(error, 'Could not load the CSV preview.');
  }
}

async function renderManagedOfficePreview(editor, path, name, openerPlugin, opener) {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const description = document.createElement('p');
  description.className = 'hint';
  description.textContent = opener.description;
  const output = document.createElement('div');
  output.className = 'file-open-output';
  output.setAttribute('role', 'status');
  output.setAttribute('aria-live', 'polite');
  output.textContent = 'Preparing a safe, read-only preview…';
  editor.append(heading, description, output);
  try {
    const result = await json(
      `/api/v1/plugins/${encodeURIComponent(openerPlugin)}/operations/${encodeURIComponent(opener.operation)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path }),
      },
    );
    appendOperationResult(output, result, openerPlugin);
    output.setAttribute('role', 'region');
    output.removeAttribute('aria-live');
  } catch (error) {
    output.textContent = errorMessage(error, 'The Office document could not be previewed.');
  }
}

function renderOfficeDocumentDownload(editor, path, name) {
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.id = 'file-editor-title';
  title.textContent = name;
  editor.setAttribute('aria-labelledby', title.id);
  const close = ui.button('Close preview', { variant: 'ghost', onClick: () => editor.close() });
  heading.append(title, close);
  const message = document.createElement('p');
  message.className = 'workspace-intro';
  message.textContent =
    'This Office document format does not have an in-browser preview. Download the file to open it with a trusted office application.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const download = ui.button('Download document', { variant: 'primary', icon: 'download' });
  download.onclick = async () => {
    download.disabled = true;
    status.textContent = 'Preparing a bounded download…';
    try {
      await downloadManagedFile(path, name);
      status.textContent = `Download started for ${name}.`;
    } catch (error) {
      status.textContent = errorMessage(error, 'The document could not be downloaded.');
    } finally {
      download.disabled = false;
    }
  };
  editor.append(heading, message, status, download);
}

function managedMediaDescriptor(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  const rasterImages = {
    avif: 'image/avif',
    bmp: 'image/bmp',
    gif: 'image/gif',
    jpeg: 'image/jpeg',
    jpg: 'image/jpeg',
    png: 'image/png',
    webp: 'image/webp',
  };
  const audio = {
    flac: 'audio/flac',
    m4a: 'audio/mp4',
    mp3: 'audio/mpeg',
    oga: 'audio/ogg',
    ogg: 'audio/ogg',
    wav: 'audio/wav',
  };
  const video = {
    m4v: 'video/mp4',
    mov: 'video/quicktime',
    mp4: 'video/mp4',
    ogv: 'video/ogg',
    webm: 'video/webm',
  };
  if (extension === 'pdf') return { kind: 'pdf', mime: 'application/pdf' };
  if (rasterImages[extension]) return { kind: 'image', mime: rasterImages[extension] };
  if (audio[extension]) return { kind: 'audio', mime: audio[extension] };
  if (video[extension]) return { kind: 'video', mime: video[extension] };
  return null;
}

async function readManagedMediaBlob(path, descriptor) {
  const maximumBytes = 64 * 1024 * 1024;
  const chunkBytes = 1024 * 1024;
  const chunks = [];
  let expectedSize;
  let offset = 0;
  do {
    const result = await fileOperation('read_chunk', { path, offset, limit: chunkBytes });
    if (!Number.isSafeInteger(result.size) || result.size < 0 || result.size > maximumBytes) {
      throw new Error('Preview is limited to 64 MiB. Download the file to open it instead.');
    }
    if (expectedSize !== undefined && result.size !== expectedSize) {
      throw new Error('File size changed while loading the preview. Close it and retry.');
    }
    expectedSize = result.size;
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (
      bytes.length > chunkBytes ||
      bytes.length > expectedSize - offset ||
      result.next_offset !== offset + bytes.length
    ) {
      throw new Error('The server returned an invalid preview chunk.');
    }
    if (offset < expectedSize && bytes.length === 0) {
      throw new Error('The file changed before the preview finished loading.');
    }
    chunks.push(bytes);
    offset = result.next_offset;
  } while (offset < expectedSize);
  const blob = new Blob(chunks, { type: descriptor.mime });
  if (descriptor.kind === 'pdf') {
    const header = new Uint8Array(await blob.slice(0, 5).arrayBuffer());
    if (header.length !== 5 || String.fromCharCode(...header) !== '%PDF-') {
      throw new Error('This file does not contain a valid PDF header. Download it to inspect it.');
    }
  }
  return blob;
}

async function renderManagedMediaPreview(editor, path, name, descriptor) {
  editor.replaceChildren();
  editor.showModal();
  const previewToken = {};
  editor.mediaPreviewToken = previewToken;
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = name;
  title.id = 'file-editor-title';
  editor.setAttribute('aria-labelledby', title.id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'link-button';
  close.textContent = 'Close preview';
  let previewUrl;
  const dispose = () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    previewUrl = undefined;
    if (editor.mediaPreviewToken === previewToken) editor.mediaPreviewToken = undefined;
  };
  close.onclick = () => {
    dispose();
    editor.close();
  };
  editor.addEventListener('close', dispose, { once: true });
  heading.append(title, close);
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.id = 'file-media-preview-status';
  status.textContent = 'Loading a local preview…';
  const surface = document.createElement('div');
  surface.className = `file-media-preview${descriptor.kind === 'pdf' ? ' file-media-preview--document' : ''}`;
  editor.append(heading, status, surface);
  try {
    const blob = await readManagedMediaBlob(path, descriptor);
    if (!editor.open || editor.mediaPreviewToken !== previewToken) return;
    previewUrl = URL.createObjectURL(blob);
    const media = document.createElement(
      descriptor.kind === 'image' ? 'img' : descriptor.kind === 'pdf' ? 'object' : descriptor.kind,
    );
    media.className = 'file-media-preview__content';
    media.controls = descriptor.kind !== 'image';
    media.preload = 'metadata';
    media.setAttribute(
      'aria-label',
      `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview for ${name}`,
    );
    media.setAttribute('aria-describedby', status.id);
    if (descriptor.kind === 'image') media.alt = name;
    if (descriptor.kind === 'pdf') {
      media.type = descriptor.mime;
      media.data = previewUrl;
      media.title = `${name} PDF preview`;
      const fallback = document.createElement('a');
      fallback.href = previewUrl;
      fallback.download = name;
      fallback.textContent = 'Download PDF';
      media.append(fallback);
    } else {
      media.src = previewUrl;
    }
    media.addEventListener(
      'error',
      () => {
        if (!editor.open || editor.mediaPreviewToken !== previewToken) return;
        status.textContent = `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview could not be opened. Download the original file instead.`;
        const fallback = document.createElement('a');
        fallback.href = previewUrl;
        fallback.download = name;
        fallback.textContent = 'Download original file';
        surface.append(fallback);
      },
      { once: true },
    );
    surface.replaceChildren(media);
    status.textContent = `${descriptor.kind[0].toUpperCase()}${descriptor.kind.slice(1)} preview · ${displayBytes(blob.size)}`;
  } catch (error) {
    status.textContent = errorMessage(error, 'Could not load this preview.');
  }
}

async function renderFileBrowser(root) {
  root.classList.add('file-workspace-page');
  fileTabStates.set(activeView, {
    path: fileBrowserPath,
    query: fileBrowserQuery,
    view: fileBrowserView,
  });
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  if (fileBrowserPath) {
    const up = ui.button('Up', {
      variant: 'ghost',
      icon: 'arrowUp',
      onClick: () => {
        fileBrowserPath = fileBrowserPath.split('/').slice(0, -1).join('/');
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      },
    });
    actions.append(up);
  }
  const folder = ui.button('Create folder', {
    variant: 'ghost',
    icon: 'folder',
    onClick: () => actions.after(fileCreationForm(root, 'folder')),
  });
  const file = ui.button('Create file', {
    variant: 'primary',
    icon: 'file',
    onClick: () => actions.after(fileCreationForm(root, 'file')),
  });
  const upload = ui.button('Upload files', { variant: 'ghost', icon: 'upload' });
  const picker = document.createElement('input');
  picker.type = 'file';
  picker.multiple = true;
  picker.hidden = true;
  picker.onchange = () => uploadManagedFiles(root, picker.files);
  upload.onclick = () => picker.click();
  const folderUpload = ui.button('Upload folder', { variant: 'ghost', icon: 'upload' });
  const folderPicker = document.createElement('input');
  folderPicker.type = 'file';
  folderPicker.multiple = true;
  folderPicker.hidden = true;
  folderPicker.setAttribute('webkitdirectory', '');
  folderPicker.setAttribute('directory', '');
  folderPicker.onchange = () => uploadManagedFiles(root, folderPicker.files);
  folderUpload.onclick = () => folderPicker.click();
  actions.append(folder, file, upload, folderUpload, picker, folderPicker);
  const search = document.createElement('label');
  search.className = 'file-search';
  search.append(icon('search'));
  const searchInput = document.createElement('input');
  searchInput.type = 'search';
  searchInput.placeholder = 'Filter this folder';
  searchInput.value = fileBrowserQuery;
  searchInput.setAttribute('aria-label', 'Filter files in this folder');
  searchInput.oninput = () => {
    fileBrowserQuery = searchInput.value;
    fileTabStates.set(activeView, {
      path: fileBrowserPath,
      query: fileBrowserQuery,
      view: fileBrowserView,
    });
    const query = fileBrowserQuery.trim().toLocaleLowerCase();
    const rows = [...list.querySelectorAll('.file-row')];
    let visibleRows = 0;
    for (const row of rows) {
      row.hidden = query !== '' && !row.dataset.fileName?.toLocaleLowerCase().includes(query);
      if (!row.hidden) visibleRows += 1;
    }
    const existingEmpty = list.querySelector('.ui-empty-state:not(.file-search-empty)');
    if (existingEmpty) existingEmpty.hidden = query !== '';
    let noMatches = list.querySelector('.file-search-empty');
    if (!noMatches) {
      noMatches = ui.emptyState(
        'No files match this filter',
        'Try another search, or clear the filter to show every item.',
        { icon: 'search' },
      );
      noMatches.classList.add('file-search-empty');
      list.append(noMatches);
    }
    noMatches.hidden = query === '' || visibleRows > 0;
  };
  search.append(searchInput);
  const viewControls = document.createElement('details');
  viewControls.className = 'file-view-controls';
  const summary = document.createElement('summary');
  summary.append(icon('sliders'), document.createTextNode('View options'));
  viewControls.append(summary);
  const menu = document.createElement('div');
  menu.className = 'file-view-menu';
  for (const [view, label] of [
    ['list', 'List'],
    ['grid', 'Grid'],
    ['compact', 'Compact'],
  ]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `ui-button ui-button--ghost${fileBrowserView === view ? ' active' : ''}`;
    button.textContent = label;
    button.onclick = () => {
      fileBrowserView = view;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    menu.append(button);
  }
  const hidden = document.createElement('label');
  hidden.className = 'file-hidden-toggle';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.checked = fileShowHidden;
  checkbox.onchange = () => {
    fileShowHidden = checkbox.checked;
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
  };
  hidden.append(checkbox, document.createTextNode('Show hidden files'));
  menu.append(hidden);
  viewControls.append(menu);
  const toolbar = document.createElement('div');
  toolbar.className = 'file-toolbar';
  toolbar.append(search, viewControls, actions);
  heading.append(toolbar);
  shell.append(heading);
  const workspace = document.createElement('div');
  workspace.className = 'file-workspace';
  const list = document.createElement('section');
  list.className = `file-list file-view-${fileBrowserView}`;
  list.ondragover = (event) => {
    event.preventDefault();
    list.classList.add('file-drop-target');
  };
  list.ondragleave = () => list.classList.remove('file-drop-target');
  list.ondrop = async (event) => {
    event.preventDefault();
    list.classList.remove('file-drop-target');
    try {
      uploadManagedFiles(root, await droppedManagedFiles(event.dataTransfer));
    } catch (error) {
      toast(errorMessage(error, 'Could not read dropped items.'));
    }
  };
  const entries = await fileOperation('list', { path: fileBrowserPath });
  const query = fileBrowserQuery.trim().toLocaleLowerCase();
  const visibleEntries = entries.filter((entry) => fileShowHidden || !entry.name.startsWith('.'));
  const matchingEntries = visibleEntries.filter(
    (entry) => !query || entry.name.toLocaleLowerCase().includes(query),
  );
  visibleEntries.sort((left, right) => {
    if (left.directory !== right.directory) return left.directory ? -1 : 1;
    const direction = fileSort.ascending ? 1 : -1;
    if (fileSort.field === 'date')
      return direction * ((left.modified_unix || 0) - (right.modified_unix || 0));
    if (fileSort.field === 'size') return direction * ((left.bytes || 0) - (right.bytes || 0));
    if (fileSort.field === 'type') {
      const type = (entry) => (entry.directory ? 'folder' : entry.name.split('.').pop() || 'file');
      return direction * type(left).localeCompare(type(right));
    }
    return direction * left.name.localeCompare(right.name);
  });
  if (fileBrowserView === 'compact') {
    const columns = document.createElement('div');
    columns.className = 'file-compact-columns';
    for (const [field, label] of [
      ['name', 'Name'],
      ['date', 'Date'],
      ['type', 'Type'],
      ['size', 'Size'],
    ]) {
      const sort = document.createElement('button');
      sort.type = 'button';
      sort.textContent = `${label}${fileSort.field === field ? (fileSort.ascending ? ' ↑' : ' ↓') : ''}`;
      sort.onclick = () => {
        fileSort = { field, ascending: fileSort.field === field ? !fileSort.ascending : true };
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      };
      columns.append(sort);
    }
    list.append(columns);
  }
  if (!visibleEntries.length) {
    const empty = ui.emptyState(
      'This folder is empty',
      'Create a file or folder, upload items, or drop them here.',
      { icon: 'folder' },
    );
    list.append(empty);
  } else if (!matchingEntries.length && query) {
    const empty = ui.emptyState(
      'No files match this filter',
      'Try another search, or clear the filter to show every item.',
      { icon: 'search' },
    );
    empty.classList.add('file-search-empty');
    list.append(empty);
  }
  for (const entry of visibleEntries) {
    const path = filePath(fileBrowserPath, entry.name);
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
    row.dataset.fileName = entry.name;
    row.hidden = query !== '' && !entry.name.toLocaleLowerCase().includes(query);
    row.setAttribute('aria-haspopup', 'menu');
    row.setAttribute('aria-keyshortcuts', 'Shift+F10 ContextMenu');
    row.title = `Open ${entry.name}; press Shift+F10 for actions`;
    const iconWrap = document.createElement('span');
    iconWrap.className = 'file-row-icon';
    iconWrap.append(icon(fileIconName(entry)));
    const label = document.createElement('span');
    label.textContent = entry.name;
    const detail = document.createElement('small');
    const openers = entry.directory ? [] : managedFileOpeners(entry.name);
    detail.textContent = entry.directory
      ? 'Folder'
      : `${displayBytes(entry.bytes)} · ${entry.modified_unix ? new Date(entry.modified_unix * 1000).toLocaleDateString() : 'Unknown date'}${openers.length ? ` · ${openers[0][1].title} available` : ''}`;
    if (openers.length) detail.classList.add('file-opener-available');
    row.append(iconWrap, label, detail);
    const consumeLongPressClick = attachFileLongPressContextMenu(row, (event) =>
      openFileContextMenu(event, root, entry, path, row),
    );
    row.onclick = () => {
      if (consumeLongPressClick()) return;
      if (entry.directory) {
        fileBrowserPath = path;
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      } else {
        renderFileEditor(root, path, entry.name).catch((error) => renderPluginError(root, error));
      }
    };
    row.oncontextmenu = (event) => openFileContextMenu(event, root, entry, path, row);
    row.onkeydown = (event) => {
      if (event.key === 'F2') {
        event.preventDefault();
        openFileRenameDialog(root, path, entry.name);
        return;
      }
      if (event.key === 'Delete') {
        event.preventDefault();
        if (!window.confirm(`Delete ${entry.name}? This cannot be undone.`)) return;
        fileOperation('remove', { path })
          .then(() => {
            toast('Item deleted');
            return renderFileBrowser(root);
          })
          .catch((error) => toast(errorMessage(error, 'Could not delete this item.')));
        return;
      }
      if (event.key !== 'ContextMenu' && !(event.shiftKey && event.key === 'F10')) return;
      event.preventDefault();
      const bounds = row.getBoundingClientRect();
      openFileContextMenu(
        {
          preventDefault() {},
          clientX: bounds.left + Math.min(bounds.width, 120),
          clientY: bounds.top + Math.min(bounds.height, 28),
        },
        root,
        entry,
        path,
        row,
      );
    };
    list.append(row);
  }
  const places = document.createElement('aside');
  places.className = 'file-places';
  const placesTitle = document.createElement('strong');
  placesTitle.textContent = 'Places';
  places.append(placesTitle);
  const place = (label, destination, iconName = 'folder') => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'file-place';
    button.append(icon(iconName), document.createTextNode(label));
    button.onclick = () => {
      fileBrowserPath = destination;
      renderFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    places.append(button);
  };
  place('Managed data', '', 'folder');
  for (const favorite of fileFavorites) place(favorite, favorite, 'folder');
  if (pluginUi.some(([pluginId]) => pluginId === 'files.host')) {
    const system = document.createElement('button');
    system.type = 'button';
    system.className = 'file-place';
    system.append(icon('document'), document.createTextNode('System files'));
    system.onclick = () => selectPluginPage('files.host', 'System files');
    places.append(system);
  }
  workspace.append(list, places);
  const pathbar = fileBreadcrumb(root, fileBrowserPath);
  pathbar.classList.add('file-pathbar');
  const fileOpener = document.createElement('section');
  fileOpener.id = 'file-editor';
  fileOpener.className = 'file-editor';
  fileOpener.setAttribute('aria-live', 'polite');
  shell.append(workspace, pathbar, fileOpener);
  root.append(shell);
}

function renderDockerHubDiscovery(root) {
  const section = document.createElement('section');
  section.className = 'ui-card ui-animate-in manager-editor docker-hub-discovery';
  const title = document.createElement('h2');
  title.textContent = 'Discover Docker Hub images';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Search public Docker Hub images by words such as media server or nginx, choose a repository and tag, then resolve it to an immutable digest. This adds a reviewed definition to your catalog; it does not install or run the image.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const queryField = managerTextField('Search Docker Hub', 'query', '', {
    required: true,
    type: 'search',
    placeholder: 'media server, postgres, nginx…',
  });
  const query = queryField.querySelector('input');
  query.maxLength = 100;
  const search = document.createElement('button');
  search.type = 'submit';
  search.className = 'ui-button ui-button--primary';
  search.textContent = 'Search';
  const results = document.createElement('div');
  results.className = 'docker-hub-results';
  results.setAttribute('aria-label', 'Docker Hub search results');
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;
  form.append(queryField, search, feedback, results);
  const selected = document.createElement('form');
  selected.className = 'manager-form';
  selected.hidden = true;
  const selectedHeading = document.createElement('h3');
  const selectedDetails = document.createElement('p');
  selectedDetails.className = 'hint';
  const tagField = managerTextField('Image tag', 'tag', 'latest', { required: true, type: 'text' });
  const tagInput = tagField.querySelector('input');
  tagInput.maxLength = 128;
  tagInput.pattern = '[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}';
  const tagList = document.createElement('datalist');
  tagList.id = `docker-hub-discovery-tags-${crypto.randomUUID()}`;
  tagInput.setAttribute('list', tagList.id);
  const loadTags = document.createElement('button');
  loadTags.type = 'button';
  loadTags.className = 'ui-button ui-button--ghost';
  loadTags.textContent = 'Load available tags';
  const tagStatus = document.createElement('p');
  tagStatus.className = 'hint';
  tagStatus.setAttribute('role', 'status');
  tagStatus.setAttribute('aria-live', 'polite');
  const tagTools = document.createElement('div');
  tagTools.className = 'docker-hub-tag-tools';
  tagTools.append(loadTags, tagStatus, tagList);
  const nameField = managerTextField('Catalog name', 'name', '', { required: true, type: 'text' });
  const nameInput = nameField.querySelector('input');
  nameInput.maxLength = 128;
  const descriptionField = managerTextField('Description', 'description', '', { type: 'text' });
  const descriptionInput = descriptionField.querySelector('input');
  descriptionInput.maxLength = 2048;
  const runtimeOptions = dockerHubRuntimeOptions(visiblePluginIds);
  const runtimeAvailable = runtimeOptions.length > 0;
  const runtimeField = ui.selectField('Container runtime', 'runtime', runtimeOptions, {
    value: runtimeOptions[0]?.[0] || '',
  });
  const runtimeSelect = runtimeField.querySelector('select');
  runtimeSelect.required = true;
  if (!runtimeAvailable) {
    const unavailable = document.createElement('option');
    unavailable.value = '';
    unavailable.textContent = 'Install Docker or Podman first';
    unavailable.selected = true;
    runtimeSelect.append(unavailable);
    runtimeSelect.disabled = true;
  }
  const runtimeNotice = document.createElement('p');
  runtimeNotice.className = 'hint';
  runtimeNotice.textContent = runtimeAvailable
    ? ''
    : 'Install and enable Docker or Podman before adding this image to the Applications catalog.';
  runtimeNotice.hidden = runtimeAvailable;
  const resolve = document.createElement('button');
  resolve.type = 'button';
  resolve.className = 'ui-button ui-button--ghost';
  resolve.textContent = 'Resolve immutable digest';
  const pinResult = document.createElement('p');
  pinResult.className = 'hint';
  pinResult.setAttribute('aria-live', 'polite');
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'ui-button ui-button--primary';
  save.textContent = 'Add to catalog';
  save.disabled = true;
  const selectedFeedback = document.createElement('p');
  selectedFeedback.className = 'ui-alert ui-alert--danger';
  selectedFeedback.setAttribute('role', 'status');
  selectedFeedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  actions.append(resolve, save);
  selected.append(
    selectedHeading,
    selectedDetails,
    tagField,
    tagTools,
    nameField,
    descriptionField,
    runtimeField,
    runtimeNotice,
    pinResult,
    selectedFeedback,
    actions,
  );

  let selectedRepository = '';
  let resolvedImage = '';
  let searchRequestId = 0;
  let tagsRequestId = 0;
  let resolveRequestId = 0;
  const status = (target, message, isError = true) => {
    target.textContent = message;
    target.hidden = !message;
    target.classList.toggle('ui-alert--danger', isError);
    target.classList.toggle('ui-alert--success', !isError);
  };
  const selectRepository = (item) => {
    tagsRequestId += 1;
    resolveRequestId += 1;
    resolve.disabled = false;
    loadTags.disabled = false;
    tagList.replaceChildren();
    tagStatus.textContent = '';
    selectedRepository = item.repository;
    resolvedImage = '';
    selected.hidden = false;
    selectedHeading.textContent = item.repository;
    selectedDetails.textContent = `${item.official ? 'Official image' : 'Community image'} · ${item.stars} stars${item.description ? ` · ${item.description}` : ''}`;
    nameInput.value = item.repository
      .split('/')
      .at(-1)
      .replace(/[^a-zA-Z0-9_-]/g, '-')
      .slice(0, 128);
    descriptionInput.value = item.description || '';
    pinResult.textContent = '';
    save.disabled = true;
    status(selectedFeedback, '');
    tagInput.focus();
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    const searchText = query.value.trim();
    if (search.disabled || !searchText || searchText.length > 100) return;
    const requestId = ++searchRequestId;
    tagsRequestId += 1;
    resolveRequestId += 1;
    selectedRepository = '';
    resolvedImage = '';
    selected.hidden = true;
    resolve.disabled = false;
    search.disabled = true;
    query.disabled = true;
    results.replaceChildren();
    status(feedback, 'Searching Docker Hub…', false);
    try {
      const matches = await pluginOperation('docker-hub.store', 'search', { query: searchText });
      if (requestId !== searchRequestId) return;
      status(
        feedback,
        matches.length
          ? `${matches.length} image${matches.length === 1 ? '' : 's'} found.`
          : 'No matching images found.',
        false,
      );
      for (const item of matches) {
        const row = document.createElement('article');
        row.className = 'docker-hub-result';
        const details = document.createElement('div');
        const repository = document.createElement('strong');
        repository.textContent = item.repository;
        const summary = document.createElement('span');
        summary.textContent = `${item.official ? 'Official' : 'Community'} · ${item.stars} stars${item.description ? ` · ${item.description}` : ''}`;
        details.append(repository, summary);
        const choose = document.createElement('button');
        choose.type = 'button';
        choose.className = 'ui-button ui-button--ghost';
        choose.textContent = 'Choose';
        choose.setAttribute('aria-label', `Choose ${item.repository}`);
        choose.onclick = () => selectRepository(item);
        row.append(details, choose);
        results.append(row);
      }
    } catch (error) {
      if (requestId === searchRequestId) {
        status(feedback, errorMessage(error, 'Docker Hub search failed.'));
      }
    } finally {
      if (requestId === searchRequestId) {
        search.disabled = false;
        query.disabled = false;
      }
    }
  };
  loadTags.onclick = async () => {
    if (loadTags.disabled || !selectedRepository) return;
    const requestId = ++tagsRequestId;
    const repository = selectedRepository;
    loadTags.disabled = true;
    tagList.replaceChildren();
    tagStatus.textContent = `Loading recent tags for ${repository}…`;
    try {
      const tags = await pluginOperation('docker-hub.store', 'tags', { repository });
      if (requestId !== tagsRequestId || repository !== selectedRepository) return;
      if (!Array.isArray(tags) || tags.length > 25) {
        throw new Error('Docker Hub returned an invalid tag list.');
      }
      const options = tags.map((tag) => {
        if (
          typeof tag?.name !== 'string' ||
          !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(tag.name)
        ) {
          throw new Error('Docker Hub returned an invalid tag name.');
        }
        const option = document.createElement('option');
        option.value = tag.name;
        return option;
      });
      tagList.replaceChildren(...options);
      tagStatus.textContent = options.length
        ? `${options.length} recent tag${options.length === 1 ? '' : 's'} loaded. Choose one or enter a tag manually.`
        : 'No tags were returned. You can enter a tag manually.';
    } catch (error) {
      if (requestId === tagsRequestId) {
        tagStatus.textContent = errorMessage(error, 'Could not load Docker Hub tags.');
      }
    } finally {
      if (requestId === tagsRequestId) loadTags.disabled = false;
    }
  };
  tagInput.addEventListener('input', () => {
    resolveRequestId += 1;
    resolvedImage = '';
    pinResult.textContent = '';
    save.disabled = true;
    resolve.disabled = false;
    status(selectedFeedback, '');
  });
  resolve.onclick = async () => {
    if (resolve.disabled || !selectedRepository || !selected.checkValidity()) {
      selected.reportValidity();
      return;
    }
    const requestId = ++resolveRequestId;
    const repository = selectedRepository;
    const tag = tagInput.value.trim();
    resolve.disabled = true;
    save.disabled = true;
    status(selectedFeedback, 'Resolving the selected tag to its image digest…', false);
    pinResult.textContent = '';
    try {
      const result = await pluginOperation('docker-hub.store', 'resolve', {
        repository,
        tag,
      });
      if (
        requestId !== resolveRequestId ||
        repository !== selectedRepository ||
        tag !== tagInput.value.trim()
      ) {
        return;
      }
      if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(result.image)) {
        throw new Error('The provider did not return a valid immutable image digest.');
      }
      resolvedImage = result.image;
      pinResult.textContent = `Pinned image: ${resolvedImage}`;
      status(
        selectedFeedback,
        'Tag resolved. Review the name and description, then add the pinned definition to the catalog.',
        false,
      );
      save.disabled = !runtimeAvailable;
    } catch (error) {
      if (requestId === resolveRequestId) {
        status(selectedFeedback, errorMessage(error, 'Could not resolve this Docker Hub tag.'));
      }
    } finally {
      if (requestId === resolveRequestId) resolve.disabled = false;
    }
  };
  selected.onsubmit = async (event) => {
    event.preventDefault();
    if (!resolvedImage || !selectedRepository || !selected.checkValidity()) {
      selected.reportValidity();
      return;
    }
    const name = nameInput.value.trim();
    const description = descriptionInput.value.trim();
    const runtime = String(new FormData(selected).get('runtime') || '');
    if (!runtimeAvailable || !runtime) {
      status(selectedFeedback, 'Install and enable Docker or Podman before adding this image.');
      return;
    }
    if (!name || name.length > 128 || description.length > 2048) return;
    const id = selectedRepository
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 128);
    if (
      !id ||
      !window.confirm(
        `Add ${name} to the Applications catalog pinned to ${resolvedImage}? This saves a definition only; you can review its deployment settings before installing it.`,
      )
    )
      return;
    save.disabled = true;
    status(selectedFeedback, 'Checking catalog access…', false);
    try {
      const candidate = {
        manifest_version: 1,
        id,
        name,
        runtime,
        description,
        package: { format_version: 1, image: resolvedImage },
      };
      const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (currentCatalog.some((entry) => entry.id === id)) {
        throw new Error(
          'A catalog entry already uses this ID. Choose a distinct catalog name or edit that entry directly.',
        );
      }
      await pluginOperation('apps.core', 'preflight_catalog', { id });
      await pluginOperation('apps.core', 'upsert_catalog', candidate);
      toast('Pinned image definition added to the catalog.');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      status(
        selectedFeedback,
        errorMessage(error, 'Could not add this definition to the catalog.'),
      );
      save.disabled = false;
    }
  };
  section.append(title, help, form, selected);
  return section;
}

function dockerHubRuntimeOptions(installedPluginIds) {
  return ['docker', 'podman']
    .filter((runtime) => installedPluginIds?.has(runtimePluginId(runtime)))
    .map((runtime) => [runtime, runtime === 'docker' ? 'Docker' : 'Podman']);
}

async function recoverComposeMigrationJournal(journal) {
  await confirmAdministratorElevation();
  const runtimePlugin = runtimePluginId(journal.runtime);
  const lookupReceipts = async (copy) => {
    const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
      container: copy.container,
    });
    if (!Array.isArray(receipts)) throw new Error('Storage returned an invalid copy-receipt list.');
    return managedVolumeCopyReceiptsForIntent(receipts, copy).map((receipt) =>
      managedVolumeCopyRollbackInput(copy, receipt),
    );
  };
  const privateAttempts = journal.recovery?.private_copy_attempts || [];
  const recoveredPrivateReceipts = [
    ...(journal.recovery?.private_copy_receipts || []),
    ...(await Promise.all(privateAttempts.map(lookupReceipts))).flat(),
  ];
  const privateTransaction = {
    backups: new Map(
      (journal.recovery?.private_backups || []).map((backup) => [
        backup.id,
        {
          backupId: backup.backup_id,
          runtimeName: runtimeNameForDeployment({ runtime_name: backup.runtime_name }),
          runtimeId: backup.runtime_id,
          wasRunning: backup.was_running,
          stopped: backup.stopped,
          renamed: backup.renamed,
        },
      ]),
    ),
    copyAttempted: (journal.recovery?.private_copy_attempts || []).map((copy) => ({ ...copy })),
    receipts: [
      ...new Map(
        recoveredPrivateReceipts.map((receipt) => [receipt.target_subvolume_uuid, receipt]),
      ).values(),
    ],
  };
  const errors = [];
  errors.push(...(await rollbackComposePrivateVolumeMigrations(privateTransaction, runtimePlugin)));
  const sharedAttempts = journal.recovery?.shared_copy_attempts || [];
  const recoveredShared = new Set();
  const sharedReceipts = [
    ...(journal.recovery?.shared_copy_receipts || []),
    ...(await Promise.all(sharedAttempts.map(lookupReceipts))).flat(),
  ];
  for (const copy of [...sharedAttempts].reverse()) {
    const key = `${copy.container}\0${copy.source_root}\0${copy.target_root}`;
    if (recoveredShared.has(key)) continue;
    recoveredShared.add(key);
    try {
      await pluginOperation('storage.core', 'recover_managed_volume_copies', {
        runtime: copy.runtime,
        container: copy.container,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: `RECOVER MANAGED VOLUME COPIES ${copy.container} FROM ${copy.source_root} TO ${copy.target_root}`,
      });
    } catch (error) {
      errors.push(
        `${copy.container}/${copy.volume} staging: ${errorMessage(error, 'copy staging cleanup failed')}`,
      );
    }
  }
  for (const receipt of [
    ...new Map(sharedReceipts.map((receipt) => [receipt.target_subvolume_uuid, receipt])).values(),
  ].reverse()) {
    try {
      await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
    } catch (error) {
      errors.push(
        `${receipt.shared_scope}/${receipt.volume}: ${errorMessage(error, 'copy rollback failed')}`,
      );
    }
  }
  for (const consumer of [...(journal.recovery?.stopped_consumers || [])].reverse()) {
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const runtimeName = runtimeNameForDeployment({ runtime_name: consumer.runtime_name });
      const identity = runtimeContainerIdentityForWorkload(inventory, consumer.id, runtimeName);
      if (identity?.expected_runtime_id !== consumer.runtime_id) {
        errors.push(`${consumer.id}: runtime identity changed; left untouched`);
        continue;
      }
      if (parseRuntimeContainerState(inventory, runtimeName || consumer.id) === 'stopped') {
        await pluginOperation(runtimePlugin, 'start', {
          ...runtimeTargetInput(consumer.id, runtimeName),
          expected_runtime_id: consumer.runtime_id,
          expected_runtime_state: 'stopped',
        });
      }
    } catch (error) {
      errors.push(`${consumer.id}: ${errorMessage(error, 'workload restart failed')}`);
    }
  }
  const phase = errors.length ? 'needs_attention' : 'rolled_back';
  const result = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
    id: journal.id,
    expected_revision: journal.revision,
    phase,
    recovery: composeMigrationRecoveryWithObservedBackups(
      journal.recovery,
      privateTransaction.backups,
    ),
  });
  if (errors.length) {
    throw new Error(`Recovery remains incomplete (${result.phase}): ${errors.join('; ')}`);
  }
  return result;
}

function composeMigrationRecoveryWithObservedBackups(recovery = {}, backups = new Map()) {
  return {
    ...structuredClone(recovery),
    private_backups: [...backups].map(([id, backup]) => ({
      id,
      ...(backup.runtimeName ? { runtime_name: backup.runtimeName } : {}),
      backup_id: backup.backupId,
      runtime_id: backup.runtimeId,
      was_running: Boolean(backup.wasRunning),
      stopped: Boolean(backup.stopped),
      renamed: Boolean(backup.renamed),
    })),
  };
}

async function retryComposeMigrationBackupCleanup(journal) {
  if (journal.phase !== 'applying' || journal.version < 3) {
    throw new Error('Only a verified migration with pending backup cleanup can be resumed.');
  }
  await confirmAdministratorElevation();
  const confirmation = `REMOVE COMPOSE ROLLBACK WORKLOADS ${journal.stack_id}`;
  const supplied = window.prompt(
    `The updated stack is already active. This permanently removes only stopped rollback containers; managed volume data is retained. Type exactly: ${confirmation}`,
  );
  if (supplied !== confirmation) {
    throw new Error('Rollback cleanup was cancelled or the confirmation did not match.');
  }

  const runtimePlugin = runtimePluginId(journal.runtime);
  const recovery = structuredClone(journal.recovery || {});
  recovery.private_backups ||= [];
  for (const backup of recovery.private_backups) {
    if (!backup.renamed) continue;
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const names = parseRuntimeContainerNames(inventory);
    const backupRuntimeName = backup.backup_id;
    if (names.includes(backupRuntimeName)) {
      const identity = runtimeContainerIdentityForWorkload(inventory, backup.id, backupRuntimeName);
      if (identity?.expected_runtime_id !== backup.runtime_id) {
        throw new Error(
          `${backup.backup_id}: rollback container identity changed; left untouched.`,
        );
      }
      if (parseRuntimeContainerState(inventory, backupRuntimeName) !== 'stopped') {
        throw new Error(`${backup.backup_id}: rollback container is not stopped; left untouched.`);
      }
      await pluginOperation(runtimePlugin, 'remove', {
        ...runtimeTargetInput(backup.id, backupRuntimeName),
        expected_runtime_id: backup.runtime_id,
        expected_runtime_state: 'stopped',
      });
    }
    backup.renamed = false;
    journal = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
      id: journal.id,
      expected_revision: journal.revision,
      phase: 'applying',
      cleanup_pending: true,
      recovery,
    });
  }
  return pluginOperation('apps.core', 'checkpoint_compose_migration', {
    id: journal.id,
    expected_revision: journal.revision,
    phase: 'committed',
    recovery,
  });
}

async function closeUnreplayableComposeReview(journal) {
  if (journal.phase !== 'applying') {
    throw new Error('Only an applying migration can be closed after manual review.');
  }
  await confirmAdministratorElevation();
  const confirmation = `ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION ${journal.stack_id}`;
  const supplied = window.prompt(
    'Inspect the live workloads, catalog, managed volumes, and proxy routes first. No rollback will be performed by HomeKhelper. Type exactly: ' +
      confirmation,
  );
  if (supplied !== confirmation) {
    throw new Error('Manual review was cancelled or the confirmation did not match.');
  }
  const note = window.prompt(
    'Record what you inspected and how you resolved the situation. This note is retained in the migration journal.',
  );
  if (note === null || note.trim().length < 16) {
    throw new Error('Enter a review note of at least 16 characters.');
  }
  return pluginOperation('apps.core', 'resolve_compose_migration_review', {
    id: journal.id,
    expected_revision: journal.revision,
    confirmation,
    note,
  });
}

function appendComposeMigrationJournalDetails(row, journal) {
  const details = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Inspect saved migration state';
  const pre = document.createElement('pre');
  pre.className = 'operation-result-json';
  pre.textContent = JSON.stringify(
    {
      recovery: journal.recovery,
      review_state: journal.review_state || null,
      resolution: journal.resolution || null,
    },
    null,
    2,
  );
  details.append(summary, pre);
  row.append(details);
}

async function renderComposeMigrationRecovery(shell) {
  let journals;
  try {
    journals = await pluginOperation('apps.core', 'list_compose_migrations', {});
  } catch (error) {
    if (error.status === 403) return;
    throw error;
  }
  if (!Array.isArray(journals) || !journals.length) return;
  const section = document.createElement('section');
  section.className = 'ui-alert ui-alert--warning';
  section.setAttribute('aria-label', 'Interrupted Compose operations');
  const title = document.createElement('strong');
  title.textContent = 'Compose operation recovery';
  section.append(title);
  for (const journal of journals) {
    const row = document.createElement('div');
    row.className = 'compose-migration-recovery-row';
    const summary = document.createElement('p');
    const copyCount =
      (journal.recovery?.private_copy_attempts?.length || 0) +
      (journal.recovery?.shared_copy_attempts?.length || 0);
    summary.textContent = `${journal.stack_id} · ${journal.runtime} · ${journal.phase.replaceAll('_', ' ')} · ${copyCount} volume copy attempt(s)`;
    row.append(summary);
    if (journal.phase === 'recovering') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'The service is recovering staged work. Any copied data is preserved for administrator review.';
      row.append(detail);
    } else if (['preparing', 'staging', 'needs_attention'].includes(journal.phase)) {
      const recover = document.createElement('button');
      recover.type = 'button';
      recover.className = 'ui-button ui-button--secondary';
      recover.textContent = 'Recover staged operation';
      recover.onclick = async () => {
        recover.disabled = true;
        try {
          await recoverComposeMigrationJournal(journal);
          await renderAppsManager(shell);
        } catch (error) {
          recover.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Compose operation recovery failed.');
          row.append(failure);
        }
      };
      row.append(recover);
    } else if (journal.phase === 'applying' && journal.version >= 3) {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'The updated stack is active and verified. Cleanup of one or more stopped rollback containers was interrupted; managed volume data remains in place.';
      row.append(detail);
      appendComposeMigrationJournalDetails(row, journal);
      const cleanup = document.createElement('button');
      cleanup.type = 'button';
      cleanup.className = 'ui-button ui-button--secondary';
      cleanup.textContent = 'Finish rollback cleanup';
      cleanup.onclick = async () => {
        cleanup.disabled = true;
        try {
          await retryComposeMigrationBackupCleanup(journal);
          toast('Stopped rollback containers were cleaned up. Managed data was retained.');
          await renderAppsManager(shell);
        } catch (error) {
          cleanup.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Rollback cleanup could not be completed.');
          row.append(failure);
        }
      };
      row.append(cleanup);
    } else if (journal.phase === 'applying') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'This operation cannot be replayed automatically. Inspect the live workloads, saved stack and workload snapshots, managed-volume receipts, and proxy routes. Closing this review records that you checked the live state; HomeKhelper will perform no rollback.';
      row.append(detail);
      appendComposeMigrationJournalDetails(row, journal);
      const review = document.createElement('button');
      review.type = 'button';
      review.className = 'ui-button ui-button--secondary';
      review.textContent = 'Acknowledge review and close';
      review.onclick = async () => {
        review.disabled = true;
        try {
          await closeUnreplayableComposeReview(journal);
          toast('Manual review recorded. No rollback was performed.');
          await renderAppsManager(shell);
        } catch (error) {
          review.disabled = false;
          const failure = document.createElement('p');
          failure.className = 'ui-alert ui-alert--warning';
          failure.textContent = errorMessage(error, 'Compose review could not be recorded.');
          row.append(failure);
        }
      };
      row.append(review);
    } else if (journal.phase === 'reviewed') {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'Operator acknowledged uncertainty. No rollback was performed. The journal is retained for review.';
      row.append(detail);
      if (journal.resolution?.note) {
        const note = document.createElement('p');
        note.textContent = `Review note: ${journal.resolution.note}`;
        row.append(note);
      }
      appendComposeMigrationJournalDetails(row, journal);
    } else {
      const detail = document.createElement('p');
      detail.className = 'workspace-intro';
      detail.textContent =
        'Application changes had started before interruption. Check workload identities, app definitions, volume roots, and proxy routes before resuming manually; automatic storage-only compensation is disabled for this phase.';
      row.append(detail);
    }
    section.append(row);
  }
  shell.append(section);
}

async function renderAppsManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = 'Launchers';
  const h2 = document.createElement('h2');
  h2.textContent = 'Applications';
  title.append(eyebrow, h2);
  const add = document.createElement('button');
  add.type = 'button';
  add.className = 'ui-button ui-button--primary';
  add.textContent = '+ Add application';
  add.onclick = () => openAppDialog();
  const headingActions = document.createElement('div');
  headingActions.className = 'header-actions';
  const addStack = document.createElement('button');
  addStack.type = 'button';
  addStack.className = 'ui-button ui-button--ghost';
  addStack.textContent = '+ Create stack';
  const importCompose = document.createElement('button');
  importCompose.type = 'button';
  importCompose.className = 'ui-button ui-button--ghost';
  importCompose.textContent = 'Import Compose';
  const importCatalog = document.createElement('button');
  importCatalog.type = 'button';
  importCatalog.className = 'ui-button ui-button--ghost';
  importCatalog.textContent = 'Import catalog';
  headingActions.append(importCatalog, importCompose, addStack, add);
  heading.append(title, headingActions);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Application launchers are personal entry points to services you are allowed to use. Removing a launcher does not delete an app workload.';
  shell.append(heading, intro);
  await renderComposeMigrationRecovery(shell);
  if (visiblePluginIds?.has('docker-hub.store')) {
    shell.append(renderDockerHubDiscovery(root));
  }
  const apps = await json('/api/v1/plugins/apps.core/operations/list', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  });
  let stacks = [];
  let catalog = [];
  const runtimeNetworks = [];
  const runtimeOperations = await loadRuntimeOperationSets();
  try {
    stacks = await pluginOperation('apps.core', 'list_stacks', {});
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  try {
    catalog = await pluginOperation('apps.core', 'list_catalog', {});
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  for (const runtime of ['docker', 'podman', 'apple_container'].filter((runtime) =>
    runtimeSupports(runtimeOperations, runtime, 'list_networks'),
  )) {
    try {
      runtimeNetworks.push({
        runtime,
        networks: parseRuntimeNetworkNames(
          await pluginOperation(runtimePluginId(runtime), 'list_networks', {}),
        ),
      });
    } catch (error) {
      // Network inventory has its own capability. Do not leak it just because this user may
      // manage a launcher, and do not make the rest of Apps unusable when it is denied.
      if (error.status !== 403) throw error;
    }
  }
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  if (!apps.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-app';
    empty.textContent =
      'No application launchers yet. Add one when an authorized app is available.';
    grid.append(empty);
  }
  for (const app of apps.sort((left, right) => left.name.localeCompare(right.name))) {
    const card = document.createElement('article');
    card.className =
      'ui-card ui-card--interactive ui-animate-in app-manager-card' +
      (app.enabled ? '' : ' disabled');
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = (app.icon || app.name).slice(0, 1).toUpperCase();
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = app.name;
    const state = document.createElement('span');
    state.textContent = app.enabled ? 'Visible on dashboard' : 'Hidden from dashboard';
    details.append(name, state);
    top.append(icon, details);
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const open = document.createElement('button');
    open.type = 'button';
    open.className = 'ui-button ui-button--ghost';
    open.textContent = 'Open';
    open.onclick = () => openApplication(app);
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'ui-button ui-button--ghost';
    edit.textContent = 'Edit';
    edit.onclick = () => openAppDialog(app);
    const visibility = document.createElement('button');
    visibility.type = 'button';
    visibility.className = 'ui-button ui-button--ghost';
    visibility.textContent = app.enabled ? 'Hide' : 'Show';
    visibility.onclick = async () => {
      visibility.disabled = true;
      try {
        await json('/api/v1/plugins/apps.core/operations/upsert', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ ...app, enabled: !app.enabled }),
        });
        await renderAppsManager(root);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Could not update launcher visibility.'));
        visibility.disabled = false;
      }
    };
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'ui-button ui-button--danger';
    remove.textContent = 'Remove';
    remove.onclick = async () => {
      if (!window.confirm(`Remove the ${app.name} launcher? The app itself is not deleted.`))
        return;
      remove.disabled = true;
      try {
        await json('/api/v1/plugins/apps.core/operations/remove', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: app.id }),
        });
        toast('Application launcher removed');
        await renderAppsManager(root);
        await refresh();
      } catch (error) {
        toast(errorMessage(error, 'Could not remove this launcher.'));
        remove.disabled = false;
      }
    };
    controls.append(open, edit, visibility, remove);
    card.append(top, controls);
    grid.append(card);
  }
  addStack.disabled = !['docker', 'podman', 'apple_container'].some((runtime) =>
    runtimeSupportsStack(runtimeOperations, runtime),
  );
  addStack.title = addStack.disabled
    ? 'No installed runtime supports the required network and lifecycle operations.'
    : 'Create an isolated application stack.';
  addStack.onclick = () => renderStackEditor(root, apps, catalog, runtimeOperations);
  importCompose.onclick = () => renderComposeImportEditor(root, runtimeOperations);
  importCatalog.onclick = () => renderCatalogImportEditor(root);
  shell.append(grid);
  if (catalog.length) {
    const catalogHeading = document.createElement('div');
    catalogHeading.className = 'section-title';
    const catalogTitle = document.createElement('h2');
    catalogTitle.textContent = 'Catalog';
    const catalogHint = document.createElement('span');
    catalogHint.className = 'hint';
    catalogHint.textContent = 'Declarative workload definitions';
    catalogHeading.append(catalogTitle, catalogHint);
    const catalogGrid = document.createElement('section');
    catalogGrid.className = 'apps-manager-grid';
    for (const entry of catalog.sort((left, right) => left.name.localeCompare(right.name))) {
      const card = document.createElement('article');
      card.className = 'ui-card ui-card--interactive ui-animate-in app-manager-card';
      const name = document.createElement('strong');
      name.textContent = entry.name;
      const metadata = document.createElement('span');
      metadata.textContent = entry.package
        ? `${entry.runtime} · ${entry.package.image}`
        : `${entry.runtime} · metadata only`;
      const description = document.createElement('span');
      description.textContent = entry.description;
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const deploy = document.createElement('button');
      deploy.type = 'button';
      deploy.className = 'ui-button ui-button--primary';
      deploy.textContent = 'Deploy';
      const deploymentOperations = [
        'pull_image',
        'create',
        'start',
        'remove',
        ...(entry.runtime === 'docker' || entry.runtime === 'podman'
          ? ['preflight_pull', 'preflight_create']
          : []),
        ...(entry.package?.deployment?.depends_on?.length ? ['list'] : []),
        ...(entry.package?.deployment?.networks?.length ? ['ensure_network'] : []),
        ...(entry.runtime !== 'apple_container' && entry.package?.deployment?.networks?.length > 1
          ? ['connect_network']
          : []),
        ...(entry.runtime === 'docker' || entry.runtime === 'podman'
          ? entry.package?.deployment?.networks?.length
            ? ['preflight_network']
            : []
          : []),
      ];
      deploy.disabled =
        !['docker', 'podman', 'apple_container'].includes(entry.runtime) ||
        !entry.package ||
        !runtimeSupports(runtimeOperations, entry.runtime, ...deploymentOperations);
      deploy.title = deploy.disabled
        ? 'This catalog entry needs a runtime operation unsupported by the installed platform.'
        : 'Review and deploy this immutable workload.';
      deploy.onclick = () => renderCatalogDeploymentEditor(root, entry, apps, catalog);
      const installed = apps.some((app) => app.id === entry.id);
      const edit = document.createElement('button');
      edit.type = 'button';
      edit.className = 'ui-button ui-button--ghost';
      edit.textContent = 'Edit definition';
      edit.title = installed
        ? 'Edit the definition and safely replace the installed workload.'
        : 'Edit this catalog definition.';
      edit.onclick = () => renderCatalogPackageEditor(root, entry, installed);
      const update = document.createElement('button');
      update.type = 'button';
      update.className = 'ui-button ui-button--ghost';
      update.textContent = 'Update image';
      const requiredUpdateOperations = [
        'list',
        'list_networks',
        'preflight_pull',
        'preflight_create',
        'pull_image',
        'stop',
        'remove',
        'create',
        'start',
        'restart',
        ...(entry.package?.deployment?.networks?.length ? ['ensure_network'] : []),
        ...(entry.runtime !== 'apple_container' &&
        (entry.package?.deployment?.networks?.length || 0) > 1
          ? ['connect_network']
          : []),
      ];
      update.disabled =
        !installed ||
        !entry.package ||
        !runtimeSupports(runtimeOperations, entry.runtime, ...requiredUpdateOperations);
      update.title = !installed
        ? 'Deploy this catalog entry before updating its image.'
        : !runtimeSupports(runtimeOperations, entry.runtime, ...requiredUpdateOperations)
          ? 'The installed runtime does not support the complete update and rollback workflow.'
          : 'Pull a new immutable image, replace this workload, and retain its managed volumes.';
      update.onclick = () => renderCatalogImageUpdateEditor(root, entry);
      update.hidden = !installed;
      const managedVolumes = entry.package?.deployment?.volumes || [];
      const retirementRetryPrefix = `homekhelper.volume-retirement.${entry.id}.`;
      const pendingRetirementNames = Array.from({ length: localStorage.length }, (_, index) =>
        localStorage.key(index),
      )
        .filter((key) => key?.startsWith(retirementRetryPrefix))
        .map((key) => key.slice(retirementRetryPrefix.length));
      const retirementVolumeNames = [
        ...new Set([...managedVolumes.map((volume) => volume.name), ...pendingRetirementNames]),
      ];
      const retireData = document.createElement('button');
      retireData.type = 'button';
      retireData.className = 'ui-button ui-button--danger';
      retireData.textContent = 'Retire data…';
      retireData.hidden =
        !currentSubject?.roles?.includes('administrator') ||
        installed ||
        !['docker', 'podman'].includes(entry.runtime) ||
        !retirementVolumeNames.length;
      retireData.title =
        'Permanently remove an uninstalled app’s managed volume and its catalog declaration.';
      retireData.onclick = async () => {
        if (!currentSubject?.roles?.includes('administrator')) {
          toast('Administrator access is required to retire app data.');
          return;
        }
        try {
          await confirmAdministratorElevation();
          for (const volumeName of retirementVolumeNames) {
            const phrase = `RETIRE MANAGED VOLUME ${entry.id}/${volumeName}`;
            const typed = window.prompt(
              `This permanently deletes the managed data for ${entry.name} (${volumeName}) and removes its declaration. Type exactly:\n\n${phrase}`,
            );
            if (typed !== phrase) throw new Error('Volume retirement was cancelled.');
            const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
            const currentEntry = currentCatalog.find((candidate) => candidate.id === entry.id);
            if (!currentEntry) throw new Error('This app catalog entry no longer exists.');
            const retryKey = `${retirementRetryPrefix}${volumeName}`;
            let retry = null;
            try {
              retry = JSON.parse(localStorage.getItem(retryKey) || 'null');
            } catch {
              throw new Error(
                'The saved retirement retry record is unreadable; data was not changed.',
              );
            }
            const currentVolume = currentEntry.package?.deployment?.volumes?.find(
              (volume) => volume.name === volumeName,
            );
            if (!currentVolume && !retry?.expected_entry)
              throw new Error('This volume declaration has already changed.');
            const requestId = retry?.request_id || newManagedVolumePurgeRequestId();
            const expectedEntry = retry?.expected_entry || currentEntry;
            localStorage.setItem(
              retryKey,
              JSON.stringify({ request_id: requestId, expected_entry: expectedEntry }),
            );
            await json(
              `/api/v1/apps/catalog/${encodeURIComponent(entry.id)}/volumes/${encodeURIComponent(volumeName)}/retire`,
              {
                method: 'POST',
                headers: {
                  'content-type': 'application/json',
                  'x-homekhelper-host-access-token': sessionStorage.getItem(hostAccessTokenKey),
                },
                body: JSON.stringify({
                  request_id: requestId,
                  expected_entry: expectedEntry,
                  confirmation: phrase,
                }),
              },
            );
            localStorage.removeItem(retryKey);
          }
          toast(`Managed data retired for ${entry.name}.`);
          await renderAppsManager(root);
        } catch (error) {
          toast(
            errorMessage(
              error,
              'Could not retire app data. Retry with the same request if the result is uncertain.',
            ),
          );
        }
      };
      const retireSources = document.createElement('button');
      retireSources.type = 'button';
      retireSources.className = 'ui-button ui-button--ghost';
      retireSources.textContent = 'Review migrated volumes';
      retireSources.hidden =
        !installed || !managedVolumes.length || !visiblePluginIds?.has('storage.core');
      retireSources.title = 'Review verified copies before explicitly retiring any old source.';
      retireSources.onclick = () => renderManagedVolumeRetirementWorkspace(root, entry);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'ui-button ui-button--danger';
      remove.textContent = 'Remove';
      remove.onclick = async () => {
        if (!window.confirm(`Remove catalog entry ${entry.name}? No workload will be deleted.`))
          return;
        remove.disabled = true;
        try {
          await pluginOperation('apps.core', 'remove_catalog', { id: entry.id });
          toast('Catalog entry removed');
          await renderAppsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'Could not remove catalog entry.'));
          remove.disabled = false;
        }
      };
      controls.append(deploy, edit, update, retireData, retireSources, remove);
      card.append(name, metadata, description, controls);
      catalogGrid.append(card);
    }
    shell.append(catalogHeading, catalogGrid);
  }
  if (stacks.length) {
    const stackHeading = document.createElement('div');
    stackHeading.className = 'section-title';
    const stackTitle = document.createElement('h2');
    stackTitle.textContent = 'Stacks';
    const stackHint = document.createElement('span');
    stackHint.className = 'hint';
    stackHint.textContent = 'Runtime and network boundaries';
    stackHeading.append(stackTitle, stackHint);
    const stackGrid = document.createElement('section');
    stackGrid.className = 'apps-manager-grid';
    for (const stack of stacks) {
      const card = document.createElement('article');
      card.className =
        'ui-card ui-card--interactive ui-animate-in app-manager-card' +
        (stack.enabled ? '' : ' disabled');
      const name = document.createElement('strong');
      name.textContent = stack.name;
      const metadata = document.createElement('span');
      metadata.textContent = `${stack.runtime.replaceAll('_', ' ')} · ${stackNetworkIds(stack).join(', ')} · ${stack.app_ids.length} app${stack.app_ids.length === 1 ? '' : 's'}`;
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      for (const [action, label] of [
        ['start', 'Start'],
        ['stop', 'Stop'],
        ['restart', 'Restart'],
      ]) {
        const lifecycle = document.createElement('button');
        lifecycle.type = 'button';
        lifecycle.className = 'ui-button ui-button--ghost';
        lifecycle.textContent = label;
        const stackHasDependencies = stack.app_ids.some((id) => {
          const entry = catalog.find((candidate) => candidate.id === id);
          return composeDependencyDefinitions(entry?.package?.deployment).length > 0;
        });
        lifecycle.disabled = !runtimeSupports(
          runtimeOperations,
          stack.runtime,
          action,
          'list',
          ...(stackHasDependencies ? ['inspect'] : []),
        );
        lifecycle.title = lifecycle.disabled
          ? stackHasDependencies
            ? 'This runtime cannot inspect dependency readiness for the stack lifecycle operation.'
            : 'This lifecycle operation requires runtime inventory and is unsupported by the installed provider.'
          : '';
        lifecycle.onclick = () => runStackLifecycle(root, stack, action, lifecycle);
        controls.append(lifecycle);
      }
      const manage = document.createElement('button');
      manage.type = 'button';
      manage.className = 'ui-button ui-button--primary';
      manage.textContent = 'Manage workloads';
      manage.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
      const composeEdit = document.createElement('button');
      composeEdit.type = 'button';
      composeEdit.className = 'ui-button ui-button--ghost';
      composeEdit.textContent = 'Edit Compose';
      composeEdit.disabled = !canEditInstalledComposeStack(runtimeOperations, stack.runtime);
      composeEdit.title = composeEdit.disabled
        ? 'Compose stack editing requires an installed Docker or Podman provider with inventory access.'
        : 'Load the installed stack definition, review changes, and apply them safely.';
      composeEdit.onclick = () =>
        renderInstalledStackComposeEditor(root, stack, catalog, runtimeOperations);
      const exportCompose = document.createElement('button');
      exportCompose.type = 'button';
      exportCompose.className = 'ui-button ui-button--ghost';
      exportCompose.textContent = 'Export Compose';
      exportCompose.disabled = !['docker', 'podman'].includes(stack.runtime);
      exportCompose.title = exportCompose.disabled
        ? 'Compose export currently supports Docker and Podman stacks.'
        : 'Download a safe Compose definition containing immutable images and SecretStore references.';
      exportCompose.onclick = () => {
        try {
          const documentText = buildInstalledStackComposeDocument(stack, catalog);
          downloadTextFile(`${stack.id}.compose.yaml`, documentText, 'application/yaml');
          toast(`Compose definition for ${stack.name} downloaded.`);
        } catch (error) {
          toast(errorMessage(error, 'Could not export this Compose stack.'));
        }
      };
      const edit = document.createElement('button');
      edit.type = 'button';
      edit.className = 'ui-button ui-button--ghost';
      edit.textContent = 'Edit stack';
      edit.disabled =
        stack.runtime === 'apple_container' ||
        !runtimeSupports(runtimeOperations, stack.runtime, 'connect_network', 'disconnect_network');
      edit.title = edit.disabled
        ? 'This runtime cannot safely change stack membership after deployment.'
        : 'Change the stack name or its network members.';
      edit.onclick = () => renderStackEditor(root, apps, catalog, runtimeOperations, stack);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'ui-button ui-button--danger';
      remove.textContent = 'Remove stack';
      remove.onclick = async () => {
        if (!window.confirm(`Remove stack ${stack.name}? Workloads are left unchanged.`)) return;
        remove.disabled = true;
        try {
          // A stack may be removed as metadata while its workloads keep running. Their shared
          // network is therefore intentionally retained; deleting it here would either fail for
          // active containers or sever those workloads from each other.
          await pluginOperation('apps.core', 'remove_stack', { id: stack.id });
          toast('Application stack metadata removed; workloads and network were retained');
          await renderAppsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'Could not remove application stack.'));
          remove.disabled = false;
        }
      };
      controls.append(manage, composeEdit, exportCompose, edit, remove);
      card.append(name, metadata, controls);
      stackGrid.append(card);
    }
    shell.append(stackHeading, stackGrid);
  }
  if (runtimeNetworks.length) {
    const networksHeading = document.createElement('div');
    networksHeading.className = 'section-title';
    const networksTitle = document.createElement('h2');
    networksTitle.textContent = 'Runtime networks';
    const networksHint = document.createElement('span');
    networksHint.className = 'hint';
    networksHint.textContent =
      'On-demand inventory; network details stay with the runtime provider';
    networksHeading.append(networksTitle, networksHint);
    const networksGrid = document.createElement('section');
    networksGrid.className = 'apps-manager-grid';
    for (const { runtime, networks } of runtimeNetworks) {
      const card = document.createElement('article');
      card.className = 'ui-card ui-card--interactive ui-animate-in app-manager-card';
      const name = document.createElement('strong');
      name.textContent =
        runtime === 'apple_container'
          ? 'Apple Container'
          : runtime[0].toUpperCase() + runtime.slice(1);
      const detail = document.createElement('span');
      detail.textContent = networks.length
        ? `${networks.length} network${networks.length === 1 ? '' : 's'} · ${networks.join(', ')}`
        : 'No user-defined networks';
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const manage = document.createElement('button');
      manage.type = 'button';
      manage.className = 'ui-button ui-button--ghost';
      manage.textContent = 'Network tools';
      manage.onclick = () =>
        renderPluginTools(root, runtimePluginId(runtime)).catch((error) =>
          renderPluginError(root, error),
        );
      controls.append(manage);
      card.append(name, detail, controls);
      networksGrid.append(card);
    }
    shell.append(networksHeading, networksGrid);
  }
  root.append(shell);
}

function managedVolumeRetirementReceiptMatches(copy, entryId, volume) {
  const destinationRoot = volume.storage_root || 'default';
  return (
    copy?.container === entryId &&
    copy?.volume === volume.name &&
    copy?.destination_verified === true &&
    copy?.source_present === true &&
    copy?.target_root === destinationRoot &&
    copy?.source_root !== copy?.target_root &&
    typeof copy?.target_subvolume_uuid === 'string' &&
    copy.target_subvolume_uuid.length > 0
  );
}

async function renderManagedVolumeRetirementWorkspace(root, entry) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in';
  const title = document.createElement('h2');
  title.textContent = `Review migrated storage · ${entry.name}`;
  const explanation = document.createElement('p');
  explanation.textContent =
    'The old volume remains until you verify its exact destination and confirm retirement. A copy receipt alone never removes data.';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to applications';
  back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  editor.append(title, explanation, back);
  root.append(editor);

  const declaredVolumes = entry.package?.deployment?.volumes || [];
  if (!declaredVolumes.length) {
    const empty = document.createElement('p');
    empty.textContent = 'This application has no managed volumes.';
    editor.append(empty);
    return;
  }
  const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
    container: entry.id,
  });
  for (const volume of declaredVolumes) {
    const receipt = receipts.find((copy) =>
      managedVolumeRetirementReceiptMatches(copy, entry.id, volume),
    );
    const row = document.createElement('article');
    row.className = 'ui-card';
    const heading = document.createElement('h3');
    heading.textContent = volume.name;
    const status = document.createElement('p');
    if (!receipt) {
      status.textContent =
        'No verified migration receipt matches this app volume and its current destination.';
      row.append(heading, status);
      editor.append(row);
      continue;
    }
    status.textContent = `Verified destination: ${receipt.target_root} · source: ${receipt.source_root} · UUID: ${receipt.target_subvolume_uuid}`;
    const action = document.createElement('button');
    action.type = 'button';
    action.className = 'ui-button ui-button--danger';
    action.textContent = 'Retire old source…';
    action.onclick = async () => {
      action.disabled = true;
      try {
        const phrase = `RETIRE OLD MANAGED VOLUME ${entry.id}/${volume.name} FROM ${receipt.source_root} AFTER COPY TO ${receipt.target_root} UUID ${receipt.target_subvolume_uuid}`;
        const typed = window.prompt(
          `This permanently removes only the old source subvolume. Type the full phrase to continue:\n\n${phrase}`,
        );
        if (typed !== phrase) {
          toast('Retirement cancelled. The source volume is unchanged.');
          action.disabled = false;
          return;
        }
        if (
          !window.confirm(
            `Retire ${receipt.source_root}/${entry.id}/${volume.name}? The verified destination on ${receipt.target_root} will be retained.`,
          )
        ) {
          action.disabled = false;
          return;
        }
        await pluginOperation('storage.core', 'retire_managed_volume', {
          runtime: entry.runtime,
          container: entry.id,
          volume: volume.name,
          source_root: receipt.source_root,
          target_root: receipt.target_root,
          target_subvolume_uuid: receipt.target_subvolume_uuid,
          confirmation: phrase,
        });
        toast(`Old source for ${volume.name} retired. Destination retained.`);
        await renderManagedVolumeRetirementWorkspace(root, entry);
      } catch (error) {
        toast(errorMessage(error, 'Could not retire this source volume.'));
        action.disabled = false;
      }
    };
    row.append(heading, status, action);
    editor.append(row);
  }
}

async function runStackLifecycle(
  root,
  stack,
  action,
  trigger,
  invoke = pluginOperation,
  waitForDependency = waitForComposeDependency,
) {
  trigger.disabled = true;
  const runtimePlugin = runtimePluginId(stack.runtime);
  const changed = new Set();
  const attempted = new Set();
  try {
    if (!['start', 'stop', 'restart'].includes(action)) {
      throw new Error('Unsupported stack lifecycle action.');
    }
    const [catalog, inventory, stacks] = await Promise.all([
      invoke('apps.core', 'list_catalog', {}),
      invoke(runtimePlugin, 'list', {}),
      invoke('apps.core', 'list_stacks', {}),
    ]);
    if (!Array.isArray(catalog) || !Array.isArray(stacks)) {
      throw new Error('Catalog or stack inventory is malformed.');
    }
    const currentStack = stacks.find((candidate) => candidate?.id === stack.id);
    if (
      !currentStack ||
      currentStack.runtime !== stack.runtime ||
      JSON.stringify(stackNetworkIds(currentStack)) !== JSON.stringify(stackNetworkIds(stack)) ||
      JSON.stringify([...currentStack.app_ids].sort()) !== JSON.stringify([...stack.app_ids].sort())
    ) {
      throw new Error('Stack membership changed. Reopen the stack before changing its workloads.');
    }
    const stackIds = new Set(stack.app_ids);
    const workloads = stack.app_ids.map((id) => {
      const matches = catalog.filter((entry) => entry?.id === id);
      if (
        matches.length !== 1 ||
        matches[0].runtime !== stack.runtime ||
        !matches[0].package?.deployment
      ) {
        throw new Error(`Workload ${id} has no unique catalog deployment for this runtime.`);
      }
      const deployment = matches[0].package.deployment;
      const dependencies = composeDependencyDefinitions(deployment);
      const outsideStack = dependencies.find(({ service }) => !stackIds.has(service));
      if (outsideStack) {
        throw new Error(`${id} depends on ${outsideStack.service}, which is outside this stack.`);
      }
      return { id, runtime_name: runtimeNameForDeployment(deployment), dependencies, state: null };
    });
    const ordered = orderComposeItemsByDependencies(workloads, (item) =>
      item.dependencies.map(({ service }) => service),
    );
    for (const workload of ordered) {
      const identity = runtimeContainerIdentityForWorkload(
        inventory,
        workload.id,
        workload.runtime_name,
      );
      if (!identity) {
        throw new Error(
          `Workload ${workload.id} is missing from the runtime. Repair it from Compose before changing the stack.`,
        );
      }
      workload.state = parseRuntimeContainerState(inventory, workload.runtime_name || workload.id);
    }
    const workloadsToStart = new Set(stackLifecycleStartWorkloadIds(action, ordered));

    const startInDependencyOrder = async () => {
      for (const workload of ordered) {
        if (!workloadsToStart.has(workload.id)) continue;
        if (workload.state === 'running') continue;
        for (const dependency of workload.dependencies) {
          const dependencyWorkload = ordered.find((item) => item.id === dependency.service);
          await waitForDependency(
            runtimePlugin,
            dependency.service,
            dependency.condition,
            undefined,
            dependencyWorkload?.runtime_name,
          );
        }
        attempted.add(workload.id);
        await invoke(
          runtimePlugin,
          'start',
          runtimeTargetInput(workload.id, workload.runtime_name),
        );
        changed.add(workload.id);
      }
    };

    if (action === 'stop') {
      for (const workload of ordered.slice().reverse()) {
        if (workload.state !== 'running') continue;
        attempted.add(workload.id);
        await invoke(runtimePlugin, 'stop', runtimeTargetInput(workload.id, workload.runtime_name));
        changed.add(workload.id);
      }
    } else if (action === 'start') {
      await startInDependencyOrder();
    } else {
      for (const workload of ordered.slice().reverse()) {
        if (workload.state !== 'running') continue;
        attempted.add(workload.id);
        await invoke(runtimePlugin, 'stop', runtimeTargetInput(workload.id, workload.runtime_name));
        changed.add(workload.id);
      }
      // The stop pass is complete before any service starts again, then readiness gates each
      // dependent so a restart does not race a database/cache that is still recovering.
      for (const workload of ordered) {
        if (workloadsToStart.has(workload.id)) workload.state = 'stopped';
      }
      await startInDependencyOrder();
    }
    const finalInventory = await invoke(runtimePlugin, 'list', {});
    for (const workload of ordered) {
      const expected = workloadsToStart.has(workload.id) ? 'running' : 'stopped';
      const actual = runtimeContainerIdentityForWorkload(
        finalInventory,
        workload.id,
        workload.runtime_name,
      )
        ? parseRuntimeContainerState(finalInventory, workload.runtime_name || workload.id)
        : 'missing';
      if (actual !== expected) {
        throw new Error(
          `${stack.name}: ${workload.id} is ${actual} after ${action}; expected ${expected}. Check the live stack before retrying.`,
        );
      }
    }
    toast(
      changed.size
        ? `${stack.name}: ${action} completed for ${changed.size} workload${changed.size === 1 ? '' : 's'}`
        : `${stack.name}: all workloads were already ${workloadsToStart.size ? 'running' : 'stopped'}`,
    );
  } catch (error) {
    const progress = changed.size
      ? ` Workloads changed before failure: ${[...changed].join(', ')}. Inspect the live stack state before retrying.`
      : '';
    let observation = '';
    if (attempted.size) {
      try {
        const liveInventory = await invoke(runtimePlugin, 'list', {});
        const liveStates = [...attempted].map((id) => {
          const workload = ordered.find((item) => item.id === id);
          const runtimeName = workload?.runtime_name || null;
          const exists = runtimeContainerIdentityForWorkload(liveInventory, id, runtimeName);
          return `${id}: ${exists ? parseRuntimeContainerState(liveInventory, runtimeName || id) : 'missing'}`;
        });
        observation = ` Live runtime state: ${liveStates.join(', ')}.`;
      } catch {
        observation = ' The runtime state could not be re-read; inspect it before retrying.';
      }
    }
    toast(
      `${errorMessage(error, `${stack.name}: could not ${action} all workloads.`)}${progress}${observation}`,
    );
  } finally {
    trigger.disabled = false;
  }
}

function stackLifecycleStartWorkloadIds(action, workloads) {
  if (action === 'restart') {
    return workloads
      .filter((workload) => workload.state === 'running')
      .map((workload) => workload.id);
  }
  if (action === 'start') return workloads.map((workload) => workload.id);
  return [];
}

function buildInstalledStackComposeDocument(stack, catalog) {
  if (!['docker', 'podman'].includes(stack.runtime)) {
    throw new Error('Compose definition editing currently supports Docker and Podman stacks.');
  }
  const prefix = `${stack.id}-`;
  const entries = new Map(catalog.map((entry) => [entry.id, entry]));
  const services = {};
  const networks = {};
  const volumes = {};
  const volumeOwners = new Map();
  for (const id of stack.app_ids) {
    if (!id.startsWith(prefix)) {
      throw new Error(
        `Stack member ${id} does not follow the ${stack.id}-service naming scheme, so it cannot be round-tripped safely as Compose.`,
      );
    }
    const serviceName = id.slice(prefix.length);
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(serviceName) || services[serviceName]) {
      throw new Error(`Stack member ${id} has an invalid or duplicate Compose service name.`);
    }
    const entry = entries.get(id);
    const image = entry?.package?.image;
    if (
      !entry ||
      entry.runtime !== stack.runtime ||
      typeof image !== 'string' ||
      !/^.+@sha256:[a-fA-F0-9]{64}$/.test(image)
    ) {
      throw new Error(`Stack member ${id} has no safe, digest-pinned catalog definition.`);
    }
    const deployment = entry.package.deployment || {};
    const service = { image };
    const serviceNetworks = new Set(
      (deployment.networks || []).map((network) => network?.name).filter(Boolean),
    );
    if (!serviceNetworks.size && stackNetworkIds(stack)[0]) {
      serviceNetworks.add(stackNetworkIds(stack)[0]);
    }
    for (const network of deployment.networks || []) {
      if (typeof network?.name !== 'string') {
        throw new Error(`Network metadata for ${id} is invalid.`);
      }
      serviceNetworks.add(network.name);
    }
    const composeNetworks = [];
    for (const network of serviceNetworks) {
      if (!network.startsWith(prefix)) {
        throw new Error(
          `Network ${network} is outside the ${stack.id}- namespace; edit its membership in the stack settings before using the Compose editor.`,
        );
      }
      const composeName = network.slice(prefix.length);
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(composeName)) {
        throw new Error(`Network ${network} has no safe Compose name.`);
      }
      composeNetworks.push(composeName);
      networks[composeName] = {};
    }
    service.networks = composeNetworks;
    const dependencies = composeDependencyDefinitions(deployment);
    if (dependencies.length) {
      const rendered = dependencies.map(({ service: dependencyId, condition }) => {
        if (!dependencyId.startsWith(prefix)) {
          throw new Error(
            `Dependency ${dependencyId} for ${id} is outside the ${stack.id} Compose stack.`,
          );
        }
        const dependencyName = dependencyId.slice(prefix.length);
        if (!services[dependencyName] && !stack.app_ids.includes(dependencyId)) {
          throw new Error(`Dependency ${dependencyId} is not a member of stack ${stack.id}.`);
        }
        return { service: dependencyName, condition };
      });
      if (rendered.every((dependency) => dependency.condition === 'service_started')) {
        service.depends_on = rendered.map((dependency) => dependency.service);
      } else {
        service.depends_on = Object.fromEntries(
          rendered.map(({ service: dependency, condition }) => [dependency, { condition }]),
        );
      }
    }
    service.ports = [];
    service.expose = [];
    for (const port of deployment.ports || []) {
      if (
        (port.host_port != null &&
          (!Number.isInteger(port.host_port) || port.host_port < 1 || port.host_port > 65535)) ||
        !Number.isInteger(port.container_port) ||
        port.container_port < 1 ||
        port.container_port > 65535 ||
        !['tcp', 'udp'].includes(port.protocol)
      ) {
        throw new Error(
          `Port metadata for ${id} cannot be represented by the safe Compose subset.`,
        );
      }
      const protocol = port.protocol === 'udp' ? '/udp' : '';
      if (port.host_port == null) {
        service.expose.push(`${port.container_port}${protocol}`);
      } else {
        service.ports.push(`${port.host_port}:${port.container_port}${protocol}`);
      }
    }
    service.volumes = [];
    for (const volume of deployment.volumes || []) {
      const volumeOwner = volumeOwners.get(volume.name);
      const sharedScope = volume.shared_scope || null;
      const volumeOptions = {
        sharedScope,
        storageRoot: volume.storage_root || 'default',
        btrfsCompression: volume.btrfs_compression || null,
        ownerUid: volume.owner_uid ?? null,
        ownerGid: volume.owner_gid ?? null,
        apfs: volume.apfs ?? null,
      };
      if (!volumeOwner) {
        volumeOwners.set(volume.name, {
          id,
          sharedScope,
          options: volumeOptions,
        });
      } else if (
        !volume.shared_scope ||
        volume.shared_scope !== stack.id ||
        volumeOwner.sharedScope !== sharedScope ||
        JSON.stringify(volumeOwner.options) !== JSON.stringify(volumeOptions)
      ) {
        throw new Error(
          `Volume ${volume.name} has inconsistent shared-volume identity or creation options.`,
        );
      }
      service.volumes.push(`${volume.name}:${volume.mount_path}${volume.read_only ? ':ro' : ''}`);
      const options = {};
      if (volume.storage_root) options.storage_root = volume.storage_root;
      if (volume.btrfs_compression) options.btrfs_compression = volume.btrfs_compression;
      if (volume.owner_uid != null) options.owner_uid = volume.owner_uid;
      if (volume.owner_gid != null) options.owner_gid = volume.owner_gid;
      if (volume.apfs) options.apfs = volume.apfs;
      if (volume.shared_scope) {
        if (volume.shared_scope !== stack.id) {
          throw new Error(`Volume ${volume.name} belongs to a different Compose stack.`);
        }
        options.shared_scope = volume.shared_scope;
      }
      volumes[volume.name] = Object.keys(options).length ? { 'x-homekhelper': options } : {};
    }
    const secrets = {};
    for (const secret of deployment.secret_environment || []) {
      secrets[secret.environment] = secret.secret_ref;
    }
    const serviceOptions = {};
    if (typeof entry.description === 'string') {
      serviceOptions.description = entry.description;
    }
    if (Object.keys(secrets).length) serviceOptions.secret_environment = secrets;
    if (deployment.devices?.length) {
      serviceOptions.devices = deployment.devices.map((device) => ({
        host_path: device.host_path,
        read_only: device.read_only !== false,
      }));
    }
    if (Object.keys(serviceOptions).length) service['x-homekhelper'] = serviceOptions;
    services[serviceName] = service;
  }
  if (!Object.keys(services).length)
    throw new Error('This stack has no installed Compose workloads.');
  return JSON.stringify(
    {
      services,
      ...(Object.keys(networks).length ? { networks } : {}),
      ...(Object.keys(volumes).length ? { volumes } : {}),
    },
    null,
    2,
  );
}

function orderComposeItemsByDependencies(items, dependenciesFor, reverse = false) {
  const byId = new Map(items.map((item) => [item.id, item]));
  if (byId.size !== items.length) throw new Error('Compose workload identifiers are duplicated.');
  const remaining = new Set(byId.keys());
  const ordered = [];
  while (remaining.size) {
    const next = items.find((item) => {
      if (!remaining.has(item.id)) return false;
      return dependenciesFor(item).every((id) => !remaining.has(id));
    });
    if (!next) throw new Error('Compose workload dependencies contain a cycle.');
    remaining.delete(next.id);
    ordered.push(next);
  }
  return reverse ? ordered.reverse() : ordered;
}

function composeDependencyDefinitions(deployment) {
  const serviceIds = deployment?.depends_on || [];
  const configured = deployment?.dependency_conditions || [];
  if (!Array.isArray(serviceIds) || !Array.isArray(configured)) {
    throw new Error('Compose dependency metadata is invalid.');
  }
  const conditions = new Map();
  for (const item of configured) {
    if (
      !item ||
      typeof item.service !== 'string' ||
      !['service_started', 'service_healthy', 'service_completed_successfully'].includes(
        item.condition,
      ) ||
      conditions.has(item.service)
    ) {
      throw new Error('Compose dependency condition metadata is invalid.');
    }
    conditions.set(item.service, item.condition);
  }
  const seen = new Set();
  return serviceIds.map((service) => {
    if (typeof service !== 'string' || seen.has(service)) {
      throw new Error('Compose dependency identifiers are invalid.');
    }
    seen.add(service);
    return { service, condition: conditions.get(service) || 'service_started' };
  });
}

function composeShouldWaitForDependencies(item) {
  return item.action === 'create' || item.runtimeState !== 'stopped';
}

function parseRuntimeInspection(result, workloadId) {
  const output = typeof result?.output === 'string' ? result.output : '';
  let record;
  try {
    record = JSON.parse(output);
  } catch {
    throw new Error(`Runtime inspection for ${workloadId} returned malformed JSON.`);
  }
  if (
    !record ||
    Array.isArray(record) ||
    !['created', 'running', 'paused', 'restarting', 'exited', 'dead', 'removing'].includes(
      record.state,
    ) ||
    !Number.isInteger(record.exit_code) ||
    record.exit_code < 0 ||
    record.exit_code > 255 ||
    typeof record.has_healthcheck !== 'boolean' ||
    !(
      record.health_status === null ||
      ['starting', 'healthy', 'unhealthy'].includes(record.health_status)
    ) ||
    (record.has_healthcheck && record.health_status === null) ||
    (!record.has_healthcheck && record.health_status !== null)
  ) {
    throw new Error(`Runtime inspection for ${workloadId} returned invalid readiness fields.`);
  }
  return record;
}

async function waitForComposeDependency(
  runtimePlugin,
  workloadId,
  condition,
  timeoutOverrideMs,
  runtimeName = null,
) {
  const defaultTimeoutMs = condition === 'service_completed_successfully' ? 300_000 : 120_000;
  const timeoutMs = timeoutOverrideMs ?? defaultTimeoutMs;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > defaultTimeoutMs) {
    throw new Error('Compose dependency wait timeout is outside its allowed bound.');
  }
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(
        `${workloadId} did not satisfy ${condition} before the bounded wait expired.`,
      );
    }
    let timeoutHandle;
    const inspectRequest = pluginOperation(
      runtimePlugin,
      'inspect',
      runtimeTargetInput(workloadId, runtimeName),
    );
    const inspectionResult = await Promise.race([
      inspectRequest,
      new Promise((_, reject) => {
        timeoutHandle = setTimeout(
          () => reject(new Error(`Inspecting ${workloadId} exceeded its readiness wait budget.`)),
          remainingMs,
        );
      }),
    ]).finally(() => clearTimeout(timeoutHandle));
    const inspection = parseRuntimeInspection(inspectionResult, workloadId);
    if (condition === 'service_started' && inspection.state === 'running') return;
    if (condition === 'service_healthy') {
      if (!inspection.has_healthcheck) {
        throw new Error(
          `${workloadId} has no configured healthcheck; service_healthy cannot be satisfied.`,
        );
      }
      if (inspection.state === 'exited' || inspection.state === 'dead') {
        throw new Error(`${workloadId} stopped before becoming healthy.`);
      }
      if (inspection.health_status === 'healthy' && inspection.state === 'running') return;
      if (inspection.health_status === 'unhealthy') {
        throw new Error(`${workloadId} is unhealthy; service_healthy cannot be satisfied.`);
      }
    }
    if (condition === 'service_completed_successfully') {
      if (inspection.state === 'exited') {
        if (inspection.exit_code === 0) return;
        throw new Error(`${workloadId} completed with exit code ${inspection.exit_code}.`);
      }
      if (inspection.state === 'dead' || inspection.state === 'removing') {
        throw new Error(`${workloadId} entered ${inspection.state} before successful completion.`);
      }
    }
    if (
      condition === 'service_started' &&
      ['exited', 'dead', 'removing'].includes(inspection.state)
    ) {
      throw new Error(`${workloadId} entered ${inspection.state} before it started.`);
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `${workloadId} did not satisfy ${condition} before the bounded wait expired.`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, Math.min(1000, deadline - Date.now())));
  }
}

function stackWorkloadRuntimeStatus(inventory, workloadId, runtimeName = null) {
  if (runtimeName) {
    if (!runtimeContainerIdentityForWorkload(inventory, workloadId, runtimeName)) return 'missing';
  } else if (!parseRuntimeContainerNames(inventory).includes(workloadId)) {
    return 'missing';
  }
  return parseRuntimeContainerState(inventory, runtimeName || workloadId);
}

function composeFailureInspectionRows(actions, snapshot) {
  if (!Array.isArray(actions)) return [];
  const recordState = (result, records) => {
    if (!result?.available || !Array.isArray(result.value)) return 'unknown';
    return result.value.some((record) => record?.id === records) ? 'present' : 'missing';
  };
  return actions.map((action) => {
    let runtime = 'unknown';
    if (snapshot.runtime?.available) {
      try {
        runtime = stackWorkloadRuntimeStatus(snapshot.runtime.value, action.id);
      } catch {
        runtime = 'unknown';
      }
    }
    let membership = 'unknown';
    if (snapshot.stacks?.available && Array.isArray(snapshot.stacks.value)) {
      const installedStack = snapshot.stacks.value.find(
        (candidate) => candidate?.id === (action.stackId || snapshot.stackId),
      );
      membership = installedStack
        ? installedStack.app_ids?.includes(action.id)
          ? 'member'
          : 'not a member'
        : 'stack missing';
    }
    return {
      id: action.id,
      runtime,
      catalog: recordState(snapshot.catalog, action.id),
      launcher: recordState(snapshot.apps, action.id),
      membership,
    };
  });
}

// Stack metadata is intentionally separate from runtime state. This page makes that boundary
// explicit: it provides the operational lifecycle and a deliberately confirmed decommission
// flow, but it never turns a metadata "Remove stack" click into an implicit data deletion.
async function renderStackManagementEditor(root, stack, catalog, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Manage ${stack.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Manage the runtime workloads behind this stack. Container data is retained unless it is separately and explicitly purged.';
  const runtimePlugin = runtimePluginId(stack.runtime);
  const packageById = new Map(catalog.map((entry) => [entry.id, entry.package]));
  let runtimeStatuses = new Map();
  let inventoryError = null;
  try {
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    runtimeStatuses = new Map(
      stack.app_ids.map((id) => [
        id,
        stackWorkloadRuntimeStatus(
          inventory,
          id,
          runtimeNameForDeployment(packageById.get(id)?.deployment),
        ),
      ]),
    );
  } catch (error) {
    inventoryError = error;
  }
  if (inventoryError) {
    const unavailable = ui.alert(
      `Runtime status is unavailable. Lifecycle and removal actions are disabled until inventory can be read. ${errorMessage(inventoryError, 'The runtime inventory request failed.')}`,
      { variant: 'warning', icon: 'warning' },
    );
    const retryInventory = ui.button('Refresh status', { variant: 'secondary' });
    retryInventory.onclick = () =>
      renderStackManagementEditor(root, stack, catalog, runtimeOperations).catch((error) =>
        renderPluginError(root, error),
      );
    editor.append(unavailable, retryInventory);
  }
  const workloads = document.createElement('div');
  workloads.className = 'manager-stack-workloads';
  for (const id of stack.app_ids) {
    const runtimeName = runtimeNameForDeployment(packageById.get(id)?.deployment);
    const item = document.createElement('div');
    item.className = 'ui-card manager-stack-workload';
    const name = document.createElement('strong');
    name.textContent = id;
    const runtimeStatus = runtimeStatuses.get(id) || 'unknown';
    const status = document.createElement('span');
    status.className = `ui-badge manager-stack-status manager-stack-status--${runtimeStatus}`;
    status.textContent =
      runtimeStatus === 'running'
        ? 'Running'
        : runtimeStatus === 'stopped'
          ? 'Stopped'
          : runtimeStatus === 'missing'
            ? 'Missing'
            : 'Unknown';
    const heading = document.createElement('div');
    heading.className = 'manager-stack-workload-heading';
    heading.append(name, status);
    const image = document.createElement('span');
    image.className = 'hint';
    image.textContent = packageById.get(id)?.image || 'Catalog package unavailable';
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    for (const [action, label] of [
      ['start', 'Start'],
      ['stop', 'Stop'],
      ['restart', 'Restart'],
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ui-button ui-button--ghost';
      button.textContent = label;
      const stateAllowsAction =
        (action === 'start' && runtimeStatus === 'stopped') ||
        (['stop', 'restart'].includes(action) && runtimeStatus === 'running');
      button.disabled =
        inventoryError !== null ||
        !stateAllowsAction ||
        !runtimeSupports(runtimeOperations, stack.runtime, action);
      button.title = button.disabled
        ? inventoryError
          ? 'Refresh runtime status before managing this workload.'
          : runtimeStatus === 'missing'
            ? 'This workload is absent from the runtime. Use Repair from Compose to recreate it.'
            : runtimeStatus === 'unknown'
              ? 'The runtime state could not be safely identified.'
              : `This action is unavailable while the workload is ${runtimeStatus}.`
        : '';
      button.onclick = async () => {
        button.disabled = true;
        try {
          await pluginOperation(runtimePlugin, action, runtimeTargetInput(id, runtimeName));
          toast(`${id}: ${action} completed`);
        } catch (error) {
          toast(errorMessage(error, `${id}: could not ${action}.`));
        }
        await renderStackManagementEditor(root, stack, catalog, runtimeOperations).catch((error) =>
          renderPluginError(root, error),
        );
      };
      controls.append(button);
    }
    const logs = document.createElement('button');
    logs.type = 'button';
    logs.className = 'ui-button ui-button--ghost';
    logs.textContent = 'Logs';
    logs.disabled =
      inventoryError !== null ||
      runtimeStatus === 'missing' ||
      runtimeStatus === 'unknown' ||
      !runtimeSupports(runtimeOperations, stack.runtime, 'logs');
    logs.onclick = () => renderContainerLogs(root, stack, catalog, runtimeOperations, id);
    const removeWorkload = document.createElement('button');
    removeWorkload.type = 'button';
    removeWorkload.className = 'ui-button ui-button--danger';
    removeWorkload.textContent = 'Remove app';
    removeWorkload.disabled =
      !runtimeSupports(runtimeOperations, stack.runtime, 'list', 'stop', 'remove') ||
      inventoryError !== null ||
      runtimeStatus === 'missing' ||
      runtimeStatus === 'unknown';
    removeWorkload.title = removeWorkload.disabled
      ? 'The installed runtime cannot safely remove this workload.'
      : 'Remove this workload and update its stack metadata. Managed data is a separate choice.';
    removeWorkload.onclick = () =>
      renderStackWorkloadRemovalEditor(root, stack, id, catalog, runtimeOperations);
    controls.append(logs, removeWorkload);
    if (
      runtimeStatus === 'missing' &&
      !inventoryError &&
      packageById.get(id) &&
      ['docker', 'podman'].includes(stack.runtime)
    ) {
      const repair = document.createElement('button');
      repair.type = 'button';
      repair.className = 'ui-button ui-button--primary';
      repair.textContent = 'Repair from Compose';
      repair.title =
        'Review and confirm recreating this missing workload from the saved definition.';
      repair.onclick = () =>
        renderInstalledStackComposeEditor(root, stack, catalog, runtimeOperations);
      controls.append(repair);
    }
    item.append(heading, image, controls);
    workloads.append(item);
  }
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to applications';
  back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const decommission = document.createElement('details');
  decommission.className = 'manager-danger-zone';
  const summary = document.createElement('summary');
  summary.textContent = 'Decommission stack';
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--danger';
  const networkIds = stackNetworkIds(stack);
  const networksConfirmation = `REMOVE NETWORKS ${networkIds.join(' ')}`;
  warning.textContent = `This stops and removes the containers, stack networks (${networkIds.join(', ')}), stack metadata, and launchers. Networks still used by another HomeKhelper stack are retained. Managed data is retained unless you separately enable its permanent purge below.`;
  const acknowledge = document.createElement('label');
  acknowledge.className = 'field-label checkbox-field';
  const acknowledgement = document.createElement('input');
  acknowledgement.type = 'checkbox';
  acknowledgement.name = 'acknowledge';
  acknowledge.append(
    acknowledgement,
    document.createTextNode(' I understand that workloads and stack metadata will be removed.'),
  );
  const confirmation = managerTextField('Confirmation', 'confirmation', '', {
    required: true,
    placeholder: `REMOVE STACK ${stack.id}`,
    autocomplete: 'off',
  });
  const networkConfirmation = managerTextField('Network confirmation', 'network-confirmation', '', {
    required: true,
    placeholder: networksConfirmation,
    autocomplete: 'off',
  });
  let purgePlan = [];
  let purgePlanError = null;
  try {
    purgePlan = planStackManagedVolumePurge(stack.app_ids, stack.runtime, catalog, stack.id);
  } catch (error) {
    purgePlanError = error;
  }
  const purgeManagedData = document.createElement('label');
  purgeManagedData.className = 'field-label checkbox-field';
  const purgeManagedDataInput = document.createElement('input');
  purgeManagedDataInput.type = 'checkbox';
  purgeManagedDataInput.name = 'purge-managed-data';
  purgeManagedDataInput.disabled =
    Boolean(purgePlanError) ||
    !['docker', 'podman'].includes(stack.runtime) ||
    purgePlan.length === 0 ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes');
  let purgeManagedDataMessage =
    ' Permanently purge each workload’s declared managed volumes after stopping it.';
  if (purgePlanError) {
    purgeManagedDataMessage =
      ' Volume declarations could not be verified; data purge is unavailable.';
  } else if (
    !['docker', 'podman'].includes(stack.runtime) ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes')
  ) {
    purgeManagedDataMessage = ' This runtime cannot safely purge managed volumes.';
  } else if (purgePlan.length === 0) {
    purgeManagedDataMessage = ' No declared managed volumes are available to purge.';
  }
  purgeManagedData.append(purgeManagedDataInput, document.createTextNode(purgeManagedDataMessage));
  const volumeReview = document.createElement('p');
  volumeReview.className = 'hint';
  volumeReview.textContent = purgePlanError
    ? 'Declared volume targets could not be verified.'
    : purgePlan.length
      ? `Declared data targets: ${purgePlan.map((workload) => `${workload.id}: ${workload.volumes.map((volume) => volume.name).join(', ')}`).join(' · ')}. Leave the purge option unchecked to retain this data.`
      : 'This stack has no declared managed volumes.';
  const purgeConfirmation = managerTextField('Data purge confirmation', 'purge-confirmation', '', {
    required: false,
    placeholder: `PURGE STACK DATA ${stack.id}`,
    autocomplete: 'off',
  });
  purgeConfirmation.hidden = true;
  purgeManagedDataInput.addEventListener('change', () => {
    purgeConfirmation.hidden = !purgeManagedDataInput.checked;
    const input = purgeConfirmation.querySelector('input');
    if (input) input.required = purgeManagedDataInput.checked;
  });
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  let reconciliationPlan = null;
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'ui-button ui-button--danger';
  remove.textContent = 'Remove workloads and stack';
  remove.disabled = !runtimeSupports(
    runtimeOperations,
    stack.runtime,
    'list',
    'list_networks',
    'preflight_create',
    'preflight_network',
    'stop',
    'remove',
    'remove_network',
  );
  remove.title = remove.disabled
    ? 'The runtime must support inventory, authorization preflight, lifecycle, and network operations before decommission is available.'
    : '';
  remove.onclick = async () => {
    feedback.hidden = true;
    if (
      !acknowledgement.checked ||
      confirmation.querySelector('input')?.value !== `REMOVE STACK ${stack.id}` ||
      networkConfirmation.querySelector('input')?.value !== networksConfirmation ||
      (purgeManagedDataInput.checked &&
        purgeConfirmation.querySelector('input')?.value !== `PURGE STACK DATA ${stack.id}`)
    ) {
      feedback.textContent = purgeManagedDataInput.checked
        ? `Confirm with REMOVE STACK ${stack.id}, ${networksConfirmation}, and PURGE STACK DATA ${stack.id}.`
        : `Confirm with REMOVE STACK ${stack.id} and ${networksConfirmation}, then acknowledge the removal.`;
      feedback.hidden = false;
      return;
    }
    remove.disabled = true;
    const completed = [];
    const purged = [];
    let purgedManagedVolumes = [];
    try {
      // Read both inventories before mutating anything. A retry after a partial failure can then
      // safely skip workloads/networks already removed; malformed or denied inventory fails
      // before the first destructive operation.
      const [containerResult, networkResult, stacks] = await Promise.all([
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
      ]);
      if (!Array.isArray(stacks)) throw new Error('Stack inventory is malformed.');
      const containerInventory = parseRuntimeContainerIdentityRecords(containerResult);
      const networkInventory = new Set(parseRuntimeNetworkNamesStrict(networkResult));
      const retainedNetworks = new Set(
        stacks.filter((item) => item?.id !== stack.id).flatMap((item) => stackNetworkIds(item)),
      );
      const plan = planStackDecommission(
        stack.app_ids,
        networkIds,
        containerInventory,
        networkInventory,
        retainedNetworks,
      );
      await preflightStackDecommission(stack, catalog, plan, purgePlan);

      // Preflights may span several API calls. Confirm the targets have not changed before the
      // first stop/remove request so the typed confirmation still describes the live stack.
      const [freshContainers, freshNetworks, freshStacks, freshCatalog] = await Promise.all([
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation('apps.core', 'list_catalog', {}),
      ]);
      const freshPlan = planStackDecommission(
        stack.app_ids,
        networkIds,
        parseRuntimeContainerIdentityRecords(freshContainers),
        new Set(parseRuntimeNetworkNamesStrict(freshNetworks)),
        new Set(
          freshStacks
            .filter((item) => item?.id !== stack.id)
            .flatMap((item) => stackNetworkIds(item)),
        ),
      );
      const freshStack = Array.isArray(freshStacks)
        ? freshStacks.find((candidate) => candidate?.id === stack.id)
        : null;
      const catalogEntriesForStack = (entries) =>
        stack.app_ids
          .map((id) => entries.find((entry) => entry?.id === id) || null)
          .map((entry) => JSON.stringify(entry));
      if (
        JSON.stringify(freshPlan) !== JSON.stringify(plan) ||
        JSON.stringify(freshStack) !== JSON.stringify(stack) ||
        !Array.isArray(freshCatalog) ||
        JSON.stringify(catalogEntriesForStack(freshCatalog)) !==
          JSON.stringify(catalogEntriesForStack(catalog))
      ) {
        throw new Error(
          'Stack, workload identity, or runtime state changed during preflight. Review it again before removing anything.',
        );
      }
      completed.push(...plan.containersAlreadyAbsent);
      for (const workload of plan.containersToRemove) {
        const expected_runtime_id = workload.expected_runtime_id;
        await pluginOperation(runtimePlugin, 'stop', { id: workload.id, expected_runtime_id });
        await pluginOperation(runtimePlugin, 'remove', { id: workload.id, expected_runtime_id });
        completed.push(workload.id);
      }
      for (const id of plan.networksToRemove) {
        await pluginOperation(runtimePlugin, 'remove_network', { id });
      }
      if (purgeManagedDataInput.checked) {
        // Keep stack/catalog metadata until every explicit data purge succeeds. This lets an
        // administrator retry a partial device/I/O failure without reconstructing volume paths.
        for (const workload of purgePlan) {
          const workloadPurged = await purgeDeclaredManagedVolumes(runtimePlugin, [workload]);
          purgedManagedVolumes.push(...workloadPurged);
          purged.push(workload.id);
        }
      }
      await pluginOperation('apps.core', 'remove_stack', { id: stack.id });
      for (const id of stack.app_ids) await pluginOperation('apps.core', 'remove', { id });
      toast(
        purgeManagedDataInput.checked
          ? `Removed ${stack.name}; purged declared data for ${purged.join(', ') || 'no workloads'}.`
          : `Removed ${stack.name}; managed data for ${completed.join(', ')} was retained.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      const partialPurge = Array.isArray(error.completedManagedVolumes)
        ? ` Volumes already confirmed purged: ${[...purgedManagedVolumes, ...error.completedManagedVolumes].join(', ') || 'none'}; failed volume: ${error.failedManagedVolume || 'unknown'}.`
        : '';
      feedback.textContent = `${errorMessage(error, 'Could not decommission this stack.')} Removed workloads: ${completed.join(', ') || 'none'}. Purged data: ${purged.join(', ') || 'none'}.${partialPurge} Stack metadata is retained when data purge is incomplete so you can retry safely.`;
      feedback.hidden = false;
      remove.disabled = false;
    }
  };
  decommission.append(
    summary,
    warning,
    acknowledge,
    confirmation,
    networkConfirmation,
    purgeManagedData,
    volumeReview,
    purgeConfirmation,
    feedback,
    remove,
  );
  editor.append(title, help, workloads, decommission, back);
  root.append(editor);
}

function newManagedVolumePurgeRequestId() {
  if (typeof crypto?.randomUUID === 'function') return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof crypto?.getRandomValues === 'function') crypto.getRandomValues(bytes);
  else
    for (let index = 0; index < bytes.length; index += 1)
      bytes[index] = Math.floor(Math.random() * 256);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0'));
  return `${hex.slice(0, 4).join('')}-${hex.slice(4, 6).join('')}-${hex.slice(6, 8).join('')}-${hex.slice(8, 10).join('')}-${hex.slice(10).join('')}`;
}

// Persist the helper request ID before the first destructive call. The same receipt is recovered
// after a lost response or page reload; a fresh ID is created only after the previous purge was
// confirmed and its retry record removed.
async function purgeDeclaredManagedVolumes(
  runtimePlugin,
  workloads,
  invoke = pluginOperation,
  storage = localStorage,
) {
  const completed = [];
  for (const workload of workloads) {
    for (const volume of workload.volumes) {
      const label = `${workload.id}:${volume.name}`;
      const requestKey = `homekhelper.managed-volume-purge.v1.${runtimePlugin}.${encodeURIComponent(workload.id)}.${encodeURIComponent(volume.shared_scope || '-')}.${encodeURIComponent(volume.name)}`;
      const binding = JSON.stringify({
        runtime: runtimePlugin,
        id: workload.id,
        stack_id: workload.stack_id || null,
        volume,
      });
      let saved;
      try {
        saved = JSON.parse(storage.getItem(requestKey) || 'null');
      } catch {
        throw new Error(
          `Could not read the pending purge record for ${label}; data was not changed.`,
        );
      }
      if (saved && (saved.binding !== binding || typeof saved.request_id !== 'string')) {
        throw new Error(
          `A prior purge for ${label} is bound to a different declaration. Inspect recovery state before retrying.`,
        );
      }
      const requestId = saved?.request_id || newManagedVolumePurgeRequestId();
      if (!saved) {
        try {
          storage.setItem(requestKey, JSON.stringify({ request_id: requestId, binding }));
        } catch {
          throw new Error(`Could not persist a recovery ID for ${label}; data was not changed.`);
        }
      }
      const request = {
        id: workload.id,
        request_id: requestId,
        volumes: [volume],
        confirmation: `PURGE MANAGED VOLUMES ${workload.id}`,
      };
      if (workload.stack_id) {
        request.stack_id = workload.stack_id;
        request.stack_confirmation = `PURGE STACK DATA ${workload.stack_id}`;
      }
      let result;
      try {
        result = await invoke(runtimePlugin, 'purge_managed_volumes', request);
      } catch (firstError) {
        try {
          result = await invoke(runtimePlugin, 'purge_managed_volumes', request);
        } catch (retryError) {
          retryError.completedManagedVolumes = completed.slice();
          retryError.failedManagedVolume = label;
          retryError.cause ??= firstError;
          throw retryError;
        }
      }
      if (result?.receipt?.request_id !== requestId) {
        const error = new Error(
          `The helper receipt for ${label} did not match its saved request ID.`,
        );
        error.completedManagedVolumes = completed.slice();
        error.failedManagedVolume = label;
        throw error;
      }
      try {
        storage.removeItem(requestKey);
      } catch {
        const error = new Error(
          `The purge for ${label} completed, but its retry record could not be cleared. Retry with the same request ID.`,
        );
        error.completedManagedVolumes = completed.slice();
        error.failedManagedVolume = label;
        throw error;
      }
      completed.push(label);
    }
  }
  return completed;
}

function renderStackWorkloadRemovalEditor(root, stack, workloadId, catalog, runtimeOperations) {
  const workloadEntry = catalog.find((entry) => entry?.id === workloadId);
  const runtimeName = runtimeNameForDeployment(workloadEntry?.package?.deployment);
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Remove ${workloadId}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'The container will be stopped and removed, its reverse-proxy routes will be retired, then HomeKhelper will remove its launcher and update the stack. Managed data stays on disk unless you explicitly choose to purge it.';
  const warning = ui.alert(
    'Removing a container does not erase its managed data. A data purge permanently deletes only the declared HomeKhelper volumes for this workload.',
    { variant: 'warning', icon: 'warning' },
  );
  const acknowledge = document.createElement('label');
  acknowledge.className = 'field-label checkbox-field';
  const acknowledged = document.createElement('input');
  acknowledged.type = 'checkbox';
  acknowledge.append(
    acknowledged,
    document.createTextNode(' I understand that this removes the running application workload.'),
  );
  const confirmation = managerTextField('Removal confirmation', 'remove-confirmation', '', {
    required: true,
    placeholder: `REMOVE APPLICATION ${workloadId}`,
    autocomplete: 'off',
  });
  let purgePlan = [];
  let purgePlanError = null;
  try {
    purgePlan = planStackManagedVolumePurge([workloadId], stack.runtime, catalog);
  } catch (error) {
    purgePlanError = error;
  }
  const purgeVolumes = purgePlan.flatMap((workload) =>
    workload.volumes.map((volume) => ({ workloadId: workload.id, volume })),
  );
  const selectedPurgeVolumes = new Set();
  const retentionSummary = document.createElement('p');
  retentionSummary.className = 'hint';
  retentionSummary.textContent = purgePlanError
    ? 'Declared managed volumes could not be verified; they will be retained.'
    : purgeVolumes.length
      ? `Default: retain ${purgeVolumes.map(({ volume }) => `${volume.name} at ${volume.mount_path}`).join(' · ')}.`
      : 'This application has no declared managed volumes.';
  const purgeLabel = document.createElement('label');
  purgeLabel.className = 'field-label checkbox-field';
  const purge = document.createElement('input');
  purge.type = 'checkbox';
  purge.name = 'purge-managed-data';
  purge.disabled =
    Boolean(purgePlanError) ||
    !['docker', 'podman'].includes(stack.runtime) ||
    purgeVolumes.length === 0 ||
    !runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes');
  let purgeMessage = ' Permanently delete selected managed volumes after removing the workload.';
  if (purgePlanError) {
    purgeMessage = ' Volume declarations could not be verified; data purge is unavailable.';
  } else if (!['docker', 'podman'].includes(stack.runtime)) {
    purgeMessage = ' This runtime does not expose a safe managed-data purge.';
  } else if (purgeVolumes.length === 0) {
    purgeMessage = ' This application has no declared managed volumes.';
  } else if (!runtimeSupports(runtimeOperations, stack.runtime, 'purge_managed_volumes')) {
    purgeMessage = ' This runtime does not expose a safe managed-data purge.';
  }
  purgeLabel.append(purge, document.createTextNode(purgeMessage));
  const volumeReview = document.createElement('section');
  volumeReview.className = 'manager-form';
  volumeReview.hidden = true;
  const volumeReviewTitle = document.createElement('h3');
  volumeReviewTitle.textContent = 'Choose data to permanently delete';
  const volumeReviewHint = document.createElement('p');
  volumeReviewHint.className = 'hint';
  volumeReviewHint.textContent = purgeVolumes.length
    ? 'Each volume is kept by default. Select only the exact volumes you want removed.'
    : 'No declared managed volumes are available.';
  volumeReview.append(volumeReviewTitle, volumeReviewHint);
  const purgeCheckboxes = new Map();
  for (const { workloadId: ownerId, volume } of purgeVolumes) {
    const targetLabel = document.createElement('label');
    targetLabel.className = 'field-label checkbox-field';
    const target = document.createElement('input');
    target.type = 'checkbox';
    target.name = 'purge-volume';
    target.value = volume.name;
    target.dataset.workloadId = ownerId;
    purgeCheckboxes.set(volume.name, target);
    const storageRoot = volume.storage_root ? ` · storage root ${volume.storage_root}` : '';
    targetLabel.append(
      target,
      document.createTextNode(` ${volume.name} · ${volume.mount_path}${storageRoot}`),
    );
    volumeReview.append(targetLabel);
  }
  const purgeConfirmation = managerTextField('Data purge confirmation', 'purge-confirmation', '', {
    required: false,
    placeholder: 'Select volumes to see the exact confirmation phrase',
    autocomplete: 'off',
  });
  const purgeConfirmationHint = document.createElement('p');
  purgeConfirmationHint.className = 'hint';
  purgeConfirmationHint.hidden = true;
  volumeReview.append(purgeConfirmationHint, purgeConfirmation);
  const selectedVolumeNames = () =>
    [...purgeCheckboxes.values()]
      .filter((input) => input.checked)
      .map((input) => input.value)
      .sort((left, right) => left.localeCompare(right));
  const expectedPurgeConfirmation = () =>
    `PURGE VOLUMES ${selectedVolumeNames().join(', ')} FOR ${workloadId}`;
  const updatePurgeReview = () => {
    const selected = selectedVolumeNames();
    selectedPurgeVolumes.clear();
    for (const name of selected) selectedPurgeVolumes.add(name);
    const input = purgeConfirmation.querySelector('input');
    const hasSelection = selected.length > 0;
    purgeConfirmation.hidden = !purge.checked || !hasSelection;
    purgeConfirmationHint.hidden = !purge.checked || !hasSelection;
    if (input) {
      input.required = purge.checked && hasSelection;
      input.placeholder = hasSelection
        ? expectedPurgeConfirmation()
        : 'Select at least one managed volume';
    }
    purgeConfirmationHint.textContent = hasSelection
      ? `Type exactly: ${expectedPurgeConfirmation()}`
      : 'Select at least one managed volume to enable its separate confirmation.';
  };
  for (const target of purgeCheckboxes.values()) {
    target.addEventListener('change', updatePurgeReview);
  }
  purge.addEventListener('change', () => {
    volumeReview.hidden = !purge.checked;
    if (!purge.checked) {
      for (const target of purgeCheckboxes.values()) target.checked = false;
      const input = purgeConfirmation.querySelector('input');
      if (input) input.value = '';
    }
    updatePurgeReview();
  });
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Cancel';
  back.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'ui-button ui-button--danger';
  remove.textContent = 'Remove application';
  remove.disabled = !runtimeSupports(runtimeOperations, stack.runtime, 'list', 'stop', 'remove');
  remove.onclick = async () => {
    feedback.hidden = true;
    if (
      !acknowledged.checked ||
      confirmation.querySelector('input')?.value !== `REMOVE APPLICATION ${workloadId}` ||
      (purge.checked &&
        (selectedVolumeNames().length === 0 ||
          purgeConfirmation.querySelector('input')?.value !== expectedPurgeConfirmation()))
    ) {
      feedback.textContent = purge.checked
        ? selectedVolumeNames().length === 0
          ? `Select at least one volume to purge, then confirm with REMOVE APPLICATION ${workloadId}.`
          : `Confirm with REMOVE APPLICATION ${workloadId} and ${expectedPurgeConfirmation()}.`
        : `Confirm with REMOVE APPLICATION ${workloadId} and acknowledge the removal.`;
      feedback.hidden = false;
      return;
    }
    remove.disabled = true;
    back.disabled = true;
    const runtimePlugin = runtimePluginId(stack.runtime);
    let workloadStopped = false;
    let workloadRemoved = false;
    let dataPurged = false;
    let purgedManagedVolumes = [];
    let proxyRemovalPlan = [];
    let proxyRoutesRemoved = false;
    try {
      proxyRemovalPlan = await planAppProxyRouteRemoval(workloadId);
      if (proxyRemovalPlan.length) {
        await removeAppProxyRoutePlan(proxyRemovalPlan);
        proxyRoutesRemoved = true;
      }
      const runtimeRemoval = await removeRuntimeWorkloadWithCompensation(
        runtimePlugin,
        workloadId,
        pluginOperation,
        null,
        null,
        runtimeName,
      );
      workloadStopped = runtimeRemoval.wasRunning && !runtimeRemoval.removed;
      workloadRemoved = true;
      if (purge.checked) {
        const selectedPlan = purgePlan
          .map((workload) => ({
            ...workload,
            volumes: workload.volumes.filter((volume) => selectedPurgeVolumes.has(volume.name)),
          }))
          .filter((workload) => workload.volumes.length > 0);
        purgedManagedVolumes = await purgeDeclaredManagedVolumes(runtimePlugin, selectedPlan);
        dataPurged = true;
      }
      try {
        await pluginOperation('apps.core', 'retire_workload', { id: workloadId });
      } catch (error) {
        // A response can be lost after the atomic SQLite transaction committed. Read back the
        // launcher before deciding whether the operation failed and should be retried.
        const [applications, stacks] = await Promise.all([
          pluginOperation('apps.core', 'list', {}),
          pluginOperation('apps.core', 'list_stacks', {}),
        ]);
        if (!composeRetirementMetadataIsAbsent(applications, stacks, workloadId)) {
          throw error;
        }
      }

      let networkRetained = false;
      if (
        stack.app_ids.length === 1 &&
        runtimeSupports(runtimeOperations, stack.runtime, 'list_networks', 'remove_network')
      ) {
        try {
          const stacks = await pluginOperation('apps.core', 'list_stacks', {});
          if (!Array.isArray(stacks)) throw new Error('Stack inventory is malformed.');
          const stillUsed = new Set(stacks.flatMap((item) => stackNetworkIds(item)));
          for (const network of stackNetworkIds(stack)) {
            if (!stillUsed.has(network)) {
              await pluginOperation(runtimePlugin, 'remove_network', { id: network });
            }
          }
        } catch {
          // Do not turn successful application/data removal into a failed operation if an
          // unmanaged workload still uses the isolated network. The runtime inventory remains
          // available from the Apps workspace for later cleanup.
          networkRetained = true;
        }
      }
      toast(
        `${workloadId} removed${dataPurged ? ' with its managed data' : '; managed data retained'}${networkRetained ? '; its network remains in use' : ''}.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      let proxyRecoveryMessage = '';
      if (proxyRoutesRemoved && !workloadRemoved) {
        try {
          await restoreAppProxyRoutePlan(proxyRemovalPlan);
        } catch (proxyError) {
          proxyRecoveryMessage = ` Reverse-proxy route restoration also failed: ${errorMessage(proxyError, 'inspect the app route before retrying')}.`;
        }
      }
      const purgeProgress = Array.isArray(error.completedManagedVolumes)
        ? ` Managed volumes already purged: ${error.completedManagedVolumes.join(', ') || 'none'}; the failed volume was ${error.failedManagedVolume || 'not identified'}. You can retry safely.`
        : '';
      feedback.textContent = `${errorMessage(error, 'Could not remove this application.')}${workloadRemoved ? (dataPurged ? ' The workload and selected managed data were removed; application metadata remains if the final metadata step failed.' : ' The workload was removed; managed data may be partially purged. You can safely retry.') : error.workloadRestored ? ' The workload was restarted; managed data and app metadata are unchanged.' : error.workloadStopped ? ' The workload remains stopped because automatic restart failed. Managed data and app metadata are unchanged.' : workloadStopped ? ' The workload is stopped but remains present; managed data and app metadata are unchanged. You can retry removal.' : ''}${purgeProgress}${proxyRecoveryMessage}`;
      feedback.hidden = false;
      remove.disabled = false;
      back.disabled = false;
    }
  };
  actions.append(back, remove);
  editor.append(
    title,
    help,
    warning,
    acknowledge,
    confirmation,
    retentionSummary,
    purgeLabel,
    volumeReview,
    feedback,
    actions,
  );
  root.append(editor);
}

function renderContainerLogs(root, stack, catalog, runtimeOperations, id) {
  const runtimeName = runtimeNameForDeployment(
    catalog.find((entry) => entry?.id === id)?.package?.deployment,
  );
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `${id} logs`;
  const hint = document.createElement('p');
  hint.className = 'workspace-intro';
  hint.textContent =
    'The runtime returns a bounded recent log window. Refresh performs one on-demand request.';
  const output = document.createElement('pre');
  output.className = 'runtime-log-output';
  output.textContent = 'Loading…';
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const refreshLogs = document.createElement('button');
  refreshLogs.type = 'button';
  refreshLogs.className = 'ui-button ui-button--primary';
  refreshLogs.textContent = 'Refresh logs';
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'ui-button ui-button--ghost';
  back.textContent = 'Back to stack';
  back.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
  actions.append(back, refreshLogs);
  const load = async () => {
    refreshLogs.disabled = true;
    try {
      const result = await pluginOperation(
        runtimePluginId(stack.runtime),
        'logs',
        runtimeTargetInput(id, runtimeName),
      );
      output.textContent =
        typeof result?.output === 'string' ? result.output : JSON.stringify(result, null, 2);
    } catch (error) {
      output.textContent = errorMessage(error, 'Could not load container logs.');
    } finally {
      refreshLogs.disabled = false;
    }
  };
  refreshLogs.onclick = load;
  editor.append(title, hint, output, actions);
  root.append(editor);
  load();
}

function catalogDeploymentProxyPlan(entry, configuration) {
  const empty = { publications: [], exposures: [] };
  if (!configuration?.enabled) return empty;
  const providerId = configuration.providerId;
  if (!['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].includes(providerId)) {
    throw new Error('Choose an installed Caddy or Traefik provider.');
  }
  if (!visiblePluginIds?.has('vpn.reverse-proxy') || !visiblePluginIds.has(providerId)) {
    throw new Error('The selected reverse-proxy provider is unavailable.');
  }
  const exposure = configuration.exposure;
  if (!['vpn', 'external', 'both'].includes(exposure)) {
    throw new Error('Choose VPN-only, external HTTPS, or both exposures.');
  }
  const hostname = String(configuration.hostname || '').trim();
  if (!hostname) throw new Error('Enter a hostname for the proxy publication.');
  const publishedPort = catalogPublishedPorts(entry.package?.deployment || {}).find(
    (port) => port.protocol === 'tcp',
  );
  if (!publishedPort) {
    throw new Error('This workload has no published TCP port for a reverse-proxy route.');
  }
  const plan = { publications: [], exposures: [] };
  if (exposure === 'vpn' || exposure === 'both') {
    plan.publications.push({
      id: `${entry.id}-vpn`,
      app_id: entry.id,
      provider_id: providerId,
      hostname,
      bind_address: String(configuration.vpnBind || '').trim(),
      upstream_port: publishedPort.host_port,
      mode: 'vpn_only',
    });
  }
  if (exposure === 'external' || exposure === 'both') {
    if (!visiblePluginIds?.has('network.external-exposure')) {
      throw new Error(
        'Install and configure external exposure before publishing this app publicly.',
      );
    }
    const id = `${entry.id}-external`;
    const proxyAddress = String(configuration.externalBind || '').trim();
    const publicAddress = String(configuration.publicAddress || '').trim();
    const validIpv4 = (value) => {
      const parts = value.split('.');
      return (
        parts.length === 4 &&
        parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
      );
    };
    const privateIpv4 = (value) => {
      if (!validIpv4(value)) return false;
      const [first, second] = value.split('.').map(Number);
      return (
        first === 10 ||
        (first === 172 && second >= 16 && second <= 31) ||
        (first === 192 && second === 168)
      );
    };
    if (!privateIpv4(proxyAddress)) {
      throw new Error('Enter a private LAN IPv4 address for the reverse proxy listener.');
    }
    if (
      !validIpv4(publicAddress) ||
      publicAddress.startsWith('0.') ||
      publicAddress.startsWith('127.')
    ) {
      throw new Error('Enter a public IPv4 address for DNS.');
    }
    const publication = {
      id,
      app_id: entry.id,
      provider_id: providerId,
      hostname,
      bind_address: proxyAddress,
      upstream_port: publishedPort.host_port,
      // External exposure owns DNS/firewall ordering and changes this route to external_tls
      // only after those providers have accepted the desired state.
      mode: 'vpn_only',
    };
    plan.publications.push(publication);
    plan.exposures.push({
      id,
      publication_id: id,
      hostname,
      public_address: publicAddress,
      proxy_address: proxyAddress,
      external_port: 443,
      proxy_port: 443,
      protocol: 'tcp',
    });
  }
  return plan;
}

async function preflightCatalogDeploymentProxy(plan) {
  const publications = plan.publications || [];
  const exposures = plan.exposures || [];
  if (!publications.length && !exposures.length) return;
  const current = await pluginOperation('vpn.reverse-proxy', 'list', {});
  if (!Array.isArray(current))
    throw new Error('Reverse proxy returned an invalid publication list.');
  const existingIds = new Set(current.map((item) => item?.id).filter(Boolean));
  const currentExposures = exposures.length
    ? await pluginOperation('network.external-exposure', 'list', {})
    : [];
  if (!Array.isArray(currentExposures)) {
    throw new Error('External exposure returned an invalid intent list.');
  }
  const existingExposureIds = new Set(currentExposures.map((item) => item?.id).filter(Boolean));
  const providers = new Set();
  for (const publication of publications) {
    if (existingIds.has(publication.id)) {
      throw new Error(
        `Proxy publication ${publication.id} already exists. Resolve it before deployment.`,
      );
    }
    existingIds.add(publication.id);
    await pluginOperation('vpn.reverse-proxy', 'preflight_upsert', publication);
    providers.add(publication.provider_id);
  }
  for (const exposure of exposures) {
    if (existingExposureIds.has(exposure.id)) {
      throw new Error(
        `External exposure ${exposure.id} already exists. Resolve it before deployment.`,
      );
    }
    existingExposureIds.add(exposure.id);
    const publication = publications.find((item) => item.id === exposure.publication_id);
    if (!publication) throw new Error('External exposure is missing its proxy route.');
    await pluginOperation('network.external-exposure', 'preflight_upsert', exposure);
    await pluginOperation('network.external-exposure', 'preflight_apply', {
      exposure,
      publication: { ...publication, mode: 'external_tls' },
    });
  }
  for (const providerId of providers) {
    await pluginOperation(providerId, 'preflight_apply', {});
  }
}

async function applyCatalogDeploymentProxy(plan) {
  await applyComposeProxyPlan(plan.publications || [], plan.exposures || []);
}

async function preflightCatalogWorkload(entry, createInput, invoke = pluginOperation) {
  await invoke('apps.core', 'preflight_workload', { id: entry.id });
  if (!['docker', 'podman'].includes(entry.runtime)) return;

  const runtimePlugin = runtimePluginId(entry.runtime);
  await invoke(runtimePlugin, 'preflight_pull', { image: entry.package.image });
  await invoke(runtimePlugin, 'preflight_create', createInput);
  for (const network of entry.package.deployment?.networks || []) {
    await invoke(runtimePlugin, 'preflight_network', { id: network.name });
  }
}

function renderCatalogDeploymentEditor(root, entry, apps = [], catalog = []) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const dependencies = composeDependencyDefinitions(deployment);
  const dependencyEntries = dependencies.map(({ service }) =>
    catalog.find((candidate) => candidate.id === service),
  );
  const missingDependencyDefinitions = dependencies
    .map(({ service }) => service)
    .filter((_, index) => !dependencyEntries[index]);
  const pendingDependencies = dependencies
    .map(({ service }) => service)
    .filter((id) => !apps.some((app) => app.id === id));
  const runtime = entry.runtime;
  const proxyProviders = [
    ['vpn.reverse-proxy.caddy', 'Caddy'],
    ['vpn.reverse-proxy.traefik', 'Traefik'],
  ].filter(([id]) => visiblePluginIds?.has(id));
  const proxyAvailable = visiblePluginIds?.has('vpn.reverse-proxy') && proxyProviders.length > 0;
  const unsupportedExposures = networks
    .filter((network) => network.exposure && network.exposure !== 'internal')
    .map((network) => `${network.name} (${network.exposure})`);
  const deviceAccessOnly = (deployment.privileged_access || []).every(
    (access) => access === 'managed_device_access',
  );
  const devices = deployment.devices || [];
  const unsupported = [
    ...(deployment.privileged_access?.length &&
    (!deviceAccessOnly || !devices.length || !['docker', 'podman'].includes(runtime))
      ? ['unsupported privileged access']
      : []),
    ...(unsupportedExposures.length
      ? [`network exposure not yet materialized: ${unsupportedExposures.join(', ')}`]
      : []),
    ...(missingDependencyDefinitions.length
      ? [`missing dependency definitions: ${missingDependencyDefinitions.join(', ')}`]
      : []),
  ];
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Deploy ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Review the immutable image and launcher before HomeKhelper creates and starts this workload.';
  editor.append(title, help);
  if (typeof entry.description === 'string' && entry.description.trim()) {
    const description = document.createElement('p');
    description.className = 'workspace-intro';
    description.textContent = entry.description;
    editor.append(description);
  }
  if (unsupported.length) {
    const warning = document.createElement('p');
    warning.className = 'ui-alert ui-alert--danger';
    warning.textContent = `This definition requests ${unsupported.join(', ')}. Deployment is blocked until the corresponding typed, scoped runtime support is available; no fields will be ignored.`;
    const back = document.createElement('button');
    back.type = 'button';
    back.className = 'ui-button ui-button--ghost';
    back.textContent = 'Back to applications';
    back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
    editor.append(warning, back);
    root.append(editor);
    return;
  }
  const form = document.createElement('form');
  form.className = 'manager-form';
  const image = document.createElement('p');
  image.className = 'hint';
  image.textContent = `Image: ${entry.package.image}`;
  if (devices.length) {
    const deviceWarning = document.createElement('p');
    deviceWarning.className = 'ui-alert ui-alert--warning';
    deviceWarning.textContent = `Elevated hardware access: this app requests ${devices.length} host device node(s): ${devices.map((device) => `${device.host_path} (${device.read_only === false ? 'read/write' : 'read-only'})`).join(', ')}. Device access can bypass file ACLs; writable block devices can modify or erase host data. Grant access only to an image you trust. A fresh password and, when configured, passkey confirmation are required. The grant is bound to this app and exact device list, lasts 60 seconds, and can be used once.`;
    form.append(deviceWarning);
  }
  const primaryNetwork = networks[0]?.name || '';
  const publishedPorts = (deployment.ports || []).filter((port) => port.host_port);
  const publishedTcpPorts = publishedPorts.filter((port) => port.protocol === 'tcp');
  if (networks.length) {
    const networkHint = document.createElement('p');
    networkHint.className = 'hint';
    networkHint.textContent = `Networks: ${networks.map((item) => item.name).join(', ')} (created if missing)`;
    form.append(networkHint);
  }
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Deploy and start';
  submit.disabled = pendingDependencies.length > 0;
  if (pendingDependencies.length) {
    const dependencySection = document.createElement('section');
    dependencySection.className = 'ui-card';
    const dependencyHeading = document.createElement('strong');
    dependencyHeading.textContent = 'Deploy dependencies first';
    const dependencyHint = document.createElement('p');
    dependencyHint.className = 'hint';
    dependencyHint.textContent =
      'Each dependency is installed through its own reviewed deployment form.';
    dependencySection.append(dependencyHeading, dependencyHint);
    for (const dependencyId of pendingDependencies) {
      const dependencyEntry = catalog.find((candidate) => candidate.id === dependencyId);
      if (!dependencyEntry) continue;
      const dependencyButton = document.createElement('button');
      dependencyButton.type = 'button';
      dependencyButton.className = 'ui-button ui-button--ghost';
      dependencyButton.textContent = `Deploy ${dependencyEntry.name}`;
      dependencyButton.onclick = () =>
        renderCatalogDeploymentEditor(root, dependencyEntry, apps, catalog);
      dependencySection.append(dependencyButton);
    }
    editor.append(dependencySection);
  }
  actions.append(cancel, submit);
  if (proxyAvailable && publishedTcpPorts.length) {
    const proxy = document.createElement('fieldset');
    proxy.className = 'manager-fieldset';
    const legend = document.createElement('legend');
    legend.textContent = 'Reverse proxy publication';
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent =
      'Optional. VPN routes use the selected proxy provider. Public routes also require configured DNS, firewall and proxy providers; HomeKhelper applies them in order.';
    const enabled = document.createElement('input');
    enabled.type = 'checkbox';
    enabled.name = 'proxy_enabled';
    const enabledLabel = document.createElement('label');
    enabledLabel.className = 'check-label';
    enabledLabel.append(
      enabled,
      document.createTextNode(' Publish this application through reverse proxy'),
    );
    const provider = document.createElement('select');
    provider.name = 'proxy_provider';
    for (const [id, name] of proxyProviders) {
      const option = document.createElement('option');
      option.value = id;
      option.textContent = name;
      provider.append(option);
    }
    const providerLabel = document.createElement('label');
    providerLabel.className = 'ui-field';
    providerLabel.textContent = 'Provider';
    providerLabel.append(provider);
    const mode = document.createElement('select');
    mode.name = 'proxy_mode';
    for (const [value, label] of [
      ['vpn', 'Internal / VPN only'],
      ['external', 'External HTTPS'],
      ['both', 'Internal and external'],
    ]) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = label;
      option.disabled = value !== 'vpn' && !visiblePluginIds?.has('network.external-exposure');
      mode.append(option);
    }
    const modeLabel = document.createElement('label');
    modeLabel.className = 'ui-field';
    modeLabel.textContent = 'Exposure';
    modeLabel.append(mode);
    const hostname = managerTextField('Subdomain / hostname', 'proxy_hostname', '', {
      type: 'text',
      placeholder: `app.example.home`,
    });
    const vpnBind = managerTextField('VPN bind address', 'proxy_vpn_bind', '', {
      type: 'text',
      placeholder: '100.64.0.1',
    });
    const externalBind = managerTextField('Private LAN proxy address', 'proxy_external_bind', '', {
      type: 'text',
      placeholder: '192.168.1.10',
    });
    const publicAddress = managerTextField(
      'Public IPv4 address for DNS',
      'proxy_public_address',
      '',
      { type: 'text', placeholder: 'Your public WAN IPv4 address' },
    );
    const fields = [providerLabel, modeLabel, hostname, vpnBind, externalBind, publicAddress];
    const updateProxyFields = () => {
      const active = enabled.checked;
      fields.forEach((field) => {
        field.hidden = !active;
      });
      hostname.querySelector('input').required = active;
      vpnBind.hidden = !active || mode.value === 'external';
      vpnBind.querySelector('input').required = active && mode.value !== 'external';
      externalBind.hidden = !active || mode.value === 'vpn';
      externalBind.querySelector('input').required = active && mode.value !== 'vpn';
      publicAddress.hidden = !active || mode.value === 'vpn';
      publicAddress.querySelector('input').required = active && mode.value !== 'vpn';
    };
    enabled.onchange = updateProxyFields;
    mode.onchange = updateProxyFields;
    updateProxyFields();
    proxy.append(legend, hint, enabledLabel, ...fields);
    form.append(proxy);
  }
  form.append(
    image,
    managerTextField('Launcher URL', 'url', '', {
      required: true,
      type: 'url',
      placeholder: 'https://service.example',
    }),
    managerTextField('Embed URL (optional)', 'embed_url', '', {
      type: 'url',
      placeholder: 'https://service.example',
    }),
    feedback,
    actions,
  );
  applyAppsFormPrimitives(form);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const ports = (deployment.ports || [])
      .filter((port) => port.host_port)
      .map((port) => ({
        host_port: port.host_port,
        container_port: port.container_port,
        protocol: port.protocol,
      }));
    const runtimePlugin = runtimePluginId(runtime);
    submit.disabled = true;
    feedback.hidden = true;
    let proxyPlan = { publications: [], exposures: [] };
    const createInput = {
      id: entry.id,
      ...(runtimeNameForDeployment(deployment)
        ? { runtime_name: runtimeNameForDeployment(deployment) }
        : {}),
      image: entry.package.image,
      ports,
      volumes: deployment.volumes || [],
      secret_environment: deployment.secret_environment || [],
      devices,
    };
    if (runtime === 'apple_container') {
      createInput.networks = networks.map((network) => network.name);
    } else {
      createInput.network = primaryNetwork || undefined;
    }
    try {
      if (dependencies.length) {
        const dependencyInventory = await pluginOperation(runtimePlugin, 'list', {});
        for (const { service: dependencyId, condition } of dependencies) {
          const dependencyEntry = catalog.find((candidate) => candidate.id === dependencyId);
          const dependencyRuntimeName = runtimeNameForDeployment(
            dependencyEntry?.package?.deployment,
          );
          if (
            !runtimeContainerIdentityForWorkload(
              dependencyInventory,
              dependencyId,
              dependencyRuntimeName,
            )
          ) {
            throw new Error(`Deploy dependency ${dependencyId} before deploying ${entry.id}.`);
          }
          await waitForComposeDependency(
            runtimePlugin,
            dependencyId,
            condition,
            undefined,
            dependencyRuntimeName,
          );
        }
      }
      await preflightCatalogWorkload(entry, createInput);
      if (fields.get('proxy_enabled') === 'on') {
        proxyPlan = catalogDeploymentProxyPlan(entry, {
          enabled: true,
          providerId: String(fields.get('proxy_provider')),
          exposure: String(fields.get('proxy_mode')),
          hostname: String(fields.get('proxy_hostname')).trim(),
          vpnBind: String(fields.get('proxy_vpn_bind')).trim(),
          externalBind: String(fields.get('proxy_external_bind')).trim(),
          publicAddress: String(fields.get('proxy_public_address')).trim(),
        });
        await preflightCatalogDeploymentProxy(proxyPlan);
      }
      const secretCount = (deployment.secret_environment || []).length;
      const secretNote = secretCount
        ? ` The definition references ${secretCount} secret environment value${secretCount === 1 ? '' : 's'}; the runtime will apply its existing secret access policy.`
        : '';
      if (
        !window.confirm(
          `Deploy ${entry.name} from ${entry.package.image}? This will pull the immutable image, create the workload and start it.${secretNote}`,
        )
      ) {
        submit.disabled = false;
        return;
      }
      await pluginOperation(runtimePlugin, 'pull_image', { image: entry.package.image });
      for (const network of networks) {
        await pluginOperation(runtimePlugin, 'ensure_network', { id: network.name });
      }
      const deviceGrant = createInput.devices.length
        ? await requestContainerDeviceGrant(entry.id, createInput.devices)
        : null;
      await pluginOperation(runtimePlugin, 'create', createInput, { deviceGrant });
      try {
        if (runtime !== 'apple_container') {
          for (const network of networks.slice(1)) {
            await pluginOperation(runtimePlugin, 'connect_network', {
              ...runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
              network: network.name,
            });
          }
        }
        await pluginOperation('apps.core', 'upsert', {
          id: entry.id,
          name: entry.name,
          url: String(fields.get('url')).trim(),
          embed_url: String(fields.get('embed_url')).trim() || null,
          icon: null,
          enabled: true,
        });
        await pluginOperation(
          runtimePlugin,
          'start',
          runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
        );
        await applyCatalogDeploymentProxy(proxyPlan);
      } catch (error) {
        if (error?.composeProxyReconciliationUncertain) {
          error.message = `${errorMessage(error, 'Proxy recovery needs review.')} The workload remains running so pending recovery can inspect its live route safely.`;
          throw error;
        }
        await pluginOperation('apps.core', 'remove', { id: entry.id }).catch(() => {});
        await pluginOperation(
          runtimePlugin,
          'remove',
          runtimeTargetInput(entry.id, runtimeNameForDeployment(deployment)),
        ).catch(() => {});
        throw error;
      }
      toast('Workload deployed and started');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Could not deploy this workload.');
      feedback.hidden = false;
      submit.disabled = false;
    }
  };
  editor.append(form);
  root.append(editor);
}

function deploymentEditorControl(labelText, value, options = {}) {
  const label = document.createElement('label');
  label.className = 'ui-field';
  label.textContent = labelText;
  const control = document.createElement(options.select ? 'select' : 'input');
  control.className = 'ui-field-control';
  control.dataset.deploymentField = options.field;
  if (options.select) {
    for (const choice of options.select) {
      const option = document.createElement('option');
      option.value = choice.value;
      option.textContent = choice.label;
      control.append(option);
    }
  } else {
    control.type = options.type || 'text';
    if (options.min != null) control.min = String(options.min);
    if (options.max != null) control.max = String(options.max);
    if (options.placeholder) control.placeholder = options.placeholder;
  }
  if (options.type === 'checkbox') {
    control.checked = Boolean(value);
    label.classList.add('deployment-check-field');
  } else if (value != null) {
    control.value = String(value);
  }
  label.append(control);
  return label;
}

function deploymentEditor(rootDeploymentInput) {
  const fieldset = document.createElement('fieldset');
  fieldset.className = 'manager-fieldset deployment-fieldset';
  const legend = document.createElement('legend');
  legend.textContent = 'Deployment';
  const intro = document.createElement('p');
  intro.className = 'hint';
  intro.textContent =
    'Edit ports, HomeKhelper-managed storage, and app networks. Host paths and arbitrary runtime commands are not accepted.';
  fieldset.append(legend, intro);

  const collections = [
    {
      key: 'ports',
      limit: 16,
      title: 'Ports',
      addLabel: 'Add port',
      emptyLabel: 'No ports are published.',
      create: () => ({ host_port: null, container_port: 8080, protocol: 'tcp' }),
      controls: (item) => [
        deploymentEditorControl('Host port (blank keeps it private)', item.host_port, {
          field: 'host_port',
          type: 'number',
          min: 1,
          max: 65535,
        }),
        deploymentEditorControl('Container port', item.container_port, {
          field: 'container_port',
          type: 'number',
          min: 1,
          max: 65535,
        }),
        deploymentEditorControl('Protocol', item.protocol || 'tcp', {
          field: 'protocol',
          select: [
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
          ],
        }),
      ],
      read: (row, original) => {
        const hostPort = row.querySelector('[data-deployment-field="host_port"]').value;
        const containerPort = Number(
          row.querySelector('[data-deployment-field="container_port"]').value,
        );
        if (!Number.isInteger(containerPort) || containerPort < 1 || containerPort > 65535) {
          throw new Error('Container ports must be between 1 and 65535.');
        }
        if (
          hostPort &&
          (!/^\d+$/.test(hostPort) || Number(hostPort) > 65535 || Number(hostPort) < 1)
        ) {
          throw new Error(
            'Host ports must be between 1 and 65535, or blank to keep the port private.',
          );
        }
        return {
          ...original,
          host_port: hostPort ? Number(hostPort) : null,
          container_port: containerPort,
          protocol: row.querySelector('[data-deployment-field="protocol"]').value,
        };
      },
    },
    {
      key: 'volumes',
      limit: 32,
      title: 'Managed storage',
      addLabel: 'Add storage mount',
      emptyLabel: 'No managed storage mounts are configured.',
      create: () => ({ name: 'data', mount_path: '/data', read_only: false }),
      controls: (item) => [
        deploymentEditorControl('Volume name', item.name || '', {
          field: 'name',
          placeholder: 'config',
        }),
        deploymentEditorControl('Container mount path', item.mount_path || '', {
          field: 'mount_path',
          placeholder: '/config',
        }),
        deploymentEditorControl('Storage root ID', item.storage_root || '', {
          field: 'storage_root',
          placeholder: 'default',
        }),
        deploymentEditorControl('Compression', item.btrfs_compression || '', {
          field: 'btrfs_compression',
          select: [
            { value: '', label: 'Use storage root default' },
            { value: 'zstd', label: 'Zstandard' },
            { value: 'lzo', label: 'LZO' },
            { value: 'zlib', label: 'zlib' },
          ],
        }),
        deploymentEditorControl('Owner UID (new volume)', item.owner_uid ?? '', {
          field: 'owner_uid',
          type: 'number',
          min: 0,
          max: 4294967295,
          placeholder: 'Optional',
        }),
        deploymentEditorControl('Owner GID (new volume)', item.owner_gid ?? '', {
          field: 'owner_gid',
          type: 'number',
          min: 0,
          max: 4294967295,
          placeholder: 'Optional',
        }),
        deploymentEditorControl('Read-only mount', item.read_only, {
          field: 'read_only',
          type: 'checkbox',
        }),
      ],
      read: (row, original) => {
        const name = row.querySelector('[data-deployment-field="name"]').value.trim();
        const mountPath = row.querySelector('[data-deployment-field="mount_path"]').value.trim();
        if (!name || !mountPath)
          throw new Error('Each managed volume needs a name and mount path.');
        const volume = {
          ...original,
          name,
          mount_path: mountPath,
          read_only: row.querySelector('[data-deployment-field="read_only"]').checked,
        };
        const storageRoot = row
          .querySelector('[data-deployment-field="storage_root"]')
          .value.trim();
        const compression = row.querySelector('[data-deployment-field="btrfs_compression"]').value;
        const ownerUidText = row.querySelector('[data-deployment-field="owner_uid"]').value.trim();
        const ownerGidText = row.querySelector('[data-deployment-field="owner_gid"]').value.trim();
        if (Boolean(ownerUidText) !== Boolean(ownerGidText)) {
          throw new Error('Owner UID and GID must be provided together.');
        }
        const parseOwnerId = (value, label) => {
          if (!value) return undefined;
          if (!/^\d+$/.test(value) || Number(value) > 4294967295) {
            throw new Error(`${label} must be a numeric ID between 0 and 4294967295.`);
          }
          return Number(value);
        };
        const ownerUid = parseOwnerId(ownerUidText, 'Owner UID');
        const ownerGid = parseOwnerId(ownerGidText, 'Owner GID');
        if (storageRoot) volume.storage_root = storageRoot;
        else delete volume.storage_root;
        if (compression) volume.btrfs_compression = compression;
        else delete volume.btrfs_compression;
        if (ownerUid != null && ownerGid != null) {
          volume.owner_uid = ownerUid;
          volume.owner_gid = ownerGid;
        } else {
          delete volume.owner_uid;
          delete volume.owner_gid;
        }
        return volume;
      },
    },
    {
      key: 'networks',
      limit: 16,
      title: 'Networks',
      addLabel: 'Add network',
      emptyLabel: 'No app networks are declared.',
      create: () => ({ name: 'app-private', exposure: 'internal' }),
      controls: (item) => [
        deploymentEditorControl('Network name', item.name || '', {
          field: 'name',
          placeholder: 'media-private',
        }),
        deploymentEditorControl('Exposure', item.exposure || 'internal', {
          field: 'exposure',
          select: [
            { value: 'internal', label: 'Internal' },
            { value: 'lan', label: 'Local network' },
            { value: 'tailnet', label: 'Tailnet' },
            { value: 'external', label: 'External' },
          ],
        }),
      ],
      read: (row, original) => {
        const name = row.querySelector('[data-deployment-field="name"]').value.trim();
        if (!name) throw new Error('Each app network needs a name.');
        return {
          ...original,
          name,
          exposure: row.querySelector('[data-deployment-field="exposure"]').value,
        };
      },
    },
    {
      key: 'devices',
      limit: 16,
      title: 'Container devices',
      addLabel: 'Add device',
      emptyLabel: 'No host devices are exposed to this app.',
      create: () => ({ host_path: '/dev/dri/renderD128', read_only: true }),
      controls: (item) => [
        deploymentEditorControl('Exact /dev path', item.host_path || '', {
          field: 'host_path',
          placeholder: '/dev/dri/renderD128',
        }),
        deploymentEditorControl('Read-only (recommended)', item.read_only !== false, {
          field: 'read_only',
          type: 'checkbox',
        }),
      ],
      read: (row, original) => {
        const hostPath = row.querySelector('[data-deployment-field="host_path"]').value.trim();
        if (!/^\/dev\/[A-Za-z0-9._/-]+$/.test(hostPath) || hostPath.includes('..')) {
          throw new Error('Use one exact device path under /dev; traversal is not allowed.');
        }
        return {
          ...original,
          host_path: hostPath,
          read_only: row.querySelector('[data-deployment-field="read_only"]').checked,
        };
      },
    },
  ];

  const listByKey = new Map();
  for (const collection of collections) {
    const section = document.createElement('section');
    section.className = 'deployment-collection';
    const header = document.createElement('div');
    header.className = 'deployment-collection-heading';
    const heading = document.createElement('h3');
    heading.textContent = collection.title;
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'ui-button ui-button--ghost deployment-add';
    add.textContent = collection.addLabel;
    const list = document.createElement('div');
    list.className = 'deployment-collection-list';
    list.dataset.deploymentList = collection.key;
    header.append(heading, add);
    section.append(header, list);
    fieldset.append(section);
    listByKey.set(collection.key, { collection, list, add });
  }

  const readSource = () => {
    try {
      const parsed = JSON.parse(rootDeploymentInput.value);
      return parsed && !Array.isArray(parsed) && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  };
  const writeControls = () => {
    const source = readSource();
    if (!source) return;
    try {
      for (const { collection, list } of listByKey.values()) {
        source[collection.key] = [...list.querySelectorAll('.deployment-row')].map((row) =>
          collection.read(row, JSON.parse(row.dataset.original || '{}')),
        );
      }
      const devices = Array.isArray(source.devices) ? source.devices : [];
      const access = Array.isArray(source.privileged_access) ? source.privileged_access : [];
      source.privileged_access = devices.length
        ? [...new Set([...access, 'managed_device_access'])]
        : access.filter((item) => item !== 'managed_device_access');
      rootDeploymentInput.value = JSON.stringify(source, null, 2);
    } catch (error) {
      rootDeploymentInput.setCustomValidity(error.message);
    }
  };
  const renderControls = (source) => {
    for (const { collection, list, add } of listByKey.values()) {
      list.replaceChildren();
      const entries = Array.isArray(source[collection.key]) ? source[collection.key] : [];
      add.disabled = entries.length >= collection.limit;
      add.title = add.disabled
        ? `Maximum of ${collection.limit} ${collection.title.toLowerCase()}.`
        : '';
      if (entries.length === 0) {
        const empty = document.createElement('p');
        empty.className = 'hint deployment-empty';
        empty.textContent = collection.emptyLabel;
        list.append(empty);
      }
      entries.forEach((item) => {
        const row = document.createElement('div');
        row.className = 'deployment-row';
        row.dataset.original = JSON.stringify(item);
        row.append(...collection.controls(item));
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'ui-button ui-button--ghost deployment-remove';
        remove.textContent = 'Remove';
        remove.setAttribute('aria-label', `Remove ${collection.title.toLowerCase()} entry`);
        remove.addEventListener('click', () => {
          row.remove();
          writeControls();
          if (list.querySelectorAll('.deployment-row').length === 0) {
            const empty = document.createElement('p');
            empty.className = 'hint deployment-empty';
            empty.textContent = collection.emptyLabel;
            list.append(empty);
          }
        });
        row.append(remove);
        list.append(row);
        row.addEventListener('input', writeControls);
        row.addEventListener('change', writeControls);
      });
    }
  };

  // Keep add-button listeners outside the row renderer so JSON edits never duplicate them.
  for (const { collection, list, add } of listByKey.values()) {
    add.addEventListener('click', () => {
      const source = readSource() || {};
      try {
        source[collection.key] = [...list.querySelectorAll('.deployment-row')].map((row) =>
          collection.read(row, JSON.parse(row.dataset.original || '{}')),
        );
      } catch (error) {
        rootDeploymentInput.setCustomValidity(error.message);
        return;
      }
      source[collection.key].push(collection.create());
      rootDeploymentInput.value = JSON.stringify(source, null, 2);
      rootDeploymentInput.setCustomValidity('');
      renderControls(source);
    });
  }
  rootDeploymentInput.addEventListener('input', () => {
    const source = readSource();
    if (source) {
      rootDeploymentInput.setCustomValidity('');
      renderControls(source);
    }
  });
  const source = readSource();
  renderControls(source || {});
  return fieldset;
}

function renderCatalogPackageEditor(root, entry, installed) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Edit ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent = installed
    ? 'Changes to the image or deployment replace the running container. HomeKhelper keeps managed data and attempts to restore the previous definition if the replacement fails. Launcher URLs and existing reverse-proxy routes are not changed here.'
    : 'Update the catalog metadata and reviewed deployment definition. The entry is not deployed until you choose Deploy.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const name = managerTextField('Application name', 'name', entry.name, {
    required: true,
    type: 'text',
  });
  name.querySelector('input').maxLength = 128;
  const description = managerTextField('Description', 'description', entry.description, {
    type: 'text',
  });
  description.querySelector('input').maxLength = 2048;
  const fields = [name, description];
  let imageInput = null;
  let deploymentInput = null;
  if (entry.package) {
    const imageField = managerTextField(
      'Immutable OCI image digest',
      'image',
      entry.package.image,
      {
        required: true,
        type: 'text',
        pattern: '.+@sha256:[a-fA-F0-9]{64}',
        placeholder: 'registry.example/app@sha256:…',
      },
    );
    imageInput = imageField.querySelector('input');
    imageInput.maxLength = 1024;
    const advancedDeployment = document.createElement('details');
    advancedDeployment.className = 'deployment-advanced';
    const advancedSummary = document.createElement('summary');
    advancedSummary.textContent = 'Advanced deployment options';
    const deploymentLabel = document.createElement('label');
    deploymentLabel.className = 'ui-field';
    deploymentLabel.textContent = 'Deployment definition (JSON)';
    deploymentInput = document.createElement('textarea');
    deploymentInput.className = 'ui-field-control';
    deploymentInput.name = 'deployment';
    deploymentInput.rows = 12;
    deploymentInput.spellcheck = false;
    deploymentInput.value = JSON.stringify(entry.package.deployment || {}, null, 2);
    const deploymentControls = deploymentEditor(deploymentInput);
    deploymentLabel.append(deploymentInput);
    advancedDeployment.append(advancedSummary, deploymentLabel);
    fields.push(imageField, deploymentControls, advancedDeployment);
  }
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.hidden = !installed || !entry.package;
  warning.textContent =
    'The app may be unavailable briefly during replacement. Existing managed volumes are retained; new volume declarations are not removed if you later roll back.';
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const migrationStatus = document.createElement('p');
  migrationStatus.className = 'hint';
  migrationStatus.setAttribute('role', 'status');
  migrationStatus.setAttribute('aria-live', 'polite');
  migrationStatus.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = installed ? 'Save and apply' : 'Save definition';
  actions.append(cancel, submit);
  form.append(...fields, warning, feedback, migrationStatus, actions);
  applyAppsFormPrimitives(form);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const nextEntry = {
      ...entry,
      name: String(fields.get('name')).trim(),
      description: String(fields.get('description')).trim(),
    };
    if (!nextEntry.name || nextEntry.name.length > 128 || nextEntry.description.length > 2048) {
      feedback.textContent = 'Enter a name and a description within the displayed limits.';
      feedback.hidden = false;
      return;
    }
    if (entry.package) {
      const nextImage = imageInput.value.trim();
      if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(nextImage) || nextImage.length > 1024) {
        feedback.textContent =
          'Enter an OCI image reference pinned to a 64-character SHA-256 digest.';
        feedback.hidden = false;
        return;
      }
      let nextDeployment;
      try {
        if (!deploymentInput.checkValidity()) {
          throw new Error(deploymentInput.validationMessage || 'Review the deployment fields.');
        }
        nextDeployment = JSON.parse(deploymentInput.value);
        if (
          nextDeployment === null ||
          Array.isArray(nextDeployment) ||
          typeof nextDeployment !== 'object'
        ) {
          throw new Error('Deployment settings must be a JSON object.');
        }
      } catch (error) {
        feedback.textContent = errorMessage(error, 'Deployment settings are not valid JSON.');
        feedback.hidden = false;
        return;
      }
      nextEntry.package = {
        ...entry.package,
        image: nextImage,
        deployment: nextDeployment,
      };
    }

    submit.disabled = true;
    cancel.disabled = true;
    feedback.hidden = true;
    migrationStatus.hidden = true;
    try {
      if (
        installed &&
        entry.package &&
        JSON.stringify(entry.package) !== JSON.stringify(nextEntry.package)
      ) {
        const nextDeployment = nextEntry.package.deployment || {};
        const unsupported = [
          ...unsupportedContainerDeviceRequest(nextDeployment, entry.runtime),
          ...(nextDeployment.requested_capabilities?.length ? ['extra runtime capabilities'] : []),
          ...(nextDeployment.networks || [])
            .filter((network) => network.exposure && network.exposure !== 'internal')
            .map((network) => `network exposure (${network.name})`),
        ];
        if (unsupported.length) {
          throw new Error(
            `Applying this definition is blocked until these settings are supported by the runtime: ${unsupported.join(', ')}.`,
          );
        }
        const runtimePlugin = runtimePluginId(entry.runtime);
        const nextVolumesByName = new Map(
          (nextDeployment.volumes || []).map((volume) => [volume.name, volume]),
        );
        const volumeCopies = (entry.package?.deployment?.volumes || []).filter((volume) => {
          const next = nextVolumesByName.get(volume.name);
          return next && (volume.storage_root || 'default') !== (next.storage_root || 'default');
        });
        const migrationDetails = volumeCopies
          .map((volume) => {
            const next = nextVolumesByName.get(volume.name);
            const source = volume.storage_root || 'default';
            const target = next.storage_root || 'default';
            const compression = next.btrfs_compression || 'default compression';
            return `${volume.name}: ${source} → ${target} (${compression})`;
          })
          .join('\n');
        const message = volumeCopies.length
          ? `Apply the revised ${entry.name} workload? The container will be replaced and briefly unavailable. These managed volumes will be copied; the source data is retained:\n\n${migrationDetails}\n\nNo source volume will be deleted.`
          : `Apply the revised ${entry.name} workload? The container will be replaced and existing managed data will be retained.`;
        if (!window.confirm(message)) {
          submit.disabled = false;
          cancel.disabled = false;
          return;
        }
        await updateCatalogWorkloadWithRollback(entry, nextEntry, runtimePlugin, (message) => {
          migrationStatus.textContent = message;
          migrationStatus.hidden = false;
        });
      } else {
        await pluginOperation('apps.core', 'upsert_catalog', nextEntry);
      }
      toast(installed ? `${nextEntry.name} definition saved.` : 'Catalog definition saved.');
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Could not save this catalog definition.');
      feedback.hidden = false;
      submit.disabled = false;
      cancel.disabled = false;
    }
  };
  editor.append(title, help, form);
  root.append(editor);
}

function dockerHubRepositoryFromDigest(image) {
  if (typeof image !== 'string') return null;
  const match = image.match(/^(.+)@sha256:[a-fA-F0-9]{64}$/);
  if (!match) return null;
  let repository = match[1];
  if (repository.startsWith('docker.io/')) repository = repository.slice('docker.io/'.length);
  if (repository.startsWith('index.docker.io/')) {
    repository = repository.slice('index.docker.io/'.length);
  }
  const parts = repository.split('/');
  if (parts.length === 1) parts.unshift('library');
  if (
    parts.length !== 2 ||
    parts.some(
      (part) =>
        !part || part.length > 128 || !/^[a-z0-9._-]+$/.test(part) || part === '.' || part === '..',
    ) ||
    parts[0].includes('.') ||
    parts[0].includes(':')
  ) {
    return null;
  }
  return parts.join('/');
}

async function readCatalogImageUpdateSnapshot(entry, runtimePlugin) {
  const [catalog, apps, inventory] = await Promise.all([
    pluginOperation('apps.core', 'list_catalog', {}),
    pluginOperation('apps.core', 'list', {}),
    pluginOperation(runtimePlugin, 'list', {}),
  ]);
  if (!Array.isArray(catalog) || !Array.isArray(apps)) {
    throw new Error('Apps returned an invalid catalog or launcher inventory.');
  }
  const currentEntry = catalog.find((candidate) => candidate?.id === entry.id) || null;
  const launcher = apps.find((candidate) => candidate?.id === entry.id) || null;
  const runtimeName = runtimeNameForDeployment(entry.package?.deployment);
  const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, entry.id, runtimeName);
  const runtimePresent = runtimeIdentity !== null;
  const runtimeState = runtimePresent
    ? parseRuntimeContainerState(inventory, runtimeName || entry.id)
    : 'missing';
  let stacks = null;
  try {
    const result = await pluginOperation('apps.core', 'list_stacks', {});
    if (!Array.isArray(result)) throw new Error('Apps returned an invalid stack inventory.');
    stacks = result.filter(
      (stack) => Array.isArray(stack.app_ids) && stack.app_ids.includes(entry.id),
    );
  } catch (error) {
    if (error.status !== 403) throw error;
  }
  let routes = [];
  if (visiblePluginIds?.has('vpn.reverse-proxy')) {
    const result = await pluginOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(result))
      throw new Error('Reverse proxy returned an invalid publication list.');
    routes = result.filter((route) => route?.app_id === entry.id);
  }
  return {
    catalogEntry: currentEntry,
    launcher,
    runtimeState,
    stacks,
    routes,
  };
}

function catalogImageUpdatePreviewRows(entry, nextImage, snapshot) {
  const deployment = entry.package?.deployment || {};
  const volumes = (deployment.volumes || []).map((volume) => {
    const storage = volume.storage_root || 'default root';
    const compression = volume.btrfs_compression || 'default compression';
    return `${volume.name} → ${volume.mount_path} · ${storage} · ${compression}`;
  });
  const stacks =
    snapshot.stacks === null
      ? 'Stack membership hidden by current permissions.'
      : snapshot.stacks.length
        ? snapshot.stacks.map((stack) => stack.name || stack.id).join(', ')
        : 'Not a member of a managed stack.';
  const routes = snapshot.routes.length
    ? snapshot.routes
        .map((route) => `${route.hostname} · ${route.mode} · port ${route.upstream_port}`)
        .join('; ')
    : 'No managed reverse-proxy routes.';
  return [
    ['Current image', entry.package.image],
    ['Candidate image', nextImage],
    ['Runtime state', snapshot.runtimeState],
    ['Stack membership', stacks],
    ['Managed volumes retained', volumes.join('; ') || 'No managed volumes declared.'],
    [
      'Launcher preserved',
      snapshot.launcher
        ? `${snapshot.launcher.name} · ${snapshot.launcher.url}`
        : 'Launcher unavailable.',
    ],
    ['Proxy routes preserved', routes],
  ];
}

function catalogImageUpdateRecoveryMessage(entry, nextEntry, before, after) {
  const expectedStacks =
    before.stacks === null ? null : before.stacks.map((stack) => stack.id).sort();
  const actualStacks = after.stacks === null ? null : after.stacks.map((stack) => stack.id).sort();
  const stableMetadata =
    JSON.stringify(after.catalogEntry?.package?.deployment || {}) ===
      JSON.stringify(entry.package?.deployment || {}) &&
    after.launcher?.url === before.launcher?.url &&
    JSON.stringify(actualStacks) === JSON.stringify(expectedStacks) &&
    JSON.stringify(after.routes) === JSON.stringify(before.routes);
  if (
    after.catalogEntry?.package?.image === entry.package.image &&
    after.runtimeState === before.runtimeState &&
    stableMetadata
  ) {
    return 'The previous image, runtime state, stack membership, volumes, launcher, and proxy routes are verified. You can retry after resolving the reported cause.';
  }
  const expectedCandidateState = before.runtimeState === 'running' ? 'running' : 'stopped';
  if (
    after.catalogEntry?.package?.image === nextEntry.package.image &&
    after.runtimeState === expectedCandidateState &&
    stableMetadata
  ) {
    return 'The candidate image appears committed and its stack, volumes, launcher, and proxy routes are intact. Do not retry; reload Apps and inspect the workload.';
  }
  return `Recovery needs inspection. Catalog image: ${after.catalogEntry?.package?.image || 'missing'}; runtime: ${after.runtimeState}; launcher: ${after.launcher?.url || 'missing'}; stack or proxy metadata differs from the preview.`;
}

function catalogImageUpdateSnapshotMatches(before, after) {
  const normalizeRoutes = (routes) =>
    (routes || [])
      .map((route) => ({
        id: route?.id,
        app_id: route?.app_id,
        hostname: route?.hostname,
        mode: route?.mode,
        upstream_port: route?.upstream_port,
      }))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
  const normalizeStacks = (stacks) =>
    stacks === null
      ? null
      : stacks
          .map((stack) => ({
            id: stack.id,
            name: stack.name,
            runtime: stack.runtime,
            networks: stackNetworkIds(stack),
            app_ids: [...(stack.app_ids || [])].sort(),
          }))
          .sort((left, right) => String(left.id).localeCompare(String(right.id)));
  return (
    JSON.stringify(before.catalogEntry) === JSON.stringify(after.catalogEntry) &&
    before.runtimeState === after.runtimeState &&
    JSON.stringify(before.launcher) === JSON.stringify(after.launcher) &&
    JSON.stringify(normalizeStacks(before.stacks)) ===
      JSON.stringify(normalizeStacks(after.stacks)) &&
    JSON.stringify(normalizeRoutes(before.routes)) === JSON.stringify(normalizeRoutes(after.routes))
  );
}

function renderCatalogImageUpdateEditor(root, entry) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const runtime = entry.runtime;
  const runtimePlugin = runtimePluginId(runtime);
  const unsupported = [
    ...unsupportedContainerDeviceRequest(deployment, runtime),
    ...(deployment.requested_capabilities?.length ? ['extra runtime capabilities'] : []),
    ...networks
      .filter((network) => network.exposure && network.exposure !== 'internal')
      .map((network) => [`network exposure (${network.name})`]),
  ].flat();

  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Update ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Pull a digest-pinned image, replace the container with the same declared ports, networks, and managed volumes, and preserve whether the workload was running. If replacement fails, HomeKhelper attempts to recreate the previous image and state.';
  editor.append(title, help);

  if (unsupported.length) {
    const warning = document.createElement('p');
    warning.className = 'ui-alert ui-alert--danger';
    warning.textContent = `Update is blocked because this workload requests unsupported settings: ${unsupported.join(', ')}. No runtime changes were made.`;
    const back = document.createElement('button');
    back.type = 'button';
    back.className = 'ui-button ui-button--ghost';
    back.textContent = 'Back to applications';
    back.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
    editor.append(warning, back);
    root.append(editor);
    return;
  }

  const form = document.createElement('form');
  form.className = 'manager-form';
  const current = document.createElement('p');
  current.className = 'hint';
  current.textContent = `Current image: ${entry.package.image}`;
  const imageField = managerTextField('New immutable image digest', 'image', '', {
    required: true,
    type: 'text',
    pattern: '.+@sha256:[a-fA-F0-9]{64}',
    placeholder: 'registry.example/app@sha256:…',
  });
  const imageInput = imageField.querySelector('input');
  imageInput.maxLength = 1024;
  const dockerHubRepository = dockerHubRepositoryFromDigest(entry.package.image);
  let tagRequestId = 0;
  let previewSnapshot = null;
  let previewEntry = null;
  let updateRequestId = 0;
  const imageDiscovery = document.createElement('section');
  imageDiscovery.className = 'ui-card';
  const discoveryTitle = document.createElement('h3');
  discoveryTitle.textContent = 'Available Docker Hub versions';
  const discoveryHelp = document.createElement('p');
  discoveryHelp.className = 'hint';
  discoveryHelp.textContent = dockerHubRepository
    ? `Check recent tags for ${dockerHubRepository}. A selected tag is resolved to an immutable digest before it can be previewed.`
    : 'This image is not a recognizable Docker Hub digest. Enter another immutable digest manually.';
  const discover = document.createElement('button');
  discover.type = 'button';
  discover.className = 'ui-button ui-button--secondary';
  discover.textContent = 'Check for image updates';
  discover.disabled = !dockerHubRepository || !visiblePluginIds?.has('docker-hub.store');
  discover.title = discover.disabled
    ? !dockerHubRepository
      ? 'Automatic tag discovery is available for Docker Hub images.'
      : 'Install and enable the Docker Hub store plugin to discover tags.'
    : '';
  const tagResults = document.createElement('div');
  tagResults.className = 'docker-hub-results';
  const discoveryFeedback = document.createElement('p');
  discoveryFeedback.className = 'hint';
  discoveryFeedback.setAttribute('role', 'status');
  imageDiscovery.append(discoveryTitle, discoveryHelp, discover, discoveryFeedback, tagResults);
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview update';
  const preview = document.createElement('section');
  preview.className = 'ui-card manager-update-preview';
  preview.hidden = true;
  const reviewLabel = document.createElement('label');
  reviewLabel.className = 'field-label checkbox-field';
  const reviewed = document.createElement('input');
  reviewed.type = 'checkbox';
  const reviewText = document.createTextNode(
    ' I reviewed the image, workload state, managed volumes, launcher, stack, and proxy details.',
  );
  reviewLabel.append(reviewed, reviewText);
  const confirmation = managerTextField('Confirmation', 'update-confirmation', '', {
    placeholder: `UPDATE APP ${entry.id}`,
    autocomplete: 'off',
  });
  const confirmationInput = confirmation.querySelector('input');
  preview.append(reviewLabel, confirmation);
  const recoveryButton = document.createElement('button');
  recoveryButton.type = 'button';
  recoveryButton.className = 'ui-button ui-button--ghost';
  recoveryButton.textContent = 'Inspect recovery state';
  recoveryButton.hidden = true;
  const recoveryStatus = document.createElement('p');
  recoveryStatus.className = 'ui-alert ui-alert--warning';
  recoveryStatus.hidden = true;
  recoveryStatus.setAttribute('role', 'status');
  const warning = document.createElement('p');
  warning.className = 'ui-alert ui-alert--warning';
  warning.textContent =
    'The workload will be briefly unavailable. This changes only the immutable image: stack membership, declared volumes, launcher URL, and proxy routes are retained. Managed data is never purged.';
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Pull and update';
  submit.disabled = true;
  actions.append(cancel, submit);
  form.append(
    current,
    imageField,
    imageDiscovery,
    previewButton,
    preview,
    warning,
    feedback,
    recoveryButton,
    recoveryStatus,
    actions,
  );
  applyAppsFormPrimitives(form);

  const updateSubmitState = () => {
    submit.disabled =
      !previewEntry ||
      !reviewed.checked ||
      confirmationInput.value.trim() !== `UPDATE APP ${entry.id}` ||
      imageInput.value.trim() !== previewEntry.package.image;
  };
  const invalidatePreview = () => {
    previewSnapshot = null;
    previewEntry = null;
    preview.hidden = true;
    reviewed.checked = false;
    confirmationInput.value = '';
    feedback.hidden = true;
    updateSubmitState();
  };
  imageInput.addEventListener('input', invalidatePreview);
  reviewed.addEventListener('change', updateSubmitState);
  confirmationInput.addEventListener('input', updateSubmitState);

  discover.onclick = async () => {
    if (!dockerHubRepository || discover.disabled) return;
    const requestId = ++tagRequestId;
    discover.disabled = true;
    tagResults.replaceChildren();
    discoveryFeedback.textContent = 'Loading recent tags from Docker Hub…';
    try {
      const tags = await pluginOperation('docker-hub.store', 'tags', {
        repository: dockerHubRepository,
      });
      if (requestId !== tagRequestId) return;
      if (!Array.isArray(tags)) throw new Error('Docker Hub returned an invalid tag list.');
      discoveryFeedback.textContent = tags.length
        ? `${tags.length} recent tag${tags.length === 1 ? '' : 's'} found. Select one to resolve its digest.`
        : 'No recent tags were found.';
      for (const item of tags) {
        if (
          typeof item?.name !== 'string' ||
          !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(item.name)
        ) {
          continue;
        }
        const row = document.createElement('article');
        row.className = 'docker-hub-result';
        const details = document.createElement('div');
        const tagName = document.createElement('strong');
        tagName.textContent = item.name;
        const lastUpdated = document.createElement('span');
        lastUpdated.textContent = item.last_updated
          ? `Updated ${item.last_updated}`
          : 'Update date unavailable';
        details.append(tagName, lastUpdated);
        const choose = document.createElement('button');
        choose.type = 'button';
        choose.className = 'ui-button ui-button--ghost';
        choose.textContent = 'Resolve and preview';
        choose.onclick = async () => {
          const resolveRequest = ++tagRequestId;
          choose.disabled = true;
          discoveryFeedback.textContent = `Resolving ${item.name} to an immutable digest…`;
          try {
            const result = await pluginOperation('docker-hub.store', 'resolve', {
              repository: dockerHubRepository,
              tag: item.name,
            });
            if (resolveRequest !== tagRequestId) return;
            if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(result?.image || '')) {
              throw new Error('Docker Hub did not return a valid immutable digest.');
            }
            imageInput.value = result.image;
            invalidatePreview();
            discoveryFeedback.textContent = `${item.name} resolved. Preview the update before applying it.`;
          } catch (error) {
            if (resolveRequest === tagRequestId) {
              discoveryFeedback.textContent = errorMessage(error, 'Could not resolve this tag.');
            }
          } finally {
            if (resolveRequest === tagRequestId) choose.disabled = false;
          }
        };
        row.append(details, choose);
        tagResults.append(row);
      }
    } catch (error) {
      if (requestId === tagRequestId) {
        discoveryFeedback.textContent = errorMessage(error, 'Could not list Docker Hub tags.');
      }
    } finally {
      if (requestId === tagRequestId) discover.disabled = false;
    }
  };

  previewButton.onclick = async () => {
    const nextImage = imageInput.value.trim();
    if (!/^.+@sha256:[a-fA-F0-9]{64}$/.test(nextImage) || nextImage.length > 1024) {
      feedback.textContent = 'Enter or resolve an OCI image reference pinned to a SHA-256 digest.';
      feedback.hidden = false;
      return;
    }
    if (nextImage === entry.package.image) {
      feedback.textContent = 'This digest is already installed.';
      feedback.hidden = false;
      return;
    }
    previewButton.disabled = true;
    feedback.hidden = true;
    try {
      const nextEntry = {
        ...entry,
        package: { ...entry.package, image: nextImage },
      };
      const snapshot = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      if (JSON.stringify(snapshot.catalogEntry) !== JSON.stringify(entry)) {
        throw new Error('The catalog definition changed. Reload Apps before updating this image.');
      }
      if (!snapshot.launcher) {
        throw new Error('The installed workload has no launcher record to preserve.');
      }
      await pluginOperation('apps.core', 'preflight_catalog', { id: entry.id });
      await pluginOperation(runtimePlugin, 'preflight_pull', { image: nextImage });
      await pluginOperation(
        runtimePlugin,
        'preflight_create',
        catalogWorkloadCreateInput(nextEntry, nextImage),
      );
      previewSnapshot = snapshot;
      previewEntry = nextEntry;
      preview.replaceChildren();
      const rows = catalogImageUpdatePreviewRows(entry, nextImage, snapshot);
      for (const [labelText, valueText] of rows) {
        const row = document.createElement('div');
        row.className = 'setting-row';
        const label = document.createElement('strong');
        label.textContent = labelText;
        const value = document.createElement('span');
        value.textContent = valueText;
        row.append(label, value);
        preview.append(row);
      }
      preview.append(reviewLabel, confirmation);
      preview.hidden = false;
      reviewed.checked = false;
      confirmationInput.value = '';
      updateSubmitState();
    } catch (error) {
      previewSnapshot = null;
      previewEntry = null;
      feedback.textContent = errorMessage(error, 'Could not prepare the image update preview.');
      feedback.hidden = false;
      updateSubmitState();
    } finally {
      previewButton.disabled = false;
    }
  };

  recoveryButton.onclick = async () => {
    if (!previewSnapshot || !previewEntry) return;
    recoveryButton.disabled = true;
    recoveryStatus.textContent =
      'Checking catalog, runtime, stack, launcher, volume, and proxy state…';
    recoveryStatus.hidden = false;
    try {
      const current = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      recoveryStatus.textContent = catalogImageUpdateRecoveryMessage(
        entry,
        previewEntry,
        previewSnapshot,
        current,
      );
    } catch (error) {
      recoveryStatus.textContent = `${errorMessage(error, 'Recovery state could not be read.')} No further update was attempted.`;
    } finally {
      recoveryButton.disabled = false;
    }
  };

  form.onsubmit = async (event) => {
    event.preventDefault();
    const nextImage = imageInput.value.trim();
    if (
      !previewEntry ||
      !previewSnapshot ||
      nextImage !== previewEntry.package.image ||
      !reviewed.checked ||
      confirmationInput.value.trim() !== `UPDATE APP ${entry.id}`
    ) {
      feedback.textContent = 'Preview and confirm this exact image update before applying it.';
      feedback.hidden = false;
      return;
    }

    const requestId = ++updateRequestId;
    submit.disabled = true;
    cancel.disabled = true;
    previewButton.disabled = true;
    discover.disabled = true;
    feedback.hidden = true;
    recoveryButton.hidden = true;
    recoveryStatus.hidden = true;
    try {
      const currentSnapshot = await readCatalogImageUpdateSnapshot(entry, runtimePlugin);
      if (!catalogImageUpdateSnapshotMatches(previewSnapshot, currentSnapshot)) {
        throw new Error(
          'The app, runtime state, stack membership, launcher, or proxy routes changed after preview. Review a fresh preview before updating.',
        );
      }
      await updateCatalogWorkloadWithRollback(entry, previewEntry, runtimePlugin);
    } catch (error) {
      if (requestId !== updateRequestId) return;
      feedback.textContent = errorMessage(error, 'Image update failed.');
      feedback.hidden = false;
      recoveryButton.hidden = false;
      submit.disabled = false;
      cancel.disabled = false;
      previewButton.disabled = false;
      discover.disabled = !dockerHubRepository || !visiblePluginIds?.has('docker-hub.store');
      return;
    }
    if (requestId !== updateRequestId) return;
    toast(`${entry.name} updated successfully.`);
    await renderAppsManager(root).catch((error) => renderPluginError(root, error));
    await refresh().catch((error) =>
      toast(errorMessage(error, 'Updated, but dashboard refresh failed.')),
    );
  };
  editor.append(form);
  root.append(editor);
}

function managedVolumeRootMigrations(previousVolumes = [], nextVolumes = []) {
  const nextByName = new Map(nextVolumes.map((volume) => [volume.name, volume]));
  return previousVolumes.flatMap((previous) => {
    const next = nextByName.get(previous.name);
    if (!next) return [];
    const sourceRoot = previous.storage_root || 'default';
    const targetRoot = next.storage_root || 'default';
    return sourceRoot === targetRoot
      ? []
      : [
          {
            name: previous.name,
            source_root: sourceRoot,
            target_root: targetRoot,
            shared_scope: previous.shared_scope || next.shared_scope || null,
            compression: next.btrfs_compression || null,
          },
        ];
  });
}

function prepareSharedStackVolumeMigrations(plan) {
  const candidates = new Map();
  for (const item of plan.actions) {
    if (!item.previous?.package || !item.next?.package) continue;
    for (const migration of managedVolumeRootMigrations(
      item.previous.package.deployment?.volumes || [],
      item.next.package.deployment?.volumes || [],
    )) {
      if (!migration.shared_scope) continue;
      if (!plan.nextStack || migration.shared_scope !== plan.nextStack.id) {
        throw new Error(`Shared volume “${migration.name}” can only move in its owning stack.`);
      }
      const key = `${migration.shared_scope}\0${migration.name}`;
      const current = candidates.get(key);
      if (
        current &&
        (current.source_root !== migration.source_root ||
          current.target_root !== migration.target_root)
      ) {
        throw new Error(`Shared volume “${migration.name}” has conflicting root changes.`);
      }
      candidates.set(key, { ...migration, key, stack_id: plan.nextStack.id });
    }
  }

  const migrations = [...candidates.values()];
  for (const migration of migrations) {
    const consumers = (plan.nextStack.app_ids || [])
      .map((id) => plan.actions.find((item) => item.id === id))
      .filter((item) =>
        (item?.previous?.package?.deployment?.volumes || []).some(
          (volume) =>
            volume.name === migration.name &&
            volume.shared_scope === migration.shared_scope &&
            (volume.storage_root || 'default') === migration.source_root,
        ),
      );
    const expectedConsumers = (plan.catalogSnapshot || []).filter((entry) =>
      (entry.package?.deployment?.volumes || []).some(
        (volume) =>
          volume.name === migration.name &&
          volume.shared_scope === migration.shared_scope &&
          (volume.storage_root || 'default') === migration.source_root,
      ),
    );
    if (
      !consumers.length ||
      consumers.length !== expectedConsumers.length ||
      expectedConsumers.some((entry) => !consumers.some((item) => item.id === entry.id))
    ) {
      throw new Error(
        `Every service using shared volume “${migration.name}” must be present in this stack update.`,
      );
    }
    for (const item of consumers) {
      const volume = item.next.package?.deployment?.volumes?.find(
        (candidate) =>
          candidate.name === migration.name && candidate.shared_scope === migration.shared_scope,
      );
      if (!volume || !['docker', 'podman'].includes(item.previous.runtime)) {
        throw new Error(
          `Service ${item.id} cannot be safely migrated with shared volume “${migration.name}”.`,
        );
      }
      const declaredRoot = volume.storage_root || 'default';
      if (declaredRoot !== migration.source_root && declaredRoot !== migration.target_root) {
        throw new Error(
          `Service ${item.id} declares a conflicting root for shared volume “${migration.name}”.`,
        );
      }
      volume.storage_root = migration.target_root === 'default' ? undefined : migration.target_root;
      if (JSON.stringify(item.previous.package) !== JSON.stringify(item.next.package)) {
        item.action = 'update';
        item.packageChanged = true;
      }
      item.sharedMigrationMember = true;
    }
    migration.consumers = consumers.map((item) => ({
      id: item.id,
      wasRunning: item.runtimeState === 'running',
    }));
    migration.runtime = plan.runtime;
  }
  return migrations;
}

async function updateCatalogWorkloadWithRollback(
  entry,
  nextEntry,
  runtimePlugin,
  onMigrationProgress = () => {},
  options = {},
) {
  const deployment = nextEntry.package?.deployment || {};
  const previousRuntimeName = runtimeNameForDeployment(entry.package?.deployment);
  const nextRuntimeName = runtimeNameForDeployment(deployment);
  const networks = deployment.networks || [];
  const originalEntry = JSON.parse(JSON.stringify(entry));
  const previousVolumes = entry.package?.deployment?.volumes || [];
  const nextVolumes = deployment.volumes || [];
  const nextVolumesByName = new Map(nextVolumes.map((volume) => [volume.name, volume]));
  const requestedMigrations = managedVolumeRootMigrations(previousVolumes, nextVolumes);
  const sharedMigrations = requestedMigrations.filter((migration) => migration.shared_scope);
  if (sharedMigrations.length && !options.stackSharedMigration) {
    throw new Error(
      `Shared Compose volume “${sharedMigrations[0].name}” can only migrate through its owning stack editor.`,
    );
  }
  const migratedSharedKeys = new Set(options.migratedSharedKeys || []);
  const preMigratedVolumeNames = new Set(options.preMigratedVolumeNames || []);
  const volumeMigrations = requestedMigrations.filter((migration) =>
    migration.shared_scope
      ? !migratedSharedKeys.has(`${migration.shared_scope}\0${migration.name}`)
      : !preMigratedVolumeNames.has(migration.name),
  );
  const volumeCopies = [];
  const volumeCompressionChanges = [];
  for (const previous of previousVolumes) {
    const next = nextVolumesByName.get(previous.name);
    if (!next) {
      throw new Error(
        `Managed volume “${previous.name}” cannot be detached by editing the app. Keep it declared and use an explicit data-retirement workflow.`,
      );
    }
    const sourceRoot = previous.storage_root || 'default';
    const targetRoot = next.storage_root || 'default';
    if (
      sourceRoot === targetRoot &&
      (previous.btrfs_compression || null) !== (next.btrfs_compression || null)
    ) {
      volumeCompressionChanges.push({
        name: previous.name,
        mount_path: next.mount_path,
        storage_root: targetRoot,
        previous: previous.btrfs_compression || null,
        next: next.btrfs_compression || null,
      });
    }
  }
  if (volumeMigrations.length && !['docker', 'podman'].includes(entry.runtime)) {
    throw new Error('Managed volume migration is currently available for Docker and Podman.');
  }
  if (volumeMigrations.length && !visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core before changing an app storage root.');
  }
  for (const migration of volumeMigrations) {
    volumeCopies.push({
      runtime: entry.runtime,
      container: entry.id,
      shared_scope: migration.shared_scope || undefined,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${entry.id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root}${migration.shared_scope ? ` SHARED SCOPE ${migration.shared_scope}` : ''}`,
    });
  }
  const hadApfsAllocation = [entry, nextEntry].some((candidate) =>
    (candidate.package?.deployment?.volumes || []).some((volume) => volume.apfs != null),
  );
  const imageChanged = entry.package.image !== nextEntry.package.image;
  const backupContainerId = `hk-rb-${crypto.randomUUID().replaceAll('-', '').slice(0, 24)}`;
  let originalContainerExisted = false;
  let previousRenamed = false;
  let proxyPlanApplied = false;
  let proxyRoutePlan = [];
  let catalogWriteAttempted = false;
  let replacementPhaseAttempted = false;
  let wasRunning = false;
  let originalRuntimeId = null;
  let replacementRuntimeId = null;
  const resolveRuntimeIdentity =
    typeof runtimeContainerIdentityForWorkload === 'function'
      ? runtimeContainerIdentityForWorkload
      : null;
  const migrationReceipts = [];
  let migrationReceiptWarning = '';
  let volumeCopyAttempted = false;
  const appliedCompressionChanges = [];
  try {
    // Collect all fallible inventory and privilege checks before stopping the running service.
    proxyRoutePlan = await planCatalogProxyRouteSync(
      entry.id,
      entry.package?.deployment || {},
      nextEntry.package?.deployment || {},
    );
    const containerInventory = await pluginOperation(runtimePlugin, 'list', {});
    originalContainerExisted = Boolean(
      runtimeContainerIdentityForWorkload(containerInventory, entry.id, previousRuntimeName),
    );
    if (options.expectedRuntimeAbsent && originalContainerExisted) {
      throw new Error(
        `Runtime workload ${entry.id} reappeared during the coordinated storage migration; refusing to replace it.`,
      );
    }
    const originalIdentity =
      originalContainerExisted && resolveRuntimeIdentity
        ? resolveRuntimeIdentity(containerInventory, entry.id, previousRuntimeName)
        : null;
    if (originalContainerExisted && options.expectedRuntimeId && !originalIdentity) {
      throw new Error(`Runtime identity for ${entry.id} is unavailable; refusing replacement.`);
    }
    originalRuntimeId = originalIdentity?.expected_runtime_id || null;
    if (options.expectedRuntimeId && options.expectedRuntimeId !== originalRuntimeId) {
      throw new Error(
        `Runtime identity for ${entry.id} changed after Compose preview. Plan again before applying.`,
      );
    }
    const originalRuntimeState = originalContainerExisted
      ? parseRuntimeContainerState(containerInventory, previousRuntimeName || entry.id)
      : null;
    wasRunning = originalRuntimeState === 'running';
    if (options.expectedRuntimeState && options.expectedRuntimeState !== originalRuntimeState) {
      throw new Error(
        `Runtime state for ${entry.id} changed after Compose preview. Plan again before applying.`,
      );
    }
    const originalIdentityInput = originalRuntimeId
      ? {
          ...runtimeTargetInput(entry.id, previousRuntimeName),
          expected_runtime_id: originalRuntimeId,
          expected_runtime_state: originalRuntimeState,
        }
      : runtimeTargetInput(entry.id, previousRuntimeName);
    const existingNetworks = networks.length
      ? parseRuntimeNetworkNamesStrict(await pluginOperation(runtimePlugin, 'list_networks', {}))
      : [];
    const missingNetworks = networks
      .map((network) => network.name)
      .filter((name) => !existingNetworks.includes(name));
    for (const copy of volumeCopies) {
      await pluginOperation('storage.core', 'preflight_managed_volume_copy', copy);
    }
    if (volumeCopies.length) {
      onMigrationProgress(
        `Storage preflight passed for ${volumeCopies.length} volume(s). Checking the replacement before any workload changes.`,
      );
    }
    if (imageChanged) {
      await pluginOperation('apps.core', 'preflight_catalog', { id: entry.id });
      await pluginOperation(runtimePlugin, 'preflight_pull', {
        image: nextEntry.package.image,
      });
      await pluginOperation(
        runtimePlugin,
        'preflight_create',
        catalogWorkloadCreateInput(nextEntry, nextEntry.package.image),
      );
    }
    if (hadApfsAllocation || volumeCopies.length) await confirmAdministratorElevation();
    if (imageChanged) {
      await pluginOperation(runtimePlugin, 'pull_image', { image: nextEntry.package.image });
    }
    for (const id of missingNetworks) {
      await pluginOperation(runtimePlugin, 'ensure_network', { id });
    }

    if (originalContainerExisted && wasRunning) {
      replacementPhaseAttempted = true;
      await pluginOperation(runtimePlugin, 'stop', {
        ...originalIdentityInput,
      });
    }
    if (originalContainerExisted) {
      replacementPhaseAttempted = true;
      await pluginOperation(runtimePlugin, 'rename', {
        id: entry.id,
        ...(previousRuntimeName ? { runtime_name: previousRuntimeName } : {}),
        new_id: backupContainerId,
        ...(originalRuntimeId
          ? {
              expected_runtime_id: originalRuntimeId,
              expected_runtime_state: 'stopped',
            }
          : {}),
      });
      previousRenamed = true;
    }
    for (const [copyIndex, copy] of volumeCopies.entries()) {
      onMigrationProgress(
        `Copying ${copy.container}/${copy.volume} (${copyIndex + 1}/${volumeCopies.length}) from ${copy.source_root} to ${copy.target_root}…`,
      );
      const copyInput = previousRenamed
        ? {
            ...copy,
            stopped_container: backupContainerId,
            confirmation: `${copy.confirmation} WITH STOPPED CONTAINER ${backupContainerId}`,
          }
        : copy;
      let result;
      // Even an error response can follow a completed copy, so staging recovery must run after
      // the old workload is removed from its public runtime ID.
      volumeCopyAttempted = true;
      try {
        result = await pluginOperation('storage.core', 'copy_managed_volume', copyInput);
      } catch (copyError) {
        migrationReceiptWarning = `copy result for ${copyInput.container}/${copyInput.volume} is ambiguous; any destination without a receipt was retained`;
        throw copyError;
      }
      try {
        migrationReceipts.push(managedVolumeCopyRollbackInput(copyInput, result));
        const receipt = migrationReceipts.at(-1).target_subvolume_uuid;
        onMigrationProgress(
          `Copied ${copy.container}/${copy.volume}; destination receipt ${receipt} is held for rollback. The source remains intact.`,
        );
      } catch (receiptError) {
        migrationReceiptWarning = `copy receipt for ${copyInput.container}/${copyInput.volume} was invalid; any destination without a matching receipt was retained`;
        throw receiptError;
      }
    }
    for (const change of volumeCompressionChanges) {
      const applyCompression = async (compression) => {
        const policy = compression || 'default';
        await pluginOperation(runtimePlugin, 'set_managed_volume_compression', {
          id: entry.id,
          ...(previousRuntimeName ? { runtime_name: previousRuntimeName } : {}),
          volumes: [
            {
              name: change.name,
              mount_path: change.mount_path,
              storage_root: change.storage_root === 'default' ? null : change.storage_root,
              btrfs_compression: compression,
            },
          ],
          confirmation: `SET MANAGED VOLUME COMPRESSION ${entry.id}/${change.name} ${policy}`,
        });
      };
      // Record before dispatch because a lost response can follow a completed helper mutation.
      appliedCompressionChanges.push({ ...change, apply: applyCompression });
      await applyCompression(change.next);
    }
    replacementPhaseAttempted = true;
    const replacementIdentity = await createCatalogWorkload(
      runtimePlugin,
      nextEntry,
      nextEntry.package.image,
      wasRunning,
      {
        captureRuntimeIdentity:
          Boolean(options.expectedRuntimeId) || Boolean(options.captureRuntimeIdentity),
        onRuntimeIdentity: (identity) => {
          replacementRuntimeId = identity.expected_runtime_id;
          options.onReplacementRuntimeId?.(replacementRuntimeId);
        },
      },
    );
    replacementRuntimeId = replacementIdentity?.expected_runtime_id || null;
    if (options.expectedRuntimeId && !replacementRuntimeId) {
      throw new Error(`Replacement runtime identity for ${entry.id} could not be verified.`);
    }
    catalogWriteAttempted = true;
    await pluginOperation('apps.core', 'upsert_catalog', nextEntry);
    await applyCatalogProxyRoutePlan(proxyRoutePlan);
    proxyPlanApplied = true;
    if (previousRenamed) {
      await pluginOperation(runtimePlugin, 'remove', {
        id: entry.id,
        runtime_name: backupContainerId,
        ...(originalRuntimeId
          ? {
              expected_runtime_id: originalRuntimeId,
              expected_runtime_state: 'stopped',
            }
          : {}),
      });
      previousRenamed = false;
    }
    if (volumeCopies.length) {
      onMigrationProgress(
        `Migration completed for ${volumeCopies.length} volume(s). Source volumes remain available until separately retired.`,
      );
    }
    return nextEntry;
  } catch (error) {
    // A runtime-missing workload can still have a managed-volume compression mutation in flight.
    // Roll those back even though the replacement phase never began.
    if (!replacementPhaseAttempted && !appliedCompressionChanges.length) throw error;
    let migrationRecoveryError = migrationReceiptWarning;
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const candidateIdentity = resolveRuntimeIdentity
        ? resolveRuntimeIdentity(inventory, entry.id, nextRuntimeName)
        : null;
      const backupIdentity = resolveRuntimeIdentity
        ? resolveRuntimeIdentity(inventory, entry.id, backupContainerId)
        : null;
      const candidateExists = Boolean(candidateIdentity);
      const backupExists = Boolean(backupIdentity);
      if (candidateExists && options.expectedRuntimeId && !candidateIdentity) {
        throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
      }
      if (
        candidateExists &&
        replacementRuntimeId &&
        candidateIdentity.expected_runtime_id !== replacementRuntimeId
      ) {
        throw new Error(
          `Runtime identity for rollback candidate ${entry.id} changed; leaving it untouched.`,
        );
      }
      if (
        backupExists &&
        originalRuntimeId &&
        backupIdentity?.expected_runtime_id !== originalRuntimeId
      ) {
        throw new Error(
          `Runtime identity for rollback container ${backupContainerId} changed; leaving it untouched.`,
        );
      }
      // The helper may have completed the final backup removal but lost its response. Once the
      // candidate is live, proxy/catalog changes are committed, and the backup is absent, the
      // transaction is complete; reversing it would destroy the only remaining workload.
      if (previousRenamed && !backupExists && candidateExists && proxyPlanApplied) {
        previousRenamed = false;
        return nextEntry;
      }
      if (proxyPlanApplied) {
        await applyCatalogProxyRoutePlan(
          proxyRoutePlan.map((item) => ({
            ...item,
            previous: item.next,
            next: item.previous,
          })),
        );
      }
      if (backupExists) {
        if (candidateExists) {
          const candidateRuntimeId = options.expectedRuntimeId
            ? replacementRuntimeId
            : replacementRuntimeId || candidateIdentity?.expected_runtime_id;
          if (!candidateRuntimeId && options.expectedRuntimeId) {
            throw new Error(
              `Replacement identity for ${entry.id} was not captured; refusing to remove it.`,
            );
          }
          if (!candidateRuntimeId) {
            throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
          }
          const candidateState = parseRuntimeContainerState(inventory, nextRuntimeName || entry.id);
          if (candidateState === 'running') {
            await pluginOperation(runtimePlugin, 'stop', {
              ...runtimeTargetInput(entry.id, nextRuntimeName),
              expected_runtime_id: candidateRuntimeId,
              expected_runtime_state: 'running',
            });
          }
          await pluginOperation(runtimePlugin, 'remove', {
            ...runtimeTargetInput(entry.id, nextRuntimeName),
            expected_runtime_id: candidateRuntimeId,
            expected_runtime_state: 'stopped',
          });
        }
      } else if (originalContainerExisted && candidateExists && previousRenamed) {
        throw new Error(
          `The rollback container ${backupContainerId} is missing; refusing to replace the candidate.`,
        );
      } else if (!originalContainerExisted && candidateExists) {
        const candidateRuntimeId = options.expectedRuntimeId
          ? replacementRuntimeId
          : replacementRuntimeId || candidateIdentity?.expected_runtime_id;
        if (!candidateRuntimeId && options.expectedRuntimeId) {
          throw new Error(
            `Replacement identity for ${entry.id} was not captured; refusing to remove it.`,
          );
        }
        if (!candidateRuntimeId) {
          throw new Error(`Runtime identity for rollback candidate ${entry.id} is unavailable.`);
        }
        const candidateState = parseRuntimeContainerState(inventory, nextRuntimeName || entry.id);
        if (candidateState === 'running') {
          await pluginOperation(runtimePlugin, 'stop', {
            ...runtimeTargetInput(entry.id, nextRuntimeName),
            expected_runtime_id: candidateRuntimeId,
            expected_runtime_state: 'running',
          });
        }
        await pluginOperation(runtimePlugin, 'remove', {
          ...runtimeTargetInput(entry.id, nextRuntimeName),
          expected_runtime_id: candidateRuntimeId,
          expected_runtime_state: 'stopped',
        });
      }
      // Both receipt rollback and interrupted-copy recovery require the workload to be absent
      // under its public runtime ID. Keep the old container under its temporary ID until storage
      // has completed its receipt and staging cleanup.
      if (volumeCopyAttempted) {
        const recoveryTargets = new Map();
        for (const copy of volumeCopies) {
          recoveryTargets.set(`${copy.source_root}\0${copy.target_root}`, copy);
        }
        for (const copy of recoveryTargets.values()) {
          try {
            await pluginOperation('storage.core', 'recover_managed_volume_copies', {
              runtime: copy.runtime,
              container: copy.container,
              source_root: copy.source_root,
              target_root: copy.target_root,
              confirmation: `RECOVER MANAGED VOLUME COPIES ${copy.container} FROM ${copy.source_root} TO ${copy.target_root}`,
            });
          } catch (recoveryError) {
            migrationRecoveryError = [
              migrationRecoveryError,
              errorMessage(recoveryError, 'interrupted volume-copy staging could not be removed'),
            ]
              .filter(Boolean)
              .join('; ');
          }
        }
        for (const rollback of [...migrationReceipts].reverse()) {
          try {
            await pluginOperation('storage.core', 'rollback_managed_volume_copy', rollback);
          } catch (rollbackError) {
            migrationRecoveryError = [
              migrationRecoveryError,
              `copied destination ${rollback.container}/${rollback.volume} was retained: ${errorMessage(rollbackError, 'receipt rollback failed')}`,
            ]
              .filter(Boolean)
              .join('; ');
          }
        }
      }
      for (const change of [...appliedCompressionChanges].reverse()) {
        try {
          await change.apply(change.previous);
        } catch (compressionError) {
          migrationRecoveryError = [
            migrationRecoveryError,
            `compression for ${entry.id}/${change.name} could not be restored: ${errorMessage(compressionError, 'restore failed')}`,
          ]
            .filter(Boolean)
            .join('; ');
          throw compressionError;
        }
      }
      if (backupExists) {
        await pluginOperation(runtimePlugin, 'rename', {
          id: entry.id,
          runtime_name: backupContainerId,
          new_id: previousRuntimeName || entry.id,
          expected_runtime_id: originalRuntimeId,
          expected_runtime_state: 'stopped',
        });
        previousRenamed = false;
        if (wasRunning) {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(entry.id, previousRuntimeName),
            ...(originalRuntimeId
              ? {
                  expected_runtime_id: originalRuntimeId,
                  expected_runtime_state: 'stopped',
                }
              : {}),
          });
        }
      } else if (originalContainerExisted && candidateExists && !previousRenamed) {
        const currentIdentity = runtimeContainerIdentityForWorkload(
          inventory,
          entry.id,
          previousRuntimeName,
        );
        if (originalRuntimeId && currentIdentity?.expected_runtime_id !== originalRuntimeId) {
          throw new Error(
            `Runtime identity for ${entry.id} changed during rollback; leaving it untouched.`,
          );
        }
        const currentState = parseRuntimeContainerState(inventory, previousRuntimeName || entry.id);
        if (wasRunning && currentState === 'stopped') {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(entry.id, previousRuntimeName),
            ...(originalRuntimeId
              ? {
                  expected_runtime_id: originalRuntimeId,
                  expected_runtime_state: 'stopped',
                }
              : {}),
          });
        }
      }
      if (catalogWriteAttempted) {
        const catalog = await pluginOperation('apps.core', 'list_catalog', {});
        const persistedEntry = Array.isArray(catalog)
          ? catalog.find((candidate) => candidate?.id === entry.id)
          : null;
        if (!persistedEntry) {
          throw new Error('The catalog entry disappeared during rollback; its state is uncertain.');
        }
        if (JSON.stringify(persistedEntry) !== JSON.stringify(originalEntry)) {
          await pluginOperation('apps.core', 'upsert_catalog', originalEntry);
        }
      }
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Image update failed.')} Automatic rollback also failed: ${errorMessage(rollbackError, 'runtime recovery could not be verified')}.${migrationRecoveryError ? ` Interrupted migration cleanup also failed: ${migrationRecoveryError}.` : ''} Inspect ${entry.id} in the runtime before retrying.`,
      );
    }
    throw new Error(
      `${errorMessage(error, 'Image update failed.')} The previous workload and its prior state were restored.${migrationRecoveryError ? ` Temporary migration data needs administrator recovery: ${migrationRecoveryError}.` : ''}`,
    );
  }
}

async function planCatalogProxyRouteSync(
  appId,
  previousDeployment,
  nextDeployment,
  invoke = pluginOperation,
) {
  if (!visiblePluginIds?.has('vpn.reverse-proxy')) return [];
  const previousPorts = catalogPublishedPorts(previousDeployment);
  const nextPorts = catalogPublishedPorts(nextDeployment);
  const publications = await invoke('vpn.reverse-proxy', 'list', {});
  if (!Array.isArray(publications)) {
    throw new Error('Reverse proxy returned an invalid publication list.');
  }
  const appPublications = publications.filter((publication) => publication?.app_id === appId);
  if (!appPublications.length) return [];

  const installedProviders = ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].filter(
    (providerId) => visiblePluginIds.has(providerId),
  );
  const routePlans = await Promise.all(
    appPublications.map(async (previous) => {
      const previousMatches = previousPorts.filter(
        (port) => port.host_port === previous.upstream_port,
      );
      // Preserve a deliberately configured upstream that is not one of this workload's
      // published ports. The proxy may point at a sidecar or another managed service.
      if (!previousMatches.length) return null;
      if (previousMatches.length !== 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} targets a host port published more than once. Edit the route or workload to remove the ambiguity before applying this workload.`,
        );
      }
      const [previousPort] = previousMatches;

      const unchangedPortMatches = nextPorts.filter(
        (port) => port.host_port === previous.upstream_port,
      );
      if (unchangedPortMatches.length > 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} would target a host port published more than once. Edit the workload to remove the ambiguity before applying it.`,
        );
      }
      let [nextPort] = unchangedPortMatches;
      if (!nextPort) {
        const correspondingPorts = nextPorts.filter(
          (port) =>
            port.container_port === previousPort.container_port &&
            port.protocol === previousPort.protocol,
        );
        if (correspondingPorts.length !== 1) {
          throw new Error(
            `Reverse proxy route ${previous.id} targets a published port that was removed or made ambiguous. Keep that port or edit the route before applying this workload.`,
          );
        }
        [nextPort] = correspondingPorts;
      }
      if (!nextPort.host_port) {
        throw new Error(
          `Reverse proxy route ${previous.id} needs a published host port. No workload changes were made.`,
        );
      }
      if (nextPort.host_port === previous.upstream_port) return null;

      let providerId = previous.provider_id;
      if (typeof providerId !== 'string' || !providerId) {
        if (installedProviders.length !== 1) {
          throw new Error(
            `Reverse proxy route ${previous.id} has no recorded provider. Keep one provider installed or assign the route to a provider before changing this workload.`,
          );
        }
        [providerId] = installedProviders;
      }
      if (!visiblePluginIds.has(providerId)) {
        throw new Error(
          `The reverse proxy provider for route ${previous.id} is not installed and visible. No workload changes were made.`,
        );
      }
      const next = {
        ...previous,
        provider_id: providerId,
        upstream_port: nextPort.host_port,
      };
      if (JSON.stringify(previous) === JSON.stringify(next)) return null;
      await invoke('vpn.reverse-proxy', 'preflight_replace_if_unchanged', {
        expected: previous,
        next,
      });
      return { previous, next, providerId };
    }),
  );
  return routePlans.filter(Boolean);
}

function catalogPublishedPorts(deployment) {
  return (deployment.ports || [])
    .filter(
      (port) =>
        Number.isInteger(port?.host_port) &&
        port.host_port > 0 &&
        port.host_port <= 65535 &&
        Number.isInteger(port?.container_port) &&
        port.container_port > 0 &&
        port.container_port <= 65535,
    )
    .map((port) => ({
      host_port: port.host_port,
      container_port: port.container_port,
      protocol: port.protocol === 'udp' ? 'udp' : 'tcp',
    }));
}

async function applyCatalogProxyRoutePlan(plan) {
  const changed = [];
  const appliedProviders = new Set();
  try {
    for (const item of plan) {
      // Stage the compare-and-swap before the write: it is idempotent if the response is lost,
      // and rollback cannot overwrite a route another administrator changed afterward.
      changed.push(item);
      await pluginOperation('vpn.reverse-proxy', 'replace_if_unchanged', {
        expected: item.previous,
        next: item.next,
      });
      appliedProviders.add(item.providerId);
      // Stage before dispatch: a failed/lost reload may still have partially applied the new
      // route, so the compensation path must reload the restored previous route as well.
      await pluginOperation(item.providerId, 'apply', {});
    }
  } catch (error) {
    const rollbackErrors = [];
    for (const item of changed.reverse()) {
      try {
        await pluginOperation('vpn.reverse-proxy', 'replace_if_unchanged', {
          expected: item.next,
          next: item.previous,
        });
        appliedProviders.add(item.providerId);
      } catch (rollbackError) {
        rollbackErrors.push(errorMessage(rollbackError, `could not restore ${item.previous.id}`));
      }
    }
    for (const providerId of appliedProviders) {
      try {
        await pluginOperation(providerId, 'apply', {});
      } catch (rollbackError) {
        rollbackErrors.push(errorMessage(rollbackError, `could not restore ${providerId}`));
      }
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not update the reverse proxy route.')} Route rollback failed: ${rollbackErrors.join('; ')}. Inspect proxy publications before retrying.`,
      );
    }
    throw error;
  }
}

async function planAppProxyRouteRemoval(appId, invoke = pluginOperation) {
  if (!visiblePluginIds?.has('vpn.reverse-proxy')) return [];
  const [publications, exposures] = await Promise.all([
    invoke('vpn.reverse-proxy', 'list', {}),
    visiblePluginIds.has('network.external-exposure')
      ? invoke('network.external-exposure', 'list', {})
      : Promise.resolve([]),
  ]);
  if (!Array.isArray(publications)) {
    throw new Error('Reverse proxy returned an invalid publication list.');
  }
  if (!Array.isArray(exposures)) {
    throw new Error('External exposure provider returned an invalid exposure list.');
  }
  const appPublications = publications.filter((publication) => publication?.app_id === appId);
  const installedProviders = ['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].filter(
    (providerId) => visiblePluginIds.has(providerId),
  );
  return appPublications.map((previous) => {
    let providerId = previous.provider_id;
    if (typeof providerId !== 'string' || !providerId) {
      if (installedProviders.length !== 1) {
        throw new Error(
          `Reverse proxy route ${previous.id} has no recorded provider. Keep one provider installed or assign the route before removing this workload.`,
        );
      }
      [providerId] = installedProviders;
    }
    if (!visiblePluginIds.has(providerId)) {
      throw new Error(
        `The reverse proxy provider for route ${previous.id} is not installed and visible. No workload changes were made.`,
      );
    }
    return {
      previous,
      providerId,
      exposure: exposures.find((exposure) => exposure.publication_id === previous.id) || null,
    };
  });
}

async function removeAppProxyRoutePlan(plan) {
  const attempted = [];
  const providers = new Set(plan.map((item) => item.providerId));
  try {
    for (const item of plan) {
      // Stage before the request because a lost response may follow a committed deletion.
      attempted.push(item);
      if (item.exposure) {
        await pluginOperation('network.external-exposure', 'disable', { id: item.exposure.id });
        await pluginOperation('network.external-exposure', 'remove', { id: item.exposure.id });
      }
      await pluginOperation('vpn.reverse-proxy', 'remove', { id: item.previous.id });
    }
    for (const providerId of providers) {
      await pluginOperation(providerId, 'apply', {});
    }
  } catch (error) {
    try {
      await restoreAppProxyRoutePlan(attempted);
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Could not remove app reverse-proxy routes.')} Route rollback failed: ${errorMessage(rollbackError, 'inspect the app routes before retrying')}.`,
      );
    }
    throw error;
  }
}

async function restoreAppProxyRoutePlan(plan) {
  const errors = [];
  const providers = new Set();
  for (const item of [...plan].reverse()) {
    providers.add(item.providerId);
    try {
      if (item.exposure) {
        await pluginOperation('vpn.reverse-proxy', 'upsert', {
          ...item.previous,
          mode: 'vpn_only',
        });
        await pluginOperation('network.external-exposure', 'upsert', item.exposure);
        await pluginOperation('network.external-exposure', 'apply', { id: item.exposure.id });
      } else {
        await pluginOperation('vpn.reverse-proxy', 'upsert', item.previous);
      }
    } catch (error) {
      errors.push(errorMessage(error, `could not restore ${item.previous.id}`));
    }
  }
  for (const providerId of providers) {
    try {
      if (!plan.some((item) => item.exposure && item.providerId === providerId)) {
        await pluginOperation(providerId, 'apply', {});
      }
    } catch (error) {
      errors.push(errorMessage(error, `could not reapply ${providerId}`));
    }
  }
  if (errors.length) {
    throw new Error(errors.join('; '));
  }
}

async function createCatalogWorkload(
  runtimePlugin,
  entry,
  image,
  shouldStart = true,
  options = {},
) {
  const createInput = catalogWorkloadCreateInput(entry, image);
  const createResult = await pluginOperation(runtimePlugin, 'create', createInput);
  let runtimeIdentity = null;
  if (options.captureRuntimeIdentity) {
    const createdRuntimeId =
      typeof createResult?.output === 'string' ? createResult.output.trim() : '';
    if (!/^[a-f\d]{64}$/i.test(createdRuntimeId)) {
      throw new Error(
        `Runtime did not return a full identity for created workload ${entry.id}; leaving any runtime instance untouched.`,
      );
    }
    runtimeIdentity = { expected_runtime_id: createdRuntimeId.toLowerCase() };
    options.onRuntimeIdentity?.(runtimeIdentity);
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const inventoryIdentity = runtimeContainerIdentityForWorkload(
      inventory,
      entry.id,
      runtimeNameForDeployment(entry.package?.deployment),
    );
    if (!inventoryIdentity) {
      throw new Error(`Created workload ${entry.id} is missing from the runtime inventory.`);
    }
    if (inventoryIdentity.expected_runtime_id !== runtimeIdentity.expected_runtime_id) {
      throw new Error(
        `Runtime identity for newly created workload ${entry.id} changed before it could be attached; leaving the replacement untouched.`,
      );
    }
  }
  const networks = entry.package?.deployment?.networks || [];
  if (entry.runtime !== 'apple_container') {
    for (const network of networks.slice(1)) {
      await pluginOperation(runtimePlugin, 'connect_network', {
        ...runtimeTargetInputForEntry(entry),
        network: network.name,
        ...(runtimeIdentity ? { expected_runtime_id: runtimeIdentity.expected_runtime_id } : {}),
      });
    }
  }
  if (shouldStart) {
    await pluginOperation(runtimePlugin, 'start', {
      ...runtimeTargetInputForEntry(entry),
      ...(runtimeIdentity
        ? {
            expected_runtime_id: runtimeIdentity.expected_runtime_id,
            expected_runtime_state: 'stopped',
          }
        : {}),
    });
  }
  return runtimeIdentity;
}

function catalogWorkloadCreateInput(entry, image) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const createInput = {
    id: entry.id,
    ...(runtimeNameForDeployment(deployment)
      ? { runtime_name: runtimeNameForDeployment(deployment) }
      : {}),
    image,
    ports: (deployment.ports || [])
      .filter((port) => port.host_port)
      .map((port) => ({
        host_port: port.host_port,
        container_port: port.container_port,
        protocol: port.protocol,
      })),
    volumes: deployment.volumes || [],
    devices: (deployment.devices || []).map((device) => ({
      host_path: device.host_path,
      read_only: device.read_only !== false,
    })),
  };
  createInput.secret_environment = deployment.secret_environment || [];
  if (entry.runtime === 'apple_container') {
    createInput.networks = networks.map((network) => network.name);
  } else {
    createInput.network = networks[0]?.name || undefined;
  }
  return createInput;
}

function composeReconciliationEntry(previous, desired, stacks) {
  if (!previous?.package) return desired;
  const oldDeployment = previous.package.deployment || {};
  const nextDeployment = desired.package?.deployment || {};
  if (oldDeployment.privileged_access?.length || oldDeployment.requested_capabilities?.length) {
    throw new Error(
      `${previous.id} uses host access or extra capabilities that constrained Compose cannot represent. Resolve that workload separately before reconciling it.`,
    );
  }
  const memberships = stacks.filter((stack) => stack.app_ids.includes(previous.id));
  if (memberships.some((stack) => stack.runtime !== desired.runtime)) {
    throw new Error(`${previous.id} belongs to a stack with a different runtime.`);
  }
  const networks = [...(nextDeployment.networks || [])];
  for (const stack of memberships) {
    if (!networks.length) {
      const fallbackNetwork = stackNetworkIds(stack)[0];
      if (fallbackNetwork) networks.push({ name: fallbackNetwork, exposure: 'internal' });
    }
  }
  const oldVolumes = oldDeployment.volumes || [];
  const desiredVolumes = nextDeployment.volumes || [];
  const oldByName = new Map(oldVolumes.map((volume) => [volume.name, volume]));
  const mergedVolumes = desiredVolumes.map((volume) => {
    const previousVolume = oldByName.get(volume.name);
    if (!previousVolume) return volume;
    oldByName.delete(volume.name);
    return {
      ...volume,
      // These are desired-state fields: omitting them means inherit the selected root defaults.
      // Falling back to the old values here made the editor's "use default" choice impossible.
      storage_root: volume.storage_root,
      btrfs_compression: volume.btrfs_compression,
      owner_uid: volume.owner_uid ?? previousVolume.owner_uid,
      owner_gid: volume.owner_gid ?? previousVolume.owner_gid,
      apfs: volume.apfs ?? previousVolume.apfs,
    };
  });
  // A Compose document may omit volumes that were added later in the catalog editor. Retain
  // those declarations and mounts; removing data requires the separate confirmed purge flow.
  mergedVolumes.push(...oldByName.values());
  return {
    ...desired,
    package: {
      ...desired.package,
      deployment: {
        ...nextDeployment,
        networks,
        volumes: mergedVolumes,
        launcher: oldDeployment.launcher ?? nextDeployment.launcher,
        requested_capabilities: oldDeployment.requested_capabilities || [],
        privileged_access: oldDeployment.privileged_access || [],
      },
    },
  };
}

function composeLauncherUpdate(item, requestedUrl) {
  if (!item.app || requestedUrl == null) return null;
  const url = validateComposeLauncherUrl(requestedUrl, item.id);
  return url === item.app.url ? null : { ...item.app, url };
}

async function applyComposeLauncherUpdate(item) {
  if (!item.nextApp) return;
  // Stage before dispatch because a lost response can still mean that the launcher was saved.
  item.launcherUpdateAttempted = true;
  await pluginOperation('apps.core', 'upsert', item.nextApp);
}

async function restoreComposeLauncherUpdate(item) {
  if (!item.launcherUpdateAttempted || !item.app) return;
  await pluginOperation('apps.core', 'upsert', item.app);
  item.launcherUpdateAttempted = false;
}

async function verifyComposeLauncherUpdates(plan) {
  const expected = plan.actions.filter((item) => item.nextApp);
  if (!expected.length) return;
  const apps = await pluginOperation('apps.core', 'list', {});
  if (!Array.isArray(apps)) {
    throw new Error('Compose could not verify the updated launcher inventory.');
  }
  for (const item of expected) {
    const current = apps.find((app) => app?.id === item.id);
    if (current?.url !== item.nextApp.url) {
      throw new Error(`Compose could not verify the updated launcher URL for ${item.id}.`);
    }
  }
}

function composeProxyPublicationInputs(item, configuration) {
  if (!configuration?.enabled) return [];
  const publishedPorts = catalogPublishedPorts(item.next.package?.deployment || {}).filter(
    (port) => port.protocol === 'tcp',
  );
  if (!publishedPorts.length) {
    throw new Error(`${item.id} has no published host port for a reverse-proxy route.`);
  }
  const selectedHostPort = configuration.upstreamPort ?? publishedPorts[0].host_port;
  const matchingPorts = publishedPorts.filter((port) => port.host_port === selectedHostPort);
  if (matchingPorts.length !== 1) {
    throw new Error(
      `${item.id} must select one unambiguous published TCP port for its reverse-proxy route.`,
    );
  }
  const [publishedPort] = matchingPorts;
  const providerId = configuration.providerId;
  if (!['vpn.reverse-proxy.caddy', 'vpn.reverse-proxy.traefik'].includes(providerId)) {
    throw new Error('Choose an installed Caddy or Traefik provider.');
  }
  if (!visiblePluginIds?.has('vpn.reverse-proxy') || !visiblePluginIds.has(providerId)) {
    throw new Error('The selected reverse-proxy provider is unavailable.');
  }
  const exposure = configuration.exposure;
  if (!['vpn', 'external', 'both'].includes(exposure)) {
    throw new Error('Choose VPN-only, external HTTPS, or both exposures.');
  }
  const hostname = String(configuration.hostname || '').trim();
  if (!hostname) throw new Error('Enter a hostname for the proxy publication.');
  const publications = [];
  if (exposure === 'vpn' || exposure === 'both') {
    const id = `${item.id}-vpn`;
    if (id.length > 96) throw new Error(`${item.id} is too long for a VPN publication identifier.`);
    publications.push({
      id,
      app_id: item.id,
      provider_id: providerId,
      hostname,
      bind_address: String(configuration.vpnBind || '').trim(),
      upstream_port: publishedPort.host_port,
      mode: 'vpn_only',
    });
  }
  if (exposure === 'external' || exposure === 'both') {
    const id = `${item.id}-external`;
    if (id.length > 96)
      throw new Error(`${item.id} is too long for an external publication identifier.`);
    const externalBind = String(configuration.externalBind || '').trim();
    const publicAddress = String(configuration.publicAddress || '').trim();
    const ipv4Pattern = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
    if (!ipv4Pattern.test(externalBind)) {
      throw new Error('Enter the private LAN IPv4 address used by the external proxy listener.');
    }
    if (!ipv4Pattern.test(publicAddress)) {
      throw new Error('Enter the public IPv4 address for the DNS record.');
    }
    publications.push({
      id,
      app_id: item.id,
      provider_id: providerId,
      hostname,
      bind_address: externalBind,
      upstream_port: publishedPort.host_port,
      // The DNS/proxy saga activates this route only after the desired DNS record is applied.
      mode: 'vpn_only',
    });
    item.proxyExposurePlan = [
      {
        id,
        publication_id: id,
        hostname,
        public_address: publicAddress,
        proxy_address: externalBind,
        external_port: 443,
        proxy_port: 443,
        protocol: 'tcp',
      },
    ];
  } else {
    item.proxyExposurePlan = [];
  }
  return publications;
}

function validateComposeLauncherUrl(value, appId) {
  if (typeof value !== 'string')
    throw new Error(`Enter an HTTP or HTTPS launcher URL for ${appId}.`);
  const url = value.trim();
  try {
    const parsed = new URL(url);
    if (
      !['http:', 'https:'].includes(parsed.protocol) ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password
    ) {
      throw new Error('invalid URL');
    }
  } catch {
    throw new Error(`Enter a valid HTTP or HTTPS launcher URL without credentials for ${appId}.`);
  }
  return url;
}

function managedVolumeCopyReceiptsForIntent(receipts, copy) {
  if (!Array.isArray(receipts)) {
    throw new Error('Storage returned an invalid copy-receipt list.');
  }
  return receipts.filter(
    (receipt) =>
      receipt?.container === copy.container &&
      (receipt.shared_scope || null) === (copy.shared_scope || null) &&
      receipt.volume === copy.volume &&
      receipt.source_root === copy.source_root &&
      receipt.target_root === copy.target_root,
  );
}

function managedVolumeCopyRollbackInput(copy, result) {
  const uuid = result?.target_subvolume_uuid;
  if (
    result?.container !== copy.container ||
    (result?.shared_scope || null) !== (copy.shared_scope || null) ||
    result?.volume !== copy.volume ||
    result?.source_root !== copy.source_root ||
    result?.target_root !== copy.target_root ||
    typeof uuid !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(uuid)
  ) {
    throw new Error(
      `Storage did not return a matching Btrfs copy receipt for ${copy.container}/${copy.volume}.`,
    );
  }
  return {
    runtime: copy.runtime,
    container: copy.container,
    shared_scope: copy.shared_scope || undefined,
    volume: copy.volume,
    source_root: copy.source_root,
    target_root: copy.target_root,
    target_subvolume_uuid: uuid,
    confirmation: `ROLL BACK MANAGED VOLUME COPY ${copy.container}/${copy.volume} FROM ${copy.source_root} TO ${copy.target_root} UUID ${uuid}${copy.shared_scope ? ` SHARED SCOPE ${copy.shared_scope}` : ''}`,
  };
}

function renderComposeProxyFields(item) {
  const providers = [
    ['vpn.reverse-proxy.caddy', 'Caddy'],
    ['vpn.reverse-proxy.traefik', 'Traefik'],
  ].filter(([providerId]) => visiblePluginIds?.has(providerId));
  const deployment = item.next.package?.deployment || {};
  const publishedPorts = catalogPublishedPorts(deployment).filter(
    (port) => port.protocol === 'tcp',
  );
  if (!visiblePluginIds?.has('vpn.reverse-proxy') || !providers.length || !publishedPorts.length) {
    return null;
  }

  const fieldset = document.createElement('fieldset');
  fieldset.className = 'manager-fieldset';
  const legend = document.createElement('legend');
  legend.textContent = 'Reverse proxy';
  const hint = document.createElement('p');
  hint.className = 'hint';
  hint.textContent =
    'Optional. Choose the published TCP port that serves this app. External HTTPS publication requires an explicitly selected public DNS provider and applies DNS before the proxy route.';
  const enabled = document.createElement('input');
  enabled.type = 'checkbox';
  const enabledLabel = document.createElement('label');
  enabledLabel.className = 'check-label';
  enabledLabel.append(
    enabled,
    document.createTextNode(' Publish this service through reverse proxy'),
  );
  const upstreamPort = document.createElement('select');
  upstreamPort.name = 'proxy_upstream_port';
  for (const port of publishedPorts) {
    const option = document.createElement('option');
    option.value = String(port.host_port);
    option.textContent = `${port.host_port} → ${port.container_port} (${port.protocol.toUpperCase()})`;
    upstreamPort.append(option);
  }
  const upstreamPortLabel = document.createElement('label');
  upstreamPortLabel.className = 'ui-field';
  upstreamPortLabel.textContent = 'Published app port';
  upstreamPortLabel.append(upstreamPort);
  const provider = document.createElement('select');
  for (const [id, name] of providers) {
    const option = document.createElement('option');
    option.value = id;
    option.textContent = name;
    provider.append(option);
  }
  const providerLabel = document.createElement('label');
  providerLabel.className = 'ui-field';
  providerLabel.textContent = 'Provider';
  providerLabel.append(provider);
  const exposure = document.createElement('select');
  const externalExposureAvailable = visiblePluginIds?.has('network.external-exposure');
  const exposureOptions = [
    ['vpn', 'Internal / VPN only'],
    ...(externalExposureAvailable
      ? [
          ['external', 'External HTTPS'],
          ['both', 'Internal and external'],
        ]
      : []),
  ];
  for (const [value, label] of exposureOptions) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    exposure.append(option);
  }
  const exposureLabel = document.createElement('label');
  exposureLabel.className = 'ui-field';
  exposureLabel.textContent = 'Exposure';
  exposureLabel.append(exposure);
  if (!externalExposureAvailable) {
    const exposureHint = document.createElement('p');
    exposureHint.className = 'hint';
    exposureHint.textContent =
      'External HTTPS options appear after the external exposure provider is installed and available.';
    exposureLabel.append(exposureHint);
  }
  const hostname = managerTextField('Hostname', 'proxy-hostname', '', {
    placeholder: 'app.example.home',
  });
  const vpnBind = managerTextField('VPN bind address', 'proxy-vpn-bind', '', {
    placeholder: '100.64.0.1',
  });
  const externalBind = managerTextField(
    'Private LAN proxy bind address',
    'proxy-external-bind',
    '',
    { placeholder: '192.168.1.10' },
  );
  const publicAddress = managerTextField(
    'Public IPv4 address for DNS',
    'proxy-public-address',
    '',
    { placeholder: '203.0.113.10' },
  );
  const fields = [
    upstreamPortLabel,
    providerLabel,
    exposureLabel,
    hostname,
    vpnBind,
    externalBind,
    publicAddress,
  ];
  const updateVisibility = () => {
    for (const field of fields) field.hidden = !enabled.checked;
    upstreamPort.required = enabled.checked;
    hostname.querySelector('input').required = enabled.checked;
    vpnBind.hidden = !enabled.checked || exposure.value === 'external';
    vpnBind.querySelector('input').required = enabled.checked && exposure.value !== 'external';
    externalBind.hidden = !enabled.checked || exposure.value === 'vpn';
    externalBind.querySelector('input').required = enabled.checked && exposure.value !== 'vpn';
    publicAddress.hidden = !enabled.checked || exposure.value === 'vpn';
    publicAddress.querySelector('input').required = enabled.checked && exposure.value !== 'vpn';
  };
  enabled.onchange = updateVisibility;
  exposure.onchange = updateVisibility;
  updateVisibility();
  fieldset.append(legend, hint, enabledLabel, ...fields);
  return {
    fieldset,
    enabled,
    read: () => ({
      enabled: enabled.checked,
      upstreamPort: Number(upstreamPort.value),
      providerId: provider.value,
      exposure: exposure.value,
      hostname: hostname.querySelector('input').value.trim(),
      vpnBind: vpnBind.querySelector('input').value.trim(),
      externalBind: externalBind.querySelector('input').value.trim(),
      publicAddress: publicAddress.querySelector('input').value.trim(),
    }),
  };
}

function planComposeWorkloadChanges(
  entries,
  runtime,
  catalog,
  apps,
  inventory,
  stacks,
  prefix,
  networkInventory,
) {
  if (!['docker', 'podman'].includes(runtime)) {
    throw new Error('Compose workload reconciliation currently supports Docker and Podman.');
  }
  if (!Array.isArray(entries) || !entries.length) {
    throw new Error('Compose reconciliation returned no service definitions.');
  }
  const recordNames = (record) => {
    const raw = record?.Names ?? record?.Name ?? record?.name ?? record?.names;
    const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
    return values
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''));
  };
  const ids = new Set();
  const actions = [];
  const catalogById = new Map(catalog.map((entry) => [entry.id, entry]));
  const appsById = new Map();
  for (const app of apps) {
    if (appsById.has(app.id))
      throw new Error(`Application inventory contains duplicate ${app.id}.`);
    appsById.set(app.id, app);
  }
  const records = parseRuntimeJsonRecords(inventory, 'container');
  const stack = stacks.find((candidate) => candidate.id === prefix) || null;
  if (stack && stack.runtime !== runtime) {
    throw new Error(
      `Stack ${prefix} uses ${stack.runtime}; it cannot be reconciled with ${runtime}.`,
    );
  }
  for (const desired of entries) {
    if (desired.runtime !== runtime || ids.has(desired.id)) {
      throw new Error(
        `Compose service ${desired.id} has an ambiguous runtime or duplicate identifier.`,
      );
    }
    ids.add(desired.id);
    const previous = catalogById.get(desired.id) || null;
    const runtimeName =
      runtimeNameForDeployment(previous?.package?.deployment) ||
      runtimeNameForDeployment(desired.package?.deployment);
    const runtimeTargetName = runtimeName || desired.id;
    const matchingRecords = records.filter((record) =>
      recordNames(record).includes(runtimeTargetName),
    );
    if (matchingRecords.length > 1) {
      throw new Error(`Runtime inventory contains multiple workloads named ${desired.id}.`);
    }
    const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, desired.id, runtimeName);
    if (Boolean(runtimeIdentity) !== (matchingRecords.length === 1)) {
      throw new Error(`Runtime identity for ${desired.id} is ambiguous; plan again.`);
    }
    const app = appsById.get(desired.id) || null;
    if (previous && previous.runtime !== runtime) {
      throw new Error(
        `Catalog entry ${desired.id} belongs to ${previous.runtime}, not ${runtime}.`,
      );
    }
    if (app && !previous) {
      throw new Error(`${desired.id} has a launcher but no catalog workload definition.`);
    }
    if (app && !previous.package) {
      throw new Error(`${desired.id} is installed without a pinned catalog package.`);
    }
    if (!app && matchingRecords.length) {
      throw new Error(
        `${desired.id} exists in the runtime without a launcher; refusing to replace an ambiguous workload.`,
      );
    }
    if (app && matchingRecords.length && previous?.package?.deployment) {
      const capabilities = previous.package.deployment;
      if (capabilities.privileged_access?.length || capabilities.requested_capabilities?.length) {
        throw new Error(`${desired.id} has unsupported host access or capability settings.`);
      }
      parseRuntimeContainerState(inventory, runtimeTargetName);
    }
    const next = composeReconciliationEntry(previous, desired, stacks);
    if (stack && !next.package.deployment.networks.length) {
      const fallbackNetwork = stackNetworkIds(stack)[0];
      if (fallbackNetwork) {
        next.package.deployment.networks.push({ name: fallbackNetwork, exposure: 'internal' });
      }
    }
    const catalogChanged = !previous || JSON.stringify(previous) !== JSON.stringify(next);
    const packageChanged =
      !previous || JSON.stringify(previous.package) !== JSON.stringify(next.package);
    const runtimePresent = matchingRecords.length === 1;
    const action =
      !app || !runtimePresent
        ? 'create'
        : packageChanged
          ? 'update'
          : catalogChanged
            ? 'catalog'
            : 'unchanged';
    actions.push({
      id: desired.id,
      runtimeName,
      nextRuntimeName: runtimeNameForDeployment(next.package?.deployment),
      action,
      app,
      runtimePresent,
      previous,
      next,
      packageChanged,
      runtimeState: runtimePresent
        ? parseRuntimeContainerState(inventory, runtimeTargetName)
        : null,
      expectedRuntimeId: runtimeIdentity?.expected_runtime_id || null,
      launcherUrl: '',
    });
  }
  for (const item of actions) {
    const dependencies = composeDependencyDefinitions(item.next.package?.deployment);
    const missing = dependencies
      .map((dependency) => dependency.service)
      .filter((dependencyId) => !ids.has(dependencyId));
    if (missing.length) {
      throw new Error(
        `${item.id} depends on ${missing.join(', ')}, which is absent from this Compose project.`,
      );
    }
    for (const { service: dependencyId, condition } of dependencies) {
      const dependency = actions.find((candidate) => candidate.id === dependencyId);
      const consumerWillBeRunning = item.action === 'create' || item.runtimeState === 'running';
      if (
        dependency &&
        ['update', 'catalog', 'unchanged'].includes(dependency.action) &&
        dependency.runtimeState === 'stopped' &&
        consumerWillBeRunning
      ) {
        throw new Error(
          `${item.id} depends on ${dependencyId}, which will remain stopped; start the dependency or stop the consumer before applying this Compose plan.`,
        );
      }
      // New/replaced dependencies are started in topological order during reconciliation. A
      // catalog-only or unchanged dependency is not started as a side effect, so fail before
      // mutating anything when its current runtime state cannot satisfy service_started.
      if (
        dependency &&
        condition === 'service_started' &&
        ['catalog', 'unchanged'].includes(dependency.action) &&
        dependency.runtimeState !== 'running'
      ) {
        throw new Error(
          `${item.id} requires ${dependencyId} to be running (Compose service_started); start that workload and plan again.`,
        );
      }
    }
  }
  const orderedActions = orderComposeItemsByDependencies(actions, (item) =>
    composeDependencyDefinitions(item.next.package?.deployment).map(
      (dependency) => dependency.service,
    ),
  );
  const nextStack = stack
    ? {
        ...stack,
        app_ids: [...new Set([...stack.app_ids, ...entries.map((entry) => entry.id)])],
      }
    : composeStackManifest(prefix, runtime, entries);
  const removalIds = new Set([
    ...catalog
      .filter((entry) => entry.runtime === runtime && entry.id.startsWith(`${prefix}-`))
      .map((entry) => entry.id),
    ...(stack?.app_ids || []),
  ]);
  for (const id of ids) removalIds.delete(id);
  const removalCandidates = orderComposeItemsByDependencies(
    [...removalIds]
      .sort((left, right) => left.localeCompare(right))
      .map((id) => {
        const previous = catalogById.get(id);
        const app = appsById.get(id) || null;
        const runtimeName = runtimeNameForDeployment(previous?.package?.deployment);
        const runtimeTargetName = runtimeName || id;
        const recordsForId = records.filter((record) =>
          recordNames(record).includes(runtimeTargetName),
        );
        const runtimeIdentity = runtimeContainerIdentityForWorkload(inventory, id, runtimeName);
        if (!previous || previous.runtime !== runtime) {
          throw new Error(
            `Stack or Compose prefix contains ${id} without a matching ${runtime} catalog entry.`,
          );
        }
        if (recordsForId.length > 1) {
          throw new Error(`Runtime inventory contains multiple workloads named ${id}.`);
        }
        if (recordsForId.length && !previous.package) {
          throw new Error(`${id} has a runtime workload but no pinned package for safe recovery.`);
        }
        if (Boolean(runtimeIdentity) !== (recordsForId.length === 1)) {
          throw new Error(`Runtime identity for ${id} is ambiguous; plan again.`);
        }
        const memberships = stacks.filter((candidate) => candidate.app_ids.includes(id));
        if (!app && memberships.length) {
          throw new Error(
            `${id} has a stack membership without a launcher; repair its metadata first.`,
          );
        }
        if (memberships.some((candidate) => candidate.runtime !== runtime)) {
          throw new Error(`${id} belongs to a stack with a different runtime.`);
        }
        const networkNames = (previous.package?.deployment?.networks || []).map(
          (network) => network.name,
        );
        const currentNetworkNames = parseRuntimeNetworkNamesStrict(networkInventory);
        if (
          recordsForId.length &&
          networkNames.some((network) => !currentNetworkNames.includes(network))
        ) {
          throw new Error(
            `${id} is attached to a declared network that is missing from the runtime.`,
          );
        }
        return {
          id,
          runtimeName,
          previous,
          app,
          runtimePresent: recordsForId.length === 1,
          expectedRuntimeId: runtimeIdentity?.expected_runtime_id || null,
          orphan: !app || recordsForId.length === 0,
          state: recordsForId.length
            ? parseRuntimeContainerState(inventory, runtimeTargetName)
            : null,
          memberships,
        };
      }),
    (item) =>
      composeDependencyDefinitions(item.previous.package?.deployment).map(
        (dependency) => dependency.service,
      ),
    true,
  );
  return {
    runtime,
    prefix,
    actions: orderedActions,
    previousStack: stack,
    nextStack,
    preservedStackMembers: (stack?.app_ids || []).filter((id) => !ids.has(id)),
    removalCandidates,
    catalogSnapshot: catalog,
    appsSnapshot: apps,
    stacksSnapshot: stacks,
    inventorySnapshot: inventory,
    networkSnapshot: parseRuntimeNetworkNamesStrict(networkInventory),
  };
}

async function preflightComposeReconciliation(
  plan,
  selectedRemovals,
  proxyConfigurations = new Map(),
  onProgress = () => {},
  requestTimeoutMs = 30_000,
) {
  const preflightOperation = async (pluginId, operation, input) => {
    const label = `${pluginId} ${operation}`;
    const controller = new AbortController();
    let timeout;
    onProgress(`Checking ${label}…`);
    try {
      const result = await Promise.race([
        pluginOperation(pluginId, operation, input, {
          signal: controller.signal,
          onRequestProgress: (message) => onProgress(`${label}: ${message}…`),
        }),
        new Promise((_, reject) => {
          timeout = setTimeout(() => {
            controller.abort();
            reject(
              new Error(
                `Compose preflight timed out while waiting for ${label}. No workload changes were made; run Preview changes again before retrying.`,
              ),
            );
          }, requestTimeoutMs);
        }),
      ]);
      onProgress(`Checked ${label}.`);
      return result;
    } finally {
      clearTimeout(timeout);
    }
  };
  const runtimePlugin = runtimePluginId(plan.runtime);
  const sharedMigrations = prepareSharedStackVolumeMigrations(plan);
  const proxyStateAppIds = new Set([
    ...plan.actions.map((item) => item.id),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .map((item) => item.id),
  ]);
  let proxyStateSnapshot = null;
  if (visiblePluginIds?.has('vpn.reverse-proxy') && proxyStateAppIds.size) {
    const routes = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(routes)) {
      throw new Error('Reverse proxy returned an invalid route list before preflight.');
    }
    const appRoutes = routes
      .filter((route) => proxyStateAppIds.has(route?.app_id))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    const routeIds = new Set(appRoutes.map((route) => route.id).filter(Boolean));
    let exposures = [];
    const trackExposures = visiblePluginIds.has('network.external-exposure') && routeIds.size > 0;
    if (trackExposures) {
      exposures = await preflightOperation('network.external-exposure', 'list', {});
      if (!Array.isArray(exposures)) {
        throw new Error('External exposure returned an invalid list before preflight.');
      }
      exposures = exposures
        .filter((exposure) => routeIds.has(exposure?.publication_id))
        .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    }
    proxyStateSnapshot = {
      appIds: proxyStateAppIds,
      routes: appRoutes,
      exposures,
      trackExposures,
    };
  }
  const [currentCatalog, currentApps, currentStacks, currentInventory, currentNetworks] =
    await Promise.all([
      preflightOperation('apps.core', 'list_catalog', {}),
      preflightOperation('apps.core', 'list', {}),
      preflightOperation('apps.core', 'list_stacks', {}),
      preflightOperation(runtimePlugin, 'list', {}),
      preflightOperation(runtimePlugin, 'list_networks', {}),
    ]);
  if (
    JSON.stringify(currentCatalog) !== JSON.stringify(plan.catalogSnapshot) ||
    JSON.stringify(currentApps) !== JSON.stringify(plan.appsSnapshot) ||
    JSON.stringify(currentStacks) !== JSON.stringify(plan.stacksSnapshot)
  ) {
    throw new Error(
      'Catalog, launcher, or stack state changed after preview. Plan it again before applying.',
    );
  }
  const networkNames = new Set();
  for (const item of plan.actions) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(currentInventory, item.id, item.runtimeName),
    );
    if (present !== item.runtimePresent) {
      throw new Error(
        `Runtime presence for ${item.id} changed after preview (planned ${item.runtimePresent ? 'present' : 'absent'}, currently ${present ? 'present' : 'absent'}). Plan again before applying.`,
      );
    }
    if (present && item.runtimeState) {
      const currentState = parseRuntimeContainerState(
        currentInventory,
        item.runtimeName || item.id,
      );
      if (currentState !== item.runtimeState) {
        throw new Error(
          `Running state for ${item.id} changed after preview (planned ${item.runtimeState}, currently ${currentState}). Plan again before applying.`,
        );
      }
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(currentInventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for ${item.id} changed after preview. Plan again before applying.`,
      );
    }
  }
  for (const candidate of plan.removalCandidates) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(currentInventory, candidate.id, candidate.runtimeName),
    );
    if (present !== candidate.runtimePresent) {
      throw new Error(
        `Runtime presence for removal candidate ${candidate.id} changed after preview (planned ${candidate.runtimePresent ? 'present' : 'absent'}, currently ${present ? 'present' : 'absent'}). Plan again before applying.`,
      );
    }
    if (present) {
      const currentState = parseRuntimeContainerState(
        currentInventory,
        candidate.runtimeName || candidate.id,
      );
      if (currentState !== candidate.state) {
        throw new Error(
          `Running state for removal candidate ${candidate.id} changed after preview (planned ${candidate.state}, currently ${currentState}). Plan again before applying.`,
        );
      }
      if (
        runtimeContainerIdentityForWorkload(currentInventory, candidate.id, candidate.runtimeName)
          ?.expected_runtime_id !== candidate.expectedRuntimeId
      ) {
        throw new Error(
          `Runtime identity for removal candidate ${candidate.id} changed after preview. Plan again before applying.`,
        );
      }
    }
  }
  const newProxyConfigurations = plan.actions
    .map((item) => ({ item, configuration: proxyConfigurations.get(item.id) }))
    .filter(({ configuration }) => configuration?.enabled);
  if (newProxyConfigurations.length) {
    if (!visiblePluginIds?.has('vpn.reverse-proxy')) {
      throw new Error(
        'Install and enable the reverse-proxy core before publishing a Compose service.',
      );
    }
    const publications = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(publications))
      throw new Error('Reverse proxy returned an invalid publication list.');
    const publicationIds = new Set(
      publications.map((publication) => publication?.id).filter(Boolean),
    );
    for (const { item, configuration } of newProxyConfigurations) {
      if (publications.some((publication) => publication?.app_id === item.id)) {
        throw new Error(
          `${item.id} already has reverse-proxy routes. Edit or remove those routes before adding a new Compose publication.`,
        );
      }
      item.proxyCreatePlan = composeProxyPublicationInputs(item, configuration);
      for (const publication of item.proxyCreatePlan) {
        if (publicationIds.has(publication.id)) {
          throw new Error(
            `Proxy publication ${publication.id} already exists. Edit or remove it before applying this Compose plan.`,
          );
        }
        publicationIds.add(publication.id);
        await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', publication);
        await preflightOperation(publication.provider_id, 'preflight_apply', {});
      }
      for (const exposure of item.proxyExposurePlan || []) {
        await preflightOperation('network.external-exposure', 'preflight_upsert', exposure);
        const publication = item.proxyCreatePlan.find(
          (candidate) => candidate.id === exposure.publication_id,
        );
        if (!publication) throw new Error('External exposure is missing its proxy route plan.');
        await preflightOperation('network.external-exposure', 'preflight_apply', {
          exposure,
          publication: { ...publication, mode: 'external_tls' },
        });
      }
    }
  }
  for (const candidate of plan.removalCandidates.filter((item) => selectedRemovals.has(item.id))) {
    await preflightOperation('apps.core', 'preflight_catalog', { id: candidate.id });
    await preflightOperation('apps.core', 'preflight_workload', { id: candidate.id });
    if (candidate.runtimePresent) {
      await preflightOperation(runtimePlugin, 'preflight_create', {
        id: candidate.id,
        image: candidate.previous.package.image,
        ...catalogWorkloadCreateInput(candidate.previous, candidate.previous.package.image),
        secret_environment: candidate.previous.package.deployment?.secret_environment || [],
      });
      await preflightOperation(runtimePlugin, 'preflight_pull', {
        image: candidate.previous.package.image,
      });
      for (const network of candidate.previous.package.deployment?.networks || []) {
        networkNames.add(network.name);
      }
    }
    candidate.proxyPlan = await planAppProxyRouteRemoval(candidate.id, preflightOperation);
    for (const route of candidate.proxyPlan) {
      await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', route.previous);
      await preflightOperation(route.providerId, 'preflight_apply', {});
      if (route.exposure) {
        await preflightOperation('network.external-exposure', 'preflight_apply', {
          id: route.exposure.id,
        });
      }
    }
    for (const stack of candidate.memberships) {
      await preflightOperation('apps.core', 'preflight_stack', { id: stack.id });
    }
  }
  const freshNetworkNames = parseRuntimeNetworkNamesStrict(currentNetworks);
  if (JSON.stringify(freshNetworkNames) !== JSON.stringify(plan.networkSnapshot)) {
    throw new Error('Runtime network state changed after preview. Plan again before applying.');
  }
  await preflightOperation(runtimePlugin, 'preflight_list', {});
  for (const item of plan.actions) {
    if (item.action === 'unchanged') continue;
    await preflightOperation('apps.core', 'preflight_catalog', { id: item.id });
    if (item.action === 'create' || item.nextApp) {
      await preflightOperation('apps.core', 'preflight_workload', { id: item.id });
    }
    if (item.action === 'update' || item.action === 'create') {
      const createInput = catalogWorkloadCreateInput(item.next, item.next.package.image);
      createInput.secret_environment = item.next.package.deployment?.secret_environment || [];
      await preflightOperation(runtimePlugin, 'preflight_create', createInput);
      if (item.action === 'create' || item.previous.package.image !== item.next.package.image) {
        await preflightOperation(runtimePlugin, 'preflight_pull', {
          image: item.next.package.image,
        });
      }
      for (const network of item.next.package.deployment?.networks || []) {
        networkNames.add(network.name);
      }
      if (item.action === 'update') {
        const oldVolumes = item.previous.package?.deployment?.volumes || [];
        const nextByName = new Map(
          (item.next.package?.deployment?.volumes || []).map((volume) => [volume.name, volume]),
        );
        for (const volume of oldVolumes) {
          const next = nextByName.get(volume.name);
          if (next && (volume.storage_root || 'default') !== (next.storage_root || 'default')) {
            if (volume.shared_scope || next.shared_scope) continue;
            if (!visiblePluginIds?.has('storage.core')) {
              throw new Error(
                'Install and enable storage.core before migrating a Compose workload volume.',
              );
            }
            await preflightOperation('storage.core', 'preflight_managed_volume_copy', {
              runtime: plan.runtime,
              container: item.id,
              volume: volume.name,
              source_root: volume.storage_root || 'default',
              target_root: next.storage_root || 'default',
              compression: next.btrfs_compression || undefined,
              confirmation: `COPY MANAGED VOLUME ${item.id}/${volume.name} FROM ${volume.storage_root || 'default'} TO ${next.storage_root || 'default'}`,
            });
          }
        }
      }
    }
    if ((item.action === 'update' || item.action === 'create') && item.previous?.package) {
      const proxyPlan = await planCatalogProxyRouteSync(
        item.id,
        item.previous.package.deployment || {},
        item.next.package?.deployment || {},
        preflightOperation,
      );
      item.proxyPlan = proxyPlan;
      for (const route of proxyPlan) {
        await preflightOperation('vpn.reverse-proxy', 'preflight_upsert', route.next);
        await preflightOperation(route.providerId, 'preflight_apply', {});
      }
    }
  }
  const existingNetworks = freshNetworkNames;
  const missingNetworks = [...networkNames].filter((name) => !existingNetworks.includes(name));
  for (const id of missingNetworks) {
    await preflightOperation(runtimePlugin, 'preflight_network', { id });
  }
  for (const migration of sharedMigrations) {
    if (!visiblePluginIds?.has('storage.core')) {
      throw new Error('Install and enable storage.core before moving a shared Compose volume.');
    }
    await preflightOperation('storage.core', 'preflight_managed_volume_copy', {
      runtime: plan.runtime,
      container: migration.stack_id,
      shared_scope: migration.shared_scope,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${migration.stack_id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root} SHARED SCOPE ${migration.shared_scope}`,
    });
  }
  if (
    plan.nextStack &&
    (JSON.stringify(plan.previousStack) !== JSON.stringify(plan.nextStack) ||
      plan.removalCandidates.some(
        (item) =>
          selectedRemovals.has(item.id) &&
          item.memberships.some((stack) => stack.id === plan.nextStack.id),
      ))
  ) {
    await preflightOperation('apps.core', 'preflight_stack', { id: plan.nextStack.id });
  }

  // Preflight operations can take long enough for another administrator or an external runtime
  // client to change the plan's inputs. Re-read the authoritative inventories after all checks,
  // immediately before reconcileComposeWorkloads starts mutating anything.
  const [verifiedCatalog, verifiedApps, verifiedStacks, verifiedInventory, verifiedNetworks] =
    await Promise.all([
      preflightOperation('apps.core', 'list_catalog', {}),
      preflightOperation('apps.core', 'list', {}),
      preflightOperation('apps.core', 'list_stacks', {}),
      preflightOperation(runtimePlugin, 'list', {}),
      preflightOperation(runtimePlugin, 'list_networks', {}),
    ]);
  if (
    JSON.stringify(verifiedCatalog) !== JSON.stringify(plan.catalogSnapshot) ||
    JSON.stringify(verifiedApps) !== JSON.stringify(plan.appsSnapshot) ||
    JSON.stringify(verifiedStacks) !== JSON.stringify(plan.stacksSnapshot)
  ) {
    throw new Error(
      'Catalog, launcher, or stack state changed during preflight. Plan it again before applying.',
    );
  }
  for (const item of plan.actions) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(verifiedInventory, item.id, item.runtimeName),
    );
    if (present !== item.runtimePresent) {
      throw new Error(
        `Runtime state for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      item.runtimeState &&
      parseRuntimeContainerState(verifiedInventory, item.runtimeName || item.id) !==
        item.runtimeState
    ) {
      throw new Error(
        `Running state for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(verifiedInventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for ${item.id} changed during preflight. Plan again before applying.`,
      );
    }
  }
  for (const candidate of plan.removalCandidates) {
    const present = Boolean(
      runtimeContainerIdentityForWorkload(verifiedInventory, candidate.id, candidate.runtimeName),
    );
    if (present !== candidate.runtimePresent) {
      throw new Error(
        `Runtime state for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      parseRuntimeContainerState(verifiedInventory, candidate.runtimeName || candidate.id) !==
        candidate.state
    ) {
      throw new Error(
        `Running state for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
    if (
      present &&
      runtimeContainerIdentityForWorkload(verifiedInventory, candidate.id, candidate.runtimeName)
        ?.expected_runtime_id !== candidate.expectedRuntimeId
    ) {
      throw new Error(
        `Runtime identity for removal candidate ${candidate.id} changed during preflight. Plan again before applying.`,
      );
    }
  }
  if (
    JSON.stringify(parseRuntimeNetworkNamesStrict(verifiedNetworks)) !==
    JSON.stringify(plan.networkSnapshot)
  ) {
    throw new Error('Runtime network state changed during preflight. Plan again before applying.');
  }

  // Proxy state is independent from the app catalog and can change while runtime
  // preflights run. Recheck every route/exposure this reconciliation will mutate so a
  // stale Compose preview cannot overwrite another administrator's newer configuration.
  const expectedProxyRoutes = [
    ...plan.actions.flatMap((item) => [
      ...(item.proxyPlan || []).map((route) => ({
        id: route.previous.id,
        expected: route.previous,
      })),
      ...(item.proxyCreatePlan || []).map((route) => ({ id: route.id, expected: null })),
    ]),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .flatMap((item) =>
        (item.proxyPlan || []).map((route) => ({
          id: route.previous.id,
          expected: route.previous,
        })),
      ),
  ];
  let verifiedProxyRoutes = null;
  if (proxyStateSnapshot) {
    verifiedProxyRoutes = await preflightOperation('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(verifiedProxyRoutes)) {
      throw new Error(
        'Reverse proxy returned an invalid route list during preflight verification.',
      );
    }
    const currentAppRoutes = verifiedProxyRoutes
      .filter((route) => proxyStateSnapshot.appIds.has(route?.app_id))
      .sort((left, right) => String(left.id).localeCompare(String(right.id)));
    const previousById = new Map(proxyStateSnapshot.routes.map((route) => [route.id, route]));
    const currentById = new Map(currentAppRoutes.map((route) => [route.id, route]));
    for (const id of new Set([...previousById.keys(), ...currentById.keys()])) {
      if (
        JSON.stringify(previousById.get(id) ?? null) !== JSON.stringify(currentById.get(id) ?? null)
      ) {
        throw new Error(
          `Reverse-proxy route ${id} changed during preflight. Plan again before applying.`,
        );
      }
    }
    if (currentAppRoutes.length !== proxyStateSnapshot.routes.length) {
      throw new Error(
        'Reverse-proxy route set changed during preflight. Plan again before applying.',
      );
    }
  }
  if (expectedProxyRoutes.length) {
    const routes =
      verifiedProxyRoutes || (await preflightOperation('vpn.reverse-proxy', 'list', {}));
    if (!Array.isArray(routes)) {
      throw new Error(
        'Reverse proxy returned an invalid route list during preflight verification.',
      );
    }
    for (const route of expectedProxyRoutes) {
      const current = routes.find((candidate) => candidate?.id === route.id) || null;
      if (JSON.stringify(current) !== JSON.stringify(route.expected)) {
        throw new Error(
          `Reverse-proxy route ${route.id} changed during preflight. Plan again before applying.`,
        );
      }
    }
  }
  const expectedExposures = [
    ...plan.actions.flatMap((item) =>
      (item.proxyExposurePlan || []).map((exposure) => ({ id: exposure.id, expected: null })),
    ),
    ...plan.removalCandidates
      .filter((item) => selectedRemovals.has(item.id))
      .flatMap((item) =>
        (item.proxyPlan || [])
          .filter((route) => route.exposure)
          .map((route) => ({ id: route.exposure.id, expected: route.exposure })),
      ),
  ];
  if (expectedExposures.length || proxyStateSnapshot?.trackExposures) {
    const exposures = await preflightOperation('network.external-exposure', 'list', {});
    if (!Array.isArray(exposures)) {
      throw new Error('External exposure returned an invalid list during preflight verification.');
    }
    for (const exposure of expectedExposures) {
      const current = exposures.find((candidate) => candidate?.id === exposure.id) || null;
      if (JSON.stringify(current) !== JSON.stringify(exposure.expected)) {
        throw new Error(
          `External exposure ${exposure.id} changed during preflight. Plan again before applying.`,
        );
      }
    }
    if (proxyStateSnapshot?.trackExposures) {
      const routeIds = new Set(proxyStateSnapshot.routes.map((route) => route.id));
      const current = exposures
        .filter((exposure) => routeIds.has(exposure?.publication_id))
        .sort((left, right) => String(left.id).localeCompare(String(right.id)));
      const previousById = new Map(
        proxyStateSnapshot.exposures.map((exposure) => [exposure.id, exposure]),
      );
      const currentById = new Map(current.map((exposure) => [exposure.id, exposure]));
      for (const id of new Set([...previousById.keys(), ...currentById.keys()])) {
        if (
          JSON.stringify(previousById.get(id) ?? null) !==
          JSON.stringify(currentById.get(id) ?? null)
        ) {
          throw new Error(
            `External exposure ${id} changed during preflight. Plan again before applying.`,
          );
        }
      }
      if (current.length !== proxyStateSnapshot.exposures.length) {
        throw new Error(
          'External exposure set changed during preflight. Plan again before applying.',
        );
      }
    }
  }
  onProgress('Compose preflight complete.');
  return { existingNetworks, missingNetworks, sharedMigrations, proxyStateSnapshot };
}

async function verifyComposeReconciliationApplied(
  plan,
  invoke = pluginOperation,
  selectedRemovals = new Set(),
  options = {},
) {
  const runtimePlugin = runtimePluginId(plan.runtime);
  const [catalog, apps, stacks, inventory, networkInventory] = await Promise.all([
    invoke('apps.core', 'list_catalog', {}),
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_stacks', {}),
    invoke(runtimePlugin, 'list', {}),
    invoke(runtimePlugin, 'list_networks', {}),
  ]);
  if (!Array.isArray(catalog) || !Array.isArray(apps) || !Array.isArray(stacks)) {
    throw new Error(
      'Compose post-check returned an invalid catalog, launcher, or stack inventory.',
    );
  }
  const networkNames = new Set(parseRuntimeNetworkNamesStrict(networkInventory));
  const removalCandidates = Array.isArray(plan.removalCandidates) ? plan.removalCandidates : [];
  const successfulCompletionDependencies = new Set(
    plan.actions.flatMap((action) =>
      composeDependencyDefinitions(action.next.package?.deployment)
        .filter((dependency) => dependency.condition === 'service_completed_successfully')
        .map((dependency) => dependency.service),
    ),
  );
  for (const item of plan.actions) {
    const currentCatalog = catalog.find((entry) => entry?.id === item.id);
    if (JSON.stringify(currentCatalog) !== JSON.stringify(item.next)) {
      throw new Error(`Compose post-check found an unexpected catalog definition for ${item.id}.`);
    }
    const currentApp = apps.find((app) => app?.id === item.id);
    if (!currentApp) {
      throw new Error(`Compose post-check could not find the launcher for ${item.id}.`);
    }
    if (item.nextApp && currentApp.url !== item.nextApp.url) {
      throw new Error(`Compose post-check found an unexpected launcher URL for ${item.id}.`);
    }
    const runtimeName = item.nextRuntimeName || item.runtimeName;
    const runtimeIdentity = runtimeName
      ? runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)
      : null;
    const workloadPresent = runtimeName
      ? Boolean(runtimeIdentity)
      : parseRuntimeContainerNames(inventory).includes(item.id);
    if (!workloadPresent) {
      throw new Error(`Compose post-check could not find runtime workload ${item.id}.`);
    }
    const expectedRuntimeId = item.appliedRuntimeId || item.createdRuntimeId;
    if (expectedRuntimeId) {
      const observedRuntimeId = runtimeName
        ? runtimeIdentity?.expected_runtime_id
        : runtimeContainerIdentityForWorkload(inventory, item.id)?.expected_runtime_id;
      if (observedRuntimeId !== expectedRuntimeId) {
        throw new Error(`Compose post-check found a replaced runtime workload for ${item.id}.`);
      }
    }
    const expectedState =
      options.allowStoppedMigrationMembers &&
      (item.sharedMigrationMember || item.coordinatedPrivateMigration)
        ? 'stopped'
        : item.action === 'create'
          ? 'running'
          : item.runtimeState;
    const heldStoppedForMigration =
      options.allowStoppedMigrationMembers &&
      (item.sharedMigrationMember || item.coordinatedPrivateMigration);
    if (successfulCompletionDependencies.has(item.id) && !heldStoppedForMigration) {
      const inspection = parseRuntimeInspection(
        await invoke(runtimePlugin, 'inspect', runtimeTargetInput(item.id, runtimeName)),
        runtimeName || item.id,
      );
      if (inspection.state !== 'exited' || inspection.exit_code !== 0) {
        throw new Error(
          `Compose post-check found ${item.id} without successful one-shot completion (state ${inspection.state}, exit code ${inspection.exit_code}).`,
        );
      }
    } else if (
      expectedState &&
      parseRuntimeContainerState(inventory, runtimeName || item.id) !== expectedState
    ) {
      throw new Error(`Compose post-check found ${item.id} in an unexpected lifecycle state.`);
    }
    for (const network of item.next.package?.deployment?.networks || []) {
      if (!networkNames.has(network.name)) {
        throw new Error(`Compose post-check could not find runtime network ${network.name}.`);
      }
    }
  }
  const expectedStack = composeStackAfterSelectedRemovals(plan.nextStack, selectedRemovals);
  if (expectedStack && !stacks.some((stack) => stackMatches(stack, expectedStack))) {
    throw new Error(`Compose post-check could not verify stack ${expectedStack.id}.`);
  }
  for (const candidate of removalCandidates.filter((item) => selectedRemovals.has(item.id))) {
    if (catalog.some((entry) => entry?.id === candidate.id)) {
      throw new Error(`Compose post-check found removed catalog workload ${candidate.id}.`);
    }
    if (apps.some((app) => app?.id === candidate.id)) {
      throw new Error(`Compose post-check found removed launcher ${candidate.id}.`);
    }
    const stillPresent = candidate.runtimeName
      ? runtimeContainerIdentityForWorkload(inventory, candidate.id, candidate.runtimeName)
      : parseRuntimeContainerNames(inventory).includes(candidate.id);
    if (stillPresent) {
      throw new Error(`Compose post-check found removed runtime workload ${candidate.id}.`);
    }
  }
  const routePlans = plan.actions
    .flatMap((item) => [
      ...(item.proxyPlan || []).map((route) => ({
        id: route.next?.id || route.previous?.id,
        next: route.next,
      })),
      ...(item.proxyCreatePlan || []).map((publication) => ({
        id: publication.id,
        next: item.proxyExposurePlan?.some((exposure) => exposure.publication_id === publication.id)
          ? { ...publication, mode: 'external_tls' }
          : publication,
      })),
    ])
    .concat(
      removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || []).map((route) => ({
            id: route.previous?.id || route.next?.id,
            next: null,
          })),
        ),
    );
  const exposurePlans = plan.actions
    .flatMap((item) =>
      (item.proxyExposurePlan || []).map((exposure) => ({
        id: exposure.id,
        next: exposure,
      })),
    )
    .concat(
      removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || [])
            .filter((route) => route.exposure)
            .map((route) => ({ id: route.exposure.id, next: null })),
        ),
    );
  if (routePlans.length) {
    const routes = await invoke('vpn.reverse-proxy', 'list', {});
    if (!Array.isArray(routes))
      throw new Error('Compose post-check found an invalid proxy inventory.');
    for (const route of routePlans) {
      const current = routes.find((candidate) => candidate?.id === route.id);
      if (
        route.next &&
        JSON.stringify(composeProxyRouteSnapshot(current)) !==
          JSON.stringify(composeProxyRouteSnapshot(route.next))
      ) {
        throw new Error(`Compose post-check found an unexpected proxy route for ${route.id}.`);
      }
      if (!route.next && current) {
        throw new Error(
          `Compose post-check found removed proxy route ${route.id} still installed.`,
        );
      }
    }
  }
  if (exposurePlans.length) {
    const exposures = await invoke('network.external-exposure', 'list', {});
    if (!Array.isArray(exposures)) {
      throw new Error('Compose post-check found an invalid external exposure inventory.');
    }
    for (const exposure of exposurePlans) {
      const current = exposures.find((candidate) => candidate?.id === exposure.id);
      if (
        exposure.next &&
        JSON.stringify(composeExposureSnapshot(current)) !==
          JSON.stringify(composeExposureSnapshot(exposure.next))
      ) {
        throw new Error(
          `Compose post-check found an unexpected external exposure for ${exposure.id}.`,
        );
      }
      if (!exposure.next && current) {
        throw new Error(
          `Compose post-check found removed external exposure ${exposure.id} still installed.`,
        );
      }
    }
  }
  return { catalog, apps, stacks, inventory, networkNames: [...networkNames] };
}

async function upsertComposeCatalogAndConfirm(entry, invoke = pluginOperation) {
  try {
    return await invoke('apps.core', 'upsert_catalog', entry);
  } catch (error) {
    let catalog;
    try {
      catalog = await invoke('apps.core', 'list_catalog', {});
    } catch (inspectError) {
      throw new Error(
        `${errorMessage(error, 'Catalog update failed.')}; its result could not be verified: ${errorMessage(inspectError, 'catalog inspection failed')}.`,
      );
    }
    const current =
      Array.isArray(catalog) && catalog.find((candidate) => candidate?.id === entry.id);
    if (current && JSON.stringify(current) === JSON.stringify(entry)) return current;
    throw error;
  }
}

function composeStackAfterSelectedRemovals(stack, selectedRemovals) {
  if (!stack || !selectedRemovals.size) return stack;
  return {
    ...stack,
    app_ids: stack.app_ids.filter((id) => !selectedRemovals.has(id)),
  };
}

function composeStackManifest(prefix, runtime, entries) {
  if (!Array.isArray(entries) || entries.length === 0) return null;
  const networks = [
    ...new Set(
      entries.flatMap((entry) =>
        (entry.package?.deployment?.networks || [])
          .map((network) => network?.name)
          .filter((name) => typeof name === 'string' && name.length > 0),
      ),
    ),
  ].sort((left, right) => left.localeCompare(right));
  if (!networks.length) return null;
  return {
    manifest_version: 1,
    id: prefix,
    name: prefix,
    runtime,
    app_ids: [...new Set(entries.map((entry) => entry.id))],
    networks,
    enabled: true,
  };
}

async function compensateComposeStackWrite(plan, operation = pluginOperation) {
  if (!plan.nextStack) return;
  const currentStacks = await operation('apps.core', 'list_stacks', {});
  if (!Array.isArray(currentStacks)) {
    throw new Error('Stack inventory is malformed during Compose rollback.');
  }
  const currentStack = currentStacks.find((item) => item?.id === plan.nextStack.id);
  if (plan.previousStack) {
    if (stackMatches(currentStack, plan.previousStack)) return;
    if (!stackMatches(currentStack, plan.nextStack)) {
      throw new Error('Stack metadata changed concurrently and was left untouched.');
    }
    await operation('apps.core', 'upsert_stack', plan.previousStack);
    return;
  }
  if (!currentStack) return;
  if (!stackMatches(currentStack, plan.nextStack)) {
    throw new Error('New stack metadata changed concurrently and was left untouched.');
  }
  try {
    await operation('apps.core', 'remove_stack', { id: plan.nextStack.id });
  } catch (error) {
    const afterRollback = await operation('apps.core', 'list_stacks', {});
    if (
      !Array.isArray(afterRollback) ||
      afterRollback.some((item) => item?.id === plan.nextStack.id)
    ) {
      throw error;
    }
  }
}

async function stageComposePrivateVolumeMigrations(
  plan,
  migrations,
  runtimePlugin,
  transaction,
  onMigrationProgress,
  alreadyStopped = new Map(),
  onJournalCheckpoint = async () => {},
) {
  if (!migrations.length) return;
  const inventory = await pluginOperation(runtimePlugin, 'list', {});
  const runtimeNames = parseRuntimeContainerNames(inventory);
  const items = new Map(plan.actions.map((item) => [item.id, item]));
  const copies = migrations.map((migration) => {
    const item = items.get(migration.id);
    if (!item || item.action !== 'update' || !migration.name) {
      throw new Error(`Private volume migration for ${migration.id} is not attached to an update.`);
    }
    return {
      runtime: plan.runtime,
      container: migration.id,
      volume: migration.name,
      source_root: migration.source_root,
      target_root: migration.target_root,
      compression: migration.compression || undefined,
      confirmation: `COPY MANAGED VOLUME ${migration.id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root}`,
      item,
    };
  });
  for (const copy of copies) {
    const item = copy.item;
    if (!runtimeNames.includes(item.runtimeName || item.id)) {
      throw new Error(
        `Private Compose volume ${item.id}/${copy.volume} cannot migrate without its runtime workload.`,
      );
    }
    if (!item.expectedRuntimeId || !item.runtimeState) {
      throw new Error(`Runtime identity for ${item.id} is unavailable; refusing stack migration.`);
    }
    if (
      runtimeContainerIdentityForWorkload(inventory, item.id, item.runtimeName)
        ?.expected_runtime_id !== item.expectedRuntimeId
    ) {
      throw new Error(`Runtime identity for ${item.id} changed before storage migration.`);
    }
    await pluginOperation('storage.core', 'preflight_managed_volume_copy', {
      runtime: copy.runtime,
      container: copy.container,
      volume: copy.volume,
      source_root: copy.source_root,
      target_root: copy.target_root,
      compression: copy.compression,
      confirmation: copy.confirmation,
    });
    item.coordinatedPrivateMigration = true;
  }
  for (const copy of copies) {
    const item = copy.item;
    if (!transaction.backups.has(item.id)) {
      transaction.backups.set(item.id, {
        item,
        backupId: `hk-rb-${crypto.randomUUID().replaceAll('-', '').slice(0, 24)}`,
        runtimeName: item.runtimeName || null,
        runtimeId: item.expectedRuntimeId,
        wasRunning: item.runtimeState === 'running',
        renamed: false,
      });
    }
  }

  // Quiesce the entire set before renaming any identity or copying any data.
  for (const [id, backup] of transaction.backups) {
    if (!backup.wasRunning || alreadyStopped.has(id)) continue;
    await onJournalCheckpoint('staging');
    await pluginOperation(runtimePlugin, 'stop', {
      ...runtimeTargetInput(id, backup.runtimeName),
      expected_runtime_id: backup.runtimeId,
      expected_runtime_state: 'running',
    });
    backup.stopped = true;
    await onJournalCheckpoint('staging');
  }
  for (const [id, backup] of transaction.backups) {
    await onJournalCheckpoint('staging');
    await pluginOperation(runtimePlugin, 'rename', {
      ...runtimeTargetInput(id, backup.runtimeName),
      new_id: backup.backupId,
      expected_runtime_id: backup.runtimeId,
      expected_runtime_state: 'stopped',
    });
    backup.renamed = true;
    await onJournalCheckpoint('staging');
  }
  for (const [index, copy] of copies.entries()) {
    const backup = transaction.backups.get(copy.container);
    const copyInput = {
      ...copy,
      stopped_container: backup.backupId,
      confirmation: `${copy.confirmation} WITH STOPPED CONTAINER ${backup.backupId}`,
    };
    delete copyInput.item;
    onMigrationProgress(
      `Copying ${copy.container}/${copy.volume} (${index + 1}/${copies.length}) while every affected Compose workload is stopped…`,
    );
    transaction.copyAttempted.push(copyInput);
    await onJournalCheckpoint('staging');
    try {
      const result = await pluginOperation('storage.core', 'copy_managed_volume', copyInput);
      transaction.receipts.push(managedVolumeCopyRollbackInput(copyInput, result));
      await onJournalCheckpoint('staging');
    } catch (error) {
      let receiptLookupError = null;
      const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
        container: copyInput.container,
      }).catch((lookupError) => {
        receiptLookupError = lookupError;
        return [];
      });
      const receipt = managedVolumeCopyReceiptsForIntent(receipts, copyInput)[0] || null;
      if (receipt) {
        transaction.receipts.push(managedVolumeCopyRollbackInput(copyInput, receipt));
      } else {
        const ambiguity = `Managed-volume copy ${copyInput.container}/${copyInput.volume} has an ambiguous result; no matching receipt was confirmed${receiptLookupError ? ` because receipt lookup failed: ${errorMessage(receiptLookupError, 'storage receipt lookup failed')}` : ''}. Keep the source intact and inspect storage.core copy receipts before retrying.`;
        transaction.ambiguousCopies ||= [];
        transaction.ambiguousCopies.push({ ...copyInput, ambiguity });
        throw new Error(`${errorMessage(error, 'Managed-volume copy failed.')}. ${ambiguity}`);
      }
      throw error;
    }
  }
}

async function rollbackComposePrivateVolumeMigrations(transaction, runtimePlugin) {
  const errors = [];
  for (const copy of transaction.ambiguousCopies || []) {
    errors.push(copy.ambiguity);
  }
  const recoveryTargets = new Map();
  for (const copy of transaction.copyAttempted) {
    recoveryTargets.set(`${copy.container}\0${copy.source_root}\0${copy.target_root}`, copy);
  }
  for (const copy of [...recoveryTargets.values()].reverse()) {
    try {
      await pluginOperation('storage.core', 'recover_managed_volume_copies', {
        runtime: copy.runtime,
        container: copy.container,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: `RECOVER MANAGED VOLUME COPIES ${copy.container} FROM ${copy.source_root} TO ${copy.target_root}`,
      });
    } catch (error) {
      errors.push(
        `${copy.container}/${copy.volume} staging: ${errorMessage(error, 'copy staging cleanup failed')}`,
      );
    }
  }
  for (const receipt of [...transaction.receipts].reverse()) {
    try {
      await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
    } catch (error) {
      errors.push(
        `private volume ${receipt.container}/${receipt.volume}: ${errorMessage(error, 'copy rollback failed')}`,
      );
    }
  }
  for (const [id, backup] of [...transaction.backups].reverse()) {
    try {
      const inventory = await pluginOperation(runtimePlugin, 'list', {});
      const names = parseRuntimeContainerNames(inventory);
      if (names.includes(backup.backupId)) {
        const identity = runtimeContainerIdentityForWorkload(inventory, id, backup.backupId);
        if (identity?.expected_runtime_id !== backup.runtimeId) {
          throw new Error(`Rollback identity for ${id} changed; leaving it untouched.`);
        }
        await pluginOperation(runtimePlugin, 'rename', {
          ...runtimeTargetInput(id, backup.backupId),
          new_id: backup.runtimeName || id,
          expected_runtime_id: backup.runtimeId,
          expected_runtime_state: 'stopped',
        });
      }
      let restored = await pluginOperation(runtimePlugin, 'list', {});
      let restoredIdentity = runtimeContainerIdentityForWorkload(restored, id, backup.runtimeName);
      if (restoredIdentity?.expected_runtime_id !== backup.runtimeId) {
        throw new Error(`Restored workload identity for ${id} could not be verified.`);
      }
      let restoredState = parseRuntimeContainerState(restored, backup.runtimeName || id);
      if (backup.wasRunning) {
        if (restoredState === 'stopped') {
          await pluginOperation(runtimePlugin, 'start', {
            ...runtimeTargetInput(id, backup.runtimeName),
            expected_runtime_id: backup.runtimeId,
            expected_runtime_state: 'stopped',
          });
        }
        restored = await pluginOperation(runtimePlugin, 'list', {});
        restoredIdentity = runtimeContainerIdentityForWorkload(restored, id, backup.runtimeName);
        if (
          restoredIdentity?.expected_runtime_id !== backup.runtimeId ||
          parseRuntimeContainerState(restored, backup.runtimeName || id) !== 'running'
        ) {
          throw new Error(`Restored running workload identity for ${id} could not be verified.`);
        }
      } else if (restoredState !== 'stopped') {
        throw new Error(`Restored stopped workload state for ${id} could not be verified.`);
      }
      // Clear the saved rename flag only after the original runtime identity and expected
      // running/stopped state have been observed in a fresh inventory.
      backup.renamed = false;
    } catch (error) {
      errors.push(`${id} original workload: ${errorMessage(error, 'restore failed')}`);
    }
  }
  return errors;
}

async function reconcileComposeWorkloads(
  plan,
  launcherUrls,
  selectedRemovals = new Set(),
  removalConfirmation = '',
  proxyConfigurations = new Map(),
  onMigrationProgress = () => {},
  composeDocument = null,
) {
  const runtimePlugin = runtimePluginId(plan.runtime);
  for (const item of plan.actions) {
    if (item.action === 'create' && !item.app) {
      launcherUrls.set(item.id, validateComposeLauncherUrl(launcherUrls.get(item.id), item.id));
    } else if (item.app && launcherUrls.has(item.id)) {
      item.nextApp = composeLauncherUpdate(item, launcherUrls.get(item.id));
    }
  }
  const confirmation = `REMOVE COMPOSE WORKLOADS ${plan.prefix}`;
  if (selectedRemovals.size && removalConfirmation !== confirmation) {
    throw new Error(`Confirm deletions by entering ${confirmation}.`);
  }
  const { existingNetworks, missingNetworks, sharedMigrations, proxyStateSnapshot } =
    await preflightComposeReconciliation(
      plan,
      selectedRemovals,
      proxyConfigurations,
      onMigrationProgress,
    );
  const migrations = plan.actions.flatMap((item) =>
    item.action === 'update'
      ? managedVolumeRootMigrations(
          item.previous?.package?.deployment?.volumes || [],
          item.next?.package?.deployment?.volumes || [],
        )
          .filter((migration) => !migration.shared_scope)
          .map((migration) => ({ ...migration, id: item.id }))
      : [],
  );
  if ((migrations.length || sharedMigrations.length) && !visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core before moving a Compose volume.');
  }
  const sharedCopies = sharedMigrations.map((migration) => ({
    runtime: plan.runtime,
    container: migration.stack_id,
    shared_scope: migration.shared_scope,
    volume: migration.name,
    source_root: migration.source_root,
    target_root: migration.target_root,
    compression: migration.compression || undefined,
    confirmation: `COPY MANAGED VOLUME ${migration.stack_id}/${migration.name} FROM ${migration.source_root} TO ${migration.target_root} SHARED SCOPE ${migration.shared_scope}`,
  }));
  if (migrations.length || sharedMigrations.length) {
    onMigrationProgress(
      `Preflight passed for ${migrations.length + sharedMigrations.length} managed volume migration(s). Confirm administrator access before any network or workload changes.`,
    );
    await confirmAdministratorElevation();
    onMigrationProgress(
      `Administrator access confirmed. ${migrations.length} volume(s) will be copied; source data will be retained.`,
    );
  }
  const createdNetworks = [];
  const applied = [];
  const migratedSharedKeys = new Set();
  const sharedCopyReceipts = [];
  const sharedCopyAttempts = [];
  const privateVolumeTransaction = {
    backups: new Map(),
    copyAttempted: [],
    receipts: [],
  };
  // Shared volume moves stop all readers as one stack transaction. Keep the full runtime ID for
  // each stopped consumer and update it whenever a replacement gets created; name-only starts
  // could otherwise wake a same-name container installed by another actor during the move.
  const stoppedSharedConsumers = new Map();
  // Journal the original identity immutably. Runtime rollback bookkeeping above may switch to a
  // replacement identity after apply begins, but staging recovery must retain the pre-migration ID.
  const journalStoppedConsumers = new Map();
  let stackWriteAttempted = false;
  const nextStack = composeStackAfterSelectedRemovals(plan.nextStack, selectedRemovals);
  const proxyPlans = plan.actions
    .flatMap((item) => [
      ...(item.proxyPlan || []).map((route) => ({
        id: route.next?.id || route.previous?.id,
        next: route.next,
      })),
      ...(item.proxyCreatePlan || []).map((publication) => ({
        id: publication.id,
        next: item.proxyExposurePlan?.some((exposure) => exposure.publication_id === publication.id)
          ? { ...publication, mode: 'external_tls' }
          : publication,
      })),
    ])
    .concat(
      plan.removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || []).map((route) => ({
            id: route.previous?.id || route.next?.id,
            next: null,
          })),
        ),
    );
  const exposurePlans = plan.actions
    .flatMap((item) =>
      (item.proxyExposurePlan || []).map((exposure) => ({ id: exposure.id, next: exposure })),
    )
    .concat(
      plan.removalCandidates
        .filter((item) => selectedRemovals.has(item.id))
        .flatMap((item) =>
          (item.proxyPlan || [])
            .filter((route) => route.exposure)
            .map((route) => ({ id: route.exposure.id, next: null })),
        ),
    );
  const proxyRoutesBefore = composeProxySnapshot(
    proxyStateSnapshot?.routes || [],
    composeProxyRouteSnapshot,
  );
  const proxyExposuresBefore = composeProxySnapshot(
    proxyStateSnapshot?.exposures || [],
    composeExposureSnapshot,
  );
  const proxyRoutesAfterById = new Map(proxyRoutesBefore.map((route) => [route.id, route]));
  for (const route of proxyPlans) {
    if (!route.id) continue;
    if (route.next) proxyRoutesAfterById.set(route.id, composeProxyRouteSnapshot(route.next));
    else proxyRoutesAfterById.delete(route.id);
  }
  const proxyExposuresAfterById = new Map(
    proxyExposuresBefore.map((exposure) => [exposure.id, exposure]),
  );
  for (const exposure of exposurePlans) {
    if (!exposure.id) continue;
    if (exposure.next)
      proxyExposuresAfterById.set(exposure.id, composeExposureSnapshot(exposure.next));
    else proxyExposuresAfterById.delete(exposure.id);
  }
  const proxyRoutesAfter = [...proxyRoutesAfterById.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
  const proxyExposuresAfter = [...proxyExposuresAfterById.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
  const hasProxyConfigurations =
    proxyConfigurations.size > 0 || proxyPlans.length > 0 || exposurePlans.length > 0;
  const hasRuntimeMutations =
    plan.actions.some((item) => item.action === 'create' || item.action === 'update') ||
    selectedRemovals.size > 0;
  const hasMutations =
    plan.actions.some((item) => item.action !== 'unchanged') ||
    selectedRemovals.size > 0 ||
    missingNetworks.length > 0 ||
    !stackMatches(plan.previousStack, nextStack) ||
    hasProxyConfigurations;
  let durableJournal = null;
  let applicationVerified = false;
  const checkpointMigration = async (phase = 'staging', cleanupPending = false) => {
    if (!durableJournal) return;
    const recovery = {
      private_backups: [...privateVolumeTransaction.backups].map(([id, backup]) => ({
        id,
        ...(backup.runtimeName ? { runtime_name: backup.runtimeName } : {}),
        backup_id: backup.backupId,
        runtime_id: backup.runtimeId,
        was_running: backup.wasRunning,
        stopped: Boolean(backup.stopped),
        renamed: Boolean(backup.renamed),
      })),
      private_copy_attempts: privateVolumeTransaction.copyAttempted.map((copy) => ({
        runtime: copy.runtime,
        container: copy.container,
        volume: copy.volume,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: copy.confirmation,
        compression: copy.compression || null,
        shared_scope: copy.shared_scope || null,
        stopped_container: copy.stopped_container || null,
      })),
      private_copy_receipts: privateVolumeTransaction.receipts,
      shared_copy_attempts: sharedCopyAttempts,
      shared_copy_receipts: sharedCopyReceipts,
      stopped_consumers: [...journalStoppedConsumers].map(([id, runtime_id]) => ({
        id,
        runtime_id,
        ...(plan.actions.find((item) => item.id === id)?.runtimeName
          ? { runtime_name: plan.actions.find((item) => item.id === id).runtimeName }
          : plan.removalCandidates.find((item) => item.id === id)?.runtimeName
            ? {
                runtime_name: plan.removalCandidates.find((item) => item.id === id).runtimeName,
              }
            : {}),
      })),
    };
    const expectedRevision = durableJournal.revision;
    try {
      durableJournal = await pluginOperation('apps.core', 'checkpoint_compose_migration', {
        id: durableJournal.id,
        expected_revision: expectedRevision,
        phase,
        ...(cleanupPending ? { cleanup_pending: true } : {}),
        recovery,
      });
    } catch (error) {
      // A response can be lost after SQLite commits. Confirm the identical revision before
      // retrying or allowing another external mutation.
      const journals = await pluginOperation('apps.core', 'list_compose_migrations', {}).catch(
        () => null,
      );
      const committed = Array.isArray(journals)
        ? journals.find(
            (journal) =>
              journal.id === durableJournal.id &&
              journal.revision === expectedRevision + 1 &&
              journal.phase === phase &&
              JSON.stringify(journal.recovery) === JSON.stringify(recovery),
          )
        : null;
      if (!committed) throw error;
      durableJournal = committed;
    }
  };
  if (hasMutations || migrations.length || sharedMigrations.length) {
    durableJournal = await pluginOperation('apps.core', 'begin_compose_migration', {
      stack_id: nextStack?.id || plan.prefix,
      runtime: plan.runtime,
      document: composeDocument || undefined,
      launcher_urls: Object.fromEntries(launcherUrls),
      display_names: Object.fromEntries(plan.actions.map((item) => [item.id, item.next.name])),
      selected_removals: [...selectedRemovals].sort(),
      removal_confirmation: removalConfirmation,
      has_proxy_configurations: hasProxyConfigurations,
      has_runtime_mutations: hasRuntimeMutations,
      expected_stack_checked: true,
      expected_stack: plan.previousStack || null,
      review_state: {
        base_stack: plan.previousStack || null,
        target_stack: nextStack || null,
        catalog_entries_before: [
          ...plan.actions.map((item) => item.previous).filter(Boolean),
          ...plan.removalCandidates
            .filter((item) => selectedRemovals.has(item.id))
            .map((item) => item.previous),
        ],
        catalog_entries_after: plan.actions.map((item) => item.next).filter(Boolean),
        proxy_routes_before: proxyRoutesBefore,
        proxy_routes_after: proxyRoutesAfter,
        proxy_exposures_before: proxyExposuresBefore,
        proxy_exposures_after: proxyExposuresAfter,
      },
    });
  }
  try {
    const knownNetworks = new Set(existingNetworks);
    for (const migration of sharedMigrations) {
      for (const consumer of migration.consumers) {
        if (!consumer.wasRunning || stoppedSharedConsumers.has(consumer.id)) continue;
        const consumerAction = plan.actions.find((item) => item.id === consumer.id);
        if (!consumerAction?.expectedRuntimeId || consumerAction.runtimeState !== 'running') {
          throw new Error(
            `Runtime identity for shared-volume consumer ${consumer.id} is unavailable; refusing to stop it.`,
          );
        }
        stoppedSharedConsumers.set(consumer.id, consumerAction.expectedRuntimeId);
        journalStoppedConsumers.set(consumer.id, consumerAction.expectedRuntimeId);
        await checkpointMigration('staging');
        await pluginOperation(runtimePlugin, 'stop', {
          ...runtimeTargetInput(consumer.id, consumerAction.runtimeName),
          expected_runtime_id: consumerAction.expectedRuntimeId,
          expected_runtime_state: 'running',
        });
      }
    }
    for (const [index, copy] of sharedCopies.entries()) {
      onMigrationProgress(
        `Copying shared stack volume ${copy.shared_scope}/${copy.volume} (${index + 1}/${sharedCopies.length})…`,
      );
      sharedCopyAttempts.push({
        runtime: copy.runtime,
        container: copy.container,
        volume: copy.volume,
        source_root: copy.source_root,
        target_root: copy.target_root,
        confirmation: copy.confirmation,
        compression: copy.compression || null,
        shared_scope: copy.shared_scope,
      });
      await checkpointMigration('staging');
      try {
        const result = await pluginOperation('storage.core', 'copy_managed_volume', copy);
        sharedCopyReceipts.push(managedVolumeCopyRollbackInput(copy, result));
        migratedSharedKeys.add(`${copy.shared_scope}\0${copy.volume}`);
        await checkpointMigration('staging');
      } catch (error) {
        const receipts = await pluginOperation('storage.core', 'list_managed_volume_copies', {
          container: copy.container,
        }).catch(() => []);
        const receipt = managedVolumeCopyReceiptsForIntent(receipts, copy)[0] || null;
        if (receipt) {
          sharedCopyReceipts.push(managedVolumeCopyRollbackInput(copy, receipt));
        }
        throw error;
      }
    }
    if (migrations.length) {
      await stageComposePrivateVolumeMigrations(
        plan,
        migrations,
        runtimePlugin,
        privateVolumeTransaction,
        onMigrationProgress,
        stoppedSharedConsumers,
        checkpointMigration,
      );
    }
    await checkpointMigration('applying');
    for (const id of missingNetworks) {
      try {
        await pluginOperation(runtimePlugin, 'ensure_network', { id });
        createdNetworks.push(id);
        knownNetworks.add(id);
      } catch (error) {
        const refreshed = parseRuntimeNetworkNamesStrict(
          await pluginOperation(runtimePlugin, 'list_networks', {}),
        );
        if (!refreshed.includes(id)) throw error;
        knownNetworks.add(id);
      }
    }
    for (const item of plan.actions) {
      if (item.action === 'unchanged') {
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
          applied.push(item);
        }
        continue;
      }
      if (item.action === 'create' || item.action === 'update') {
        for (const dependency of composeShouldWaitForDependencies(item)
          ? composeDependencyDefinitions(item.next.package?.deployment)
          : []) {
          const dependencyAction = plan.actions.find(
            (candidate) => candidate.id === dependency.service,
          );
          if (
            dependencyAction?.coordinatedPrivateMigration ||
            dependencyAction?.sharedMigrationMember
          ) {
            continue;
          }
          await waitForComposeDependency(
            runtimePlugin,
            dependency.service,
            dependency.condition,
            undefined,
            dependencyAction?.nextRuntimeName || dependencyAction?.runtimeName,
          );
        }
      }
      if (item.action === 'update') {
        await updateCatalogWorkloadWithRollback(
          item.previous,
          item.next,
          runtimePlugin,
          onMigrationProgress,
          {
            stackSharedMigration: true,
            migratedSharedKeys,
            expectedRuntimeId: item.coordinatedPrivateMigration ? null : item.expectedRuntimeId,
            expectedRuntimeAbsent: item.coordinatedPrivateMigration,
            captureRuntimeIdentity: item.coordinatedPrivateMigration,
            preMigratedVolumeNames: migrations
              .filter((migration) => migration.id === item.id)
              .map((migration) => migration.name),
            // The stack transaction already quiesced every shared-volume consumer. This
            // replacement remains stopped until the entire stack is coherent and the parent
            // transaction starts the current runtime IDs together.
            expectedRuntimeState: item.coordinatedPrivateMigration
              ? null
              : item.sharedMigrationMember
                ? 'stopped'
                : item.runtimeState,
            onReplacementRuntimeId: (runtimeId) => {
              item.appliedRuntimeId = runtimeId;
              if (item.sharedMigrationMember && stoppedSharedConsumers.has(item.id)) {
                stoppedSharedConsumers.set(item.id, runtimeId);
              }
            },
          },
        );
        applied.push(item);
        if (item.proxyPlan?.length) {
          // Updating a Compose host port changes the reverse proxy's upstream target. Stage the
          // rollback before dispatch because the provider may reload even if its response is lost.
          item.proxyPlanApplied = true;
          await applyCatalogProxyRoutePlan(item.proxyPlan);
        }
        await applyComposeLauncherUpdate(item);
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
        }
        continue;
      }
      if (item.action === 'catalog') {
        await upsertComposeCatalogAndConfirm(item.next);
        applied.push(item);
        await applyComposeLauncherUpdate(item);
        if (proxyConfigurations.get(item.id)?.enabled) {
          await applyComposeProxyPlan(item.proxyCreatePlan, item.proxyExposurePlan);
          item.proxyCreateApplied = true;
        }
        continue;
      }
      await createComposeWorkload(
        item,
        runtimePlugin,
        launcherUrls.get(item.id),
        item.proxyCreatePlan || [],
        item.proxyExposurePlan || [],
      );
      applied.push(item);
      await applyComposeLauncherUpdate(item);
      if (item.proxyPlan?.length) {
        await applyCatalogProxyRoutePlan(item.proxyPlan);
        item.proxyPlanApplied = true;
      }
    }
    for (const candidate of plan.removalCandidates.filter((item) =>
      selectedRemovals.has(item.id),
    )) {
      await retireComposeWorkload(candidate, runtimePlugin);
      applied.push({ action: 'remove', ...candidate });
    }
    await verifyComposeLauncherUpdates(plan);
    if (nextStack && JSON.stringify(plan.previousStack) !== JSON.stringify(nextStack)) {
      stackWriteAttempted = true;
      try {
        await pluginOperation('apps.core', 'upsert_stack', nextStack);
      } catch (error) {
        const stacks = await pluginOperation('apps.core', 'list_stacks', {});
        if (!Array.isArray(stacks) || !stacks.some((stack) => stackMatches(stack, nextStack))) {
          throw error;
        }
      }
    }
    await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals, {
      allowStoppedMigrationMembers: true,
    });
    const stagedConsumerIds = new Set([
      ...stoppedSharedConsumers.keys(),
      ...privateVolumeTransaction.backups.keys(),
    ]);
    for (const item of plan.actions) {
      for (const dependency of composeShouldWaitForDependencies(item)
        ? composeDependencyDefinitions(item.next.package?.deployment)
        : []) {
        if (!stagedConsumerIds.has(dependency.service)) continue;
        await waitForComposeDependency(runtimePlugin, dependency.service, dependency.condition);
      }
      const backup = privateVolumeTransaction.backups.get(item.id);
      const expectedRuntimeId =
        stoppedSharedConsumers.get(item.id) || (backup?.wasRunning ? item.appliedRuntimeId : null);
      if (!expectedRuntimeId) continue;
      if (backup && expectedRuntimeId !== item.appliedRuntimeId) {
        throw new Error(`Replacement runtime identity for ${item.id} could not be verified.`);
      }
      await pluginOperation(runtimePlugin, 'start', {
        ...runtimeTargetInput(item.id, item.nextRuntimeName || item.runtimeName),
        expected_runtime_id: expectedRuntimeId,
        expected_runtime_state: 'stopped',
      });
      if (backup) backup.replacementStarted = true;
    }
    await verifyComposeReconciliationApplied(plan, pluginOperation, selectedRemovals);
    applicationVerified = true;
    // The stack, catalog, launchers, and replacement workloads are now verified as one
    // committed state. Persist this boundary before deleting rollback workloads so an interrupted
    // cleanup can be retried without replaying or undoing the active stack.
    if (privateVolumeTransaction.backups.size) {
      await checkpointMigration('applying', true);
    }
    const cleanupPending = [];
    for (const [id, backup] of privateVolumeTransaction.backups) {
      try {
        await pluginOperation(runtimePlugin, 'remove', {
          ...runtimeTargetInput(id, backup.backupId),
          expected_runtime_id: backup.runtimeId,
          expected_runtime_state: 'stopped',
        });
        backup.renamed = false;
        await checkpointMigration('applying', true);
      } catch (cleanupError) {
        cleanupPending.push(backup.backupId);
        onMigrationProgress(
          `The stack is active, but stopped rollback workload ${backup.backupId} needs cleanup: ${errorMessage(cleanupError, 'runtime cleanup failed')}.`,
        );
      }
    }
    if (!cleanupPending.length) await checkpointMigration('committed');
    return {
      created: plan.actions.filter((item) => item.action === 'create').length,
      updated: plan.actions.filter((item) => item.action === 'update').length,
      unchanged: plan.actions.filter((item) => item.action === 'unchanged').length,
      cleanupPending,
      preservedVolumes: plan.actions.reduce((count, item) => {
        if (!item.previous?.package) return count;
        const previous = item.previous.package.deployment?.volumes || [];
        const declared = new Set(
          item.next.package.deployment?.volumes?.map((volume) => volume.name) || [],
        );
        return count + previous.filter((volume) => !declared.has(volume.name)).length;
      }, 0),
    };
  } catch (error) {
    if (applicationVerified) {
      throw new Error(
        `Compose changes are active and verified, but rollback cleanup could not be checkpointed: ${errorMessage(error, 'journal update failed')}. Review the migration journal before retrying.`,
      );
    }
    const rollbackErrors = [];
    for (const [id, expectedRuntimeId] of stoppedSharedConsumers) {
      const item = plan.actions.find((candidate) => candidate.id === id);
      if (item?.appliedRuntimeId !== expectedRuntimeId) continue;
      try {
        const inventory = await pluginOperation(runtimePlugin, 'list', {});
        const identity = runtimeContainerIdentityForWorkload(inventory, id);
        if (identity?.expected_runtime_id !== expectedRuntimeId) continue;
        if (parseRuntimeContainerState(inventory, id) === 'running') {
          await pluginOperation(runtimePlugin, 'stop', {
            id,
            expected_runtime_id: expectedRuntimeId,
            expected_runtime_state: 'running',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(
          `${id} replacement stop: ${errorMessage(rollbackError, 'could not quiesce replacement before rollback')}`,
        );
      }
    }
    if (stackWriteAttempted) {
      try {
        await compensateComposeStackWrite(plan, pluginOperation);
      } catch (rollbackError) {
        rollbackErrors.push(
          `stack ${plan.nextStack?.id || plan.previousStack?.id}: ${errorMessage(rollbackError, 'restore failed')}`,
        );
      }
    }
    for (const item of [...applied].reverse()) {
      if (item.proxyPlanApplied && item.action === 'update') {
        try {
          await applyCatalogProxyRoutePlan(
            item.proxyPlan.map((route) => ({
              ...route,
              previous: route.next,
              next: route.previous,
            })),
          );
          item.proxyPlanApplied = false;
        } catch (rollbackError) {
          rollbackErrors.push(
            `${item.id} proxy route: ${errorMessage(rollbackError, 'route restoration failed')}`,
          );
        }
      }
      try {
        if (item.proxyCreateApplied) {
          await removeComposeProxyPublications(
            item.proxyCreatePlan || [],
            item.proxyExposurePlan || [],
          );
          item.proxyCreateApplied = false;
        }
      } catch (rollbackError) {
        rollbackErrors.push(`${item.id} proxy: ${errorMessage(rollbackError, 'rollback failed')}`);
      }
      try {
        if (item.action === 'update') {
          if (item.coordinatedPrivateMigration) {
            const inventory = await pluginOperation(runtimePlugin, 'list', {});
            const identity = runtimeContainerIdentityForWorkload(inventory, item.id);
            const currentId = identity?.expected_runtime_id;
            if (currentId && currentId !== item.appliedRuntimeId) {
              throw new Error(
                `Replacement runtime identity for ${item.id} changed during rollback.`,
              );
            }
            if (currentId) {
              const currentState = parseRuntimeContainerState(inventory, item.id);
              if (currentState === 'running') {
                await pluginOperation(runtimePlugin, 'stop', {
                  id: item.id,
                  expected_runtime_id: currentId,
                  expected_runtime_state: 'running',
                });
              }
              await pluginOperation(runtimePlugin, 'remove', {
                id: item.id,
                expected_runtime_id: currentId,
                expected_runtime_state: 'stopped',
              });
            }
            await upsertComposeCatalogAndConfirm(item.previous);
          } else {
            await updateCatalogWorkloadWithRollback(
              item.next,
              item.previous,
              runtimePlugin,
              () => {},
              {
                stackSharedMigration: true,
                migratedSharedKeys,
                expectedRuntimeId: item.appliedRuntimeId,
                expectedRuntimeState: item.sharedMigrationMember ? 'stopped' : item.runtimeState,
                onReplacementRuntimeId: (runtimeId) => {
                  if (item.sharedMigrationMember && stoppedSharedConsumers.has(item.id)) {
                    stoppedSharedConsumers.set(item.id, runtimeId);
                  }
                },
              },
            );
          }
        } else if (item.action === 'catalog') {
          await upsertComposeCatalogAndConfirm(item.previous);
        } else if (item.action === 'create') {
          await rollbackComposeCreateWorkload(item, runtimePlugin);
        } else if (item.action === 'remove') {
          await restoreComposeWorkload(item, runtimePlugin);
        }
      } catch (rollbackError) {
        rollbackErrors.push(
          `${item.id} workload: ${errorMessage(rollbackError, 'rollback failed')}`,
        );
      }
      try {
        await restoreComposeLauncherUpdate(item);
      } catch (rollbackError) {
        rollbackErrors.push(
          `${item.id} launcher: ${errorMessage(rollbackError, 'restore failed')}`,
        );
      }
    }
    rollbackErrors.push(
      ...(await rollbackComposePrivateVolumeMigrations(privateVolumeTransaction, runtimePlugin)),
    );
    for (const id of privateVolumeTransaction.backups.keys()) {
      stoppedSharedConsumers.delete(id);
    }
    for (const receipt of [...sharedCopyReceipts].reverse()) {
      try {
        await pluginOperation('storage.core', 'rollback_managed_volume_copy', receipt);
      } catch (rollbackError) {
        rollbackErrors.push(
          `shared volume ${receipt.shared_scope}/${receipt.volume}: ${errorMessage(rollbackError, 'copy rollback failed')}`,
        );
      }
    }
    for (const [id, expectedRuntimeId] of stoppedSharedConsumers) {
      try {
        await pluginOperation(runtimePlugin, 'start', {
          id,
          expected_runtime_id: expectedRuntimeId,
          expected_runtime_state: 'stopped',
        });
      } catch (rollbackError) {
        rollbackErrors.push(
          `${id} restart: ${errorMessage(rollbackError, 'workload restart failed')}`,
        );
      }
    }
    for (const id of [...createdNetworks].reverse()) {
      try {
        await pluginOperation(runtimePlugin, 'remove_network', { id });
      } catch (rollbackError) {
        rollbackErrors.push(`network ${id}: ${errorMessage(rollbackError, 'cleanup failed')}`);
      }
    }
    if (rollbackErrors.length) {
      // Once application/proxy changes began, the storage-only recovery action is no longer
      // sufficient. Leave the phase at applying so the UI requires a full operator review.
      const recoveryPhase = durableJournal?.phase === 'applying' ? 'applying' : 'needs_attention';
      await checkpointMigration(recoveryPhase).catch((journalError) => {
        rollbackErrors.push(
          `migration journal: ${errorMessage(journalError, 'could not persist recovery status')}`,
        );
      });
      throw new Error(
        `${errorMessage(error, 'Compose reconciliation failed.')} Rollback was incomplete: ${rollbackErrors.join('; ')}. Inspect the listed workloads and networks before retrying.`,
      );
    }
    await checkpointMigration('rolled_back');
    throw error;
  }
}

async function removeComposeProxyPublications(publications, exposures = []) {
  if (!publications.length && !exposures.length) return;
  const errors = [];
  const removedExposureIds = new Set();
  for (const exposure of [...exposures].reverse()) {
    try {
      const current = await pluginOperation('network.external-exposure', 'list', {});
      if (!Array.isArray(current)) throw new Error('invalid external exposure list');
      if (!current.some((item) => item?.id === exposure.id)) {
        removedExposureIds.add(exposure.id);
        continue;
      }
      await pluginOperation('network.external-exposure', 'disable', { id: exposure.id });
      await pluginOperation('network.external-exposure', 'remove', { id: exposure.id });
      removedExposureIds.add(exposure.id);
    } catch (error) {
      errors.push(`exposure ${exposure.id}: ${errorMessage(error, 'disable or cleanup failed')}`);
    }
  }
  const safePublications = publications.filter(
    (publication) =>
      !exposures.some((exposure) => exposure.publication_id === publication.id) ||
      removedExposureIds.has(publication.id),
  );
  const providers = new Set(safePublications.map((publication) => publication.provider_id));
  for (const publication of [...safePublications].reverse()) {
    try {
      await pluginOperation('vpn.reverse-proxy', 'remove', { id: publication.id });
    } catch (error) {
      try {
        const current = await pluginOperation('vpn.reverse-proxy', 'list', {});
        if (!Array.isArray(current) || current.some((route) => route?.id === publication.id)) {
          throw error;
        }
      } catch (confirmationError) {
        errors.push(
          `route ${publication.id}: ${errorMessage(confirmationError, 'could not confirm removal')}`,
        );
      }
    }
  }
  for (const providerId of providers) {
    try {
      await pluginOperation(providerId, 'apply', {});
    } catch (error) {
      errors.push(`${providerId}: ${errorMessage(error, 'provider reload failed')}`);
    }
  }
  if (errors.length) throw new Error(errors.join('; '));
}

function composeProxyRouteSnapshot(route) {
  return {
    id: route?.id,
    app_id: route?.app_id,
    provider_id: route?.provider_id ?? null,
    hostname: route?.hostname,
    bind_address: route?.bind_address,
    upstream_port: route?.upstream_port,
    mode: route?.mode,
  };
}

function composeExposureSnapshot(exposure) {
  return {
    id: exposure?.id,
    publication_id: exposure?.publication_id,
    hostname: exposure?.hostname,
    public_address: exposure?.public_address,
    proxy_address: exposure?.proxy_address,
    vpn_bind_address: exposure?.vpn_bind_address ?? null,
    external_port: exposure?.external_port,
    proxy_port: exposure?.proxy_port,
    protocol: exposure?.protocol,
  };
}

function composeProxySnapshot(items, project) {
  return items.map(project).sort((left, right) => left.id.localeCompare(right.id));
}

async function reconcileLostComposeProxyResponse(publications, exposures, appId) {
  try {
    const [routes, allExposures, recovery] = await Promise.all([
      pluginOperation('vpn.reverse-proxy', 'list', {}),
      pluginOperation('network.external-exposure', 'list', {}),
      pluginOperation('network.external-exposure', 'list_compose_recoveries', {}),
    ]);
    if (recovery?.pending) {
      const error = new Error(
        'Compose proxy state is awaiting provider recovery; inspect the external exposure recovery before retrying.',
      );
      error.composeProxyReconciliationUncertain = true;
      throw error;
    }
    const appRoutes = Array.isArray(routes)
      ? routes.filter((route) => route?.app_id === appId)
      : null;
    const publicationIds = new Set(publications.map((publication) => publication.id));
    const appExposures = Array.isArray(allExposures)
      ? allExposures.filter((exposure) => publicationIds.has(exposure?.publication_id))
      : null;
    const routesMatch =
      appRoutes &&
      JSON.stringify(composeProxySnapshot(appRoutes, composeProxyRouteSnapshot)) ===
        JSON.stringify(composeProxySnapshot(publications, composeProxyRouteSnapshot));
    const exposuresMatch =
      appExposures &&
      JSON.stringify(composeProxySnapshot(appExposures, composeExposureSnapshot)) ===
        JSON.stringify(composeProxySnapshot(exposures, composeExposureSnapshot));
    return routesMatch && exposuresMatch;
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    const uncertain = new Error(
      `Could not confirm whether the Compose proxy request completed: ${errorMessage(error, 'reconciliation query failed')}. Inspect the proxy and external exposure state before retrying.`,
    );
    uncertain.composeProxyReconciliationUncertain = true;
    throw uncertain;
  }
}

async function applyComposeProxyPlan(publications = [], exposures = []) {
  if (!publications.length && !exposures.length) return;
  const attemptedPublications = [];
  const attemptedExposures = [];
  // When the coordinator is installed, route-only Compose publications also use its
  // compare-and-swap transaction and recovery journal. Direct writes remain a compatibility
  // path only for systems that have not installed network.external-exposure.
  const coordinated =
    exposures.length > 0 ||
    (publications.length > 0 &&
      typeof visiblePluginIds !== 'undefined' &&
      visiblePluginIds?.has('network.external-exposure'));
  const appId = publications[0]?.app_id;
  if (coordinated && (!appId || publications.some((publication) => publication.app_id !== appId))) {
    throw new Error('A Compose proxy reconciliation must target exactly one application.');
  }
  try {
    if (coordinated) {
      try {
        await pluginOperation('network.external-exposure', 'replace_compose_state', {
          app_id: appId,
          expected_publications: [],
          publications,
          expected_exposures: [],
          exposures,
        });
      } catch (error) {
        if (await reconcileLostComposeProxyResponse(publications, exposures, appId)) return;
        throw error;
      }
      return;
    } else {
      for (const publication of publications) {
        attemptedPublications.push(publication);
        await pluginOperation('vpn.reverse-proxy', 'upsert', publication);
      }
    }
    for (const exposure of exposures) {
      if (!coordinated) {
        attemptedExposures.push(exposure);
        await pluginOperation('network.external-exposure', 'upsert', exposure);
      }
      await pluginOperation('network.external-exposure', 'apply', { id: exposure.id });
    }
    const exposureProviderIds = new Set(
      exposures
        .map(
          (exposure) =>
            publications.find((publication) => publication.id === exposure.publication_id)
              ?.provider_id,
        )
        .filter(Boolean),
    );
    for (const providerId of new Set(publications.map((item) => item.provider_id))) {
      if (!exposureProviderIds.has(providerId)) await pluginOperation(providerId, 'apply', {});
    }
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    if (coordinated) throw error;
    try {
      await removeComposeProxyPublications(attemptedPublications, attemptedExposures);
    } catch (rollbackError) {
      throw new Error(
        `${errorMessage(error, 'Could not apply Compose proxy routes.')} Route rollback was incomplete: ${errorMessage(rollbackError, 'inspect proxy publications before retrying')}.`,
      );
    }
    throw error;
  }
}

async function createComposeWorkload(
  item,
  runtimePlugin,
  launcherUrl,
  proxyPublications = [],
  proxyExposureIntents = [],
) {
  delete item.createdRuntimeId;
  launcherUrl = item.app?.url || validateComposeLauncherUrl(launcherUrl, item.id);
  const appEntry = item.app || {
    id: item.id,
    name: item.next.name,
    url: launcherUrl,
    embed_url: null,
    icon: null,
    enabled: true,
  };
  await pluginOperation(runtimePlugin, 'pull_image', { image: item.next.package.image });
  try {
    const runtimeIdentity = await createCatalogWorkload(
      runtimePlugin,
      item.next,
      item.next.package.image,
      false,
      {
        captureRuntimeIdentity: true,
        onRuntimeIdentity: (identity) => {
          item.createdRuntimeId = identity.expected_runtime_id;
        },
      },
    );
    if (!runtimeIdentity?.expected_runtime_id) {
      throw new Error(`Runtime identity for created workload ${item.id} is unavailable.`);
    }
    await pluginOperation('apps.core', 'upsert', appEntry);
    await pluginOperation('apps.core', 'upsert_catalog', item.next);
    await pluginOperation(runtimePlugin, 'start', {
      ...runtimeTargetInput(item.id, item.nextRuntimeName),
      expected_runtime_id: runtimeIdentity.expected_runtime_id,
      expected_runtime_state: 'stopped',
    });
    await applyComposeProxyPlan(proxyPublications, proxyExposureIntents);
  } catch (error) {
    if (error?.composeProxyReconciliationUncertain) throw error;
    const rollbackErrors = [];
    try {
      await rollbackComposeCreateWorkload(item, runtimePlugin);
    } catch (rollbackError) {
      rollbackErrors.push(errorMessage(rollbackError, 'workload restoration failed'));
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not create Compose workload.')} Cleanup failed: ${rollbackErrors.join('; ')}.`,
      );
    }
    throw error;
  }
}

async function rollbackComposeCreateWorkload(item, runtimePlugin) {
  const errors = [];
  if (item.proxyPlanApplied) {
    try {
      await applyCatalogProxyRoutePlan(
        item.proxyPlan.map((route) => ({
          ...route,
          previous: route.next,
          next: route.previous,
        })),
      );
    } catch (error) {
      errors.push(`proxy update: ${errorMessage(error, 'previous route restoration failed')}`);
    }
  }
  try {
    await removeComposeProxyPublications(item.proxyCreatePlan || [], item.proxyExposurePlan || []);
  } catch (error) {
    errors.push(`proxy: ${errorMessage(error, 'new route cleanup failed')}`);
  }
  try {
    const inventory = await pluginOperation(runtimePlugin, 'list', {});
    const runtimeName = item.nextRuntimeName || item.runtimeName;
    if (runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)) {
      const candidate = runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName);
      if (!item.createdRuntimeId || !candidate) {
        throw new Error(
          `Could not establish the identity created for ${item.id}; leaving the runtime instance untouched.`,
        );
      }
      if (candidate.expected_runtime_id !== item.createdRuntimeId) {
        throw new Error(
          `Runtime identity for ${item.id} changed during rollback; leaving the replacement untouched.`,
        );
      }
      const state = parseRuntimeContainerState(inventory, runtimeName || item.id);
      if (state === 'running') {
        await pluginOperation(runtimePlugin, 'stop', {
          ...runtimeTargetInput(item.id, runtimeName),
          expected_runtime_id: item.createdRuntimeId,
          expected_runtime_state: 'running',
        });
      }
      await pluginOperation(runtimePlugin, 'remove', {
        ...runtimeTargetInput(item.id, runtimeName),
        expected_runtime_id: item.createdRuntimeId,
        expected_runtime_state: 'stopped',
      });
    }
  } catch (error) {
    errors.push(`runtime: ${errorMessage(error, 'candidate cleanup failed')}`);
  }
  try {
    const apps = await pluginOperation('apps.core', 'list', {});
    const current = Array.isArray(apps) && apps.find((app) => app?.id === item.id);
    if (item.app) {
      await pluginOperation('apps.core', 'upsert', item.app);
    } else if (current) {
      await pluginOperation('apps.core', 'remove', { id: item.id });
    }
  } catch (error) {
    errors.push(`launcher: ${errorMessage(error, 'launcher restoration failed')}`);
  }
  try {
    const catalog = await pluginOperation('apps.core', 'list_catalog', {});
    const current = Array.isArray(catalog) && catalog.find((entry) => entry?.id === item.id);
    if (item.previous) {
      await pluginOperation('apps.core', 'upsert_catalog', item.previous);
    } else if (current) {
      await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
    }
  } catch (error) {
    errors.push(`catalog: ${errorMessage(error, 'catalog restoration failed')}`);
  }
  if (errors.length) throw new Error(errors.join('; '));
}

async function retireComposeWorkload(item, runtimePlugin) {
  const proxyPlan = item.proxyPlan || [];
  const removedRoutes = [];
  let runtimeRemoved = false;
  let metadataRetired = false;
  let catalogRemoved = false;
  try {
    // Remove proxy routes before stopping the workload. The route helper reapplies each
    // configured provider and compensates its own partial failures.
    if (proxyPlan.length) {
      // A provider can commit a route removal and then lose its response. Stage the complete
      // plan before dispatch so the outer transaction can retry restoration if the helper's
      // own compensation also fails.
      removedRoutes.push(...proxyPlan);
      await removeAppProxyRoutePlan(proxyPlan);
    }
    if (item.runtimePresent) {
      const removal = await removeRuntimeWorkloadWithCompensation(
        runtimePlugin,
        item.id,
        pluginOperation,
        item.expectedRuntimeId,
        item.state,
      );
      runtimeRemoved = removal.removed;
    }
    if (item.app || item.memberships.length) {
      try {
        await pluginOperation('apps.core', 'retire_workload', { id: item.id });
      } catch (error) {
        const [apps, stacks] = await Promise.all([
          pluginOperation('apps.core', 'list', {}),
          pluginOperation('apps.core', 'list_stacks', {}),
        ]);
        if (!composeRetirementMetadataIsAbsent(apps, stacks, item.id)) throw error;
      }
      metadataRetired = true;
    }
    try {
      await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
    } catch (error) {
      const catalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (!Array.isArray(catalog) || catalog.some((entry) => entry.id === item.id)) throw error;
    }
    catalogRemoved = true;
  } catch (error) {
    const rollbackErrors = [];
    try {
      const currentCatalog = await pluginOperation('apps.core', 'list_catalog', {});
      if (catalogRemoved || !currentCatalog.some((entry) => entry.id === item.id)) {
        await pluginOperation('apps.core', 'upsert_catalog', item.previous);
      }
    } catch (rollbackError) {
      rollbackErrors.push(`catalog: ${errorMessage(rollbackError, 'restore failed')}`);
    }
    if (runtimeRemoved) {
      try {
        const restoredIdentity = await createCatalogWorkload(
          runtimePlugin,
          item.previous,
          item.previous.package.image,
          false,
          { captureRuntimeIdentity: true },
        );
        if (item.state === 'running') {
          await pluginOperation(runtimePlugin, 'start', {
            id: item.id,
            expected_runtime_id: restoredIdentity.expected_runtime_id,
            expected_runtime_state: 'stopped',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(`runtime ${item.id}: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    } else if (item.runtimePresent && item.state === 'running') {
      try {
        const inventory = await pluginOperation(runtimePlugin, 'list', {});
        if (
          parseRuntimeContainerNames(inventory).includes(item.id) &&
          parseRuntimeContainerState(inventory, item.id) !== 'running'
        ) {
          await pluginOperation(runtimePlugin, 'start', {
            id: item.id,
            expected_runtime_id: item.expectedRuntimeId,
            expected_runtime_state: 'stopped',
          });
        }
      } catch (rollbackError) {
        rollbackErrors.push(`runtime ${item.id}: ${errorMessage(rollbackError, 'restart failed')}`);
      }
    }
    if (metadataRetired) {
      try {
        if (item.app) await pluginOperation('apps.core', 'upsert', item.app);
        for (const stack of item.memberships) {
          await pluginOperation('apps.core', 'upsert_stack', stack);
        }
      } catch (rollbackError) {
        rollbackErrors.push(`launcher or stack: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    }
    if (removedRoutes.length) {
      try {
        await restoreAppProxyRoutePlan(removedRoutes);
      } catch (rollbackError) {
        rollbackErrors.push(`proxy routes: ${errorMessage(rollbackError, 'restore failed')}`);
      }
    }
    if (rollbackErrors.length) {
      throw new Error(
        `${errorMessage(error, 'Could not remove Compose workload.')} Rollback was incomplete: ${rollbackErrors.join('; ')}.`,
      );
    }
    throw error;
  }
}

function composeRetirementMetadataIsAbsent(apps, stacks, workloadId) {
  return (
    Array.isArray(apps) &&
    !apps.some((app) => app?.id === workloadId) &&
    Array.isArray(stacks) &&
    !stacks.some((stack) => Array.isArray(stack?.app_ids) && stack.app_ids.includes(workloadId))
  );
}

async function restoreComposeWorkload(item, runtimePlugin) {
  const errors = [];
  try {
    await pluginOperation('apps.core', 'upsert_catalog', item.previous);
  } catch (error) {
    errors.push(`catalog: ${errorMessage(error, 'restore failed')}`);
  }
  if (item.runtimePresent) {
    try {
      const restoredIdentity = await createCatalogWorkload(
        runtimePlugin,
        item.previous,
        item.previous.package.image,
        false,
        { captureRuntimeIdentity: true },
      );
      if (item.state === 'running') {
        await pluginOperation(runtimePlugin, 'start', {
          ...runtimeTargetInput(
            item.id,
            runtimeNameForDeployment(item.previous.package?.deployment),
          ),
          expected_runtime_id: restoredIdentity.expected_runtime_id,
          expected_runtime_state: 'stopped',
        });
      }
    } catch (error) {
      errors.push(`runtime ${item.id}: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (item.app || item.memberships.length) {
    try {
      if (item.app) await pluginOperation('apps.core', 'upsert', item.app);
      for (const stack of item.memberships) {
        await pluginOperation('apps.core', 'upsert_stack', stack);
      }
    } catch (error) {
      errors.push(`launcher or stack: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (item.proxyPlan?.length) {
    try {
      await restoreAppProxyRoutePlan(item.proxyPlan || []);
    } catch (error) {
      errors.push(`proxy routes: ${errorMessage(error, 'restore failed')}`);
    }
  }
  if (errors.length) throw new Error(errors.join('; '));
}

async function removeComposeWorkload(item, runtimePlugin) {
  try {
    await removeComposeProxyPublications(item.proxyCreatePlan || [], item.proxyExposurePlan || []);
  } catch (error) {
    throw new Error(
      `Workload cleanup was stopped because its proxy or DNS exposure could not be disabled safely: ${errorMessage(error, 'cleanup failed')}.`,
    );
  }
  const inventory = await pluginOperation(runtimePlugin, 'list', {});
  const runtimeName =
    item.runtimeName || runtimeNameForDeployment(item.previous?.package?.deployment);
  if (runtimeContainerIdentityForWorkload(inventory, item.id, runtimeName)) {
    const target = runtimeTargetInput(item.id, runtimeName);
    await pluginOperation(runtimePlugin, 'stop', target).catch(() => {});
    await pluginOperation(runtimePlugin, 'remove', target);
  }
  const apps = await pluginOperation('apps.core', 'list', {});
  if (Array.isArray(apps) && apps.some((app) => app?.id === item.id)) {
    await pluginOperation('apps.core', 'remove', { id: item.id });
  }
  const catalog = await pluginOperation('apps.core', 'list_catalog', {});
  const current = Array.isArray(catalog) && catalog.find((entry) => entry?.id === item.id);
  if (current) {
    if (item.previous) await pluginOperation('apps.core', 'upsert_catalog', item.previous);
    else await pluginOperation('apps.core', 'remove_catalog', { id: item.id });
  }
}

function installedStackComposeChangeSummary(item) {
  const previous = item.previous?.package?.deployment || {};
  const next = item.next?.package?.deployment || {};
  const changes = [];
  if (item.previous?.description !== item.next?.description) {
    changes.push(
      `Description: ${item.previous?.description || 'none'} → ${item.next?.description || 'none'}`,
    );
  }
  if (item.previous?.package?.image !== item.next?.package?.image) {
    changes.push(
      `Image: ${item.previous?.package?.image || 'none'} → ${item.next?.package?.image || 'none'}`,
    );
  }
  const previousNetworks = [
    ...new Set((previous.networks || []).map((network) => network.name)),
  ].sort();
  const nextNetworks = [...new Set((next.networks || []).map((network) => network.name))].sort();
  if (JSON.stringify(previousNetworks) !== JSON.stringify(nextNetworks)) {
    changes.push(
      `Networks: ${previousNetworks.join(', ') || 'none'} → ${nextNetworks.join(', ') || 'none'}`,
    );
  }
  const previousPorts = previous.ports || [];
  const nextPorts = next.ports || [];
  if (JSON.stringify(previousPorts) !== JSON.stringify(nextPorts)) {
    changes.push(`Ports: ${JSON.stringify(previousPorts)} → ${JSON.stringify(nextPorts)}`);
  }
  const previousVolumes = previous.volumes || [];
  const nextVolumes = next.volumes || [];
  if (JSON.stringify(previousVolumes) !== JSON.stringify(nextVolumes)) {
    const oldByName = new Map(previousVolumes.map((volume) => [volume.name, volume]));
    for (const volume of nextVolumes) {
      const oldVolume = oldByName.get(volume.name);
      if (!oldVolume) {
        changes.push(`New managed volume: ${volume.name} at ${volume.mount_path}`);
        continue;
      }
      if ((oldVolume.storage_root || 'default') !== (volume.storage_root || 'default')) {
        changes.push(
          `Copy ${volume.name}: ${oldVolume.storage_root || 'default'} → ${volume.storage_root || 'default'}`,
        );
      }
      if (JSON.stringify(oldVolume) !== JSON.stringify(volume)) {
        changes.push(`Managed volume settings: ${volume.name}`);
      }
      oldByName.delete(volume.name);
    }
    if (oldByName.size) {
      changes.push(`Retained omitted volumes: ${[...oldByName.keys()].join(', ')}`);
    }
  }
  if (
    JSON.stringify(previous.secret_environment || []) !==
    JSON.stringify(next.secret_environment || [])
  ) {
    changes.push('SecretStore environment references changed');
  }
  if (JSON.stringify(previous.devices || []) !== JSON.stringify(next.devices || [])) {
    changes.push(
      `Requested host devices: ${JSON.stringify(previous.devices || [])} → ${JSON.stringify(next.devices || [])}`,
    );
  }
  if (item.proxyPlan?.length) {
    for (const route of item.proxyPlan) {
      if (JSON.stringify(route.previous) !== JSON.stringify(route.next)) {
        changes.push(
          `Proxy route ${route.id}: ${route.previous?.upstream_port ?? 'removed'} → ${route.next?.upstream_port ?? 'removed'}`,
        );
      }
    }
  }
  return changes.length ? changes : ['No workload changes.'];
}

async function renderInstalledStackComposeEditor(root, stack, initialCatalog, runtimeOperations) {
  root.replaceChildren();
  let initialDocument;
  try {
    initialDocument = buildInstalledStackComposeDocument(stack, initialCatalog);
  } catch (error) {
    renderPluginError(root, error);
    return;
  }
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Edit Compose · ${stack.name}`;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Edit installed Docker or Podman service definitions, add services, or explicitly retire omitted services. Preview and confirm every change. Omitted managed volumes are retained and are never purged here.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const documentField = managerTextField(
    'Installed Compose definition',
    'compose-document',
    initialDocument,
    {
      multiline: true,
      required: true,
    },
  );
  const composeInput = documentField.querySelector('textarea');
  composeInput.rows = 22;
  composeInput.spellcheck = false;
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const recoveryPanel = document.createElement('section');
  recoveryPanel.className = 'manager-form';
  recoveryPanel.hidden = true;
  const recoveryTitle = document.createElement('h3');
  recoveryTitle.textContent = 'Read-only recovery check';
  const recoveryHint = document.createElement('p');
  recoveryHint.className = 'hint';
  recoveryHint.textContent =
    'This check reads the runtime and HomeKhelper records. It does not change workloads. Review the result, then run Preview changes again before retrying.';
  const recoveryResult = document.createElement('div');
  recoveryResult.setAttribute('aria-live', 'polite');
  const recoveryButton = document.createElement('button');
  recoveryButton.type = 'button';
  recoveryButton.className = 'ui-button ui-button--secondary';
  recoveryButton.textContent = 'Inspect current state';
  recoveryButton.hidden = true;
  recoveryButton.onclick = async () => {
    recoveryButton.disabled = true;
    recoveryPanel.hidden = false;
    recoveryResult.replaceChildren();
    const loading = document.createElement('p');
    loading.className = 'hint';
    loading.textContent = 'Reading HomeKhelper and runtime state…';
    recoveryResult.append(loading);
    const runtimePlugin = runtimePluginId(stack.runtime);
    const [catalogResult, appsResult, stacksResult, inventoryResult] = await Promise.allSettled([
      pluginOperation('apps.core', 'list_catalog', {}),
      pluginOperation('apps.core', 'list', {}),
      pluginOperation('apps.core', 'list_stacks', {}),
      pluginOperation(runtimePlugin, 'list', {}),
    ]);
    const settled = (result) =>
      result.status === 'fulfilled'
        ? { available: true, value: result.value }
        : { available: false, value: null };
    const stateRows = composeFailureInspectionRows(reconciliationPlan?.actions || [], {
      catalog: settled(catalogResult),
      apps: settled(appsResult),
      stacks: settled(stacksResult),
      runtime: settled(inventoryResult),
      stackId: stack.id,
    });
    recoveryResult.replaceChildren();
    if (!stateRows.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.textContent = 'No workload actions are available to inspect. Run a fresh preview.';
      recoveryResult.append(empty);
    }
    for (const state of stateRows) {
      const row = document.createElement('article');
      row.className = 'ui-card';
      const heading = document.createElement('strong');
      heading.textContent = state.id;
      const details = document.createElement('p');
      details.className = 'hint';
      details.textContent = `Runtime: ${state.runtime} · Catalog: ${state.catalog} · Launcher: ${state.launcher} · Stack membership: ${state.membership}`;
      row.append(heading, details);
      recoveryResult.append(row);
    }
    recoveryButton.disabled = false;
  };
  recoveryPanel.append(recoveryTitle, recoveryHint, recoveryResult);
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview changes';
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  let reconciliationPlan = null;
  let pendingProxyConfigurations = new Map();
  let pendingLauncherInputs = new Map();
  let pendingRemovalInputs = [];
  let pendingDefinitionChanges = 0;
  let requiresNetworkConfirmation = false;
  let requiresVolumeConfirmation = false;
  let migrationStatus = null;
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const apply = document.createElement('button');
  apply.type = 'button';
  apply.className = 'ui-button ui-button--primary';
  apply.textContent = 'Apply stack changes';
  apply.disabled = true;
  let previewRevision = 0;
  const invalidateComposePreview = () => {
    previewRevision += 1;
    reconciliationPlan = null;
    pendingProxyConfigurations = new Map();
    pendingLauncherInputs = new Map();
    pendingRemovalInputs = [];
    pendingDefinitionChanges = 0;
    migrationStatus = null;
    preview.replaceChildren();
    preview.hidden = true;
    apply.disabled = true;
    feedback.hidden = true;
    previewButton.disabled = false;
  };
  composeInput.addEventListener('input', invalidateComposePreview);

  previewButton.onclick = async () => {
    if (!form.reportValidity()) return;
    const requestRevision = ++previewRevision;
    recoveryPanel.hidden = true;
    recoveryResult.replaceChildren();
    reconciliationPlan = null;
    migrationStatus = null;
    preview.replaceChildren();
    preview.hidden = true;
    previewButton.disabled = true;
    feedback.hidden = true;
    apply.disabled = true;
    try {
      const source = composeInput.value;
      if (new TextEncoder().encode(source).byteLength > 256 * 1024) {
        throw new Error('Compose files are limited to 256 KiB.');
      }
      const entries = await pluginOperation('apps.core', 'plan_compose', {
        runtime: stack.runtime,
        prefix: stack.id,
        document: source,
      });
      if (requestRevision !== previewRevision) return;
      const runtimePlugin = runtimePluginId(stack.runtime);
      const [catalog, apps, stacks, inventory, networks, proxyRoutes] = await Promise.all([
        pluginOperation('apps.core', 'list_catalog', {}),
        pluginOperation('apps.core', 'list', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      if (requestRevision !== previewRevision) return;
      if (visiblePluginIds?.has('vpn.reverse-proxy') && !Array.isArray(proxyRoutes)) {
        throw new Error('Reverse proxy returned an invalid publication list.');
      }
      const currentStack = Array.isArray(stacks)
        ? stacks.find((candidate) => candidate?.id === stack.id)
        : null;
      if (!currentStack || !stackMatches(currentStack, stack)) {
        throw new Error('The stack changed while this editor was open. Reload it before editing.');
      }
      const catalogById = new Map(catalog.map((entry) => [entry.id, entry]));
      const missingApp = stack.app_ids.find(
        (id) => !catalogById.has(id) || !apps.some((app) => app?.id === id),
      );
      if (missingApp) {
        throw new Error(
          `The installed member ${missingApp} is not fully visible in the catalog and launcher inventory.`,
        );
      }
      for (const entry of entries) {
        const previous = catalogById.get(entry.id);
        // Friendly launcher labels are not a Compose service property. Preserve the installed
        // label while the editor changes only runtime definition fields.
        if (previous) entry.name = previous.name;
      }
      reconciliationPlan = planComposeWorkloadChanges(
        entries,
        stack.runtime,
        catalog,
        apps,
        inventory,
        stacks,
        stack.id,
        networks,
      );
      if (
        !reconciliationPlan.nextStack ||
        !stackMatches({ ...reconciliationPlan.nextStack, app_ids: stack.app_ids }, stack)
      ) {
        throw new Error('The Compose definition no longer matches the installed stack identity.');
      }
      // Provider, ACL, image, network, managed-volume, and proxy checks are read-only here.
      // Reconciliation repeats them immediately before the actual mutation after confirmation.
      await preflightComposeReconciliation(reconciliationPlan, new Set());
      const changed = reconciliationPlan.actions.filter((item) => item.action !== 'unchanged');
      pendingDefinitionChanges = changed.length;
      preview.replaceChildren();
      const summary = document.createElement('p');
      summary.className = 'workspace-intro';
      summary.textContent = changed.length
        ? `${changed.length} workload definition(s) will change. Review networks, volume copies, and proxy routes below.`
        : 'No workload changes were found. Nothing will be applied.';
      preview.append(summary);
      requiresNetworkConfirmation = false;
      requiresVolumeConfirmation = false;
      pendingProxyConfigurations = new Map();
      pendingLauncherInputs = new Map();
      pendingRemovalInputs = [];
      const proxyEditors = new Map();
      for (const item of reconciliationPlan.actions) {
        const row = document.createElement('article');
        row.className = 'ui-card';
        const heading = document.createElement('strong');
        heading.textContent = `${item.id} · ${item.action}`;
        const detail = document.createElement('ul');
        for (const change of installedStackComposeChangeSummary(item)) {
          const line = document.createElement('li');
          line.textContent = change;
          detail.append(line);
        }
        const beforeNetworks = (item.previous?.package?.deployment?.networks || [])
          .map((network) => network.name)
          .sort();
        const afterNetworks = (item.next?.package?.deployment?.networks || [])
          .map((network) => network.name)
          .sort();
        if (JSON.stringify(beforeNetworks) !== JSON.stringify(afterNetworks)) {
          requiresNetworkConfirmation = true;
        }
        const beforeVolumes = item.previous?.package?.deployment?.volumes || [];
        const afterVolumes = item.next?.package?.deployment?.volumes || [];
        if (JSON.stringify(beforeVolumes) !== JSON.stringify(afterVolumes)) {
          requiresVolumeConfirmation = true;
        }
        row.append(heading, detail);
        if (item.action === 'create' && !item.app) {
          const launcher = managerTextField('Launcher URL', `launcher-${item.id}`, '', {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          row.append(launcher);
          pendingLauncherInputs.set(item.id, launcher.querySelector('input'));
        } else if (item.app && item.action !== 'unchanged') {
          const launcher = managerTextField('Launcher URL', `launcher-${item.id}`, item.app.url, {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          const launcherHelp = document.createElement('p');
          launcherHelp.className = 'hint';
          launcherHelp.textContent =
            'Change this launcher URL with the stack update. Leave it unchanged to preserve the current app entry.';
          row.append(launcher, launcherHelp);
          pendingLauncherInputs.set(item.id, launcher.querySelector('input'));
        }
        const currentRoutes = (proxyRoutes || []).filter((route) => route?.app_id === item.id);
        if (currentRoutes.length) {
          const routeNote = document.createElement('p');
          routeNote.className = 'hint';
          routeNote.textContent =
            'This service already has reverse-proxy routes. Compose updates keep those routes in sync with published ports; edit their hostname or exposure in the reverse-proxy manager.';
          row.append(routeNote);
        } else {
          const proxyEditor = renderComposeProxyFields(item);
          if (proxyEditor) {
            row.append(proxyEditor.fieldset);
            proxyEditors.set(item.id, proxyEditor);
            proxyEditor.enabled.addEventListener('change', () => {
              apply.disabled =
                pendingDefinitionChanges === 0 &&
                ![...proxyEditors.values()].some((candidate) => candidate.enabled.checked) &&
                !pendingRemovalInputs.some((input) => input.checked);
            });
          }
        }
        preview.append(row);
      }
      summary.textContent = changed.length
        ? `${changed.length} workload definition(s) will change. Review networks, volume copies, and proxy routes below.`
        : proxyEditors.size
          ? 'No workload definitions changed. Select a reverse-proxy publication below to add one.'
          : 'No workload changes were found. Nothing will be applied.';
      if (reconciliationPlan.removalCandidates.length) {
        const removalTitle = document.createElement('h3');
        removalTitle.textContent = 'Services omitted from this definition';
        const removalNotice = document.createElement('p');
        removalNotice.className = 'hint';
        removalNotice.textContent =
          'Omitted services stay installed unless selected here. Removing one stops and removes its workload, launcher, catalog entry, stack membership, and proxy routes; managed volume data is retained.';
        preview.append(removalTitle, removalNotice);
        for (const candidate of reconciliationPlan.removalCandidates) {
          const label = document.createElement('label');
          label.className = 'field-label checkbox-field';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.dataset.composeRemoval = candidate.id;
          checkbox.addEventListener('change', () => {
            apply.disabled =
              pendingDefinitionChanges === 0 &&
              ![...proxyEditors.values()].some((item) => item.enabled.checked) &&
              !pendingRemovalInputs.some((input) => input.checked);
          });
          pendingRemovalInputs.push(checkbox);
          label.append(
            checkbox,
            document.createTextNode(
              ` Remove ${candidate.id}${candidate.orphan ? ' (out of sync)' : candidate.state ? ` (${candidate.state})` : ' (catalog only)'}`,
            ),
          );
          preview.append(label);
        }
        preview.append(
          managerTextField('Confirm selected removals', 'removal-confirmation', '', {
            placeholder: `REMOVE COMPOSE WORKLOADS ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      const migrations = reconciliationPlan.actions.flatMap((item) => {
        const nextVolumes = new Map(
          (item.next?.package?.deployment?.volumes || []).map((volume) => [volume.name, volume]),
        );
        return (item.previous?.package?.deployment?.volumes || [])
          .filter((volume) => {
            const next = nextVolumes.get(volume.name);
            return next && (volume.storage_root || 'default') !== (next.storage_root || 'default');
          })
          .map((volume) => `${item.id}/${volume.name}`);
      });
      if (migrations.length) {
        const migration = document.createElement('p');
        migration.className = 'ui-alert ui-alert--warning';
        migration.textContent = `Managed data will be copied for ${migrations.join(', ')}. The app may be briefly unavailable. Source data is retained; no volume is purged.`;
        preview.append(migration);
      }
      migrationStatus = document.createElement('p');
      migrationStatus.className = 'hint';
      migrationStatus.setAttribute('role', 'status');
      migrationStatus.setAttribute('aria-live', 'polite');
      migrationStatus.hidden = true;
      preview.append(migrationStatus);
      const confirmLabel = document.createElement('label');
      confirmLabel.className = 'field-label checkbox-field';
      const confirmed = document.createElement('input');
      confirmed.type = 'checkbox';
      confirmed.name = 'confirm-compose-update';
      confirmLabel.append(
        confirmed,
        document.createTextNode(` I reviewed the definition changes for stack ${stack.id}.`),
      );
      preview.append(confirmLabel);
      const confirmation = managerTextField('Confirmation', 'apply-confirmation', '', {
        required: true,
        placeholder: `APPLY COMPOSE STACK ${stack.id}`,
        autocomplete: 'off',
      });
      preview.append(confirmation);
      if (requiresNetworkConfirmation) {
        preview.append(
          managerTextField('Network change confirmation', 'network-confirmation', '', {
            required: true,
            placeholder: `CHANGE STACK NETWORKS ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      if (requiresVolumeConfirmation) {
        preview.append(
          managerTextField('Volume change confirmation', 'volume-confirmation', '', {
            required: true,
            placeholder: `APPLY STACK VOLUMES ${stack.id}`,
            autocomplete: 'off',
          }),
        );
      }
      const retention = document.createElement('p');
      retention.className = 'hint';
      retention.textContent =
        'This editor never purges volume data. Omitted managed volumes are retained; moving a volume copies it and keeps the previous source until the workload update succeeds.';
      preview.append(retention);
      apply.disabled =
        changed.length === 0 &&
        ![...proxyEditors.values()].some((candidate) => candidate.enabled.checked) &&
        !pendingRemovalInputs.some((input) => input.checked);
      pendingProxyConfigurations = proxyEditors;
      preview.hidden = false;
    } catch (error) {
      if (requestRevision !== previewRevision) return;
      reconciliationPlan = null;
      preview.replaceChildren();
      preview.hidden = true;
      feedback.textContent = errorMessage(error, 'Could not preview this Compose stack.');
      feedback.hidden = false;
    } finally {
      if (requestRevision === previewRevision) previewButton.disabled = false;
    }
  };

  apply.onclick = async () => {
    if (!reconciliationPlan) return;
    const confirmed = preview.querySelector('[name="confirm-compose-update"]');
    const confirmation = preview.querySelector('[name="apply-confirmation"]');
    const networkConfirmation = preview.querySelector('[name="network-confirmation"]');
    const volumeConfirmation = preview.querySelector('[name="volume-confirmation"]');
    const selectedRemovals = new Set(
      pendingRemovalInputs
        .filter((input) => input.checked)
        .map((input) => input.dataset.composeRemoval),
    );
    const removalConfirmation = preview.querySelector('[name="removal-confirmation"]');
    if (
      !confirmed?.checked ||
      confirmation?.value.trim() !== `APPLY COMPOSE STACK ${stack.id}` ||
      (requiresNetworkConfirmation &&
        networkConfirmation?.value.trim() !== `CHANGE STACK NETWORKS ${stack.id}`) ||
      (requiresVolumeConfirmation &&
        volumeConfirmation?.value.trim() !== `APPLY STACK VOLUMES ${stack.id}`) ||
      (selectedRemovals.size &&
        removalConfirmation?.value.trim() !== `REMOVE COMPOSE WORKLOADS ${stack.id}`)
    ) {
      feedback.textContent =
        'Review the changes and enter every required stack confirmation before applying.';
      feedback.hidden = false;
      return;
    }
    apply.disabled = true;
    previewButton.disabled = true;
    composeInput.disabled = true;
    feedback.hidden = true;
    if (migrationStatus) migrationStatus.hidden = true;
    try {
      const launcherUrls = new Map();
      for (const [id, input] of pendingLauncherInputs) {
        launcherUrls.set(id, input?.value.trim() || '');
      }
      const proxyConfigurations = new Map(
        [...pendingProxyConfigurations].map(([id, proxyEditor]) => [id, proxyEditor.read()]),
      );
      const result = await reconcileComposeWorkloads(
        reconciliationPlan,
        launcherUrls,
        selectedRemovals,
        removalConfirmation?.value.trim() || '',
        proxyConfigurations,
        (message) => {
          if (!migrationStatus) return;
          migrationStatus.textContent = message;
          migrationStatus.hidden = false;
        },
        composeInput.value,
      );
      toast(
        result.cleanupPending?.length
          ? `Compose stack ${stack.name} is active; cleanup for ${result.cleanupPending.length} stopped rollback container(s) can be finished from Applications.`
          : `Compose stack ${stack.name} updated and verified.`,
      );
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = errorMessage(
        error,
        'Compose update failed or its final state could not be verified. Inspect the stack before retrying.',
      );
      feedback.hidden = false;
      // An update can fail after a provider committed but lost its response. Require a fresh
      // read-only state check and a new preview instead of offering an immediate blind retry.
      apply.disabled = true;
      previewButton.disabled = false;
      composeInput.disabled = false;
      recoveryButton.hidden = false;
    }
  };

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  actions.append(cancel, previewButton, apply);
  form.append(documentField, feedback, recoveryButton, recoveryPanel, actions, preview);
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

function renderComposeImportEditor(root, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import constrained Compose';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Preview a digest-pinned service diff, provide a launcher URL for new services, and optionally create internal VPN or external HTTPS proxy routes. External routes use the configured DNS-to-proxy transaction.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const source = document.createElement('label');
  source.className = 'ui-field';
  source.textContent = 'Compose file';
  const chooser = document.createElement('input');
  chooser.type = 'file';
  chooser.name = 'file';
  chooser.className = 'ui-field-control';
  chooser.required = true;
  chooser.accept = '.yml,.yaml,text/yaml,text/x-yaml';
  source.append(chooser);
  const runtimeLabel = document.createElement('label');
  runtimeLabel.className = 'ui-field';
  runtimeLabel.textContent = 'Runtime';
  const runtime = document.createElement('select');
  runtime.name = 'runtime';
  runtime.className = 'ui-field-control';
  // Offer only providers with the full set of operations used by Compose preview, deploy,
  // replacement/update, rollback, network reconciliation, and removal.
  for (const value of ['docker', 'podman'].filter((runtime) =>
    runtimeSupportsComposeReconciliation(runtimeOperations, runtime),
  )) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent =
      value === 'apple_container' ? 'Apple Container' : value[0].toUpperCase() + value.slice(1);
    runtime.append(option);
  }
  runtimeLabel.append(runtime);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const preview = document.createElement('section');
  preview.className = 'manager-form';
  preview.hidden = true;
  const prefixField = managerTextField('Identifier prefix', 'prefix', '', {
    required: true,
    pattern: '[A-Za-z0-9._-]+',
    placeholder: 'media',
  });
  const prefixInput = prefixField.querySelector('input');
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Import catalog entries';
  submit.disabled = runtime.options.length === 0;
  const previewButton = document.createElement('button');
  previewButton.type = 'button';
  previewButton.className = 'ui-button ui-button--secondary';
  previewButton.textContent = 'Preview reconciliation';
  previewButton.disabled = runtime.options.length === 0;
  // Keep the plan scoped to this editor instance; app.js is an ES module and cannot create an
  // implicit global when the user previews the Compose file.
  let reconciliationPlan = null;
  let previewRevision = 0;
  const invalidateComposePreview = () => {
    previewRevision += 1;
    reconciliationPlan = null;
    preview.replaceChildren();
    preview.hidden = true;
    feedback.hidden = true;
    previewButton.disabled = runtime.options.length === 0;
  };
  chooser.addEventListener('change', invalidateComposePreview);
  runtime.addEventListener('change', invalidateComposePreview);
  prefixInput.addEventListener('input', invalidateComposePreview);
  previewButton.onclick = async () => {
    const [file] = chooser.files || [];
    if (!file) {
      feedback.textContent = 'Choose a Compose file first.';
      feedback.hidden = false;
      return;
    }
    const requestRevision = ++previewRevision;
    reconciliationPlan = null;
    preview.replaceChildren();
    preview.hidden = true;
    previewButton.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 256 * 1024) throw new Error('Compose files are limited to 256 KiB.');
      const fields = new FormData(form);
      const selectedRuntime = String(fields.get('runtime'));
      const prefix = String(fields.get('prefix')).trim();
      const entries = await pluginOperation('apps.core', 'plan_compose', {
        runtime: selectedRuntime,
        prefix,
        document: await file.text(),
      });
      if (requestRevision !== previewRevision) return;
      const runtimePlugin = runtimePluginId(selectedRuntime);
      const [catalog, apps, stacks, inventory, networks, proxyRoutes] = await Promise.all([
        pluginOperation('apps.core', 'list_catalog', {}),
        pluginOperation('apps.core', 'list', {}),
        pluginOperation('apps.core', 'list_stacks', {}),
        pluginOperation(runtimePlugin, 'list', {}),
        pluginOperation(runtimePlugin, 'list_networks', {}),
        visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      if (requestRevision !== previewRevision) return;
      if (visiblePluginIds?.has('vpn.reverse-proxy') && !Array.isArray(proxyRoutes)) {
        throw new Error('Reverse proxy returned an invalid publication list.');
      }
      reconciliationPlan = planComposeWorkloadChanges(
        entries,
        selectedRuntime,
        catalog,
        apps,
        inventory,
        stacks,
        prefix,
        networks,
      );
      preview.replaceChildren();
      const summary = document.createElement('p');
      summary.className = 'workspace-intro';
      summary.textContent =
        'Review the full service diff. Omitted services stay installed unless you select them below. Volumes omitted from YAML are retained; this action never purges volume data.';
      preview.append(summary);
      if (reconciliationPlan.nextStack && !reconciliationPlan.previousStack) {
        const stackNotice = document.createElement('p');
        stackNotice.className = 'hint';
        stackNotice.textContent = `Applying this Compose project will create the managed stack ${reconciliationPlan.nextStack.name} across ${reconciliationPlan.nextStack.networks.join(', ')}.`;
        preview.append(stackNotice);
      } else if (!reconciliationPlan.nextStack && !reconciliationPlan.previousStack) {
        const stackNotice = document.createElement('p');
        stackNotice.className = 'ui-alert ui-alert--warning';
        stackNotice.textContent =
          'These services do not share one declared network, so HomeKhelper cannot represent this project as a managed stack without changing its network isolation. Workloads can still be reconciled individually.';
        preview.append(stackNotice);
      }
      const proxyEditors = new Map();
      for (const item of reconciliationPlan.actions) {
        const row = document.createElement('div');
        row.className = 'ui-card';
        const label = document.createElement('strong');
        label.textContent = `${item.id}: ${item.action}`;
        row.append(label);
        const detail = document.createElement('p');
        detail.textContent =
          item.action === 'update'
            ? 'Image or deployment settings will change. Existing volumes omitted from the manifest remain attached.'
            : item.action === 'create'
              ? item.app
                ? 'The missing container will be recreated from its pinned catalog definition. Its existing launcher settings are preserved.'
                : 'A new container and launcher will be created.'
              : item.action === 'catalog'
                ? 'Catalog metadata will change; the running container will not be replaced.'
                : 'No changes.';
        row.append(detail);
        if (item.action === 'create' && !item.app) {
          const url = managerTextField('Launcher URL', `launcher-${item.id}`, '', {
            required: true,
            type: 'url',
            placeholder: 'https://service.example',
          });
          row.append(url);
        }
        const currentRoutes = (proxyRoutes || []).filter((route) => route?.app_id === item.id);
        if (currentRoutes.length) {
          const routeNote = document.createElement('p');
          routeNote.className = 'hint';
          routeNote.textContent =
            'Existing reverse-proxy routes are retained and synchronized with published ports. Edit their hostname or exposure in the reverse-proxy manager.';
          row.append(routeNote);
        } else {
          const proxyEditor = renderComposeProxyFields(item);
          if (proxyEditor) {
            row.append(proxyEditor.fieldset);
            proxyEditors.set(item.id, proxyEditor);
          }
        }
        preview.append(row);
      }
      if (reconciliationPlan.removalCandidates.length) {
        const removalTitle = document.createElement('h3');
        removalTitle.textContent = 'Services absent from this manifest';
        preview.append(removalTitle);
        const notice = document.createElement('p');
        notice.textContent =
          'These workloads are preserved by default. Select a service only if you explicitly want to remove its container, launcher, catalog entry, stack membership, and proxy routes. Managed volume data remains on disk.';
        preview.append(notice);
        for (const candidate of reconciliationPlan.removalCandidates) {
          const label = document.createElement('label');
          label.className = 'ui-field';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.dataset.composeRemoval = candidate.id;
          checkbox.className = 'ui-field-control';
          label.append(
            checkbox,
            document.createTextNode(
              ` Remove ${candidate.id}${candidate.orphan ? ' (out of sync)' : candidate.state ? ` (${candidate.state})` : ' (catalog only)'}`,
            ),
          );
          preview.append(label);
        }
        preview.append(
          managerTextField('Confirm selected removals', 'removal-confirmation', '', {
            placeholder: `REMOVE COMPOSE WORKLOADS ${prefix}`,
          }),
        );
      }
      const applyButton = document.createElement('button');
      applyButton.type = 'button';
      applyButton.className = 'ui-button ui-button--primary';
      applyButton.textContent = 'Apply reconciliation';
      applyButton.onclick = async () => {
        if (!form.reportValidity()) return;
        const planToApply = reconciliationPlan;
        if (!planToApply) return;
        applyButton.disabled = true;
        chooser.disabled = true;
        runtime.disabled = true;
        prefixInput.disabled = true;
        previewButton.disabled = true;
        submit.disabled = true;
        feedback.hidden = true;
        try {
          const launcherUrls = new Map();
          const proxyConfigurations = new Map();
          for (const item of planToApply.actions) {
            if (item.action === 'create' && !item.app) {
              const input = preview.querySelector(`[name="launcher-${CSS.escape(item.id)}"]`);
              launcherUrls.set(item.id, input?.value.trim() || '');
            }
            const proxyEditor = proxyEditors.get(item.id);
            if (proxyEditor) proxyConfigurations.set(item.id, proxyEditor.read());
          }
          const selectedRemovals = new Set(
            [...preview.querySelectorAll('[data-compose-removal]:checked')].map(
              (input) => input.dataset.composeRemoval,
            ),
          );
          const confirmation =
            preview.querySelector('[name="removal-confirmation"]')?.value.trim() || '';
          const result = await reconcileComposeWorkloads(
            planToApply,
            launcherUrls,
            selectedRemovals,
            confirmation,
            proxyConfigurations,
            () => {},
            await file.text(),
          );
          toast(
            result.cleanupPending?.length
              ? `Compose is active; cleanup for ${result.cleanupPending.length} stopped rollback container(s) can be finished from Applications.`
              : `Compose reconciled: ${result.created} created, ${result.updated} updated, ${result.unchanged} unchanged.`,
          );
          await renderAppsManager(root);
        } catch (error) {
          feedback.textContent = errorMessage(error, 'Compose reconciliation failed.');
          feedback.hidden = false;
          applyButton.disabled = false;
          chooser.disabled = false;
          runtime.disabled = false;
          prefixInput.disabled = false;
          previewButton.disabled = false;
          submit.disabled = false;
        }
      };
      preview.append(applyButton);
      preview.hidden = false;
    } catch (error) {
      if (requestRevision !== previewRevision) return;
      reconciliationPlan = null;
      preview.replaceChildren();
      preview.hidden = true;
      feedback.textContent = errorMessage(error, 'Could not plan Compose reconciliation.');
      feedback.hidden = false;
    } finally {
      if (requestRevision === previewRevision) previewButton.disabled = false;
    }
  };
  actions.append(cancel, previewButton, submit);
  if (!runtime.options.length) {
    const unavailable = document.createElement('p');
    unavailable.className = 'ui-alert ui-alert--danger';
    unavailable.textContent =
      'No installed Docker or Podman runtime exposes every operation required to preview, deploy, update, recover, and remove a Compose stack.';
    form.append(unavailable);
  }
  form.append(source, runtimeLabel, prefixField, feedback, actions, preview);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const [file] = chooser.files || [];
    if (!file) return;
    submit.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 256 * 1024) throw new Error('Compose files are limited to 256 KiB.');
      const fields = new FormData(form);
      const result = await importComposeCatalogWithRecovery(
        String(fields.get('runtime')),
        String(fields.get('prefix')).trim(),
        await file.text(),
      );
      const count = result.entries.length;
      toast(
        result.verifiedAfterUncertainResponse
          ? `Import response was unavailable; verified all ${count} catalog entr${count === 1 ? 'y' : 'ies'} are present.`
          : `Imported ${count} catalog entr${count === 1 ? 'y' : 'ies'}.`,
      );
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Compose import was rejected.');
      feedback.hidden = false;
      submit.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

async function importComposeCatalogWithRecovery(
  runtime,
  prefix,
  document,
  invoke = pluginOperation,
) {
  const input = { runtime, prefix, document };
  try {
    const imported = await invoke('apps.core', 'import_compose', input);
    if (Array.isArray(imported)) {
      return { entries: imported, verifiedAfterUncertainResponse: false };
    }
    throw new Error('Compose import returned an invalid result.');
  } catch (firstError) {
    // The API makes Compose import idempotent for byte-for-byte equivalent typed entries. A
    // retry therefore reconciles a lost response without requiring separate catalog-view ACL.
    try {
      const imported = await invoke('apps.core', 'import_compose', input);
      if (!Array.isArray(imported)) throw new Error('Compose import returned an invalid result.');
      return { entries: imported, verifiedAfterUncertainResponse: true };
    } catch (retryError) {
      throw new Error(
        `${errorMessage(firstError, 'Compose import failed.')}; safe retry could not confirm it: ${errorMessage(retryError, 'import retry failed')}. Inspect the catalog before retrying.`,
      );
    }
  }
}

function renderCatalogImportEditor(root) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import reviewed catalog';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Import a local JSON catalog bundle. Entries use immutable image digests and are inserted atomically; existing entries are never replaced.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const source = document.createElement('label');
  source.className = 'ui-field';
  source.textContent = 'Catalog bundle';
  const chooser = document.createElement('input');
  chooser.type = 'file';
  chooser.className = 'ui-field-control';
  chooser.required = true;
  chooser.accept = 'application/json,.json';
  source.append(chooser);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const submit = document.createElement('button');
  submit.type = 'submit';
  submit.className = 'ui-button ui-button--primary';
  submit.textContent = 'Import catalog';
  actions.append(cancel, submit);
  form.append(source, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const [file] = chooser.files || [];
    if (!file) return;
    submit.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 1024 * 1024) throw new Error('Catalog bundles are limited to 1 MiB.');
      const bundle = JSON.parse(await file.text());
      const entries = await pluginOperation('apps.core', 'import_catalog', bundle);
      toast(`Imported ${entries.length} catalog entr${entries.length === 1 ? 'y' : 'ies'}.`);
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Catalog import was rejected.');
      feedback.hidden = false;
      submit.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

async function pluginOperation(pluginId, operation, input, options = {}) {
  const headers = { 'content-type': 'application/json' };
  const requiresDeviceGrant =
    ['containers.docker', 'containers.podman'].includes(pluginId) &&
    operation === 'create' &&
    Array.isArray(input?.devices) &&
    input.devices.length > 0;
  const requiresElevation =
    ['files.host', 'storage.format'].includes(pluginId) ||
    (['containers.docker', 'containers.podman'].includes(pluginId) &&
      operation === 'purge_managed_volumes') ||
    (pluginId === 'storage.raid' && ['create_array', 'assemble_array'].includes(operation)) ||
    (pluginId === 'storage.core' &&
      [
        'copy_managed_volume',
        'rollback_managed_volume_copy',
        'retire_managed_volume',
        'recover_managed_volume_copies',
        'cleanup_backup_snapshot_lease',
      ].includes(operation)) ||
    (pluginId === 'storage.luks' && operation !== 'status') ||
    (pluginId === 'storage.apfs' && input?.id !== undefined) ||
    (pluginId === 'containers.apple' &&
      Array.isArray(input?.volumes) &&
      input.volumes.some((volume) => volume.apfs != null)) ||
    (pluginId === 'network.external-exposure' &&
      [
        'apply_nat',
        'apply_firewall',
        'rollback_firewall',
        'apply',
        'preflight_apply',
        'disable',
      ].includes(operation));
  if (requiresElevation) {
    await confirmAdministratorElevation();
    headers['x-homekhelper-host-access-token'] = sessionStorage.getItem(hostAccessTokenKey);
  }
  if (requiresDeviceGrant) {
    headers['x-homekhelper-container-device-grant'] =
      options.deviceGrant || (await requestContainerDeviceGrant(input.id, input.devices));
  }
  const requestOptions = {
    method: 'POST',
    headers,
    body: JSON.stringify(input),
    ...(options.signal ? { signal: options.signal } : {}),
  };
  return json(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/operations/${encodeURIComponent(operation)}`,
    requestOptions,
    options.onRequestProgress,
  );
}

async function confirmAdministratorElevation() {
  if (hostFilesystemElevationActive()) return;
  if (!currentSubject?.roles?.includes('administrator')) {
    throw new Error('This operation requires administrator confirmation.');
  }
  const dialog = document.querySelector('#host-access-dialog');
  await new Promise((resolve, reject) => {
    dialog.addEventListener(
      'close',
      () => {
        if (hostFilesystemElevationActive()) resolve();
        else reject(new Error('Administrator confirmation was cancelled.'));
      },
      { once: true },
    );
    if (!dialog.open) {
      document.querySelector('#host-access-error').hidden = true;
      document.querySelector('#host-access-form').reset();
      dialog.showModal();
    }
  });
}

function runtimePluginId(runtime) {
  return runtime === 'apple_container' ? 'containers.apple' : `containers.${runtime}`;
}

function unsupportedContainerDeviceRequest(deployment, runtime) {
  const devices = deployment?.devices || [];
  const access = deployment?.privileged_access || [];
  if (!devices.length && !access.includes('managed_device_access')) return [];
  if (
    !['docker', 'podman'].includes(runtime) ||
    !devices.length ||
    access.some((item) => item !== 'managed_device_access')
  ) {
    return ['container device access is not representable by this runtime definition'];
  }
  return [];
}

// Docker and Podman emit one JSON object per line with Go-template JSON formatting, while Apple
// Container returns a JSON list. Normalize only the portable display name and deliberately ignore
// provider-specific inspection fields.
function parseRuntimeNetworkNames(result) {
  const output = typeof result?.output === 'string' ? result.output : '';
  if (!output.trim()) return [];
  let records;
  try {
    records = JSON.parse(output);
  } catch {
    records = output
      .split('\n')
      .filter(Boolean)
      .flatMap((line) => {
        try {
          return [JSON.parse(line)];
        } catch {
          return [];
        }
      });
  }
  const values = Array.isArray(records) ? records : [records];
  return [
    ...new Set(
      values
        .map((network) => network?.name || network?.Name)
        .filter((name) => typeof name === 'string' && name.length > 0 && name.length <= 128),
    ),
  ].sort((left, right) => left.localeCompare(right));
}

function parseRuntimeJsonRecords(result, kind) {
  const output = typeof result?.output === 'string' ? result.output.trim() : '';
  if (!output) return [];
  let records;
  try {
    records = JSON.parse(output);
  } catch {
    records = output.split('\n').map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        throw new Error(`Runtime returned malformed ${kind} inventory.`);
      }
    });
  }
  if (!Array.isArray(records)) records = [records];
  if (records.some((record) => !record || typeof record !== 'object' || Array.isArray(record))) {
    throw new Error(`Runtime returned malformed ${kind} inventory.`);
  }
  return records;
}

function parseRuntimeContainerNames(result) {
  const names = [];
  for (const record of parseRuntimeJsonRecords(result, 'container')) {
    const raw = record.Names ?? record.Name ?? record.name ?? record.names;
    const values = Array.isArray(raw) ? raw : typeof raw === 'string' ? raw.split(',') : [];
    const normalized = values
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''))
      .filter((name) => name.length > 0 && name.length <= 128);
    if (normalized.length === 0) {
      throw new Error('Runtime returned a container without a usable name.');
    }
    names.push(...normalized);
  }
  return [...new Set(names)];
}

function parseRuntimeContainerIdentityRecords(result) {
  const records = parseRuntimeJsonRecords(result, 'container');
  const identities = records.map((record) => {
    const rawNames = record.Names ?? record.Name ?? record.name ?? record.names;
    const values = Array.isArray(rawNames)
      ? rawNames
      : typeof rawNames === 'string'
        ? rawNames.split(',')
        : [];
    const names = [
      ...new Set(
        values
          .filter((name) => typeof name === 'string')
          .map((name) => name.trim().replace(/^\/+/, ''))
          .filter((name) => name.length > 0 && name.length <= 128),
      ),
    ];
    if (names.length === 0) {
      throw new Error('Runtime returned a container without a usable name.');
    }

    const idValues = [record.ID, record.Id, record.id]
      .filter((value) => value !== undefined && value !== null)
      .map((value) => (typeof value === 'string' ? value.trim() : ''));
    if (
      idValues.length === 0 ||
      idValues.some((value) => !/^[a-f\d]{64}$/i.test(value)) ||
      new Set(idValues.map((value) => value.toLowerCase())).size !== 1
    ) {
      throw new Error('Runtime returned a container without one unambiguous full runtime ID.');
    }

    const runtimeState = parseRuntimeContainerState({ output: JSON.stringify(record) }, names[0]);
    return {
      names,
      workload_id: parseRuntimeWorkloadIdLabel(record),
      expected_runtime_id: idValues[0].toLowerCase(),
      runtimeState,
    };
  });

  const runtimeIds = identities.map((record) => record.expected_runtime_id);
  if (new Set(runtimeIds).size !== runtimeIds.length) {
    throw new Error('Runtime returned duplicate container identities.');
  }
  return identities;
}

function parseRuntimeWorkloadIdLabel(record) {
  const key = 'io.homekhelper.workload-id';
  const labels = record?.Labels ?? record?.labels;
  if (labels === undefined || labels === null) return null;
  if (typeof labels === 'object' && !Array.isArray(labels)) {
    const value = labels[key];
    if (value === undefined || value === null) return null;
    if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
      throw new Error('Runtime returned an invalid HomeKhelper workload identity label.');
    }
    return value;
  }
  if (typeof labels === 'string') {
    const matches = labels
      .split(',')
      .map((label) => label.trim().split(/=(.*)/s, 2))
      .filter(([name]) => name === key);
    if (matches.length > 1) {
      throw new Error('Runtime returned a duplicate HomeKhelper workload identity label.');
    }
    if (matches.length === 0) return null;
    const value = matches[0][1];
    if (typeof value !== 'string' || value.length === 0 || value.length > 128) {
      throw new Error('Runtime returned an invalid HomeKhelper workload identity label.');
    }
    return value;
  }
  throw new Error('Runtime returned workload labels in an unsupported shape.');
}

function runtimeNameForDeployment(deployment) {
  const name = deployment?.runtime_name;
  return typeof name === 'string' && name.trim() ? name.trim() : null;
}

function runtimeTargetInput(workloadId, runtimeName = null) {
  return {
    id: workloadId,
    ...(runtimeName ? { runtime_name: runtimeName } : {}),
  };
}

function runtimeTargetInputForEntry(entry) {
  return runtimeTargetInput(entry?.id, runtimeNameForDeployment(entry?.package?.deployment));
}

function runtimeContainerIdentityForWorkload(result, workloadId, runtimeName = null) {
  const targetName = runtimeName || workloadId;
  const matches = parseRuntimeContainerIdentityRecords(result).filter(
    (container) =>
      container.names.includes(targetName) &&
      (targetName === workloadId || container.workload_id === workloadId),
  );
  if (matches.length > 1) {
    throw new Error(`Runtime inventory contains multiple identities for ${workloadId}.`);
  }
  return matches[0] || null;
}

function parseRuntimeContainerState(result, targetName) {
  const matches = [];
  for (const record of parseRuntimeJsonRecords(result, 'container')) {
    const rawNames = record.Names ?? record.Name ?? record.name ?? record.names;
    const names = (
      Array.isArray(rawNames) ? rawNames : typeof rawNames === 'string' ? rawNames.split(',') : []
    )
      .filter((name) => typeof name === 'string')
      .map((name) => name.trim().replace(/^\/+/, ''));
    if (!names.includes(targetName)) continue;

    const state = record.State ?? record.state;
    const status = record.Status ?? record.status;
    const raw = typeof state === 'string' ? state : typeof status === 'string' ? status : '';
    const normalized = raw.trim().toLowerCase();
    if (['running', 'up', 'started'].includes(normalized) || normalized.startsWith('up ')) {
      matches.push('running');
    } else if (
      ['created', 'exited', 'stopped', 'dead'].includes(normalized) ||
      /^(exited|stopped|created|dead)\b/.test(normalized)
    ) {
      matches.push('stopped');
    } else {
      throw new Error(`Runtime state for ${targetName} is not safely understood.`);
    }
  }
  if (matches.length !== 1) {
    throw new Error(`Expected exactly one runtime record for ${targetName}.`);
  }
  return matches[0];
}

async function removeRuntimeWorkloadWithCompensation(
  runtimePlugin,
  workloadId,
  invoke = pluginOperation,
  expectedRuntimeId = null,
  expectedRuntimeState = null,
  runtimeName = null,
) {
  const targetName = runtimeName || workloadId;
  const initialInventory = await invoke(runtimePlugin, 'list', {});
  const initialIdentity = runtimeContainerIdentityForWorkload(
    initialInventory,
    workloadId,
    runtimeName,
  );
  if (!initialIdentity) {
    return { presentBefore: false, removed: false, wasRunning: false };
  }

  if (expectedRuntimeId && initialIdentity?.expected_runtime_id !== expectedRuntimeId) {
    throw new Error(
      `Runtime identity for ${workloadId} changed after preview. Plan again before removing it.`,
    );
  }
  const initialState = parseRuntimeContainerState(initialInventory, targetName);
  if (expectedRuntimeState && initialState !== expectedRuntimeState) {
    throw new Error(
      `Runtime state for ${workloadId} changed after preview. Plan again before removing it.`,
    );
  }
  const runtimeId = expectedRuntimeId || initialIdentity?.expected_runtime_id || null;
  const identityInput = {
    ...runtimeTargetInput(workloadId, runtimeName),
    ...(runtimeId ? { expected_runtime_id: runtimeId } : {}),
  };

  const wasRunning = initialState === 'running';
  if (wasRunning) {
    try {
      await invoke(runtimePlugin, 'stop', {
        ...identityInput,
        ...(runtimeId ? { expected_runtime_state: 'running' } : {}),
      });
    } catch (stopError) {
      let afterStop;
      try {
        afterStop = await invoke(runtimePlugin, 'list', {});
      } catch (inspectError) {
        throw new Error(
          `${errorMessage(stopError, 'Could not stop the workload.')}; its state could not be verified: ${errorMessage(inspectError, 'runtime inventory failed')}.`,
        );
      }
      if (!runtimeContainerIdentityForWorkload(afterStop, workloadId, runtimeName)) {
        return { presentBefore: true, removed: true, wasRunning, responseLost: true };
      }
      if (
        runtimeId &&
        runtimeContainerIdentityForWorkload(afterStop, workloadId, runtimeName)
          ?.expected_runtime_id !== runtimeId
      ) {
        throw new Error(
          `Runtime identity for ${workloadId} changed while stopping; leaving it untouched.`,
        );
      }
      if (parseRuntimeContainerState(afterStop, targetName) === 'running') throw stopError;
    }
  }

  try {
    await invoke(runtimePlugin, 'remove', {
      ...identityInput,
      ...(runtimeId ? { expected_runtime_state: wasRunning ? 'stopped' : initialState } : {}),
    });
  } catch (removeError) {
    const failure = removeError instanceof Error ? removeError : new Error(String(removeError));
    let afterRemove;
    try {
      afterRemove = await invoke(runtimePlugin, 'list', {});
    } catch (inspectError) {
      throw new Error(
        `${errorMessage(removeError, 'Could not remove the workload.')}; removal state could not be verified: ${errorMessage(inspectError, 'runtime inventory failed')}.`,
      );
    }
    if (!runtimeContainerIdentityForWorkload(afterRemove, workloadId, runtimeName)) {
      return { presentBefore: true, removed: true, wasRunning, responseLost: true };
    }
    if (
      runtimeId &&
      runtimeContainerIdentityForWorkload(afterRemove, workloadId, runtimeName)
        ?.expected_runtime_id !== runtimeId
    ) {
      throw new Error(
        `Runtime identity for ${workloadId} changed during removal; leaving it untouched.`,
      );
    }
    if (wasRunning && parseRuntimeContainerState(afterRemove, targetName) === 'stopped') {
      try {
        await invoke(runtimePlugin, 'start', runtimeTargetInput(workloadId, runtimeName));
        failure.workloadRestored = true;
      } catch (restartError) {
        throw new Error(
          `${errorMessage(failure, 'Could not remove the workload.')}; restart compensation also failed: ${errorMessage(restartError, 'runtime restart failed')}.`,
        );
      }
    }
    failure.workloadStopped = wasRunning;
    throw failure;
  }
  return { presentBefore: true, removed: true, wasRunning };
}

function parseRuntimeNetworkNamesStrict(result) {
  const names = [];
  for (const record of parseRuntimeJsonRecords(result, 'network')) {
    const name = record.Name ?? record.name;
    if (typeof name !== 'string' || name.trim().length === 0 || name.trim().length > 128) {
      throw new Error('Runtime returned a network without a usable name.');
    }
    names.push(name.trim());
  }
  return [...new Set(names)];
}

function planStackDecommission(
  appIds,
  networks,
  containerInventory,
  networkInventory,
  retainedNetworks = new Set(),
) {
  if (
    !Array.isArray(networks) ||
    networks.length === 0 ||
    networks.some((network) => typeof network !== 'string' || !network)
  ) {
    throw new Error('Stack network metadata is missing or invalid.');
  }
  const plannedIds = new Set();
  const containersToRemove = [];
  const containersAlreadyAbsent = [];
  for (const id of appIds) {
    const matches = containerInventory.filter((container) => container.names.includes(id));
    if (matches.length > 1) {
      throw new Error(`Expected exactly one runtime identity for ${id}.`);
    }
    if (matches.length === 0) {
      containersAlreadyAbsent.push(id);
      continue;
    }
    const [container] = matches;
    if (
      !/^[a-f\d]{64}$/i.test(container.expected_runtime_id) ||
      !['running', 'stopped'].includes(container.runtimeState) ||
      plannedIds.has(container.expected_runtime_id)
    ) {
      throw new Error(`Runtime identity for ${id} is missing, duplicated, or invalid.`);
    }
    plannedIds.add(container.expected_runtime_id);
    containersToRemove.push({
      id,
      expected_runtime_id: container.expected_runtime_id,
      runtimeState: container.runtimeState,
    });
  }
  return {
    containersToRemove,
    containersAlreadyAbsent,
    networksToRemove: [...new Set(networks)].filter(
      (network) => networkInventory.has(network) && !retainedNetworks.has(network),
    ),
  };
}

async function preflightStackDecommission(
  stack,
  catalog,
  plan,
  purgePlan,
  invoke = pluginOperation,
) {
  const runtimePlugin = runtimePluginId(stack.runtime);
  const workloadIds = new Set([
    ...plan.containersToRemove.map((workload) => workload.id),
    ...purgePlan.map((workload) => workload.id),
  ]);

  // These are read-only authorization and schema checks. Complete every one before the caller
  // stops a container, removes a network, purges data, or edits persistent metadata.
  for (const id of plan.networksToRemove) {
    await invoke(runtimePlugin, 'preflight_network', { id });
  }
  for (const id of workloadIds) {
    const entry = catalog.find((candidate) => candidate?.id === id);
    const image = entry?.package?.image;
    if (typeof image !== 'string' || !image) {
      throw new Error(`Cannot safely preflight ${id}: its immutable catalog image is unavailable.`);
    }
    // preflight_create uses the same containers.manage capability and container resource as
    // stop/remove/purge, without contacting the container runtime or changing the workload.
    await invoke(runtimePlugin, 'preflight_create', { id, image });
  }
  for (const id of stack.app_ids) {
    await invoke('apps.core', 'preflight_workload', { id });
    await invoke('apps.core', 'preflight_catalog', { id });
  }
  await invoke('apps.core', 'preflight_stack', { id: stack.id });
}

function planStackManagedVolumePurge(appIds, runtime, catalog, stackId = null) {
  if (!['docker', 'podman'].includes(runtime)) return [];
  const seen = new Set();
  const workloads = [];
  const shared = new Map();
  for (const id of appIds) {
    if (typeof id !== 'string' || !id || seen.has(id)) {
      throw new Error('Stack contains a missing or duplicate workload ID.');
    }
    seen.add(id);
    const entry = catalog.find((candidate) => candidate.id === id);
    if (!entry || entry.runtime !== runtime) {
      throw new Error(`Workload ${id} is missing or uses a different runtime.`);
    }
    const volumes = entry.package?.deployment?.volumes ?? [];
    if (!Array.isArray(volumes)) {
      throw new Error(`Managed volume declarations for ${id} are invalid.`);
    }
    const declaredVolumes = volumes.map((volume) => {
      if (
        !volume ||
        typeof volume.name !== 'string' ||
        typeof volume.mount_path !== 'string' ||
        (volume.storage_root != null && typeof volume.storage_root !== 'string') ||
        volume.apfs != null
      ) {
        throw new Error(`Managed volume declarations for ${id} are incomplete.`);
      }
      const declared = {
        name: volume.name,
        mount_path: volume.mount_path,
      };
      if (volume.storage_root) declared.storage_root = volume.storage_root;
      if (volume.shared_scope != null) {
        if (
          typeof volume.shared_scope !== 'string' ||
          !stackId ||
          volume.shared_scope !== stackId
        ) {
          throw new Error(
            `Shared volume ${volume.name} can only be purged through its complete owning stack.`,
          );
        }
        declared.shared_scope = volume.shared_scope;
        const key = `${volume.storage_root || 'default'}\0${volume.shared_scope}\0${volume.name}`;
        const existing = shared.get(key);
        if (existing) {
          const stableOptions = (value) =>
            JSON.stringify({
              storage_root: value.storage_root ?? null,
              btrfs_compression: value.btrfs_compression ?? null,
              owner_uid: value.owner_uid ?? null,
              owner_gid: value.owner_gid ?? null,
            });
          if (stableOptions(existing.source) !== stableOptions(volume)) {
            throw new Error(`Shared volume ${volume.name} has conflicting storage policies.`);
          }
          existing.members.add(id);
        } else {
          shared.set(key, { source: volume, members: new Set([id]) });
          workloads.push({ id, volumes: [declared], stack_id: stackId });
        }
        return null;
      }
      return declared;
    });
    const ownedVolumes = declaredVolumes.filter(Boolean);
    if (ownedVolumes.length) workloads.push({ id, volumes: ownedVolumes });
  }
  if (shared.size) {
    const stackMembers = new Set(appIds);
    for (const [key, reference] of shared) {
      const [root, scope, name] = key.split('\0');
      const externalReferences = catalog.flatMap((entry) =>
        (entry.package?.deployment?.volumes || [])
          .filter(
            (volume) =>
              volume?.shared_scope === scope &&
              volume?.name === name &&
              (volume.storage_root || 'default') === root,
          )
          .map(() => entry.id),
      );
      if (
        externalReferences.some((id) => !stackMembers.has(id)) ||
        [...reference.members].some((id) => !stackMembers.has(id))
      ) {
        throw new Error(`Shared volume ${name} is referenced outside stack ${scope}.`);
      }
    }
  }
  return workloads;
}

function runtimePluginAvailable(runtime) {
  return visiblePluginIds?.has(runtimePluginId(runtime)) ?? false;
}

async function loadRuntimeOperationSets() {
  // Do not gate runtime discovery on the cached plugin inventory. Apps can be opened before
  // bootstrap refresh has populated `visiblePluginIds`; the API remains the authority and
  // applies `plugin.view` to every request below.
  const runtimes = ['docker', 'podman', 'apple_container'];
  const results = await Promise.all(
    runtimes.map(async (runtime) => {
      try {
        const operations = await json(
          `/api/v1/plugins/${encodeURIComponent(runtimePluginId(runtime))}/operations`,
        );
        return [runtime, new Set(operations.map((operation) => operation.id))];
      } catch (error) {
        // Missing or hidden optional providers expose no operations. The API enforces
        // `plugin.view`, so querying a known optional ID does not bypass plugin visibility.
        if (error.status === 403 || error.status === 404) return [runtime, new Set()];
        throw error;
      }
    }),
  );
  return new Map(results);
}

function runtimeSupports(runtimeOperations, runtime, ...operations) {
  const available = runtimeOperations.get(runtime);
  return Boolean(available) && operations.every((operation) => available.has(operation));
}

function canEditInstalledComposeStack(runtimeOperations, runtime) {
  return (
    ['docker', 'podman'].includes(runtime) &&
    runtimeSupports(runtimeOperations, runtime, 'list', 'list_networks')
  );
}

function runtimeSupportsStack(runtimeOperations, runtime) {
  return (
    runtimeSupports(runtimeOperations, runtime, 'ensure_network', 'start', 'stop', 'restart') &&
    (runtime === 'apple_container' ||
      runtimeSupports(runtimeOperations, runtime, 'connect_network'))
  );
}

const COMPOSE_RECONCILIATION_RUNTIME_OPERATIONS = Object.freeze([
  'list',
  'list_networks',
  'ensure_network',
  'remove_network',
  'pull_image',
  'preflight_pull',
  'preflight_create',
  'create',
  'connect_network',
  'start',
  'stop',
  'restart',
  'rename',
  'remove',
]);

function runtimeSupportsComposeReconciliation(runtimeOperations, runtime) {
  return (
    ['docker', 'podman'].includes(runtime) &&
    runtimeSupports(runtimeOperations, runtime, ...COMPOSE_RECONCILIATION_RUNTIME_OPERATIONS)
  );
}

async function reconcileStackMembership(
  stack,
  existingStack,
  operation = pluginOperation,
  catalog = [],
) {
  const runtimePlugin = runtimePluginId(stack.runtime);
  const oldNetworks = stackNetworkIds(existingStack);
  const newNetworks = stackNetworkIds(stack);
  if (!newNetworks.length) throw new Error('A stack must own at least one network.');
  for (const id of newNetworks) await operation(runtimePlugin, 'ensure_network', { id });

  const oldMembers = new Set(existingStack?.app_ids || []);
  const newMembers = new Set(stack.app_ids);
  const workloadNetworks = (id, ownedNetworks) => {
    const declaration = catalog.find((entry) => entry?.id === id)?.package?.deployment?.networks;
    const declared = Array.isArray(declaration)
      ? [...new Set(declaration.map((network) => network?.name).filter(Boolean))]
      : [];
    if (declared.some((network) => !ownedNetworks.includes(network))) {
      throw new Error(`Workload ${id} declares a network outside its application stack.`);
    }
    // Older/manual stack records have no per-service declaration. Keep them on one explicit
    // default network; never bridge every workload to the stack-wide network union.
    return declared.length ? declared : ownedNetworks.slice(0, 1);
  };
  const stackPairs = (members, ownedNetworks) =>
    [...members].flatMap((id) =>
      workloadNetworks(id, ownedNetworks).map((network) => ({ id, network })),
    );
  const oldPairs = stackPairs(oldMembers, oldNetworks);
  const newPairs = stackPairs(newMembers, newNetworks);
  const pairKey = ({ id, network }) => `${id}\0${network}`;
  const oldPairKeys = new Set(oldPairs.map(pairKey));
  const newPairKeys = new Set(newPairs.map(pairKey));
  const attachPairs = newPairs.filter((pair) => !oldPairKeys.has(pairKey(pair)));
  const detachPairs = oldPairs.filter((pair) => !newPairKeys.has(pairKey(pair)));
  const attachAttempts = [];
  const detachAttempts = [];
  try {
    if (stack.runtime !== 'apple_container') {
      for (const pair of attachPairs) {
        attachAttempts.push(pair);
        await operation(runtimePlugin, 'connect_network', pair);
      }
    }
    try {
      await operation('apps.core', 'upsert_stack', stack);
    } catch (writeError) {
      // A timeout can happen after SQLite committed the upsert. Read back the exact record before
      // deciding whether to compensate; otherwise retrying the form can obscure a successful save.
      const currentStacks = await operation('apps.core', 'list_stacks', {});
      if (
        !Array.isArray(currentStacks) ||
        !currentStacks.some((item) => stackMatches(item, stack))
      ) {
        throw writeError;
      }
    }
    if (stack.runtime !== 'apple_container') {
      for (const pair of detachPairs) {
        detachAttempts.push(pair);
        await operation(runtimePlugin, 'disconnect_network', pair);
      }
    }
  } catch (error) {
    const rollbackFailures = [];
    const compensate = async (pluginId, operationId, input) => {
      try {
        await operation(pluginId, operationId, input);
      } catch (rollbackError) {
        rollbackFailures.push(rollbackError?.message || String(rollbackError));
      }
    };
    try {
      const currentStacks = await operation('apps.core', 'list_stacks', {});
      if (!Array.isArray(currentStacks)) {
        throw new Error('stack inventory is malformed');
      }
      const currentStack = currentStacks.find((item) => item?.id === stack.id);
      if (stackMatches(currentStack, stack)) {
        if (existingStack) {
          await compensate('apps.core', 'upsert_stack', existingStack);
        } else {
          await compensate('apps.core', 'remove_stack', { id: stack.id });
        }
      } else if (
        existingStack ? !stackMatches(currentStack, existingStack) : Boolean(currentStack)
      ) {
        throw new Error('stack metadata changed concurrently and was left untouched');
      }
    } catch (inspectionError) {
      rollbackFailures.push(inspectionError?.message || String(inspectionError));
    }
    if (stack.runtime !== 'apple_container') {
      // The privileged provider inspects the runtime's attachment map before each operation, so
      // applying the inverse to every attempted mutation also recovers from a lost response after
      // the runtime committed its state change.
      for (const pair of detachAttempts.reverse()) {
        await compensate(runtimePlugin, 'connect_network', {
          ...pair,
        });
      }
      for (const pair of attachAttempts.reverse()) {
        await compensate(runtimePlugin, 'disconnect_network', {
          ...pair,
        });
      }
    }
    if (rollbackFailures.length) {
      const reason = error?.message || String(error);
      throw new Error(
        `Stack update failed: ${reason}. Rollback was incomplete: ${rollbackFailures.join('; ')}`,
      );
    }
    throw error;
  }
}

function stackMatches(left, right) {
  return Boolean(
    left &&
    right &&
    left.manifest_version === right.manifest_version &&
    left.id === right.id &&
    left.name === right.name &&
    left.runtime === right.runtime &&
    JSON.stringify(stackNetworkIds(left)) === JSON.stringify(stackNetworkIds(right)) &&
    left.enabled === right.enabled &&
    Array.isArray(left.app_ids) &&
    Array.isArray(right.app_ids) &&
    left.app_ids.length === right.app_ids.length &&
    left.app_ids.every((id, index) => id === right.app_ids[index]),
  );
}

function stackNetworkIds(stack) {
  const networks = Array.isArray(stack?.networks)
    ? stack.networks
    : typeof stack?.network === 'string'
      ? [stack.network]
      : [];
  return [...new Set(networks.filter((network) => typeof network === 'string' && network))].sort(
    (left, right) => left.localeCompare(right),
  );
}

function parseStackNetworkField(value) {
  if (typeof value !== 'string') throw new Error('Network names must be text.');
  const networks = value
    .split(',')
    .map((network) => network.trim())
    .filter(Boolean);
  if (
    networks.length < 1 ||
    networks.length > 32 ||
    networks.some((network) => !/^[A-Za-z0-9._-]{1,128}$/.test(network)) ||
    new Set(networks).size !== networks.length
  ) {
    throw new Error(
      'Use 1–32 unique network names with letters, numbers, dots, underscores, or hyphens.',
    );
  }
  return networks.sort((left, right) => left.localeCompare(right));
}

function mergeVisibleStackMembership(existingStack, selectedAppIds, eligibleAppIds) {
  const selected = [...new Set(selectedAppIds)];
  if (!existingStack) return selected;
  const eligible = new Set(eligibleAppIds);
  const wanted = new Set(selected);
  const previousIds = new Set(existingStack.app_ids);
  const retained = existingStack.app_ids.filter((id) => !eligible.has(id) || wanted.has(id));
  return [...retained, ...selected.filter((id) => !previousIds.has(id))];
}

function syncVisibleStackSelection(selectedAppIds, visibleAppIds, selectedVisibleAppIds) {
  for (const id of visibleAppIds) selectedAppIds.delete(id);
  for (const id of selectedVisibleAppIds) selectedAppIds.add(id);
}

function renderStackEditor(root, apps, catalog, runtimeOperations, existingStack = null) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = existingStack ? `Edit ${existingStack.name}` : 'Create application stack';
  const complexNetworkStack = stackNetworkIds(existingStack).length > 1;
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'A stack can own several isolated runtime networks. Compose keeps each workload attached only to its declared networks; workload data and application ACLs are preserved.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Stack identifier', 'id', existingStack?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'media',
      readOnly: Boolean(existingStack),
    }),
    managerTextField('Name', 'name', existingStack?.name || '', {
      required: true,
      placeholder: 'Media',
    }),
    managerTextField('Network names', 'networks', '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+(?:\\s*,\\s*[A-Za-z0-9._-]+)*',
      placeholder: 'media-private, media-backend',
      readOnly: existingStack?.runtime === 'apple_container' || complexNetworkStack,
    }),
  );
  form.elements.networks.value = stackNetworkIds(existingStack).join(', ');
  const runtimeLabel = document.createElement('label');
  runtimeLabel.className = 'ui-field';
  runtimeLabel.textContent = 'Runtime';
  const runtime = document.createElement('select');
  runtime.name = 'runtime';
  runtime.className = 'ui-field-control';
  for (const value of ['docker', 'podman', 'apple_container'].filter((runtime) =>
    runtimeSupportsStack(runtimeOperations, runtime),
  )) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value[0].toUpperCase() + value.slice(1);
    runtime.append(option);
  }
  runtime.value = existingStack?.runtime || runtime.value;
  runtime.disabled = Boolean(existingStack);
  runtimeLabel.append(runtime);
  const appsLabel = document.createElement('label');
  appsLabel.className = 'ui-field';
  appsLabel.textContent = 'Applications';
  const appIds = document.createElement('select');
  appIds.name = 'app_ids';
  appIds.className = 'ui-field-control';
  appIds.multiple = true;
  appIds.required = true;
  appIds.size = Math.min(Math.max(apps.length, 2), 8);
  appIds.disabled = existingStack?.runtime === 'apple_container';
  const appsById = new Map(apps.map((app) => [app.id, app]));
  let eligibleAppIds = new Set();
  const selectedAppIds = new Set(existingStack?.app_ids || []);
  let visibleAppIds = new Set();
  const updateEligibleApps = () => {
    syncVisibleStackSelection(
      selectedAppIds,
      visibleAppIds,
      [...appIds.selectedOptions].map((option) => option.value),
    );
    appIds.replaceChildren();
    let selectedNetworks = [];
    try {
      selectedNetworks = parseStackNetworkField(form.elements.networks?.value || '');
    } catch {
      selectedNetworks = [];
    }
    const eligible = catalog.filter(
      (entry) =>
        entry.runtime === runtime.value &&
        entry.package &&
        appsById.has(entry.id) &&
        (runtime.value !== 'apple_container' ||
          entry.package.deployment?.networks?.some((network) =>
            selectedNetworks.includes(network.name),
          )),
    );
    eligibleAppIds = new Set(eligible.map((entry) => entry.id));
    for (const entry of eligible) {
      const option = document.createElement('option');
      option.value = entry.id;
      option.textContent = appsById.get(entry.id).name;
      option.selected = selectedAppIds.has(entry.id);
      appIds.append(option);
    }
    visibleAppIds = eligibleAppIds;
    appIds.required = eligible.length > 0;
    appIds.disabled = existingStack?.runtime === 'apple_container' || eligible.length === 0;
  };
  appIds.onchange = () =>
    syncVisibleStackSelection(
      selectedAppIds,
      visibleAppIds,
      [...appIds.selectedOptions].map((option) => option.value),
    );
  runtime.onchange = updateEligibleApps;
  form.elements.networks.oninput = updateEligibleApps;
  updateEligibleApps();
  const hiddenExistingMembers = (existingStack?.app_ids || []).filter(
    (id) => !eligibleAppIds.has(id),
  );
  if (hiddenExistingMembers.length && existingStack?.runtime !== 'apple_container') {
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent = `${hiddenExistingMembers.length} existing stack member(s) are hidden by your access or deployment state and will be preserved when saving.`;
    form.append(hint);
  }
  if (existingStack?.runtime === 'apple_container') {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent =
      'Apple Container workloads cannot be attached or detached from a network after creation, so this stack’s membership is read-only.';
    form.append(note);
  }
  if (complexNetworkStack) {
    const note = document.createElement('p');
    note.className = 'hint';
    note.textContent =
      'This Compose stack has several isolated networks. Edit workload membership and network assignments in its Compose editor to preserve service isolation.';
    form.append(note);
    appIds.disabled = true;
  }
  appsLabel.append(appIds);
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'ui-button ui-button--ghost';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderAppsManager(root).catch((error) => renderPluginError(root, error));
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'ui-button ui-button--primary';
  save.textContent = existingStack ? 'Save changes' : 'Create stack';
  save.disabled = runtime.options.length === 0;
  actions.append(cancel, save);
  form.append(runtimeLabel, appsLabel, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const runtimeName = runtime.value;
    let networks;
    try {
      networks = parseStackNetworkField(String(fields.get('networks') || ''));
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Enter one or more valid network names.');
      feedback.hidden = false;
      return;
    }
    const stack = {
      manifest_version: 1,
      id: String(fields.get('id')).trim(),
      name: String(fields.get('name')).trim(),
      runtime: runtimeName,
      app_ids:
        appIds.disabled && existingStack
          ? [...existingStack.app_ids]
          : mergeVisibleStackMembership(
              existingStack,
              fields.getAll('app_ids').map(String),
              eligibleAppIds,
            ),
      networks,
      enabled: existingStack?.enabled ?? true,
    };
    save.disabled = true;
    feedback.hidden = true;
    try {
      await reconcileStackMembership(stack, existingStack, pluginOperation, catalog);
      toast(existingStack ? 'Application stack updated' : 'Application stack created');
      await renderAppsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Could not create application stack.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(title, help, form);
  root.append(editor);
}

function managerHeading(kicker, title, actionLabel, action) {
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const details = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = kicker;
  const headingTitle = document.createElement('h2');
  headingTitle.textContent = title;
  details.append(eyebrow, headingTitle);
  const button = ui.button(actionLabel, { variant: 'primary', onClick: action });
  heading.append(details, button);
  return heading;
}

// Apps owns these forms, while managerTextField is also used by other workspaces. Decorate the
// resulting native controls here rather than silently changing unrelated plugin pages.
function applyAppsFormPrimitives(form) {
  form.querySelectorAll('.field-label').forEach((label) => label.classList.add('ui-field'));
  form
    .querySelectorAll("input:not([type='checkbox']), textarea, select")
    .forEach((control) => control.classList.add('ui-field-control'));
}

function managerTextField(labelText, name, value = '', options = {}) {
  const label = document.createElement('label');
  label.className = 'field-label ui-field';
  label.textContent = labelText;
  const input = document.createElement(options.multiline ? 'textarea' : 'input');
  input.name = name;
  if (options.readOnly) input.readOnly = true;
  input.className = 'ui-field-control';
  input.value = value;
  if (!options.multiline) input.type = options.type || 'text';
  if (options.placeholder) input.placeholder = options.placeholder;
  if (options.required) input.required = true;
  if (options.pattern) input.pattern = options.pattern;
  if (options.maxLength) input.maxLength = options.maxLength;
  if (options.min) input.min = options.min;
  if (options.max) input.max = options.max;
  label.append(input);
  return label;
}

function shareEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create a share';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'A share points to an existing folder below the managed share root. Saving a definition never deletes files.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'family-media',
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('Managed folder', 'path', existing?.path || '', {
      required: true,
      placeholder: 'family-media',
    }),
  );
  const protocolLabel = document.createElement('label');
  protocolLabel.className = 'field-label ui-field';
  protocolLabel.textContent = 'Protocol';
  const protocol = document.createElement('select');
  protocol.name = 'protocol';
  protocol.className = 'ui-field-control';
  for (const value of ['smb', 'nfs', 'webdav']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value.toUpperCase();
    option.selected = (existing?.protocol || 'smb') === value;
    protocol.append(option);
  }
  protocolLabel.append(protocol);
  const readOnly = document.createElement('label');
  readOnly.className = 'checkbox-label';
  const readOnlyInput = document.createElement('input');
  readOnlyInput.type = 'checkbox';
  readOnlyInput.name = 'read_only';
  readOnlyInput.checked = existing?.read_only ?? false;
  readOnly.append(readOnlyInput, ' Read-only');
  const allowedUsers = managerTextField(
    'Allowed Samba users',
    'allowed_users',
    (existing?.allowed_users || []).join(', '),
    { multiline: true, placeholder: 'family, media-admin' },
  );
  allowedUsers.hidden = protocol.value !== 'smb';
  protocol.addEventListener('change', () => {
    allowedUsers.hidden = protocol.value !== 'smb';
  });
  form.append(
    protocolLabel,
    readOnly,
    managerTextField(
      'Allowed clients',
      'allowed_clients',
      (existing?.allowed_clients || []).join(', '),
      {
        multiline: true,
        placeholder: '100.64.0.0/10, 192.168.1.20',
      },
    ),
    allowedUsers,
  );
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderSharesManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save share', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const allowedClients = String(fields.get('allowed_clients') || '')
      .split(/[\s,]+/)
      .map((client) => client.trim())
      .filter(Boolean);
    const allowedSambaUsers = String(fields.get('allowed_users') || '')
      .split(/[\s,]+/)
      .map((username) => username.trim())
      .filter(Boolean);
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('shares.core', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        path: String(fields.get('path')).trim(),
        protocol: fields.get('protocol'),
        read_only: fields.get('read_only') === 'on',
        allowed_clients: allowedClients,
        allowed_users: fields.get('protocol') === 'smb' ? allowedSambaUsers : [],
      });
      toast('Share definition saved');
      await renderSharesManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The share could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

async function renderSharesManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  shell.append(
    managerHeading('Network storage', 'Shares', '+ Create share', () => shareEditor(root)),
  );
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Configure SMB, NFS, or WebDAV definitions for managed folders. A deployed privileged provider applies transport configuration; this page never writes system files directly.';
  shell.append(intro);
  const shares = await pluginOperation('shares.core', 'list', {});
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  if (!shares.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-app';
    empty.textContent = 'No shares are configured.';
    grid.append(empty);
  }
  for (const share of shares) {
    const card = document.createElement('article');
    card.className = 'ui-card ui-card--interactive ui-animate-in app-manager-card';
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = String(share.protocol || '?')
      .slice(0, 1)
      .toUpperCase();
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = share.name;
    const state = document.createElement('span');
    state.textContent = `${String(share.protocol).toUpperCase()} · ${share.read_only ? 'Read-only' : 'Read/write'} · ${share.path}`;
    details.append(name, state);
    top.append(icon, details);
    const clients = document.createElement('p');
    clients.className = 'manager-card-detail';
    clients.textContent = share.allowed_clients?.length
      ? `Allowed clients: ${share.allowed_clients.join(', ')}`
      : 'No client restriction configured.';
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const edit = ui.button('Edit', { variant: 'ghost', onClick: () => shareEditor(root, share) });
    const remove = ui.button('Remove', { variant: 'danger' });
    remove.onclick = async () => {
      if (!window.confirm(`Remove the ${share.name} definition? Its files are kept.`)) return;
      remove.disabled = true;
      try {
        await pluginOperation('shares.core', 'remove', { id: share.id });
        toast('Share definition removed');
        await renderSharesManager(root);
      } catch (error) {
        toast(errorMessage(error, 'The share could not be removed.'));
        remove.disabled = false;
      }
    };
    controls.append(edit, remove);
    card.append(top, clients, controls);
    grid.append(card);
  }
  shell.append(grid);

  const accountSection = document.createElement('section');
  accountSection.className = 'ui-card ui-animate-in manager-editor';
  const accountTitle = document.createElement('h3');
  accountTitle.textContent = 'Samba accounts';
  const accountHelp = document.createElement('p');
  accountHelp.className = 'workspace-intro';
  accountHelp.textContent =
    'Accounts map to existing local users. Set new passwords in SecretStore with homectl, then apply or rotate by key. Disabling blocks the Samba login while keeping the Unix account and files.';
  accountSection.append(accountTitle, accountHelp);
  try {
    const accounts = await pluginOperation('shares.core', 'list_samba_accounts', {});
    const accountForm = document.createElement('form');
    accountForm.className = 'manager-form';
    accountForm.append(
      managerTextField('Local username', 'username', '', {
        required: true,
        pattern: '[A-Za-z0-9_][A-Za-z0-9._-]{0,63}',
        placeholder: 'family',
      }),
      managerTextField('SecretStore key', 'password_secret_key', '', {
        required: true,
        pattern: '[A-Za-z0-9._-]{1,128}',
        placeholder: 'family-samba-password',
      }),
    );
    const configure = ui.button('Save account plan', { variant: 'primary', type: 'submit' });
    const accountFeedback = document.createElement('p');
    accountFeedback.className = 'login-error';
    accountFeedback.setAttribute('role', 'alert');
    accountFeedback.hidden = true;
    accountForm.append(configure);
    accountForm.append(accountFeedback);
    accountForm.onsubmit = async (event) => {
      event.preventDefault();
      const fields = new FormData(accountForm);
      configure.disabled = true;
      accountFeedback.hidden = true;
      try {
        await pluginOperation('shares.core', 'upsert_samba_account', {
          username: String(fields.get('username')).trim(),
          password_secret_key: String(fields.get('password_secret_key')).trim(),
        });
        toast('Samba account plan saved');
        await renderSharesManager(root);
      } catch (error) {
        accountFeedback.textContent = errorMessage(error, 'The Samba account could not be saved.');
        accountFeedback.hidden = false;
        configure.disabled = false;
      }
    };
    accountSection.append(accountForm);
    if (accounts.length) {
      const accountList = document.createElement('div');
      accountList.className = 'apps-manager-grid';
      for (const account of accounts) {
        const card = document.createElement('article');
        card.className = 'ui-card app-manager-card';
        const username = document.createElement('strong');
        username.textContent = account.username;
        const description = document.createElement('p');
        description.className = 'manager-card-detail';
        description.textContent = `${account.enabled === false ? 'Disabled' : 'Enabled'} · SecretStore key: ${account.password_secret_key}`;
        const actions = document.createElement('div');
        actions.className = 'app-manager-controls';
        const provision = ui.button('Create or apply password', { variant: 'ghost' });
        provision.onclick = async () => {
          provision.disabled = true;
          try {
            await pluginOperation('shares.core', 'provision_samba_account', {
              username: account.username,
            });
            toast('Samba account password applied');
          } catch (error) {
            toast(errorMessage(error, 'The Samba account could not be provisioned.'));
          } finally {
            provision.disabled = false;
          }
        };
        const rotate = ui.button('Change password reference', { variant: 'ghost' });
        const rotateForm = document.createElement('form');
        rotateForm.className = 'manager-form';
        rotateForm.hidden = true;
        const rotateHelp = document.createElement('p');
        rotateHelp.className = 'hint';
        rotateHelp.textContent =
          'Store the new password in SecretStore first, then enter its key here. The password value is never entered in this page.';
        const rotateField = managerTextField('New SecretStore key', 'password_secret_key', '', {
          required: true,
          pattern: '[A-Za-z0-9._-]{1,128}',
          placeholder: 'family-samba-password-next',
        });
        const rotateFeedback = document.createElement('p');
        rotateFeedback.className = 'login-error';
        rotateFeedback.setAttribute('role', 'alert');
        rotateFeedback.hidden = true;
        const rotateActions = document.createElement('div');
        rotateActions.className = 'app-manager-controls';
        const saveRotation = ui.button('Apply new reference', {
          variant: 'primary',
          type: 'submit',
        });
        const cancelRotation = ui.button('Cancel', {
          variant: 'ghost',
          onClick: () => {
            rotateForm.reset();
            rotateFeedback.hidden = true;
            rotateForm.hidden = true;
          },
        });
        rotateActions.append(saveRotation, cancelRotation);
        rotateForm.append(rotateHelp, rotateField, rotateFeedback, rotateActions);
        rotate.onclick = () => {
          rotateForm.hidden = !rotateForm.hidden;
          rotateFeedback.hidden = true;
        };
        rotateForm.onsubmit = async (event) => {
          event.preventDefault();
          const fields = new FormData(rotateForm);
          const key = String(fields.get('password_secret_key') || '').trim();
          if (!/^[A-Za-z0-9._-]{1,128}$/.test(key)) {
            rotateFeedback.textContent = 'Enter a valid SecretStore key.';
            rotateFeedback.hidden = false;
            return;
          }
          saveRotation.disabled = true;
          rotateFeedback.hidden = true;
          try {
            const rotation = await pluginOperation('shares.core', 'rotate_samba_account', {
              username: account.username,
              password_secret_key: key,
            });
            toast(
              rotation.old_secret_cleanup_pending
                ? `Samba password rotated; previous SecretStore key ${account.password_secret_key} still needs cleanup.`
                : 'Samba password rotated',
            );
            await renderSharesManager(root);
          } catch (error) {
            rotateFeedback.textContent = errorMessage(
              error,
              'The Samba password could not be rotated.',
            );
            rotateFeedback.hidden = false;
            saveRotation.disabled = false;
          }
        };
        const toggle = ui.button(account.enabled === false ? 'Enable login' : 'Disable login', {
          variant: account.enabled === false ? 'primary' : 'ghost',
        });
        toggle.onclick = async () => {
          const nextEnabled = account.enabled === false;
          if (
            !nextEnabled &&
            !window.confirm(
              `Disable ${account.username}'s Samba login? Their local account and files will remain.`,
            )
          ) {
            return;
          }
          toggle.disabled = true;
          try {
            await pluginOperation('shares.core', 'set_samba_account_enabled', {
              username: account.username,
              enabled: nextEnabled,
            });
            toast(nextEnabled ? 'Samba login enabled' : 'Samba login disabled');
            await renderSharesManager(root);
          } catch (error) {
            toast(errorMessage(error, 'The Samba login state could not be changed.'));
            toggle.disabled = false;
          }
        };
        const remove = ui.button('Remove Samba login', { variant: 'danger' });
        remove.onclick = async () => {
          const confirmation = `remove-samba-account:${account.username}`;
          if (
            !window.confirm(
              `Remove ${account.username} from Samba? This keeps the local user and files. Its SecretStore key is removed only when no other Samba account plan uses it.`,
            )
          ) {
            return;
          }
          remove.disabled = true;
          try {
            await pluginOperation('shares.core', 'remove_samba_account', {
              username: account.username,
              confirmation,
            });
            toast('Samba login removed');
            await renderSharesManager(root);
          } catch (error) {
            toast(errorMessage(error, 'The Samba account could not be removed.'));
            remove.disabled = false;
          }
        };
        actions.append(provision, rotate, toggle, remove);
        card.append(username, description, actions, rotateForm);
        accountList.append(card);
      }
      accountSection.append(accountList);
    } else {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No Samba account plans are configured.';
      accountSection.append(empty);
    }
  } catch (error) {
    if (error.status !== 403) throw error;
    accountSection.hidden = true;
  }
  shell.append(accountSection);
  root.append(shell);
}

const unifiedRestoreProviders = [
  {
    id: 'backup.core',
    label: 'Local',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'managed',
  },
  {
    id: 'backup.sftp',
    label: 'SFTP',
    list: 'list',
    versions: 'versions',
    verify: 'verify_manifest',
    restore: 'restore',
    versionField: 'id',
    verifyField: 'version_id',
    restoreField: 'version_id',
    destinationRule: 'managed',
  },
  {
    id: 'backup.smb',
    label: 'SMB',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'files',
  },
  {
    id: 'backup.s3',
    label: 'S3-compatible',
    list: 'list',
    versions: 'versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'single-folder',
  },
  {
    id: 'backup.removable',
    label: 'Removable drive',
    list: 'list',
    versions: 'list_versions',
    verify: 'verify',
    restore: 'restore',
    versionField: 'version',
    verifyField: 'version',
    restoreField: 'version',
    destinationRule: 'managed',
  },
];

function unifiedRestoreVersion(provider, record) {
  const value = record?.[provider.versionField];
  return typeof value === 'string' && value.length > 0 && value.length <= 256 ? value : null;
}

function unifiedRestoreDestinationValid(provider, value) {
  const destination = String(value || '').trim();
  if (provider.destinationRule === 'files' && !destination.startsWith('files/')) return false;
  if (provider.destinationRule === 'single-folder') return validS3RestoreDestination(destination);
  return validSftpRestoreDestination(destination);
}

function unifiedRestoreDefaultDestination(provider, plan, version) {
  const safePlan = String(plan.id || 'backup')
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .slice(0, 48);
  const safeVersion = String(version)
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .slice(-16);
  const prefix =
    provider.destinationRule === 'files' || plan.source?.startsWith('files/') ? 'files/' : '';
  return `${prefix}restore-${safePlan}-${safeVersion}`;
}

async function renderUnifiedBackupRestoreWorkspace(
  root,
  onBack = () => renderBackupsManager(root),
) {
  root.replaceChildren();
  const shell = document.createElement('section');
  shell.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Restore center';
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => onBack().catch((error) => renderPluginError(root, error)),
  });
  const scan = ui.button('Scan available versions', { variant: 'primary', icon: 'refresh' });
  heading.append(title, back, scan);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Choose a provider and version, verify its contents, then restore into a new managed folder. SMB restores go to Files. Existing data is never replaced; access is checked again by the server for every operation.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.textContent = 'Scanning runs only when requested and may contact remote backup providers.';
  const inventory = document.createElement('div');
  inventory.className = 'backup-restore-inventory apps-manager-grid';
  inventory.append(
    ui.emptyState(
      'Backup providers are ready to scan',
      'Select “Scan available versions” to query installed providers. A disconnected removable drive or unavailable remote destination will be shown with its own error.',
      { icon: 'archive' },
    ),
  );
  shell.append(heading, intro, status, inventory);
  root.append(shell);

  const providers = unifiedRestoreProviders.filter((provider) =>
    visiblePluginIds?.has(provider.id),
  );
  if (!providers.length) {
    scan.disabled = true;
    status.textContent = 'No backup provider is currently available to this account.';
    return;
  }

  scan.onclick = async () => {
    scan.disabled = true;
    status.textContent = 'Querying installed backup providers and their version inventories…';
    inventory.setAttribute('aria-busy', 'true');
    inventory.replaceChildren();
    try {
      const providerResults = await Promise.allSettled(
        providers.map(async (provider) => {
          const plans = await pluginOperation(provider.id, provider.list, {});
          if (!Array.isArray(plans))
            throw new Error('Provider returned an invalid plan inventory.');
          const planResults = await Promise.allSettled(
            plans.map(async (plan) => {
              if (provider.id === 'backup.removable' && plan.mount_available === false) {
                return { plan, versions: [] };
              }
              const versions = await pluginOperation(provider.id, provider.versions, {
                id: plan.id,
              });
              if (!Array.isArray(versions))
                throw new Error('Provider returned an invalid version inventory.');
              return { plan, versions };
            }),
          );
          return { provider, plans, planResults };
        }),
      );
      inventory.replaceChildren();
      inventory.setAttribute('aria-busy', 'false');
      let discovered = 0;
      let failures = 0;
      for (let index = 0; index < providerResults.length; index += 1) {
        const result = providerResults[index];
        const provider = providers[index];
        const card = ui.card([], { className: 'backup-restore-provider-card' });
        const providerTitle = document.createElement('h3');
        providerTitle.textContent = provider.label;
        card.append(providerTitle);
        if (result.status === 'rejected') {
          failures += 1;
          card.append(
            ui.alert(errorMessage(result.reason, `${provider.label} inventory is unavailable.`), {
              variant: 'danger',
              icon: 'warning',
            }),
          );
          inventory.append(card);
          continue;
        }
        if (!result.value.plans.length) {
          const empty = document.createElement('p');
          empty.className = 'hint';
          empty.textContent = 'No configured backup destinations or jobs.';
          card.append(empty);
        }
        for (const planResult of result.value.planResults) {
          if (planResult.status === 'rejected') continue;
          const { plan, versions } = planResult.value;
          const planSection = document.createElement('section');
          planSection.className = 'backup-restore-plan';
          const planTitle = document.createElement('h4');
          planTitle.textContent = plan.name || plan.id || provider.label;
          const planDetail = document.createElement('p');
          planDetail.className = 'hint';
          const planAvailability =
            provider.id === 'backup.removable'
              ? plan.mount_available === false
                ? 'drive offline'
                : plan.mount_available === true
                  ? 'drive connected'
                  : 'drive status unavailable'
              : plan.enabled === false
                ? 'disabled plan'
                : 'available';
          planDetail.textContent = `${provider.label} · ${planAvailability} · ${versions.length} version(s)`;
          planSection.append(planTitle, planDetail);
          if (provider.id === 'backup.smb') {
            const recovery = document.createElement('section');
            recovery.className = 'backup-recovery-section';
            const recoveryTitle = document.createElement('h5');
            recoveryTitle.textContent = 'Interrupted restores';
            const recoveryHelp = document.createElement('p');
            recoveryHelp.className = 'hint';
            recoveryHelp.textContent =
              'Inspect only the Files destination you enter. Cleanup removes a receipt-owned partial folder; a published destination is always preserved.';
            const recoveryForm = document.createElement('form');
            recoveryForm.className = 'manager-form';
            const recoveryDestinationLabel = document.createElement('label');
            recoveryDestinationLabel.className = 'ui-field';
            recoveryDestinationLabel.append(document.createTextNode('Files destination'));
            const recoveryDestination = document.createElement('input');
            recoveryDestination.className = 'ui-field-control';
            recoveryDestination.required = true;
            recoveryDestination.maxLength = 512;
            recoveryDestination.placeholder = 'files/restored-documents';
            recoveryDestinationLabel.append(recoveryDestination);
            const inspectRecovery = ui.button('Inspect', { variant: 'ghost', type: 'submit' });
            recoveryForm.append(recoveryDestinationLabel, inspectRecovery);
            const recoveryStatus = document.createElement('p');
            recoveryStatus.className = 'hint';
            recoveryStatus.setAttribute('role', 'status');
            recoveryStatus.setAttribute('aria-live', 'polite');
            const recoveryAttempts = document.createElement('div');
            recoveryAttempts.className = 'backup-recovery-list';
            recoveryForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = recoveryDestination.value.trim();
              if (!target.startsWith('files/') || !validSftpRestoreDestination(target)) {
                recoveryStatus.textContent =
                  'Enter a normalized Files destination such as files/restored-documents.';
                recoveryDestination.focus();
                return;
              }
              inspectRecovery.disabled = true;
              recoveryStatus.textContent = 'Inspecting owned SMB restore attempts…';
              recoveryAttempts.replaceChildren();
              try {
                const attempts = await pluginOperation('backup.smb', 'list_restore_staging', {
                  id: plan.id,
                  destination: target,
                });
                if (!Array.isArray(attempts))
                  throw new Error('SMB restore recovery returned an invalid inventory.');
                for (const attempt of attempts) {
                  if (
                    attempt.destination !== target ||
                    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
                      attempt.restore_id,
                    )
                  ) {
                    throw new Error('SMB restore recovery returned an invalid ownership record.');
                  }
                  const attemptCard = ui.card([], { className: 'backup-recovery-attempt' });
                  const attemptTitle = document.createElement('strong');
                  attemptTitle.textContent = `Version ${attempt.version}`;
                  const attemptDetail = document.createElement('p');
                  attemptDetail.className = 'hint';
                  attemptDetail.textContent = `${attempt.staging_present ? 'partial staging remains' : 'staging is absent'} · ${attempt.destination_present ? 'published destination exists and will be preserved' : 'destination is not published'}`;
                  const cleanup = ui.button('Clean up staging', { variant: 'danger' });
                  cleanup.onclick = async () => {
                    const confirmation = `DISCARD SMB RESTORE ${plan.id} ${attempt.restore_id} ${target}`;
                    const typed = window.prompt(
                      `Remove only this receipt-owned temporary restore? Any published destination remains untouched. Type the exact phrase to continue:\n\n${confirmation}`,
                    );
                    if (typed !== confirmation) return;
                    cleanup.disabled = true;
                    recoveryStatus.textContent = 'Removing only the recorded SMB staging folder…';
                    try {
                      await pluginOperation('backup.smb', 'discard_restore_staging', {
                        id: plan.id,
                        destination: target,
                        restore_id: attempt.restore_id,
                        confirmation,
                      });
                      toast('Interrupted SMB restore staging cleaned up');
                      await recoveryForm.requestSubmit();
                    } catch (error) {
                      recoveryStatus.textContent = errorMessage(
                        error,
                        'SMB restore staging could not be cleaned up.',
                      );
                      cleanup.disabled = false;
                    }
                  };
                  attemptCard.append(attemptTitle, attemptDetail, cleanup);
                  recoveryAttempts.append(attemptCard);
                }
                recoveryStatus.textContent = attempts.length
                  ? `${attempts.length} owned restore attempt(s) found.`
                  : 'No interrupted SMB restore is recorded for this destination.';
              } catch (error) {
                recoveryStatus.textContent = errorMessage(
                  error,
                  'SMB restore recovery could not be inspected.',
                );
              } finally {
                inspectRecovery.disabled = false;
              }
            };
            recovery.append(
              recoveryTitle,
              recoveryHelp,
              recoveryForm,
              recoveryStatus,
              recoveryAttempts,
            );
            planSection.append(recovery);
          }
          if (!versions.length) {
            const none = document.createElement('p');
            none.className = 'hint';
            none.textContent =
              provider.id === 'backup.removable' && plan.mount_available === false
                ? 'Reconnect the configured removable drive to list and restore its versions.'
                : 'No completed versions were found.';
            planSection.append(none);
          }
          let invalidVersionRecords = 0;
          for (const record of versions) {
            const version = unifiedRestoreVersion(provider, record);
            if (!version) {
              invalidVersionRecords += 1;
              continue;
            }
            discovered += 1;
            const versionCard = ui.card([], {
              className: 'backup-version-card unified-backup-version',
            });
            const label = document.createElement('strong');
            label.textContent = `Version ${version}`;
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify integrity', { variant: 'ghost' });
            const integrityStatus = document.createElement('p');
            integrityStatus.className = 'hint';
            integrityStatus.setAttribute('role', 'status');
            integrityStatus.setAttribute('aria-live', 'polite');
            verify.onclick = async () => {
              verify.disabled = true;
              integrityStatus.textContent = 'Verifying this version…';
              try {
                const verifyVersion = await pluginOperation(provider.id, provider.verify, {
                  id: plan.id,
                  [provider.verifyField]: version,
                });
                if (provider.id === 'backup.sftp') {
                  integrityStatus.textContent = `Signed manifest verified · ${verifyVersion.files} file(s) · payload files are verified during restore.`;
                } else {
                  const files = verifyVersion.files_verified ?? verifyVersion.files;
                  integrityStatus.textContent =
                    files === undefined
                      ? 'Content integrity verified.'
                      : `Content integrity verified · ${files} file(s)${verifyVersion.bytes_verified || verifyVersion.bytes ? ` · ${displayBytes(verifyVersion.bytes_verified ?? verifyVersion.bytes)}` : ''}.`;
                }
              } catch (error) {
                integrityStatus.textContent = errorMessage(
                  error,
                  `${provider.label} verification failed.`,
                );
              } finally {
                verify.disabled = false;
              }
            };
            actions.append(verify);
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form backup-restore-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New managed folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.required = true;
            destination.maxLength = 512;
            destination.value = unifiedRestoreDefaultDestination(provider, plan, version);
            destinationLabel.append(destination);
            const restoreStatus = document.createElement('p');
            restoreStatus.className = 'hint backup-restore-feedback';
            restoreStatus.setAttribute('role', 'status');
            restoreStatus.setAttribute('aria-live', 'polite');
            let restoredFilesPath = null;
            const openRestoredFolder = ui.button('Open in Files', {
              variant: 'ghost',
              icon: 'folder',
            });
            openRestoredFolder.hidden = true;
            openRestoredFolder.onclick = () => {
              if (!restoredFilesPath) return;
              fileBrowserPath = restoredFilesPath;
              selectView('files', 'Files');
            };
            const restore = ui.button('Restore to new folder', {
              variant: 'primary',
              type: 'submit',
            });
            restoreForm.append(destinationLabel, restoreStatus, openRestoredFolder, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!unifiedRestoreDestinationValid(provider, target)) {
                restoreStatus.textContent =
                  provider.destinationRule === 'files'
                    ? 'Enter a new Files path such as files/restored-data.'
                    : provider.destinationRule === 'single-folder'
                      ? 'Enter one new folder name, optionally prefixed with files/.'
                      : 'Enter a normalized relative managed folder path without . or .. segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore ${provider.label} version ${version} into “${target}”? Existing data will not be overwritten.`,
                )
              ) {
                return;
              }
              restore.disabled = true;
              restoreStatus.textContent = 'Verifying and restoring into a new managed folder…';
              try {
                const restored = await pluginOperation(provider.id, provider.restore, {
                  id: plan.id,
                  [provider.restoreField]: version,
                  destination: target,
                });
                restoreStatus.textContent = `Restored ${restored.files_restored ?? restored.files ?? 0} file(s) into ${target}.`;
                restoredFilesPath = target.startsWith('files/')
                  ? target.slice('files/'.length)
                  : null;
                openRestoredFolder.hidden = !restoredFilesPath;
              } catch (error) {
                restoredFilesPath = null;
                openRestoredFolder.hidden = true;
                restoreStatus.textContent = errorMessage(
                  error,
                  `${provider.label} restore failed.`,
                );
              } finally {
                restore.disabled = false;
              }
            };
            versionCard.append(label, actions, integrityStatus, restoreForm);
            planSection.append(versionCard);
          }
          if (invalidVersionRecords) {
            failures += 1;
            const invalidVersions = document.createElement('p');
            invalidVersions.className = 'login-error';
            invalidVersions.textContent = `${provider.label}: ${invalidVersionRecords} version record(s) had no valid version ID and were omitted.`;
            invalidVersions.setAttribute('role', 'status');
            planSection.append(invalidVersions);
          }
          card.append(planSection);
        }
        for (const planResult of result.value.planResults) {
          if (planResult.status === 'fulfilled') continue;
          failures += 1;
          const planError = document.createElement('p');
          planError.className = 'login-error';
          planError.textContent = `${provider.label}: ${errorMessage(planResult.reason, 'could not list versions for a configured plan.')}`;
          card.append(planError);
        }
        inventory.append(card);
      }
      status.textContent = `Inventory scan complete · ${providers.length} provider(s) checked · ${discovered} version(s) available · ${failures} provider, plan, or version issue(s) shown below.`;
    } catch (error) {
      inventory.replaceChildren(
        ui.alert(errorMessage(error, 'The backup inventory could not be displayed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
      status.textContent = 'The inventory scan stopped unexpectedly. You can try again.';
    } finally {
      inventory.setAttribute('aria-busy', 'false');
      scan.disabled = false;
    }
  };
}

function backupEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create backup job';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Backups copy a managed folder to a versioned destination. Prefix the source with files/ to select a folder from Files; unprefixed paths continue to use managed application data.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'documents',
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('Source folder', 'source', existing?.source || '', { required: true }),
    managerTextField('Destination folder', 'destination', existing?.destination || '', {
      required: true,
    }),
    managerTextField(
      'Versions to retain (optional)',
      'keep_versions',
      existing?.keep_versions ?? '',
      {
        type: 'number',
        min: '1',
        max: '3650',
      },
    ),
  );
  const enabled = document.createElement('label');
  enabled.className = 'checkbox-label';
  const enabledInput = document.createElement('input');
  enabledInput.type = 'checkbox';
  enabledInput.name = 'enabled';
  enabledInput.checked = existing?.enabled ?? true;
  enabled.append(enabledInput, ' Enabled');
  form.append(enabled);
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save backup job', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const retention = String(fields.get('keep_versions') || '').trim();
    const nextRetention = retention ? Number(retention) : null;
    const previousRetention = existing?.keep_versions ?? null;
    if (
      nextRetention !== null &&
      (previousRetention === null || nextRetention < previousRetention) &&
      !window.confirm(
        `Keep only the newest ${nextRetention} local versions? Older verified versions may be permanently deleted after the next successful backup. No versions are deleted now.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.core', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        source: String(fields.get('source')).trim(),
        destination: String(fields.get('destination')).trim(),
        enabled: fields.get('enabled') === 'on',
        keep_versions: nextRetention,
      });
      toast('Backup job saved');
      await renderBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The backup job could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

async function renderBackupsManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = managerHeading('Protected copies', 'Backups', '+ Create backup job', () =>
    backupEditor(root),
  );
  const createJob = heading.lastElementChild;
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  headingActions.append(
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () => renderUnifiedBackupRestoreWorkspace(root),
    }),
    createJob,
  );
  heading.replaceChildren(heading.firstElementChild, headingActions);
  shell.append(heading);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage local versioned backup jobs. Running a job copies its selected managed source; it does not touch arbitrary host paths.';
  shell.append(intro);
  const jobs = await pluginOperation('backup.core', 'list', {});
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  if (!jobs.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-app';
    empty.textContent = 'No backup jobs are configured.';
    grid.append(empty);
  }
  for (const job of jobs) {
    const card = document.createElement('article');
    card.className =
      'ui-card ui-card--interactive ui-animate-in app-manager-card' +
      (job.enabled ? '' : ' disabled');
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const icon = document.createElement('div');
    icon.className = 'app-icon';
    icon.textContent = 'B';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = job.name;
    const state = document.createElement('span');
    state.textContent = job.enabled ? 'Enabled' : 'Disabled';
    details.append(name, state);
    top.append(icon, details);
    const paths = document.createElement('p');
    paths.className = 'manager-card-detail';
    paths.textContent = `${job.source} → ${job.destination} · ${job.keep_versions ?? 'all'} version(s)`;
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const run = ui.button('Run now', { variant: 'ghost' });
    run.onclick = async () => {
      if (!window.confirm(`Run ${job.name} now? This will create a backup version.`)) return;
      run.disabled = true;
      try {
        await pluginOperation('backup.core', 'run', { id: job.id });
        toast('Backup completed');
      } catch (error) {
        toast(errorMessage(error, 'The backup did not complete.'));
      } finally {
        run.disabled = false;
      }
    };
    const edit = ui.button('Edit', { variant: 'ghost', onClick: () => backupEditor(root, job) });
    const versions = ui.button('Versions', {
      variant: 'ghost',
      onClick: () => backupVersionsEditor(root, job),
    });
    const recovery = ui.button('Recovery', {
      variant: 'ghost',
      icon: 'refresh',
      onClick: () => renderBackupRecoveryWorkspace(root, job),
    });
    const remove = ui.button('Remove', { variant: 'danger' });
    remove.onclick = async () => {
      if (!window.confirm(`Remove ${job.name}? Existing backup versions are kept.`)) return;
      remove.disabled = true;
      try {
        await pluginOperation('backup.core', 'remove', { id: job.id });
        toast('Backup job removed; stored versions were kept');
        await renderBackupsManager(root);
      } catch (error) {
        toast(errorMessage(error, 'The backup job could not be removed.'));
        remove.disabled = false;
      }
    };
    controls.append(run, versions, recovery, edit, remove);
    card.append(top, paths, controls);
    grid.append(card);
  }
  shell.append(grid);
  if (visiblePluginIds?.has('backup.s3')) {
    await renderS3BackupDestinations(shell, root);
  }
  root.append(shell);
}

async function renderBackupRecoveryWorkspace(root, job) {
  root.replaceChildren();
  const shell = document.createElement('section');
  shell.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `Recovery · ${job.name}`;
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const scan = ui.button('Scan interrupted work', { variant: 'primary', icon: 'refresh' });
  heading.append(title, back, scan);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Inspect interrupted backup and restore work for this job. A verified backup can be published as a completed version; partial backup data can be discarded. Restore recovery only removes a staging folder with a valid HomeKhelper ownership receipt.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const backupSection = ui.card([], { className: 'backup-recovery-section' });
  const backupTitle = document.createElement('h3');
  backupTitle.textContent = 'Interrupted backup';
  const backupList = document.createElement('div');
  backupList.className = 'apps-manager-grid';
  const restoreSection = ui.card([], { className: 'backup-recovery-section' });
  const restoreTitle = document.createElement('h3');
  restoreTitle.textContent = 'Interrupted restore';
  const restoreHelp = document.createElement('p');
  restoreHelp.className = 'hint';
  restoreHelp.textContent =
    'Enter the destination path you selected for the restore. Only attempts owned by HomeKhelper at that destination are shown.';
  const restoreForm = document.createElement('form');
  restoreForm.className = 'manager-form';
  const destinationLabel = document.createElement('label');
  destinationLabel.className = 'ui-field';
  destinationLabel.append(document.createTextNode('Restore destination'));
  const destination = document.createElement('input');
  destination.className = 'ui-field-control';
  destination.required = true;
  destination.maxLength = 512;
  destination.placeholder = 'files/restored-data';
  destinationLabel.append(destination);
  const restoreScan = ui.button('Inspect restore attempts', { variant: 'ghost', type: 'submit' });
  restoreForm.append(destinationLabel, restoreScan);
  const restoreList = document.createElement('div');
  restoreList.className = 'apps-manager-grid';
  backupSection.append(backupTitle, backupList);
  restoreSection.append(restoreTitle, restoreHelp, restoreForm, restoreList);
  shell.append(heading, intro, status, backupSection, restoreSection);
  root.append(shell);

  const renderBackupStaging = async () => {
    backupList.replaceChildren();
    const attempts = await pluginOperation('backup.core', 'list_staging', { id: job.id });
    if (!Array.isArray(attempts)) throw new Error('Backup recovery returned an invalid inventory.');
    if (!attempts.length) {
      backupList.append(
        ui.emptyState(
          'No interrupted backup was found',
          'Completed versions remain available in the Versions view.',
          { icon: 'archive' },
        ),
      );
      return 0;
    }
    for (const attempt of attempts) {
      const card = ui.card([], { className: 'backup-recovery-attempt' });
      const label = document.createElement('strong');
      label.textContent = `Version ${attempt.version}`;
      const detail = document.createElement('p');
      detail.className = 'hint';
      detail.textContent = attempt.verified
        ? 'All manifest entries and file hashes verify. This attempt can be published.'
        : 'This attempt is incomplete or failed integrity verification. It can only be discarded.';
      const actions = document.createElement('div');
      actions.className = 'app-manager-controls';
      const recover = async (action, button) => {
        const actionWord = action.toUpperCase();
        const confirmation = `RECOVER BACKUP ${job.id} VERSION ${attempt.version} ACTION ${actionWord}`;
        const typed = window.prompt(
          `Type this exact phrase to ${action} the staged backup:\n\n${confirmation}`,
        );
        if (typed !== confirmation) return;
        button.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_staging', {
            id: job.id,
            version: attempt.version,
            action,
            confirmation,
          });
          toast(
            action === 'publish' ? 'Interrupted backup published' : 'Interrupted backup discarded',
          );
          await renderBackupStaging();
        } catch (error) {
          status.textContent = errorMessage(error, 'Backup recovery failed.');
        } finally {
          button.disabled = false;
        }
      };
      if (attempt.verified) {
        const publish = ui.button('Publish verified version', { variant: 'primary' });
        publish.onclick = () => recover('publish', publish);
        actions.append(publish);
      }
      const discard = ui.button('Discard staged data', { variant: 'danger' });
      discard.onclick = () => recover('discard', discard);
      actions.append(discard);
      card.append(label, detail, actions);
      backupList.append(card);
    }
    return attempts.length;
  };

  const renderRestoreStaging = async (target) => {
    const path = target.trim();
    if (!path) {
      restoreList.replaceChildren();
      destination.focus();
      return 0;
    }
    restoreList.replaceChildren();
    const attempts = await pluginOperation('backup.core', 'list_restore_staging', {
      id: job.id,
      destination: path,
    });
    if (!Array.isArray(attempts))
      throw new Error('Restore recovery returned an invalid inventory.');
    if (!attempts.length) {
      restoreList.append(
        ui.emptyState(
          'No owned interrupted restore was found',
          'Unmarked staging folders are intentionally hidden and cannot be removed here.',
          { icon: 'archive' },
        ),
      );
      return 0;
    }
    for (const attempt of attempts) {
      const card = ui.card([], { className: 'backup-recovery-attempt' });
      const label = document.createElement('strong');
      label.textContent = `Restore ${attempt.restore_id}`;
      const detail = document.createElement('p');
      detail.className = 'hint';
      const stageState = attempt.staging_present
        ? attempt.staging_verified
          ? 'staged data verified'
          : 'staged data incomplete'
        : 'staging data already absent';
      const destinationState = attempt.destination_present
        ? attempt.destination_verified
          ? 'destination published and verified'
          : 'destination exists but does not verify'
        : 'destination not published';
      detail.textContent = `Version ${attempt.version} · ${attempt.destination} · ${stageState} · ${destinationState}`;
      const cleanup = ui.button('Clean up owned staging', { variant: 'danger' });
      cleanup.onclick = async () => {
        const confirmation = `DISCARD BACKUP RESTORE ${job.id} ${attempt.restore_id} ${path}`;
        const typed = window.prompt(
          `This removes only the recorded staging directory, never the destination. Type the exact phrase to continue:\n\n${confirmation}`,
        );
        if (typed !== confirmation) return;
        cleanup.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_restore_staging', {
            id: job.id,
            destination: path,
            restore_id: attempt.restore_id,
            confirmation,
          });
          toast('Interrupted restore staging cleaned up');
          await renderRestoreStaging(path);
        } catch (error) {
          status.textContent = errorMessage(error, 'Restore recovery failed.');
        } finally {
          cleanup.disabled = false;
        }
      };
      card.append(label, detail, cleanup);
      restoreList.append(card);
    }
    return attempts.length;
  };

  scan.onclick = async () => {
    scan.disabled = true;
    status.textContent = 'Inspecting interrupted backup attempts…';
    try {
      const count = await renderBackupStaging();
      status.textContent = `${count} interrupted backup attempt(s) found.`;
    } catch (error) {
      status.textContent = errorMessage(
        error,
        'Interrupted backup attempts could not be inspected.',
      );
    } finally {
      scan.disabled = false;
    }
  };
  restoreForm.onsubmit = async (event) => {
    event.preventDefault();
    restoreScan.disabled = true;
    status.textContent = 'Inspecting owned restore attempts…';
    try {
      const count = await renderRestoreStaging(destination.value);
      status.textContent = `${count} interrupted restore attempt(s) found for this destination.`;
    } catch (error) {
      status.textContent = errorMessage(error, 'Restore attempts could not be inspected.');
    } finally {
      restoreScan.disabled = false;
    }
  };
}

async function renderExternalExposureWorkspace(root) {
  root.replaceChildren();
  const workspace = document.createElement('section');
  workspace.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'External access plan';
  const refresh = ui.button('Refresh plan', { variant: 'ghost', icon: 'arrowUp' });
  heading.append(title, refresh);
  const explanation = document.createElement('p');
  explanation.className = 'workspace-intro';
  explanation.textContent =
    'Review and manage HTTPS exposures for installed reverse-proxy publications. Applying an exposure uses only explicitly configured proxy, DNS, PCP, and firewall providers; unsupported or missing providers fail closed.';
  const status = document.createElement('p');
  status.className = 'hint';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const planRoot = document.createElement('div');
  const intentSection = document.createElement('section');
  intentSection.className = 'ui-card';
  const intentHeading = document.createElement('h3');
  intentHeading.textContent = 'Exposure intents';
  const intentHelp = document.createElement('p');
  intentHelp.className = 'hint';
  intentHelp.textContent =
    'IPv4 uses a private proxy address and an explicit router forward. IPv6 is direct: enter the exact stable global address on the proxy and a separate private/VPN address to restore when disabled. IPv6 never uses NAT or PCP.';
  const intentStatus = document.createElement('p');
  intentStatus.className = 'hint';
  intentStatus.setAttribute('role', 'status');
  intentStatus.setAttribute('aria-live', 'polite');
  const intentList = document.createElement('div');
  intentList.className = 'apps-manager-grid';
  const intentForm = document.createElement('form');
  intentForm.className = 'app-manager-editor-form';
  const publicationSelect = document.createElement('select');
  publicationSelect.required = true;
  publicationSelect.setAttribute('aria-label', 'Reverse-proxy publication');
  const publicAddressInput = document.createElement('input');
  publicAddressInput.required = true;
  publicAddressInput.type = 'text';
  publicAddressInput.inputMode = 'decimal';
  publicAddressInput.placeholder = 'Public IPv4 or IPv6 address';
  publicAddressInput.setAttribute('aria-label', 'Public IPv4 or IPv6 address');
  const vpnBindAddressInput = document.createElement('input');
  vpnBindAddressInput.type = 'text';
  vpnBindAddressInput.inputMode = 'text';
  vpnBindAddressInput.placeholder = 'VPN fallback address for IPv6';
  vpnBindAddressInput.setAttribute('aria-label', 'VPN fallback address for IPv6');
  vpnBindAddressInput.hidden = true;
  const saveIntent = ui.button('Save exposure intent', { variant: 'primary' });
  saveIntent.type = 'submit';
  intentForm.append(publicationSelect, publicAddressInput, vpnBindAddressInput, saveIntent);
  const intentData = { exposures: [], publications: [] };
  const renderIntents = async () => {
    intentStatus.textContent = 'Loading exposure intents…';
    intentList.replaceChildren();
    publicationSelect.replaceChildren();
    try {
      const [exposures, publications] = await Promise.all([
        pluginOperation('network.external-exposure', 'list', {}),
        visiblePluginIds?.has('vpn.reverse-proxy')
          ? pluginOperation('vpn.reverse-proxy', 'list', {})
          : Promise.resolve([]),
      ]);
      intentData.exposures = exposures;
      intentData.publications = publications;
      const available = publications.filter((item) =>
        ['vpn_only', 'external_tls'].includes(item.mode),
      );
      for (const publication of available) {
        const option = document.createElement('option');
        option.value = publication.id;
        option.textContent = `${publication.id} · ${publication.hostname}`;
        publicationSelect.append(option);
      }
      if (!available.length) {
        const option = document.createElement('option');
        option.value = '';
        option.textContent = 'Create a reverse-proxy publication first';
        option.disabled = true;
        option.selected = true;
        publicationSelect.append(option);
        saveIntent.disabled = true;
      } else {
        saveIntent.disabled = false;
      }
      for (const exposure of exposures) {
        const publication = publications.find((item) => item.id === exposure.publication_id);
        const card = ui.card([], { className: 'app-manager-card' });
        const name = document.createElement('strong');
        name.textContent = `${exposure.id} · ${exposure.hostname}`;
        const details = document.createElement('p');
        details.className = 'hint';
        const active = publication?.mode === 'external_tls';
        details.textContent = `Proxy: ${exposure.proxy_address}:443 · Public: ${exposure.public_address} · ${active ? 'Published' : 'Disabled'}`;
        const controls = document.createElement('div');
        controls.className = 'app-manager-controls';
        const applyExposure = ui.button(active ? 'Applied' : 'Apply exposure', {
          variant: 'primary',
        });
        applyExposure.disabled = active;
        const disableExposure = ui.button('Disable exposure', { variant: 'danger' });
        disableExposure.disabled = !active;
        const removeExposure = ui.button('Remove intent', { variant: 'ghost' });
        const result = document.createElement('p');
        result.className = 'hint';
        result.setAttribute('role', 'status');
        result.setAttribute('aria-live', 'polite');
        applyExposure.onclick = async () => {
          if (
            !window.confirm(
              `Publish ${exposure.hostname} externally and synchronize its managed DNS record?`,
            )
          )
            return;
          applyExposure.disabled = true;
          result.textContent = 'Applying proxy, optional PCP, and DNS changes…';
          try {
            await pluginOperation('network.external-exposure', 'apply', { id: exposure.id });
            result.textContent = 'Exposure applied through configured providers.';
          } catch (error) {
            result.textContent = errorMessage(error, 'Exposure could not be applied.');
          }
          await renderIntents();
          await renderPlan();
        };
        disableExposure.onclick = async () => {
          if (!window.confirm(`Disable ${exposure.hostname} and remove its managed DNS record?`))
            return;
          disableExposure.disabled = true;
          result.textContent = 'Disabling proxy, optional PCP, and DNS publication…';
          try {
            await pluginOperation('network.external-exposure', 'disable', { id: exposure.id });
            result.textContent = 'Exposure disabled.';
          } catch (error) {
            result.textContent = errorMessage(error, 'Exposure could not be disabled.');
          }
          await renderIntents();
          await renderPlan();
        };
        removeExposure.onclick = async () => {
          if (active) {
            result.textContent = 'Disable the exposure before removing its intent.';
            return;
          }
          try {
            await pluginOperation('network.external-exposure', 'remove', { id: exposure.id });
            await renderIntents();
            await renderPlan();
          } catch (error) {
            result.textContent = errorMessage(error, 'Exposure intent could not be removed.');
          }
        };
        controls.append(applyExposure, disableExposure, removeExposure);
        card.append(name, details, controls, result);
        intentList.append(card);
      }
      intentStatus.textContent = `${exposures.length} exposure intent(s) · proxy ${visiblePluginIds?.has('vpn.reverse-proxy') ? 'available' : 'missing'} · public DNS provider selection is shown in the plan · PCP configuration is reflected by the plan.`;
    } catch (error) {
      intentStatus.textContent = errorMessage(error, 'Exposure intents could not be loaded.');
    }
  };
  publicationSelect.onchange = () => {
    const publication = intentData.publications.find((item) => item.id === publicationSelect.value);
    if (!publication) return;
    publicAddressInput.dataset.hostname = publication.hostname;
    publicAddressInput.dataset.proxyAddress = publication.bind_address;
  };
  publicAddressInput.oninput = () => {
    const ipv6 = publicAddressInput.value.includes(':');
    vpnBindAddressInput.hidden = !ipv6;
    vpnBindAddressInput.required = ipv6;
    if (ipv6 && !vpnBindAddressInput.value) {
      const selected = intentData.publications.find((item) => item.id === publicationSelect.value);
      const vpnPublication = intentData.publications.find(
        (item) =>
          item.mode === 'vpn_only' &&
          item.app_id === selected?.app_id &&
          item.hostname === selected?.hostname,
      );
      vpnBindAddressInput.value = vpnPublication?.bind_address || '';
    }
  };
  intentForm.onsubmit = async (event) => {
    event.preventDefault();
    const publication = intentData.publications.find((item) => item.id === publicationSelect.value);
    if (!publication) return;
    const publicAddress = publicAddressInput.value.trim();
    const exposure = {
      id: publication.id,
      publication_id: publication.id,
      hostname: publication.hostname,
      public_address: publicAddress,
      proxy_address: publicAddress.includes(':') ? publicAddress : publication.bind_address,
      vpn_bind_address: publicAddress.includes(':') ? vpnBindAddressInput.value.trim() : null,
      external_port: 443,
      proxy_port: 443,
      protocol: 'tcp',
    };
    saveIntent.disabled = true;
    try {
      await pluginOperation('network.external-exposure', 'upsert', exposure);
      publicAddressInput.value = '';
      vpnBindAddressInput.value = '';
      vpnBindAddressInput.hidden = true;
      vpnBindAddressInput.required = false;
      await renderIntents();
      await renderPlan();
    } catch (error) {
      intentStatus.textContent = errorMessage(error, 'Exposure intent was rejected.');
    } finally {
      saveIntent.disabled = false;
    }
  };
  intentSection.append(intentHeading, intentHelp, intentStatus, intentForm, intentList);
  const actions = document.createElement('div');
  actions.className = 'app-manager-controls';
  const applyFirewall = ui.button('Apply host firewall rules', { variant: 'primary' });
  const rollbackFirewall = ui.button('Remove managed firewall rules', { variant: 'danger' });
  const firewallStatus = document.createElement('p');
  firewallStatus.className = 'hint';
  firewallStatus.setAttribute('role', 'status');
  firewallStatus.setAttribute('aria-live', 'polite');
  actions.append(applyFirewall, rollbackFirewall);

  const renderPlan = async () => {
    refresh.disabled = true;
    status.textContent = 'Loading the exposure plan…';
    planRoot.replaceChildren();
    applyFirewall.disabled = true;
    rollbackFirewall.disabled = true;
    try {
      const plan = await pluginOperation('network.external-exposure', 'plan', {});
      const provider = document.createElement('p');
      provider.className = 'hint';
      provider.textContent = `NAT provider: ${plan.nat_provider} · Host firewall provider: ${plan.firewall_provider}`;
      intentStatus.textContent = `${intentData.exposures.length} exposure intent(s) · NAT ${plan.nat_provider === 'router.unconfigured' ? 'manual forwarding' : plan.nat_provider} · public DNS ${plan.public_dns_provider} · reverse proxy ${visiblePluginIds?.has('vpn.reverse-proxy') ? 'available' : 'unavailable'}.`;
      const canApplyFirewall = plan.firewall_provider !== 'firewall.unconfigured';
      applyFirewall.disabled = !canApplyFirewall;
      rollbackFirewall.disabled = !canApplyFirewall;
      const tableSection = (headingText, rows, columns, emptyText) => {
        const section = document.createElement('section');
        section.className = 'ui-card';
        const sectionTitle = document.createElement('h3');
        sectionTitle.textContent = headingText;
        section.append(sectionTitle);
        if (!rows.length) {
          const empty = document.createElement('p');
          empty.className = 'hint';
          empty.textContent = emptyText;
          section.append(empty);
          return section;
        }
        const table = document.createElement('table');
        table.className = 'csv-preview-table';
        const head = document.createElement('thead');
        const headRow = document.createElement('tr');
        for (const [key, label] of columns) {
          const cell = document.createElement('th');
          cell.scope = 'col';
          cell.textContent = label;
          headRow.append(cell);
        }
        head.append(headRow);
        table.append(head);
        const body = document.createElement('tbody');
        for (const record of rows) {
          const row = document.createElement('tr');
          for (const [key] of columns) {
            const cell = document.createElement('td');
            cell.textContent = String(record[key] ?? '');
            row.append(cell);
          }
          body.append(row);
        }
        table.append(body);
        section.append(table);
        return section;
      };
      planRoot.append(
        provider,
        tableSection(
          plan.nat_provider === 'router.unconfigured'
            ? 'Router port forwards · configure manually'
            : `Router port forwards · ${plan.nat_provider}`,
          plan.port_forwards || [],
          [
            ['exposure_id', 'Exposure'],
            ['protocol', 'Protocol'],
            ['external_port', 'Router port'],
            ['internal_address', 'Proxy address'],
            ['internal_port', 'Proxy port'],
          ],
          'No external HTTPS exposures are configured.',
        ),
        tableSection(
          'Host firewall bindings',
          plan.firewall_bindings || [],
          [
            ['exposure_id', 'Exposure'],
            ['address', 'Private address'],
            ['port', 'TCP port'],
          ],
          'No host firewall bindings are needed.',
        ),
        tableSection(
          'Public DNS targets · synchronized on exposure apply',
          plan.dns_targets || [],
          [
            ['hostname', 'Hostname'],
            ['record_type', 'Record'],
            ['value', 'Address'],
          ],
          'No DNS records are needed.',
        ),
      );
      for (const note of plan.notes || []) {
        const noteNode = document.createElement('p');
        noteNode.className = 'hint';
        noteNode.textContent = note;
        planRoot.append(noteNode);
      }
      status.textContent = `Plan loaded · ${plan.port_forwards?.length || 0} router forward(s), ${plan.firewall_bindings?.length || 0} firewall binding(s), ${plan.dns_targets?.length || 0} DNS target(s).`;
      if (!canApplyFirewall)
        firewallStatus.textContent =
          'Firewall changes are unavailable because no host firewall provider is enabled.';
    } catch (error) {
      status.textContent = errorMessage(error, 'The external access plan could not be loaded.');
      planRoot.replaceChildren(
        ui.alert(status.textContent, { variant: 'danger', icon: 'warning' }),
      );
    } finally {
      refresh.disabled = false;
    }
  };
  refresh.onclick = async () => {
    await renderIntents();
    await renderPlan();
  };
  applyFirewall.onclick = async () => {
    if (
      !window.confirm(
        'Apply the exact private TCP 443 firewall bindings shown above? Router forwarding and DNS will remain unchanged.',
      )
    )
      return;
    applyFirewall.disabled = true;
    firewallStatus.textContent = 'Applying managed host firewall rules…';
    try {
      const result = await pluginOperation('network.external-exposure', 'apply_firewall', {});
      firewallStatus.textContent = `Firewall rules applied through ${result.provider}.`;
    } catch (error) {
      firewallStatus.textContent = errorMessage(error, 'Host firewall rules could not be applied.');
    } finally {
      await renderPlan();
    }
  };
  rollbackFirewall.onclick = async () => {
    if (
      !window.confirm(
        'Remove only HomeKhelper-managed external HTTPS firewall rules? Administrator-owned rules are preserved.',
      )
    )
      return;
    rollbackFirewall.disabled = true;
    firewallStatus.textContent = 'Removing HomeKhelper-managed firewall rules…';
    try {
      const result = await pluginOperation('network.external-exposure', 'rollback_firewall', {});
      firewallStatus.textContent = `Managed firewall rules removed through ${result.provider}.`;
    } catch (error) {
      firewallStatus.textContent = errorMessage(
        error,
        'Managed firewall rules could not be removed.',
      );
    } finally {
      await renderPlan();
    }
  };
  workspace.append(heading, explanation, intentSection, status, planRoot, actions, firewallStatus);
  root.append(workspace);
  await renderIntents();
  await renderPlan();
}

function validSftpRestoreDestination(value) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 512 ||
    /[\\\u0000-\u001f\u007f]/.test(value)
  ) {
    return false;
  }
  const relative = value.startsWith('files/') ? value.slice(6) : value;
  return (
    relative.length > 0 &&
    relative.split('/').every((part) => part && part !== '.' && part !== '..')
  );
}

function validRemovablePlanIdentifier(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(value);
}

function validRemovableMountIdentifier(value) {
  return validRemovablePlanIdentifier(value);
}

function validRemovableRelativePath(value, allowFilesPrefix = false) {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.length > 512 ||
    /[\\\u0000-\u001f\u007f]/.test(value)
  ) {
    return false;
  }
  const relative = allowFilesPrefix && value.startsWith('files/') ? value.slice(6) : value;
  return (
    relative.length > 0 &&
    !relative.startsWith('/') &&
    relative.split('/').every((part) => part && part !== '.' && part !== '..')
  );
}

function removablePlanFromFields(fields, existing = null) {
  const id = String(fields.get('id') || '').trim();
  const name = String(fields.get('name') || '').trim();
  const mountId = String(fields.get('mount_id') || '').trim();
  const source = String(fields.get('source') || '').trim();
  const destination = String(fields.get('destination') || '').trim();
  const retentionText = String(fields.get('keep_versions') || '').trim();
  const retention = retentionText ? Number(retentionText) : null;
  if (!validRemovablePlanIdentifier(id)) {
    throw new Error('Use a plan identifier with letters, numbers, dots, dashes or underscores.');
  }
  if (existing && id !== existing.id) throw new Error('The plan identifier cannot be changed.');
  if (!name || name.length > 128) throw new Error('Plan name must contain 1 to 128 characters.');
  if (!validRemovableMountIdentifier(mountId)) {
    throw new Error('Enter the identifier of an existing storage mount.');
  }
  if (!validRemovableRelativePath(source, true)) {
    throw new Error('Source must be a relative managed path; use files/ for Files.');
  }
  if (!validRemovableRelativePath(destination)) {
    throw new Error('Destination must be a relative folder on the removable drive.');
  }
  if (retention !== null && (!Number.isInteger(retention) || retention < 1 || retention > 3650)) {
    throw new Error('Retention must be blank or a whole number from 1 to 3650.');
  }
  return {
    id,
    name,
    mount_id: mountId,
    source,
    destination,
    enabled: fields.get('enabled') === 'on',
    keep_versions: retention,
  };
}

async function removableBackupPlanEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create removable-drive backup';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Choose a removable volume you are allowed to access. HomeKhelper writes only to an active mount and never mounts or formats a drive.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  const mountField = document.createElement('label');
  mountField.className = 'field-label ui-field';
  mountField.append('Removable volume');
  const mountSelect = document.createElement('select');
  mountSelect.name = 'mount_id';
  mountSelect.required = true;
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = 'Select an authorized removable volume';
  mountSelect.append(placeholder);
  mountField.append(mountSelect);
  const mountHelp = document.createElement('small');
  mountHelp.className = 'field-hint';
  mountHelp.textContent =
    'Only mounted removable volumes permitted by your storage access rules appear here.';
  mountField.append(mountHelp);
  const mountLoadError = document.createElement('small');
  mountLoadError.className = 'login-error';
  mountLoadError.hidden = true;
  mountField.append(mountLoadError);
  form.append(
    managerTextField('Plan identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9][A-Za-z0-9._-]{0,95}',
      placeholder: 'usb-documents',
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    mountField,
    managerTextField('Managed source folder', 'source', existing?.source || '', {
      required: true,
      placeholder: 'files/documents',
    }),
    managerTextField('Destination folder on drive', 'destination', existing?.destination || '', {
      required: true,
      placeholder: 'homekhelper/documents',
    }),
    managerTextField(
      'Versions to retain (optional)',
      'keep_versions',
      existing?.keep_versions ?? '',
      {
        type: 'number',
        min: '1',
        max: '3650',
      },
    ),
  );
  const enabled = document.createElement('label');
  enabled.className = 'checkbox-label';
  const enabledInput = document.createElement('input');
  enabledInput.type = 'checkbox';
  enabledInput.name = 'enabled';
  enabledInput.checked = existing?.enabled ?? true;
  enabled.append(enabledInput, ' Enabled');
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () =>
      renderRemovableBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save plan', { variant: 'primary', type: 'submit' });
  save.disabled = true;
  actions.append(cancel, save);
  form.append(enabled, feedback, actions);
  try {
    const mounts = await pluginOperation('backup.removable', 'available_mounts', {});
    for (const mount of Array.isArray(mounts) ? mounts : []) {
      if (!mount || !validRemovableMountIdentifier(mount.id)) continue;
      const option = document.createElement('option');
      option.value = mount.id;
      option.textContent = mount.id;
      mountSelect.append(option);
    }
    if (
      existing?.mount_id &&
      ![...mountSelect.children].some((option) => option.value === existing.mount_id)
    ) {
      const option = document.createElement('option');
      option.value = existing.mount_id;
      option.textContent = `${existing.mount_id} (currently unavailable)`;
      mountSelect.append(option);
    }
    mountSelect.value = existing?.mount_id || '';
    save.disabled = mountSelect.children.length <= 1;
    if (!save.disabled) mountLoadError.hidden = true;
    else {
      mountLoadError.textContent =
        'No authorized removable volume is mounted. Connect one and confirm its storage access first.';
      mountLoadError.hidden = false;
    }
  } catch (error) {
    mountLoadError.textContent = errorMessage(
      error,
      'Could not load authorized removable volumes.',
    );
    mountLoadError.hidden = false;
  }
  mountSelect.onchange = () => {
    save.disabled = !mountSelect.value;
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    let plan;
    try {
      plan = removablePlanFromFields(new FormData(form), existing);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'Check the removable backup plan fields.');
      feedback.hidden = false;
      return;
    }
    if (
      plan.keep_versions !== null &&
      plan.keep_versions !== (existing?.keep_versions ?? null) &&
      !window.confirm(
        `Keep only the newest ${plan.keep_versions} versions? Older verified versions on the drive may be deleted after the next successful backup.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.removable', 'upsert', plan);
      toast(existing ? 'Removable backup plan updated' : 'Removable backup plan created');
      await renderRemovableBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The removable backup plan could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

async function renderRemovableBackupsManager(root) {
  startRemovableBackupEventStream(root);
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = managerHeading(
    'Data protection',
    'Removable-drive backups',
    '+ Add backup plan',
    () => removableBackupPlanEditor(root),
  );
  const addPlan = heading.lastElementChild;
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  const refreshStatus = ui.button('Refresh status', {
    variant: 'ghost',
    icon: 'refresh',
    onClick: async () => {
      refreshStatus.disabled = true;
      await renderRemovableBackupsManager(root);
    },
  });
  headingActions.append(
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () =>
        renderUnifiedBackupRestoreWorkspace(root, () => renderRemovableBackupsManager(root)),
    }),
    refreshStatus,
    addPlan,
  );
  heading.replaceChildren(heading.firstElementChild, headingActions);
  shell.append(heading);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'The selected mount must already exist in Storage and be an active removable-device filesystem. HomeKhelper will not format or mount it. This view refreshes when Linux reports a drive change; use Refresh status if notifications are unavailable. Restores are verified and always go to a new managed folder.';
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  grid.setAttribute('aria-busy', 'true');
  grid.append(
    ui.emptyState('Loading backup plans', 'Checking configured removable-drive backups.', {
      icon: 'archive',
    }),
  );
  shell.append(intro, grid);
  root.append(shell);
  try {
    const plans = await pluginOperation('backup.removable', 'list', {});
    grid.replaceChildren();
    grid.setAttribute('aria-busy', 'false');
    if (!plans.length) {
      grid.append(
        ui.emptyState(
          'No removable-drive backup plans',
          'Add a plan using a mount ID already configured in Storage. The removable drive must be mounted and identified by Linux as removable.',
          { icon: 'archive' },
        ),
      );
    }
    for (const plan of plans) {
      const card = ui.card([], { className: 'app-manager-card' });
      const top = document.createElement('div');
      top.className = 'app-manager-top';
      const badge = document.createElement('div');
      badge.className = 'app-icon';
      badge.append(icon('archive'));
      const details = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = plan.name;
      const state = document.createElement('span');
      state.textContent = plan.enabled ? 'Enabled' : 'Disabled';
      details.append(name, state);
      top.append(badge, details);
      const summary = document.createElement('p');
      summary.className = 'manager-card-detail';
      summary.textContent = `Mount ${plan.mount_id} · ${plan.source} → ${plan.destination} · ${plan.keep_versions ?? 'all'} version(s)`;
      const status = document.createElement('p');
      status.className = 'hint';
      status.setAttribute('role', 'status');
      status.setAttribute('aria-live', 'polite');
      status.textContent =
        plan.mount_available === false
          ? 'Drive offline · connect the configured drive to run this backup.'
          : plan.mount_available === true
            ? plan.enabled
              ? 'Drive connected · ready for an on-demand backup.'
              : 'Drive connected · backup plan disabled.'
            : plan.enabled
              ? 'Drive status unavailable · refresh to check the connection.'
              : 'Disabled; no backup will run until enabled.';
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const run = ui.button('Run now', { variant: 'primary', icon: 'play' });
      let connectionStatusStale = false;
      run.disabled = !plan.enabled || plan.mount_available === false;
      run.onclick = async () => {
        if (!window.confirm(`Run ${plan.name} on the currently mounted removable drive?`)) return;
        run.disabled = true;
        status.textContent = 'Creating and verifying a new backup version…';
        try {
          const result = await pluginOperation('backup.removable', 'run', { id: plan.id });
          status.textContent = `Backup complete · version ${result.version} · ${result.files} file(s) · ${displayBytes(result.bytes)}.`;
          toast('Removable-drive backup completed');
        } catch (error) {
          status.textContent = errorMessage(error, 'The removable-drive backup did not complete.');
          if (
            /not an active removable filesystem mount|mount identity changed|destination changed|became unavailable/i.test(
              status.textContent,
            )
          ) {
            connectionStatusStale = true;
            status.textContent += ' Refresh status before trying again.';
          }
        } finally {
          run.disabled = !plan.enabled || plan.mount_available === false || connectionStatusStale;
        }
      };
      const versionsButton = ui.button('Versions', { variant: 'ghost', icon: 'archive' });
      const edit = ui.button('Edit', {
        variant: 'ghost',
        onClick: () => removableBackupPlanEditor(root, plan),
      });
      const toggle = ui.button(plan.enabled ? 'Disable' : 'Enable', { variant: 'ghost' });
      toggle.onclick = async () => {
        toggle.disabled = true;
        try {
          await pluginOperation('backup.removable', 'upsert', { ...plan, enabled: !plan.enabled });
          await renderRemovableBackupsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'The backup plan state could not be changed.'));
          toggle.disabled = false;
        }
      };
      const remove = ui.button('Remove', { variant: 'danger' });
      remove.onclick = async () => {
        if (!window.confirm(`Remove ${plan.name}? Stored versions on the drive will remain.`))
          return;
        remove.disabled = true;
        try {
          await pluginOperation('backup.removable', 'remove', { id: plan.id });
          toast('Backup plan removed; stored versions were kept');
          await renderRemovableBackupsManager(root);
        } catch (error) {
          toast(errorMessage(error, 'The backup plan could not be removed.'));
          remove.disabled = false;
        }
      };
      const versions = document.createElement('section');
      versions.className = 'backup-s3-versions';
      versions.hidden = true;
      versionsButton.onclick = async () => {
        versionsButton.disabled = true;
        versions.hidden = false;
        versions.replaceChildren(
          ui.emptyState('Loading versions', 'Checking the mounted removable drive.', {
            icon: 'archive',
          }),
        );
        try {
          const records = await pluginOperation('backup.removable', 'list_versions', {
            id: plan.id,
          });
          versions.replaceChildren();
          if (!records.length) {
            versions.append(
              ui.emptyState('No versions found', 'Run a backup to create the first version.', {
                icon: 'archive',
              }),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const details = document.createElement('div');
            const label = document.createElement('strong');
            label.textContent = `Version ${record.version}`;
            details.append(label);
            const created = Number(record.version);
            if (Number.isSafeInteger(created) && created > 0) {
              const timestamp = document.createElement('span');
              timestamp.className = 'hint';
              timestamp.textContent = `Created ${new Date(created).toLocaleString()}`;
              details.append(timestamp);
            }
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify', { variant: 'ghost' });
            const verifyStatus = document.createElement('p');
            verifyStatus.className = 'hint backup-restore-feedback';
            verifyStatus.setAttribute('role', 'status');
            verifyStatus.setAttribute('aria-live', 'polite');
            verify.onclick = async () => {
              verify.disabled = true;
              verifyStatus.textContent = 'Checking all file hashes…';
              try {
                const result = await pluginOperation('backup.removable', 'verify', {
                  id: plan.id,
                  version: record.version,
                });
                verifyStatus.textContent = `Integrity verified · ${result.files_verified} file(s) · ${displayBytes(result.bytes_verified)}.`;
              } catch (error) {
                verifyStatus.textContent = errorMessage(error, 'This version did not verify.');
              } finally {
                verify.disabled = false;
              }
            };
            actions.append(verify);
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form backup-restore-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New restore folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.maxLength = 512;
            destination.required = true;
            destination.value = `${plan.source.startsWith('files/') ? 'files/' : ''}restore-${plan.id}-${record.version}`;
            destinationLabel.append(destination);
            const restoreStatus = document.createElement('p');
            restoreStatus.className = 'hint backup-restore-feedback';
            restoreStatus.setAttribute('role', 'status');
            restoreStatus.setAttribute('aria-live', 'polite');
            const restore = ui.button('Verify and restore', {
              variant: 'primary',
              type: 'submit',
            });
            restoreForm.append(destinationLabel, restoreStatus, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!validRemovableRelativePath(target, true)) {
                restoreStatus.textContent =
                  'Enter a normalized managed folder path without . or .. segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore version ${record.version} into “${target}”? Existing data will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              restoreStatus.textContent = 'Verifying the manifest and restoring files…';
              try {
                const result = await pluginOperation('backup.removable', 'restore', {
                  id: plan.id,
                  version: record.version,
                  destination: target,
                  overwrite: false,
                });
                restoreStatus.textContent = `Restored ${result.files_restored} file(s) into ${target}.`;
                toast(`Restored ${result.files_restored} file(s)`);
              } catch (error) {
                restoreStatus.textContent = errorMessage(
                  error,
                  'The removable backup could not be restored.',
                );
              } finally {
                restore.disabled = false;
              }
            };
            row.append(details, actions, verifyStatus, restoreForm);
            versions.append(row);
          }
        } catch (error) {
          versions.replaceChildren(
            ui.alert(errorMessage(error, 'Removable backup versions could not be loaded.'), {
              variant: 'danger',
              icon: 'warning',
            }),
          );
        } finally {
          versionsButton.disabled = false;
        }
      };
      controls.append(run, versionsButton, edit, toggle, remove);
      card.append(top, summary, status, controls, versions);
      grid.append(card);
    }
  } catch (error) {
    grid.replaceChildren(
      ui.alert(errorMessage(error, 'Removable-drive backup plans could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
    grid.setAttribute('aria-busy', 'false');
  }
}

function sftpBackupDestinationEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Add an SFTP destination';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Pin the server fingerprint obtained from a trusted source. This saves settings without connecting. Store the password or private key in SecretStore first; only its reference is entered here.';
  const secretCommand = document.createElement('code');
  secretCommand.className = 'backup-secret-command';
  secretCommand.textContent =
    'sudo -u homekhelper homectl secret put backup.sftp <key> --state-path /var/lib/homekhelper/homekhelper.db';
  const secretHint = document.createElement('p');
  secretHint.className = 'hint';
  secretHint.textContent =
    'Supply the secret through standard input; never put it in the command line.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'offsite',
      maxLength: 64,
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', {
      required: true,
      maxLength: 128,
    }),
    managerTextField('Server host', 'host', existing?.host || '', {
      required: true,
      placeholder: 'backup.example.net',
      maxLength: 253,
    }),
    managerTextField('Port', 'port', existing?.port ?? 22, {
      required: true,
      type: 'number',
      min: '1',
      max: '65535',
    }),
    managerTextField('Username', 'username', existing?.username || '', {
      required: true,
      maxLength: 128,
    }),
    managerTextField(
      'Remote backup folder',
      'remote_path',
      existing?.remote_path || '/backups/home',
      {
        required: true,
        maxLength: 512,
        placeholder: '/backups/home',
      },
    ),
    managerTextField(
      'Pinned OpenSSH SHA-256 fingerprint',
      'host_fingerprint',
      existing?.host_fingerprint || '',
      {
        required: true,
        pattern: 'SHA256:[A-Za-z0-9+/=]{1,64}',
        maxLength: 71,
        placeholder: 'SHA256:…',
      },
    ),
    managerTextField(
      'SecretStore key reference',
      'credential_secret_key',
      existing?.credential_secret_key || '',
      {
        required: true,
        pattern: '[A-Za-z0-9._-]+',
        maxLength: 128,
        placeholder: 'offsite-key',
      },
    ),
  );
  const enabled = document.createElement('label');
  enabled.className = 'checkbox-label';
  const enabledInput = document.createElement('input');
  enabledInput.type = 'checkbox';
  enabledInput.name = 'enabled';
  enabledInput.checked = existing?.enabled ?? true;
  enabled.append(enabledInput, ' Enabled');
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderSftpBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save destination', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(enabled, secretCommand, secretHint, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.sftp', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        host: String(fields.get('host')).trim(),
        port: Number(fields.get('port')),
        username: String(fields.get('username')).trim(),
        remote_path: String(fields.get('remote_path')).trim(),
        host_fingerprint: String(fields.get('host_fingerprint')).trim(),
        credential_secret_key: String(fields.get('credential_secret_key')).trim(),
        enabled: fields.get('enabled') === 'on',
      });
      toast(existing ? 'SFTP destination updated' : 'SFTP destination added');
      await renderSftpBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The SFTP destination could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

async function renderSftpBackupsManager(root) {
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'apps-manager';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'SFTP backup destinations';
  const headingActions = document.createElement('div');
  headingActions.className = 'file-browser-actions';
  headingActions.append(
    ui.button('+ Add destination', {
      variant: 'primary',
      icon: 'plus',
      onClick: () => sftpBackupDestinationEditor(root),
    }),
    ui.button('Restore center', {
      variant: 'ghost',
      icon: 'archive',
      onClick: () =>
        renderUnifiedBackupRestoreWorkspace(root, () => renderSftpBackupsManager(root)),
    }),
  );
  heading.replaceChildren(title, headingActions);
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage pinned remote destinations and versions. Restore verifies the signed manifest and every downloaded file before publishing into a new managed folder. Existing data is never overwritten.';
  const grid = document.createElement('section');
  grid.className = 'apps-manager-grid';
  grid.setAttribute('aria-busy', 'true');
  grid.append(
    ui.emptyState(
      'Loading SFTP destinations',
      'Fetching the destinations available to this account.',
      { icon: 'server' },
    ),
  );
  shell.append(heading, intro, grid);
  root.append(shell);
  try {
    const plans = await pluginOperation('backup.sftp', 'list', {});
    grid.replaceChildren();
    grid.setAttribute('aria-busy', 'false');
    if (!plans.length) {
      grid.append(
        ui.emptyState(
          'No SFTP destinations configured',
          'Add a destination in the SFTP settings before restoring a remote version.',
          { icon: 'server' },
        ),
      );
    }
    for (const plan of plans) {
      const card = ui.card([], { className: 'app-manager-card' });
      const top = document.createElement('div');
      top.className = 'app-manager-top';
      const badge = document.createElement('div');
      badge.className = 'app-icon';
      badge.textContent = 'SFTP';
      const summary = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = plan.name;
      const location = document.createElement('span');
      location.textContent = `${plan.username}@${plan.host}:${plan.port}${plan.remote_path}`;
      summary.append(name, location);
      top.append(badge, summary);
      const status = document.createElement('p');
      status.className = 'hint';
      status.setAttribute('role', 'status');
      status.setAttribute('aria-live', 'polite');
      status.textContent = plan.enabled
        ? 'Ready to list remote versions.'
        : 'This destination is disabled.';
      const versionsButton = ui.button('Load versions', { variant: 'ghost', icon: 'archive' });
      const versions = document.createElement('div');
      versions.className = 'backup-s3-versions';
      versions.hidden = true;
      const recoveryButton = ui.button('Interrupted transfers', {
        variant: 'ghost',
        icon: 'refresh',
      });
      const recoveryList = document.createElement('div');
      recoveryList.className = 'backup-sftp-recovery';
      recoveryList.hidden = true;
      const recoveryStatus = document.createElement('p');
      recoveryStatus.className = 'hint';
      recoveryStatus.setAttribute('role', 'status');
      recoveryStatus.setAttribute('aria-live', 'polite');
      const renderRecovery = async () => {
        recoveryList.replaceChildren();
        recoveryStatus.textContent = 'Checking for interrupted SFTP transfers…';
        const records = await pluginOperation('backup.sftp', 'staging_status', { id: plan.id });
        if (!Array.isArray(records))
          throw new Error('SFTP recovery returned an invalid inventory.');
        if (!records.length) {
          recoveryStatus.textContent = 'No interrupted transfer needs recovery.';
          recoveryList.append(
            ui.emptyState('No interrupted transfer', 'Completed remote versions are unchanged.', {
              icon: 'archive',
            }),
          );
          return;
        }
        recoveryStatus.textContent = `${records.length} interrupted transfer(s) need attention.`;
        for (const record of records) {
          if (record.plan_id !== plan.id || typeof record.version_id !== 'string') {
            throw new Error('SFTP recovery returned an invalid staging record.');
          }
          const recoveryCard = ui.card([], { className: 'backup-recovery-attempt' });
          const label = document.createElement('strong');
          label.textContent = `Transfer ${record.version_id}`;
          const detail = document.createElement('p');
          detail.className = 'hint';
          detail.textContent = `${record.entry_count} staged item(s) · ${record.status || 'recovery pending'}. This only removes the recorded temporary transfer; published versions are preserved.`;
          const recover = ui.button('Clean up partial transfer', { variant: 'danger' });
          recover.onclick = async () => {
            const confirmation = `recover-sftp-staging:${record.version_id}`;
            const typed = window.prompt(
              `Remove only this interrupted SFTP transfer? Published versions are preserved. Type the exact phrase to continue:\n\n${confirmation}`,
            );
            if (typed !== confirmation) return;
            recover.disabled = true;
            recoveryStatus.textContent = 'Removing the recorded temporary transfer…';
            try {
              await pluginOperation('backup.sftp', 'recover_staging', {
                id: plan.id,
                version_id: record.version_id,
                confirmation,
              });
              toast('Interrupted SFTP transfer cleaned up');
              await renderRecovery();
            } catch (error) {
              recoveryStatus.textContent = errorMessage(
                error,
                'The interrupted SFTP transfer could not be recovered.',
              );
            } finally {
              recover.disabled = false;
            }
          };
          recoveryCard.append(label, detail, recover);
          recoveryList.append(recoveryCard);
        }
      };
      recoveryButton.onclick = async () => {
        recoveryButton.disabled = true;
        recoveryList.hidden = false;
        try {
          await renderRecovery();
        } catch (error) {
          recoveryStatus.textContent = errorMessage(
            error,
            'Interrupted SFTP transfers could not be inspected.',
          );
          recoveryList.replaceChildren();
        } finally {
          recoveryButton.disabled = false;
        }
      };
      versionsButton.disabled = !plan.enabled;
      versionsButton.onclick = async () => {
        versionsButton.disabled = true;
        status.textContent = 'Loading remote versions…';
        versions.replaceChildren();
        try {
          const records = await pluginOperation('backup.sftp', 'versions', { id: plan.id });
          versions.hidden = false;
          status.textContent = `${records.length} remote version(s) found.`;
          if (!records.length) {
            versions.append(
              ui.emptyState(
                'No remote versions',
                'Run an SFTP backup to publish the first version.',
                { icon: 'archive' },
              ),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const label = document.createElement('strong');
            label.textContent = `Version ${record.id}`;
            const integrity = document.createElement('p');
            integrity.className = 'hint';
            integrity.textContent = `Manifest status: ${record.integrity || 'unverified'}. Restore checks the signed manifest and file contents.`;
            const verifyStatus = document.createElement('p');
            verifyStatus.className = 'hint';
            verifyStatus.setAttribute('role', 'status');
            verifyStatus.setAttribute('aria-live', 'polite');
            const controls = document.createElement('div');
            controls.className = 'app-manager-controls';
            const verify = ui.button('Verify manifest', { variant: 'ghost' });
            verify.onclick = async () => {
              verify.disabled = true;
              verifyStatus.textContent = 'Checking the signed manifest…';
              try {
                const result = await pluginOperation('backup.sftp', 'verify_manifest', {
                  id: plan.id,
                  version_id: record.id,
                });
                verifyStatus.textContent = `Signature valid · ${result.files} file(s) · ${displayBytes(result.bytes)}. Payload contents have not been checked.`;
              } catch (error) {
                verifyStatus.textContent = errorMessage(
                  error,
                  'The remote manifest could not be verified.',
                );
              } finally {
                verify.disabled = false;
              }
            };
            const restoreForm = document.createElement('form');
            restoreForm.className = 'manager-form';
            const destinationLabel = document.createElement('label');
            destinationLabel.className = 'ui-field';
            destinationLabel.append(document.createTextNode('New restore folder'));
            const destination = document.createElement('input');
            destination.className = 'ui-field-control';
            destination.name = 'destination';
            destination.required = true;
            destination.maxLength = 512;
            destination.value = `files/restore-${plan.id}-${record.id.slice(-8)}`;
            destination.setAttribute(
              'aria-describedby',
              `sftp-restore-help-${plan.id}-${record.id}`,
            );
            destinationLabel.append(destination);
            const help = document.createElement('p');
            help.className = 'hint';
            help.id = `sftp-restore-help-${plan.id}-${record.id}`;
            help.textContent =
              'Use a new path under managed data, or prefix it with files/ to restore into Files. The parent folder must already exist.';
            const restoreFeedback = document.createElement('p');
            restoreFeedback.className = 'hint';
            restoreFeedback.setAttribute('role', 'status');
            restoreFeedback.setAttribute('aria-live', 'polite');
            const restore = ui.button('Verify and restore', { variant: 'primary', type: 'submit' });
            restoreForm.append(destinationLabel, help, restoreFeedback, restore);
            restoreForm.onsubmit = async (event) => {
              event.preventDefault();
              const target = destination.value.trim();
              if (!validSftpRestoreDestination(target)) {
                restoreFeedback.textContent =
                  'Enter a normalized managed folder path without empty, . or .. path segments.';
                destination.focus();
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore this version into “${target}”? Existing data will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              restoreFeedback.textContent = 'Verifying the signed manifest and restoring files…';
              try {
                const result = await pluginOperation('backup.sftp', 'restore', {
                  id: plan.id,
                  version_id: record.id,
                  destination: target,
                });
                restoreFeedback.textContent = `Restored ${result.files_restored} file(s) into ${target}.`;
                toast(`Restored ${result.files_restored} file(s) into ${target}`);
              } catch (error) {
                restoreFeedback.textContent = errorMessage(
                  error,
                  'The remote version could not be restored.',
                );
              } finally {
                restore.disabled = false;
              }
            };
            controls.append(verify);
            row.append(label, integrity, controls, verifyStatus, restoreForm);
            versions.append(row);
          }
        } catch (error) {
          versions.hidden = false;
          status.textContent = errorMessage(error, 'Remote versions could not be loaded.');
        } finally {
          versionsButton.disabled = !plan.enabled;
        }
      };
      const controls = document.createElement('div');
      controls.className = 'app-manager-controls';
      const edit = ui.button('Edit', {
        variant: 'ghost',
        onClick: () => sftpBackupDestinationEditor(root, plan),
      });
      const remove = ui.button('Remove', { variant: 'danger' });
      remove.onclick = async () => {
        if (
          !window.confirm(
            `Remove the saved settings for ${plan.name}? Remote backup versions and credentials will be left unchanged.`,
          )
        ) {
          return;
        }
        remove.disabled = true;
        try {
          await pluginOperation('backup.sftp', 'remove', { id: plan.id });
          toast('SFTP destination settings removed; remote versions were kept');
          await renderSftpBackupsManager(root);
        } catch (error) {
          status.textContent = errorMessage(error, 'The SFTP destination could not be removed.');
          remove.disabled = false;
        }
      };
      controls.append(versionsButton, recoveryButton, edit, remove);
      card.append(top, status, controls, versions, recoveryStatus, recoveryList);
      grid.append(card);
    }
  } catch (error) {
    grid.replaceChildren(
      ui.alert(errorMessage(error, 'SFTP destinations could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
    grid.setAttribute('aria-busy', 'false');
  }
}

function validS3RestoreDestination(value) {
  if (typeof value !== 'string') return false;
  const name = value.startsWith('files/') ? value.slice(6) : value;
  return (
    name.length > 0 &&
    name.length <= 128 &&
    name !== '.' &&
    name !== '..' &&
    !/[\\/\u0000-\u001f\u007f]/.test(name)
  );
}

function s3DestinationEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const heading = document.createElement('h2');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Add an S3 destination';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Use an HTTPS endpoint and SecretStore key references. Credential values must be added with homectl and are never entered or displayed here.';
  const retentionHelp = document.createElement('p');
  retentionHelp.className = 'hint';
  retentionHelp.textContent =
    'Retention deletes older remote backup versions after a successful upload. Leave blank to keep every version.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Identifier', 'id', existing?.id || '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'offsite',
      readOnly: Boolean(existing),
    }),
    managerTextField('Name', 'name', existing?.name || '', { required: true }),
    managerTextField('HTTPS endpoint', 'endpoint', existing?.endpoint || '', {
      required: true,
      type: 'url',
      placeholder: 'https://s3.example.net',
    }),
    managerTextField('Region', 'region', existing?.region || 'us-east-1', { required: true }),
    managerTextField('Bucket', 'bucket', existing?.bucket || '', { required: true }),
    managerTextField('Object prefix (optional)', 'prefix', existing?.prefix || ''),
    managerTextField(
      'Access key SecretStore reference',
      'access_key_secret_key',
      existing?.access_key_secret_key || '',
      { required: true, placeholder: 'offsite-access' },
    ),
    managerTextField(
      'Secret key SecretStore reference',
      'secret_key_secret_key',
      existing?.secret_key_secret_key || '',
      { required: true, placeholder: 'offsite-secret' },
    ),
    managerTextField(
      'Maximum transfer size in bytes',
      'max_transfer_bytes',
      existing?.max_transfer_bytes ?? 8589934592,
      { required: true, type: 'number', min: '1', max: '68719476736' },
    ),
    managerTextField(
      'Completed versions to retain (optional)',
      'keep_versions',
      existing?.keep_versions ?? '',
      {
        type: 'number',
        min: '1',
        max: '10000',
      },
    ),
  );
  const enabled = document.createElement('label');
  enabled.className = 'checkbox-label';
  const enabledInput = document.createElement('input');
  enabledInput.type = 'checkbox';
  enabledInput.name = 'enabled';
  enabledInput.checked = existing?.enabled ?? true;
  enabled.append(enabledInput, ' Enabled');
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.setAttribute('role', 'alert');
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = ui.button('Cancel', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root).catch((error) => renderPluginError(root, error)),
  });
  const save = ui.button('Save destination', { variant: 'primary', type: 'submit' });
  actions.append(cancel, save);
  form.append(enabled, retentionHelp, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const retention = String(fields.get('keep_versions') || '').trim();
    if (
      retention &&
      Number(retention) !== (existing?.keep_versions ?? null) &&
      !window.confirm(
        `Keep only the newest ${retention} completed S3 versions? Older remote backup data will be deleted after successful uploads.`,
      )
    ) {
      return;
    }
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.s3', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        endpoint: String(fields.get('endpoint')).trim(),
        region: String(fields.get('region')).trim(),
        bucket: String(fields.get('bucket')).trim(),
        prefix: String(fields.get('prefix')).trim(),
        access_key_secret_key: String(fields.get('access_key_secret_key')).trim(),
        secret_key_secret_key: String(fields.get('secret_key_secret_key')).trim(),
        enabled: fields.get('enabled') === 'on',
        allow_insecure_loopback: false,
        max_transfer_bytes: Number(fields.get('max_transfer_bytes')),
        keep_versions: retention ? Number(retention) : null,
      });
      toast(existing ? 'S3 destination updated' : 'S3 destination added');
      await renderBackupsManager(root);
    } catch (error) {
      feedback.textContent = errorMessage(error, 'The S3 destination could not be saved.');
      feedback.hidden = false;
      save.disabled = false;
    }
  };
  applyAppsFormPrimitives(form);
  editor.append(heading, help, form);
  root.replaceChildren(editor);
}

async function renderS3BackupDestinations(shell, root) {
  const section = document.createElement('section');
  section.className = 'backup-s3-section ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'S3-compatible destinations';
  const add = ui.button('+ Destination', {
    variant: 'primary',
    icon: 'plus',
    onClick: () => s3DestinationEditor(root),
  });
  heading.append(title, add);
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Remote versions are verified before restore. Restores always publish into a new managed folder; existing data is never overwritten.';
  section.append(heading, help);

  let destinations;
  try {
    destinations = await pluginOperation('backup.s3', 'list', {});
  } catch (error) {
    const failed = ui.alert(errorMessage(error, 'S3 destinations could not be loaded.'), {
      variant: 'danger',
      icon: 'warning',
    });
    section.append(failed);
    shell.append(section);
    return;
  }
  const grid = document.createElement('div');
  grid.className = 'apps-manager-grid';
  if (!destinations.length) {
    grid.append(
      ui.emptyState(
        'No S3 destinations configured',
        'Configure a destination and reference credentials already stored in SecretStore. Use homectl secret put backup.s3 <key> --state-path <daemon-db> with each value supplied on stdin.',
        { icon: 'server' },
      ),
    );
  }
  for (const destination of destinations) {
    const card = ui.card([], { className: 'app-manager-card' });
    const top = document.createElement('div');
    top.className = 'app-manager-top';
    const badge = document.createElement('div');
    badge.className = 'app-icon';
    badge.textContent = 'S3';
    const summary = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = destination.name;
    const location = document.createElement('span');
    location.textContent = `${destination.bucket}${destination.prefix ? ` · ${destination.prefix}` : ''}`;
    summary.append(name, location);
    top.append(badge, summary);
    const endpoint = document.createElement('p');
    endpoint.className = 'manager-card-detail';
    endpoint.textContent = destination.endpoint;
    const controls = document.createElement('div');
    controls.className = 'app-manager-controls';
    const run = ui.button('Back up folder', { variant: 'primary', icon: 'upload' });
    run.onclick = async () => {
      const source = window
        .prompt(
          'Managed folder path to back up. Prefix with files/ to select from Files:',
          'files/documents',
        )
        ?.trim();
      if (!source) return;
      if (!window.confirm(`Create an S3 backup of managed folder “${source}” now?`)) return;
      run.disabled = true;
      try {
        const result = await pluginOperation('backup.s3', 'run', {
          id: destination.id,
          source,
        });
        toast(`S3 backup completed · ${result.files} file(s), ${displayBytes(result.bytes)}`);
      } catch (error) {
        toast(errorMessage(error, 'The S3 backup did not complete.'));
      } finally {
        run.disabled = false;
      }
    };
    const edit = ui.button('Edit', {
      variant: 'ghost',
      icon: 'settings',
      onClick: () => s3DestinationEditor(root, destination),
    });
    const remove = ui.button('Remove destination', { variant: 'danger' });
    remove.onclick = async () => {
      if (
        !window.confirm(
          `Remove the saved destination “${destination.name}”? This removes only HomeKhelper configuration and keeps every remote object.`,
        )
      ) {
        return;
      }
      remove.disabled = true;
      try {
        await pluginOperation('backup.s3', 'remove', { id: destination.id });
        toast('S3 destination removed; remote backups were kept');
        await renderBackupsManager(root);
      } catch (error) {
        toast(errorMessage(error, 'The S3 destination could not be removed.'));
        remove.disabled = false;
      }
    };
    const versionsButton = ui.button('Versions', { variant: 'ghost', icon: 'archive' });
    const versions = document.createElement('div');
    versions.className = 'backup-s3-versions';
    versions.hidden = true;
    versionsButton.onclick = async () => {
      versions.hidden = false;
      const loading = document.createElement('p');
      loading.className = 'hint';
      loading.textContent = 'Loading remote versions…';
      versions.replaceChildren(loading);
      versionsButton.disabled = true;
      try {
        try {
          const records = await pluginOperation('backup.s3', 'versions', { id: destination.id });
          versions.replaceChildren();
          if (!records.length) {
            versions.append(
              ui.emptyState('No completed versions', 'Run a backup to create the first version.', {
                icon: 'archive',
              }),
            );
          }
          for (const record of records) {
            const row = ui.card([], { className: 'backup-version-card' });
            const label = document.createElement('strong');
            label.textContent = `Version ${record.version}`;
            const actions = document.createElement('div');
            actions.className = 'app-manager-controls';
            const verify = ui.button('Verify', { variant: 'ghost' });
            verify.onclick = async () => {
              verify.disabled = true;
              try {
                const result = await pluginOperation('backup.s3', 'verify', {
                  id: destination.id,
                  version: record.version,
                });
                toast(
                  `Verified ${result.files_verified} file(s) · ${displayBytes(result.bytes_verified)}`,
                );
              } catch (error) {
                toast(errorMessage(error, 'The remote version failed verification.'));
              } finally {
                verify.disabled = false;
              }
            };
            const restore = ui.button('Restore', { variant: 'primary' });
            restore.onclick = async () => {
              const proposed = `files/restore-${destination.id}-${record.version.slice(0, 8)}`;
              const target = window
                .prompt(
                  'Restore into a new managed folder. Prefix with files/ to restore into Files:',
                  proposed,
                )
                ?.trim();
              if (!target) return;
              if (!validS3RestoreDestination(target)) {
                toast('Choose one folder name; use files/<name> to restore into Files.');
                return;
              }
              if (
                !window.confirm(
                  `Verify and restore this version into “${target}”? Existing files will not be overwritten.`,
                )
              )
                return;
              restore.disabled = true;
              try {
                const result = await pluginOperation('backup.s3', 'restore', {
                  id: destination.id,
                  version: record.version,
                  destination: target,
                });
                toast(`Restored ${result.files_restored} file(s) into ${target}`);
              } catch (error) {
                toast(errorMessage(error, 'The remote version could not be restored.'));
              } finally {
                restore.disabled = false;
              }
            };
            actions.append(verify, restore);
            row.append(label, actions);
            versions.append(row);
          }
        } catch (error) {
          versions.replaceChildren(
            ui.alert(errorMessage(error, 'Remote versions could not be loaded.'), {
              variant: 'warning',
              icon: 'warning',
            }),
          );
        }
        try {
          const interrupted = await pluginOperation('backup.s3', 'staging_status', {
            id: destination.id,
          });
          if (interrupted.length) {
            const recovery = ui.card([], {
              className: 'backup-version-card backup-s3-staging-recovery',
            });
            const recoveryTitle = document.createElement('strong');
            recoveryTitle.textContent = 'Interrupted restores';
            recovery.append(recoveryTitle);
            for (const entry of interrupted) {
              const row = document.createElement('div');
              row.className = 'backup-s3-staging-row';
              const summary = document.createElement('p');
              summary.className = 'hint';
              summary.textContent =
                entry.state === 'staged'
                  ? `Partial restore · ${entry.version} · ${entry.destination}`
                  : `Staging data is missing · ${entry.version} · inspect ${entry.destination} before clearing this notice`;
              const discard = ui.button(
                entry.state === 'staged' ? 'Discard partial restore' : 'Clear recovery notice',
                { variant: 'ghost', icon: 'trash' },
              );
              discard.onclick = async () => {
                const prompt =
                  entry.state === 'staged'
                    ? `Discard the incomplete restore to “${entry.destination}”? Published data is never removed.`
                    : `The staging folder is gone. Inspect “${entry.destination}” first; clear only its recovery notice?`;
                if (!window.confirm(prompt)) return;
                discard.disabled = true;
                try {
                  await pluginOperation('backup.s3', 'discard_staging', {
                    id: destination.id,
                    staging_id: entry.staging_id,
                    confirmation: `DISCARD S3 RESTORE STAGING ${entry.staging_id}`,
                  });
                  row.remove();
                  toast(
                    entry.state === 'staged'
                      ? 'Partial restore discarded'
                      : 'Recovery notice cleared',
                  );
                } catch (error) {
                  toast(errorMessage(error, 'The interrupted restore could not be cleared.'));
                  discard.disabled = false;
                }
              };
              row.append(summary, discard);
              recovery.append(row);
            }
            versions.append(recovery);
          }
        } catch (error) {
          versions.append(
            ui.alert(errorMessage(error, 'Interrupted restore status could not be loaded.'), {
              variant: 'warning',
              icon: 'warning',
            }),
          );
        }
      } finally {
        versionsButton.disabled = false;
      }
    };
    controls.append(run, versionsButton, edit, remove);
    card.append(top, endpoint, controls, versions);
    grid.append(card);
  }
  section.append(grid);
  shell.append(section);
}

function buildPrivateAppVolumeRestoreTargets(
  apps,
  catalog,
  roots,
  filesystems,
  runtimeInventories,
) {
  if (
    !Array.isArray(apps) ||
    !Array.isArray(catalog) ||
    !Array.isArray(roots) ||
    !Array.isArray(filesystems) ||
    typeof runtimeInventories?.get !== 'function'
  ) {
    throw new Error('Managed app-volume inventory is malformed.');
  }
  const installedIds = new Set(apps.map((app) => app?.id).filter(Boolean));
  const btrfsMounts = new Set(
    filesystems
      .filter((filesystem) => filesystem?.filesystem_type === 'btrfs')
      .map((filesystem) => filesystem.mount_path)
      .filter((mountPath) => typeof mountPath === 'string'),
  );
  const rootIds = new Set(
    roots
      .filter((root) => typeof root?.mount_path === 'string' && btrfsMounts.has(root.mount_path))
      .map((root) => root.id)
      .filter(Boolean),
  );
  const targets = [];
  for (const entry of catalog) {
    if (!installedIds.has(entry?.id) || !['docker', 'podman'].includes(entry.runtime)) continue;
    const inventory = runtimeInventories.get(entry.runtime);
    if (!inventory || !parseRuntimeContainerNames(inventory).includes(entry.id)) continue;
    const volumes = entry.package?.deployment?.volumes;
    if (!Array.isArray(volumes)) continue;
    for (const volume of volumes) {
      if (
        volume?.shared_scope ||
        typeof volume?.name !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(volume.name)
      ) {
        continue;
      }
      const storageRootId = volume.storage_root || 'default';
      if (!rootIds.has(storageRootId)) continue;
      targets.push({
        runtime: entry.runtime,
        storageRootId,
        container: entry.id,
        volume: volume.name,
        appName: apps.find((app) => app.id === entry.id)?.name || entry.name || entry.id,
      });
    }
  }
  return targets.sort((left, right) =>
    `${left.appName}/${left.volume}/${left.runtime}`.localeCompare(
      `${right.appName}/${right.volume}/${right.runtime}`,
    ),
  );
}

function buildSharedComposeVolumeRestoreTargets(
  apps,
  catalog,
  stacks,
  roots,
  filesystems,
  runtimeInventories,
) {
  if (
    !Array.isArray(apps) ||
    !Array.isArray(catalog) ||
    !Array.isArray(stacks) ||
    !Array.isArray(roots) ||
    !Array.isArray(filesystems) ||
    typeof runtimeInventories?.get !== 'function'
  ) {
    throw new Error('Managed Compose-volume inventory is malformed.');
  }
  const installedIds = new Set(apps.map((app) => app?.id).filter(Boolean));
  const entriesById = new Map(catalog.map((entry) => [entry?.id, entry]).filter(([id]) => id));
  const btrfsMounts = new Set(
    filesystems
      .filter((filesystem) => filesystem?.filesystem_type === 'btrfs')
      .map((filesystem) => filesystem.mount_path)
      .filter((mountPath) => typeof mountPath === 'string'),
  );
  const rootsById = new Map(
    roots
      .filter((root) => root?.id && btrfsMounts.has(root.mount_path))
      .map((root) => [root.id, root]),
  );
  const targets = [];
  for (const stack of stacks) {
    if (
      !stack ||
      typeof stack.id !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(stack.id) ||
      !['docker', 'podman'].includes(stack.runtime) ||
      !Array.isArray(stack.app_ids) ||
      stack.app_ids.length === 0
    ) {
      continue;
    }
    const inventory = runtimeInventories.get(stack.runtime);
    if (!inventory) continue;
    const runtimeNames = new Set(parseRuntimeContainerNames(inventory));
    const members = stack.app_ids.map((id) => entriesById.get(id));
    if (
      members.some(
        (entry, index) =>
          !installedIds.has(stack.app_ids[index]) ||
          !entry ||
          entry.runtime !== stack.runtime ||
          !entry.package?.deployment ||
          !runtimeNames.has(stack.app_ids[index]),
      )
    ) {
      continue;
    }
    const declarations = new Map();
    const conflictingVolumes = new Set();
    for (const entry of members) {
      for (const volume of entry.package.deployment.volumes || []) {
        if (
          volume?.shared_scope !== stack.id ||
          typeof volume?.name !== 'string' ||
          !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(volume.name)
        ) {
          continue;
        }
        const storageRootId = volume.storage_root || 'default';
        if (!rootsById.has(storageRootId)) continue;
        if (conflictingVolumes.has(volume.name)) continue;
        const declaration = declarations.get(volume.name);
        if (declaration && declaration.storageRootId !== storageRootId) {
          declarations.delete(volume.name);
          conflictingVolumes.add(volume.name);
          continue;
        }
        if (!declaration) {
          declarations.set(volume.name, {
            storageRootId,
            consumers: new Set(),
          });
        }
        declarations.get(volume.name)?.consumers.add(entry.id);
      }
    }
    for (const [volume, declaration] of declarations) {
      targets.push({
        runtime: stack.runtime,
        storageRootId: declaration.storageRootId,
        container: stack.id,
        volume,
        shared_scope: stack.id,
        stackName: stack.name || stack.id,
        consumerNames: [...declaration.consumers]
          .map((id) => apps.find((app) => app.id === id)?.name || id)
          .sort((left, right) => left.localeCompare(right)),
      });
    }
  }
  return targets.sort((left, right) =>
    `${left.stackName}/${left.volume}/${left.runtime}`.localeCompare(
      `${right.stackName}/${right.volume}/${right.runtime}`,
    ),
  );
}

function appVolumeRestoreRequest(jobId, version, target) {
  if (
    !target ||
    target.shared_scope ||
    !['docker', 'podman'].includes(target.runtime) ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storageRootId || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error('Choose a managed private Docker or Podman volume.');
  }
  const destination = `volume:${target.storageRootId}/${target.container}/${target.volume}`;
  return {
    id: jobId,
    version,
    destination,
    runtime: target.runtime,
    confirmation: `RESTORE BACKUP ${jobId} VERSION ${version} TO VOLUME:${target.storageRootId}/${target.container}/${target.volume}`,
  };
}

function sharedAppVolumeRestoreRequest(jobId, version, target) {
  if (
    !target ||
    !['docker', 'podman'].includes(target.runtime) ||
    target.shared_scope !== target.container ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storageRootId || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error(
      'Choose a shared Docker or Podman volume from an installed Btrfs Compose stack.',
    );
  }
  const destination = `volume-shared:${target.storageRootId}/${target.container}/${target.volume}`;
  return {
    id: jobId,
    version,
    destination,
    runtime: target.runtime,
    confirmation: `RESTORE BACKUP ${jobId} VERSION ${version} TO VOLUME-SHARED:${target.storageRootId}/${target.container}/${target.volume}`,
  };
}

function sharedVolumeRestoreDestination(recovery) {
  const target = recovery?.target;
  if (
    !target ||
    !['docker', 'podman'].includes(target.runtime) ||
    target.shared_scope !== target.container ||
    !/^(default|[A-Za-z0-9][A-Za-z0-9._-]{0,47})$/.test(target.storage_root_id || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.container || '') ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(target.volume || '')
  ) {
    throw new Error('The interrupted restore target is invalid or is not a shared Compose volume.');
  }
  return `volume-shared:${target.storage_root_id}/${target.container}/${target.volume}`;
}

function canFinalizeSharedVolumeRestore(recovery) {
  if (
    !['published', 'finalizing'].includes(recovery?.state) ||
    !Array.isArray(recovery.consumers)
  ) {
    return false;
  }
  return recovery.consumers.every((consumer) =>
    consumer?.was_running ? consumer.state === 'started' : consumer?.state === 'unchanged_stopped',
  );
}

function sharedVolumeRestoreResumeRequest(recovery) {
  return {
    destination: sharedVolumeRestoreDestination(recovery),
    runtime: recovery.target.runtime,
    restore_id: recovery.restore_id,
  };
}

function sharedVolumeRestoreFinalizeRequest(jobId, recovery) {
  return {
    id: jobId,
    destination: sharedVolumeRestoreDestination(recovery),
    runtime: recovery.target.runtime,
    restore_id: recovery.restore_id,
  };
}

async function appendSharedVolumeRestoreRecoveries(editor, job) {
  const section = document.createElement('section');
  section.className = 'backup-staging-section';
  const title = document.createElement('h3');
  title.textContent = 'Interrupted shared-volume restores';
  const help = document.createElement('p');
  help.className = 'hint';
  help.textContent =
    'Resume retries the recorded container stop/start and publication steps. Finalize is a separate destructive action that deletes the preserved original volume; it is never run automatically.';
  const contents = document.createElement('div');
  contents.setAttribute('aria-live', 'polite');
  contents.textContent = 'Checking for interrupted restores…';
  section.append(title, help, contents);
  editor.append(section);
  try {
    const recoveries = await pluginOperation('backup.core', 'list_volume_restore_recoveries', {});
    contents.replaceChildren();
    if (!Array.isArray(recoveries)) throw new Error('The restore recovery list is malformed.');
    if (!recoveries.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No interrupted shared-volume restores are visible to this account.';
      contents.append(empty);
      return;
    }
    for (const recovery of recoveries) {
      const destination = sharedVolumeRestoreDestination(recovery);
      const row = ui.card([], { className: 'backup-version-card' });
      const summary = document.createElement('div');
      const target = document.createElement('strong');
      target.textContent = destination;
      const state = document.createElement('p');
      state.className = 'hint';
      state.textContent = `State: ${recovery.state} · ${recovery.target.runtime} · restore ${recovery.restore_id}`;
      const consumers = document.createElement('ul');
      consumers.className = 'backup-restore-consumers';
      for (const consumer of recovery.consumers || []) {
        const item = document.createElement('li');
        item.textContent = `${consumer.container_name || consumer.container_id}: ${consumer.state}${consumer.was_running ? ' (was running)' : ' (was stopped)'}`;
        consumers.append(item);
      }
      summary.append(target, state, consumers);
      const actions = document.createElement('div');
      actions.className = 'manager-actions';
      const resume = ui.button('Resume restore', { variant: 'primary' });
      // The backend treats resume on a Finalizing journal as a finalization retry, which can
      // delete the preserved original. Keep that destructive retry behind the explicit button.
      resume.hidden = recovery.state === 'finalizing';
      resume.onclick = async () => {
        if (
          !window.confirm(
            `Resume the interrupted restore for ${destination}? The preserved original volume will remain untouched.`,
          )
        )
          return;
        resume.disabled = true;
        try {
          await pluginOperation(
            'backup.core',
            'resume_volume_restore',
            sharedVolumeRestoreResumeRequest(recovery),
          );
          toast(`Restore recovery resumed for ${destination}`);
          await backupVersionsEditor(editor.parentElement || editor, job);
        } catch (error) {
          toast(errorMessage(error, 'The shared-volume restore could not be resumed.'));
          resume.disabled = false;
        }
      };
      const finalize = ui.button('Finalize and delete preserved original', { variant: 'danger' });
      finalize.disabled = !canFinalizeSharedVolumeRestore(recovery);
      finalize.title = finalize.disabled
        ? 'Finalize is available after publication and all original running consumers have restarted.'
        : 'Permanently remove the preserved original volume.';
      finalize.onclick = async () => {
        if (!canFinalizeSharedVolumeRestore(recovery)) return;
        const prompt = `Permanently delete the preserved original for ${destination}? This cannot be undone. The restored volume and its consumers will remain in place.`;
        if (!window.confirm(prompt)) return;
        finalize.disabled = true;
        try {
          await pluginOperation(
            'backup.core',
            'finalize_volume_restore',
            sharedVolumeRestoreFinalizeRequest(job.id, recovery),
          );
          toast(`Preserved original volume deleted for ${destination}`);
          await backupVersionsEditor(editor.parentElement || editor, job);
        } catch (error) {
          toast(errorMessage(error, 'The preserved original volume could not be finalized.'));
          finalize.disabled = !canFinalizeSharedVolumeRestore(recovery);
        }
      };
      actions.append(resume, finalize);
      row.append(summary, actions);
      contents.append(row);
    }
  } catch (error) {
    contents.replaceChildren(
      ui.alert(errorMessage(error, 'Interrupted volume restores could not be loaded.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}

function backupVersionRestoreRequest(jobId, version, mode, folderDestination, volumeTarget) {
  if (mode === 'volume') return appVolumeRestoreRequest(jobId, version, volumeTarget);
  if (mode !== 'folder' || typeof folderDestination !== 'string' || !folderDestination) {
    throw new Error('Choose a valid backup restore destination.');
  }
  return { id: jobId, version, destination: folderDestination };
}

async function loadPrivateAppVolumeRestoreTargets(invoke = pluginOperation) {
  if (!visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core to list managed Btrfs volumes.');
  }
  const [apps, catalog, roots, filesystems] = await Promise.all([
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_catalog', {}),
    invoke('storage.core', 'list_workload_roots', {}),
    invoke('storage.core', 'list_filesystems', {}),
  ]);
  const runtimeResults = await Promise.allSettled(
    ['docker', 'podman']
      .filter((runtime) => runtimePluginAvailable(runtime))
      .map(async (runtime) => [runtime, await invoke(runtimePluginId(runtime), 'list', {})]),
  );
  const runtimeInventories = new Map(
    runtimeResults.filter((result) => result.status === 'fulfilled').map((result) => result.value),
  );
  return buildPrivateAppVolumeRestoreTargets(apps, catalog, roots, filesystems, runtimeInventories);
}

async function loadSharedComposeVolumeRestoreTargets(invoke = pluginOperation) {
  if (!visiblePluginIds?.has('storage.core')) {
    throw new Error('Install and enable storage.core to list managed Btrfs volumes.');
  }
  const [apps, catalog, stacks, roots, filesystems] = await Promise.all([
    invoke('apps.core', 'list', {}),
    invoke('apps.core', 'list_catalog', {}),
    invoke('apps.core', 'list_stacks', {}),
    invoke('storage.core', 'list_workload_roots', {}),
    invoke('storage.core', 'list_filesystems', {}),
  ]);
  const runtimeResults = await Promise.allSettled(
    ['docker', 'podman']
      .filter((runtime) => runtimePluginAvailable(runtime))
      .map(async (runtime) => [runtime, await invoke(runtimePluginId(runtime), 'list', {})]),
  );
  const runtimeInventories = new Map(
    runtimeResults.filter((result) => result.status === 'fulfilled').map((result) => result.value),
  );
  return buildSharedComposeVolumeRestoreTargets(
    apps,
    catalog,
    stacks,
    roots,
    filesystems,
    runtimeInventories,
  );
}

async function backupVersionsEditor(root, job) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'apps-manager ui-animate-in';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `${job.name} · versions`;
  const back = ui.button('Back to backups', {
    variant: 'ghost',
    onClick: () => renderBackupsManager(root),
  });
  heading.append(title, back);
  editor.append(heading);
  try {
    const versions = await pluginOperation('backup.core', 'list_versions', { id: job.id });
    if (!versions.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No completed versions yet.';
      editor.append(empty);
    }
    for (const version of versions) {
      const row = ui.card([], { className: 'backup-version-card' });
      const label = document.createElement('strong');
      label.textContent = `Version ${version.version}`;
      const restoreForm = document.createElement('form');
      restoreForm.className = 'manager-form backup-restore-form';
      const destinationModes = document.createElement('fieldset');
      destinationModes.className = 'manager-fieldset';
      const destinationLegend = document.createElement('legend');
      destinationLegend.textContent = 'Restore destination';
      const modeName = `restore-mode-${job.id}-${version.version}`;
      const folderModeLabel = document.createElement('label');
      folderModeLabel.className = 'check-label';
      const folderMode = document.createElement('input');
      folderMode.type = 'radio';
      folderMode.name = modeName;
      folderMode.value = 'folder';
      folderMode.checked = true;
      folderModeLabel.append(folderMode, document.createTextNode(' Restore into a new folder'));
      const volumeModeLabel = document.createElement('label');
      volumeModeLabel.className = 'check-label';
      const volumeMode = document.createElement('input');
      volumeMode.type = 'radio';
      volumeMode.name = modeName;
      volumeMode.value = 'volume';
      volumeModeLabel.append(
        volumeMode,
        document.createTextNode(' Replace an existing private app volume'),
      );
      const sharedVolumeModeLabel = document.createElement('label');
      sharedVolumeModeLabel.className = 'check-label';
      const sharedVolumeMode = document.createElement('input');
      sharedVolumeMode.type = 'radio';
      sharedVolumeMode.name = modeName;
      sharedVolumeMode.value = 'shared-volume';
      sharedVolumeModeLabel.append(
        sharedVolumeMode,
        document.createTextNode(' Replace a shared Compose volume'),
      );
      destinationModes.append(
        destinationLegend,
        folderModeLabel,
        volumeModeLabel,
        sharedVolumeModeLabel,
      );
      const folderPanel = document.createElement('div');
      folderPanel.className = 'manager-form';
      const destinationLabel = document.createElement('label');
      destinationLabel.className = 'ui-field';
      destinationLabel.append(document.createTextNode('New restore folder'));
      const destination = document.createElement('input');
      destination.className = 'ui-field-control';
      destination.name = 'destination';
      destination.required = true;
      destination.maxLength = 512;
      destination.value = `${job.source.startsWith('files/') ? 'files/' : ''}restore-${job.id}-${version.version}`;
      const destinationHelp = document.createElement('span');
      destinationHelp.className = 'hint';
      destinationHelp.textContent =
        'Use a new managed folder. Prefix with files/ to restore into Files; existing data is never overwritten.';
      destinationLabel.append(destination, destinationHelp);
      folderPanel.append(destinationLabel);
      const volumePanel = document.createElement('section');
      volumePanel.className = 'manager-form';
      volumePanel.hidden = true;
      const volumeHelp = document.createElement('p');
      volumeHelp.className = 'hint';
      volumeHelp.textContent =
        'Only installed workloads with a known private volume on a registered Btrfs root are listed. Shared Compose volumes are excluded.';
      const volumeLabel = document.createElement('label');
      volumeLabel.className = 'ui-field';
      volumeLabel.append(document.createTextNode('Managed app volume'));
      const volumeSelect = document.createElement('select');
      volumeSelect.className = 'ui-field-control';
      volumeSelect.required = false;
      volumeSelect.disabled = true;
      volumeLabel.append(volumeSelect);
      const volumeStatus = document.createElement('p');
      volumeStatus.className = 'hint';
      volumeStatus.setAttribute('role', 'status');
      volumeStatus.setAttribute('aria-live', 'polite');
      const volumeWarning = document.createElement('p');
      volumeWarning.className = 'ui-alert ui-alert--warning';
      volumeWarning.setAttribute('role', 'alert');
      volumeWarning.hidden = true;
      const confirmationLabel = document.createElement('label');
      confirmationLabel.className = 'ui-field';
      confirmationLabel.append(document.createTextNode('Type the exact confirmation phrase'));
      const volumeConfirmation = document.createElement('input');
      volumeConfirmation.className = 'ui-field-control';
      volumeConfirmation.autocomplete = 'off';
      volumeConfirmation.spellcheck = false;
      volumeConfirmation.required = false;
      volumeConfirmation.disabled = true;
      confirmationLabel.append(volumeConfirmation);
      volumePanel.append(volumeHelp, volumeLabel, volumeWarning, confirmationLabel, volumeStatus);
      const volumeTargetByKey = new Map();
      let volumeTargetsPromise = null;
      const selectedVolumeTarget = () => volumeTargetByKey.get(volumeSelect.value) || null;
      const updateRestoreDisabled = () => {
        restore.disabled =
          (volumeMode.checked && volumeTargetByKey.size === 0) ||
          (sharedVolumeMode.checked && sharedVolumeTargetByKey.size === 0);
      };
      const refreshVolumeConfirmation = () => {
        const selected = selectedVolumeTarget();
        if (!selected) {
          volumeWarning.hidden = true;
          volumeConfirmation.value = '';
          return;
        }
        const request = appVolumeRestoreRequest(job.id, version.version, selected);
        volumeWarning.textContent = `Destructive: this replaces the existing Btrfs volume ${request.destination} using ${selected.runtime}. The current volume will be replaced after the verified restore is ready.`;
        volumeWarning.hidden = false;
        confirmationLabel.querySelector('span')?.remove();
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = `Type exactly: ${request.confirmation}`;
        confirmationLabel.append(hint);
      };
      const sharedVolumePanel = document.createElement('section');
      sharedVolumePanel.className = 'manager-form';
      sharedVolumePanel.hidden = true;
      const sharedVolumeHelp = document.createElement('p');
      sharedVolumeHelp.className = 'hint';
      sharedVolumeHelp.textContent =
        'Only installed Docker or Podman stacks with an available runtime and a shared volume on a registered Btrfs root are listed. The old volume is retained until you explicitly finalize the interrupted-restore recovery.';
      const sharedVolumeLabel = document.createElement('label');
      sharedVolumeLabel.className = 'ui-field';
      sharedVolumeLabel.append(document.createTextNode('Shared Compose volume'));
      const sharedVolumeSelect = document.createElement('select');
      sharedVolumeSelect.className = 'ui-field-control';
      sharedVolumeSelect.disabled = true;
      sharedVolumeLabel.append(sharedVolumeSelect);
      const sharedVolumeStatus = document.createElement('p');
      sharedVolumeStatus.className = 'hint';
      sharedVolumeStatus.setAttribute('role', 'status');
      sharedVolumeStatus.setAttribute('aria-live', 'polite');
      const sharedVolumeWarning = document.createElement('p');
      sharedVolumeWarning.className = 'ui-alert ui-alert--warning';
      sharedVolumeWarning.setAttribute('role', 'alert');
      sharedVolumeWarning.hidden = true;
      const sharedConfirmationLabel = document.createElement('label');
      sharedConfirmationLabel.className = 'ui-field';
      sharedConfirmationLabel.append(document.createTextNode('Type the exact confirmation phrase'));
      const sharedConfirmation = document.createElement('input');
      sharedConfirmation.className = 'ui-field-control';
      sharedConfirmation.autocomplete = 'off';
      sharedConfirmation.spellcheck = false;
      sharedConfirmation.disabled = true;
      sharedConfirmationLabel.append(sharedConfirmation);
      sharedVolumePanel.append(
        sharedVolumeHelp,
        sharedVolumeLabel,
        sharedVolumeWarning,
        sharedConfirmationLabel,
        sharedVolumeStatus,
      );
      const sharedVolumeTargetByKey = new Map();
      let sharedVolumeTargetsPromise = null;
      const selectedSharedVolumeTarget = () =>
        sharedVolumeTargetByKey.get(sharedVolumeSelect.value) || null;
      const refreshSharedVolumeConfirmation = () => {
        const selected = selectedSharedVolumeTarget();
        if (!selected) {
          sharedVolumeWarning.hidden = true;
          sharedConfirmation.value = '';
          sharedConfirmationLabel.querySelector('span')?.remove();
          return;
        }
        const request = sharedAppVolumeRestoreRequest(job.id, version.version, selected);
        sharedVolumeWarning.textContent = `Destructive: this replaces ${request.destination} (${selected.runtime}). The existing volume remains preserved until you explicitly finalize a successful restore.`;
        sharedVolumeWarning.hidden = false;
        sharedConfirmationLabel.querySelector('span')?.remove();
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = `Type exactly: ${request.confirmation}`;
        sharedConfirmationLabel.append(hint);
      };
      const loadSharedVolumeTargets = async () => {
        if (!sharedVolumeTargetsPromise) {
          sharedVolumeTargetsPromise = loadSharedComposeVolumeRestoreTargets();
        }
        sharedVolumeSelect.disabled = true;
        sharedVolumeStatus.textContent =
          'Checking installed stacks, available runtimes, and registered Btrfs roots…';
        try {
          const targets = await sharedVolumeTargetsPromise;
          sharedVolumeSelect.replaceChildren();
          sharedVolumeTargetByKey.clear();
          for (const target of targets) {
            const key = JSON.stringify([
              target.runtime,
              target.storageRootId,
              target.container,
              target.volume,
            ]);
            sharedVolumeTargetByKey.set(key, target);
            const option = document.createElement('option');
            option.value = key;
            option.textContent = `${target.stackName} · ${target.volume} · ${target.storageRootId} · ${target.runtime}`;
            sharedVolumeSelect.append(option);
          }
          if (targets.length) {
            sharedVolumeSelect.disabled = false;
            sharedVolumeSelect.required = sharedVolumeMode.checked;
            sharedConfirmation.disabled = false;
            sharedConfirmation.required = sharedVolumeMode.checked;
            sharedVolumeStatus.textContent = `${targets.length} shared Btrfs volume(s) available.`;
            refreshSharedVolumeConfirmation();
            updateRestoreDisabled();
          } else {
            sharedVolumeSelect.required = false;
            sharedVolumeStatus.textContent =
              'No authorized shared Compose volumes were found on registered Btrfs roots with an available Docker or Podman runtime.';
            sharedConfirmation.disabled = true;
            sharedConfirmation.required = false;
            sharedVolumeWarning.hidden = true;
            updateRestoreDisabled();
          }
        } catch (error) {
          sharedVolumeStatus.textContent = errorMessage(
            error,
            'Could not list shared Btrfs Compose volumes.',
          );
          sharedVolumeSelect.required = false;
          sharedConfirmation.disabled = true;
          sharedConfirmation.required = false;
          sharedVolumeWarning.hidden = true;
          updateRestoreDisabled();
        }
      };
      sharedVolumeSelect.addEventListener('change', refreshSharedVolumeConfirmation);
      const loadVolumeTargets = async () => {
        if (!volumeTargetsPromise) volumeTargetsPromise = loadPrivateAppVolumeRestoreTargets();
        volumeSelect.disabled = true;
        volumeStatus.textContent = 'Loading registered Btrfs roots and installed workloads…';
        try {
          const targets = await volumeTargetsPromise;
          volumeSelect.replaceChildren();
          volumeTargetByKey.clear();
          for (const target of targets) {
            const key = JSON.stringify([
              target.runtime,
              target.storageRootId,
              target.container,
              target.volume,
            ]);
            volumeTargetByKey.set(key, target);
            const option = document.createElement('option');
            option.value = key;
            option.textContent = `${target.appName} · ${target.container}/${target.volume} · ${target.storageRootId} · ${target.runtime}`;
            volumeSelect.append(option);
          }
          if (targets.length) {
            volumeSelect.disabled = false;
            volumeSelect.required = volumeMode.checked;
            volumeConfirmation.disabled = false;
            volumeConfirmation.required = volumeMode.checked;
            volumeStatus.textContent = `${targets.length} private managed volume(s) available.`;
            refreshVolumeConfirmation();
            updateRestoreDisabled();
          } else {
            volumeStatus.textContent =
              'No authorized private Btrfs app volumes were found on registered roots. Shared Compose volumes are not supported for direct restore.';
            volumeConfirmation.disabled = true;
            volumeConfirmation.required = false;
            volumeWarning.hidden = true;
            updateRestoreDisabled();
          }
        } catch (error) {
          volumeStatus.textContent = errorMessage(
            error,
            'Could not list managed private Btrfs volumes.',
          );
          volumeConfirmation.disabled = true;
          volumeConfirmation.required = false;
          volumeWarning.hidden = true;
          updateRestoreDisabled();
        }
      };
      volumeSelect.addEventListener('change', refreshVolumeConfirmation);
      const updateDestinationMode = () => {
        const useVolume = volumeMode.checked;
        const useSharedVolume = sharedVolumeMode.checked;
        volumePanel.hidden = !useVolume;
        sharedVolumePanel.hidden = !useSharedVolume;
        folderPanel.hidden = useVolume || useSharedVolume;
        destination.disabled = useVolume || useSharedVolume;
        destination.required = !useVolume && !useSharedVolume;
        volumeSelect.required = useVolume && volumeTargetByKey.size > 0;
        volumeConfirmation.required = useVolume && volumeTargetByKey.size > 0;
        sharedVolumeSelect.required = useSharedVolume && sharedVolumeTargetByKey.size > 0;
        sharedConfirmation.required = useSharedVolume && sharedVolumeTargetByKey.size > 0;
        updateRestoreDisabled();
        if (useVolume) loadVolumeTargets();
        if (useSharedVolume) loadSharedVolumeTargets();
      };
      folderMode.addEventListener('change', updateDestinationMode);
      volumeMode.addEventListener('change', updateDestinationMode);
      sharedVolumeMode.addEventListener('change', updateDestinationMode);
      const restoreFeedback = document.createElement('p');
      restoreFeedback.className = 'hint backup-restore-feedback';
      restoreFeedback.setAttribute('role', 'status');
      restoreFeedback.setAttribute('aria-live', 'polite');
      const restore = ui.button('Verify and restore', {
        variant: 'primary',
        type: 'submit',
      });
      restoreForm.append(
        destinationModes,
        folderPanel,
        volumePanel,
        sharedVolumePanel,
        restoreFeedback,
        restore,
      );
      restoreForm.onsubmit = async (event) => {
        event.preventDefault();
        if (!restoreForm.reportValidity()) return;
        const useVolume = volumeMode.checked;
        const useSharedVolume = sharedVolumeMode.checked;
        let request;
        let confirmationPrompt;
        if (useSharedVolume) {
          const selected = selectedSharedVolumeTarget();
          if (!selected || selected.shared_scope !== selected.container) {
            restoreFeedback.textContent = 'Choose a known shared Btrfs Compose volume.';
            sharedVolumeSelect.focus();
            return;
          }
          request = sharedAppVolumeRestoreRequest(job.id, version.version, selected);
          if (sharedConfirmation.value.trim() !== request.confirmation) {
            restoreFeedback.textContent = `The confirmation must exactly match: ${request.confirmation}`;
            sharedConfirmation.focus();
            return;
          }
          confirmationPrompt = `Replace ${request.destination} on ${selected.runtime} with backup ${version.version}? The previous volume will be retained until you separately finalize the recovery.`;
        } else if (useVolume) {
          const selected = selectedVolumeTarget();
          if (!selected || selected.shared_scope) {
            restoreFeedback.textContent = 'Choose a known private managed Btrfs volume.';
            volumeSelect.focus();
            return;
          }
          request = backupVersionRestoreRequest(job.id, version.version, 'volume', '', selected);
          if (volumeConfirmation.value.trim() !== request.confirmation) {
            restoreFeedback.textContent = `The confirmation must exactly match: ${request.confirmation}`;
            volumeConfirmation.focus();
            return;
          }
          confirmationPrompt = `Replace the existing Btrfs volume ${request.destination} on ${selected.runtime} with backup ${version.version}? This destructive restore replaces the current volume contents.`;
        } else {
          const target = destination.value.trim();
          if (!validSftpRestoreDestination(target)) {
            restoreFeedback.textContent =
              'Enter a normalized managed folder path without empty, . or .. path segments.';
            destination.focus();
            return;
          }
          request = backupVersionRestoreRequest(job.id, version.version, 'folder', target, null);
          confirmationPrompt = `Verify and restore version ${version.version} into “${target}”? Existing data will not be overwritten.`;
        }
        if (!window.confirm(confirmationPrompt)) return;
        restore.disabled = true;
        restoreFeedback.textContent = 'Verifying the backup and restoring files…';
        try {
          const result = await pluginOperation('backup.core', 'restore', request);
          const targetLabel = request.destination;
          restoreFeedback.textContent = useSharedVolume
            ? `Restored ${result.files} file(s) into ${targetLabel}; the preserved original remains available until you explicitly finalize recovery.`
            : useVolume
              ? `Restored ${result.files} file(s) into ${targetLabel}; the private app volume was replaced.`
              : `Restored ${result.files} file(s) into ${targetLabel}.`;
          toast(`Restored into ${targetLabel}`);
        } catch (error) {
          restoreFeedback.textContent = errorMessage(error, 'The version could not be restored.');
        } finally {
          updateRestoreDisabled();
        }
      };
      row.append(label, restoreForm);
      editor.append(row);
    }
    const stagingSection = document.createElement('section');
    stagingSection.className = 'backup-staging-section';
    const stagingTitle = document.createElement('h3');
    stagingTitle.textContent = 'Interrupted backups';
    const stagingHelp = document.createElement('p');
    stagingHelp.className = 'hint';
    stagingHelp.textContent =
      'A verified attempt can be published as a backup version. An incomplete attempt can be discarded; the source files remain in place.';
    stagingSection.append(stagingTitle, stagingHelp);
    const stagedBackups = await pluginOperation('backup.core', 'list_staging', { id: job.id });
    if (!stagedBackups.length) {
      const empty = document.createElement('p');
      empty.className = 'empty-app';
      empty.textContent = 'No interrupted backup attempts.';
      stagingSection.append(empty);
    }
    for (const staged of stagedBackups) {
      const row = ui.card([], { className: 'backup-version-card' });
      const summary = document.createElement('div');
      const label = document.createElement('strong');
      label.textContent = `Staged version ${staged.version}`;
      const integrity = document.createElement('span');
      integrity.className = 'hint';
      integrity.textContent = staged.verified
        ? 'Complete · integrity verified'
        : 'Incomplete · cannot be published';
      summary.append(label, integrity);
      const recover = ui.button(staged.verified ? 'Publish version' : 'Discard partial', {
        variant: staged.verified ? 'primary' : 'danger',
      });
      recover.onclick = async () => {
        const action = staged.verified ? 'publish' : 'discard';
        const confirmation = `RECOVER BACKUP ${job.id} VERSION ${staged.version} ACTION ${action.toUpperCase()}`;
        const prompt = staged.verified
          ? `Verify and publish staged version ${staged.version}? Existing versions will not be replaced.`
          : `Discard incomplete staged version ${staged.version}? Source files remain in place.`;
        if (!window.confirm(prompt)) return;
        recover.disabled = true;
        try {
          await pluginOperation('backup.core', 'recover_staging', {
            id: job.id,
            version: staged.version,
            action,
            confirmation,
          });
          toast(staged.verified ? 'Verified backup version published' : 'Partial backup discarded');
          await backupVersionsEditor(root, job);
        } catch (error) {
          toast(errorMessage(error, 'The interrupted backup could not be recovered.'));
          recover.disabled = false;
        }
      };
      row.append(summary, recover);
      stagingSection.append(row);
    }
    editor.append(stagingSection);
    await appendSharedVolumeRestoreRecoveries(editor, job);
  } catch (error) {
    const failed = document.createElement('p');
    failed.className = 'login-error';
    failed.setAttribute('role', 'alert');
    failed.textContent = errorMessage(error, 'Could not load backup versions.');
    editor.append(failed);
  }
  root.append(editor);
}

function escapeHtml(value) {
  const node = document.createElement('span');
  node.textContent = String(value);
  return node.innerHTML;
}

function simpleOperationExample(value) {
  const maximumObjectDepth = 4;
  const maximumObjectProperties = 64;
  const maximumTotalFields = 256;
  const maximumValues = 4096;
  const maximumStringBytes = 65_536;
  const textEncoder = new TextEncoder();
  const budget = { fields: 0, values: maximumValues };
  const validName = (name) => /^[A-Za-z0-9._-]{1,128}$/.test(name);
  const simpleValue = (item, objectDepth = 0) => {
    if (budget.values <= 0) return false;
    budget.values -= 1;
    if (item === null || typeof item === 'boolean') return true;
    if (typeof item === 'number') return Number.isFinite(item);
    if (typeof item === 'string') return textEncoder.encode(item).length <= maximumStringBytes;
    if (Array.isArray(item)) {
      return (
        item.length <= maximumValues &&
        item.every((entry) => !Array.isArray(entry) && simpleValue(entry, objectDepth))
      );
    }
    if (typeof item !== 'object' || objectDepth >= maximumObjectDepth) return false;
    const names = Object.keys(item);
    if (names.length > maximumObjectProperties || names.some((name) => !validName(name))) {
      return false;
    }
    budget.fields += names.length;
    return (
      budget.fields <= maximumTotalFields &&
      Object.values(item).every((entry) => simpleValue(entry, objectDepth + 1))
    );
  };
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length > maximumObjectProperties ||
    Object.keys(value).some((name) => !validName(name))
  ) {
    return false;
  }
  budget.fields = Object.keys(value).length;
  return (
    budget.fields <= maximumTotalFields &&
    Object.values(value).every((item) => simpleValue(item, 0))
  );
}

function humanizeField(value) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function sanitizePluginComponentTree(value) {
  const limits = { nodes: 0 };
  const text = (value, label, maximum = 2048) => {
    if (typeof value !== 'string' || value.length > maximum) {
      throw new Error(`Plugin UI ${label} must be text under ${maximum} characters.`);
    }
    return value;
  };
  const operation = (value) => {
    if (typeof value !== 'string' || value.length > 128 || !/^[A-Za-z0-9._-]+$/.test(value)) {
      throw new Error('Plugin UI action has an invalid operation identifier.');
    }
    return value;
  };
  const fields = (value) => {
    if (!Array.isArray(value) || value.length > 24) {
      throw new Error('Plugin UI form has too many fields.');
    }
    const names = new Set();
    return value.map((field) => {
      if (!field || typeof field !== 'object' || Array.isArray(field)) {
        throw new Error('Plugin UI form field is invalid.');
      }
      const name = text(field.name, 'field name', 64);
      if (!/^[A-Za-z0-9._-]+$/.test(name) || names.has(name)) {
        throw new Error('Plugin UI form field name is invalid or repeated.');
      }
      names.add(name);
      const type = field.type || 'text';
      if (!['text', 'number', 'password', 'checkbox', 'select'].includes(type)) {
        throw new Error('Plugin UI form field type is unsupported.');
      }
      const fieldValue = field.value ?? (type === 'checkbox' ? false : '');
      if (
        type === 'number'
          ? typeof fieldValue !== 'number' || !Number.isFinite(fieldValue)
          : type === 'checkbox'
            ? typeof fieldValue !== 'boolean'
            : typeof fieldValue !== 'string' || fieldValue.length > 2048
      ) {
        throw new Error('Plugin UI form field default has the wrong type.');
      }
      let options = [];
      if (type === 'select') {
        if (
          !Array.isArray(field.options) ||
          field.options.length < 1 ||
          field.options.length > 32
        ) {
          throw new Error('Plugin UI select options are invalid.');
        }
        options = field.options.map((item) => {
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            throw new Error('Plugin UI select option is invalid.');
          }
          return {
            label: text(item.label, 'option label', 128),
            value: text(item.value, 'option value', 128),
          };
        });
        if (!options.some((item) => item.value === fieldValue)) {
          throw new Error('Plugin UI select default is not one of its options.');
        }
      }
      return {
        name,
        label: text(field.label || humanizeField(name), 'field label', 128),
        type,
        value: fieldValue,
        options,
      };
    });
  };
  const visit = (node, depth) => {
    limits.nodes += 1;
    if (limits.nodes > 256 || depth > 10) {
      throw new Error('Plugin UI component tree exceeds its size or nesting limit.');
    }
    if (!node || typeof node !== 'object' || Array.isArray(node)) {
      throw new Error('Plugin UI component is invalid.');
    }
    const children = (items) => {
      if (!Array.isArray(items) || items.length > 64) {
        throw new Error('Plugin UI component has too many children.');
      }
      return items.map((child) => visit(child, depth + 1));
    };
    switch (node.type) {
      case 'text':
        return {
          type: 'text',
          text: text(node.text, 'text'),
          tone: ['body', 'muted', 'title'].includes(node.tone) ? node.tone : 'body',
        };
      case 'badge':
        return {
          type: 'badge',
          text: text(node.text, 'badge text', 256),
          tone: ['neutral', 'success', 'warning', 'danger'].includes(node.tone)
            ? node.tone
            : 'neutral',
        };
      case 'card':
        return {
          type: 'card',
          title: node.title == null ? '' : text(node.title, 'card title', 256),
          children: children(node.children || []),
        };
      case 'stack':
        return {
          type: 'stack',
          direction: node.direction === 'horizontal' ? 'horizontal' : 'vertical',
          children: children(node.children || []),
        };
      case 'progress': {
        const maximum = node.max ?? 100;
        if (
          !Number.isFinite(node.value) ||
          !Number.isFinite(maximum) ||
          maximum <= 0 ||
          node.value < 0
        ) {
          throw new Error('Plugin UI progress values are invalid.');
        }
        return {
          type: 'progress',
          label: node.label == null ? '' : text(node.label, 'progress label', 256),
          value: Math.min(node.value, maximum),
          max: maximum,
        };
      }
      case 'table': {
        if (
          !Array.isArray(node.columns) ||
          !node.columns.length ||
          node.columns.length > 12 ||
          !Array.isArray(node.rows) ||
          node.rows.length > 100
        ) {
          throw new Error('Plugin UI table dimensions are invalid.');
        }
        const columns = node.columns.map((column) => text(column, 'table heading', 128));
        const rows = node.rows.map((row) => {
          if (!Array.isArray(row) || row.length !== columns.length)
            throw new Error('Plugin UI table row does not match its columns.');
          return row.map((cell) => text(String(cell ?? ''), 'table cell', 512));
        });
        return { type: 'table', columns, rows };
      }
      case 'button': {
        const input = node.input ?? {};
        if (!simpleOperationExample(input))
          throw new Error('Plugin UI button input exceeds the bounded JSON operation contract.');
        return {
          type: 'button',
          label: text(node.label, 'button label', 128),
          operation: operation(node.operation),
          input,
        };
      }
      case 'form':
        return {
          type: 'form',
          title: node.title == null ? '' : text(node.title, 'form title', 256),
          submit_label: text(node.submit_label || 'Run', 'form submit label', 64),
          operation: operation(node.operation),
          fields: fields(node.fields),
        };
      case 'tabs': {
        if (!Array.isArray(node.items) || !node.items.length || node.items.length > 12) {
          throw new Error('Plugin UI tab count is invalid.');
        }
        return {
          type: 'tabs',
          items: node.items.map((item) => ({
            label: text(item.label, 'tab label', 128),
            children: children(item.children || []),
          })),
        };
      }
      default:
        throw new Error('Plugin UI component type is not supported.');
    }
  };
  return visit(value, 0);
}

function renderPluginComponentTree(value, pluginId) {
  const renderId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  let pluginTabGroupSequence = 0;
  let pluginFormSequence = 0;
  const tree = sanitizePluginComponentTree(value);
  const renderChildren = (children, parent) =>
    children.forEach((child) => parent.append(render(child)));
  const actionFeedback = (node, parent, submit) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = submit ? 'ui-button ui-button--primary' : 'soft-button';
    button.textContent = submit ? node.submit_label : node.label;
    const feedback = document.createElement('div');
    feedback.className = 'plugin-component-feedback';
    feedback.setAttribute('role', 'status');
    feedback.setAttribute('aria-live', 'polite');
    button.onclick = async () => {
      button.disabled = true;
      feedback.textContent = 'Working…';
      try {
        const result = await pluginOperation(pluginId, node.operation, node.input);
        appendOperationResult(feedback, result, pluginId);
      } catch (error) {
        feedback.textContent = errorMessage(error, 'The plugin action failed.');
      } finally {
        button.disabled = false;
      }
    };
    parent.append(button, feedback);
  };
  const render = (node) => {
    if (node.type === 'text') {
      const element = document.createElement(node.tone === 'title' ? 'h3' : 'p');
      element.className = `plugin-component-text plugin-component-text--${node.tone}`;
      element.textContent = node.text;
      return element;
    }
    if (node.type === 'badge') {
      const element = document.createElement('span');
      element.className = `plugin-component-badge plugin-component-badge--${node.tone}`;
      element.textContent = node.text;
      return element;
    }
    if (node.type === 'card' || node.type === 'stack') {
      const element = document.createElement('section');
      element.className =
        node.type === 'card'
          ? 'plugin-component-card'
          : `plugin-component-stack plugin-component-stack--${node.direction}`;
      if (node.title) {
        const heading = document.createElement('h3');
        heading.textContent = node.title;
        element.append(heading);
      }
      renderChildren(node.children, element);
      return element;
    }
    if (node.type === 'progress') {
      const element = document.createElement('div');
      element.className = 'plugin-component-progress';
      if (node.label) {
        const label = document.createElement('span');
        label.textContent = node.label;
        element.append(label);
      }
      const progress = document.createElement('progress');
      progress.max = node.max;
      progress.value = node.value;
      progress.setAttribute('aria-label', node.label || 'Plugin progress');
      element.append(progress);
      return element;
    }
    if (node.type === 'table') {
      const table = document.createElement('table');
      table.className = 'plugin-component-table';
      const head = document.createElement('thead');
      const headerRow = document.createElement('tr');
      node.columns.forEach((column) => {
        const cell = document.createElement('th');
        cell.scope = 'col';
        cell.textContent = column;
        headerRow.append(cell);
      });
      head.append(headerRow);
      const body = document.createElement('tbody');
      node.rows.forEach((row) => {
        const tableRow = document.createElement('tr');
        row.forEach((value) => {
          const cell = document.createElement('td');
          cell.textContent = value;
          tableRow.append(cell);
        });
        body.append(tableRow);
      });
      table.append(head, body);
      return table;
    }
    if (node.type === 'button') {
      const container = document.createElement('div');
      actionFeedback(node, container, false);
      return container;
    }
    if (node.type === 'form') {
      const form = document.createElement('form');
      form.className = 'plugin-component-form';
      if (node.title) {
        const heading = document.createElement('h3');
        heading.textContent = node.title;
        form.append(heading);
      }
      const inputs = [];
      node.fields.forEach((field) => {
        const label = document.createElement('label');
        label.textContent = field.label;
        const input =
          field.type === 'select'
            ? document.createElement('select')
            : document.createElement('input');
        input.className = 'ui-field-control';
        if (field.type === 'select') {
          field.options.forEach((option) => {
            const choice = document.createElement('option');
            choice.value = option.value;
            choice.textContent = option.label;
            input.append(choice);
          });
          input.value = field.value;
        } else if (field.type === 'checkbox') {
          input.type = 'checkbox';
          input.checked = field.value;
        } else {
          input.type = field.type;
          input.value = String(field.value);
          if (field.type === 'number') input.step = 'any';
        }
        label.append(input);
        form.append(label);
        inputs.push({ field, input });
      });
      const submitHost = document.createElement('div');
      const button = document.createElement('button');
      button.type = 'submit';
      button.className = 'ui-button ui-button--primary';
      button.textContent = node.submit_label;
      const feedback = document.createElement('div');
      feedback.className = 'plugin-component-feedback';
      feedback.id = `plugin-form-feedback-${renderId}-${++pluginFormSequence}`;
      feedback.setAttribute('role', 'status');
      feedback.setAttribute('aria-live', 'polite');
      for (const { field, input: fieldInput } of inputs) {
        if (field.type !== 'number') continue;
        fieldInput.addEventListener('input', () => {
          if (
            fieldInput.value.trim() !== '' &&
            fieldInput.getAttribute('aria-describedby') === feedback.id
          ) {
            fieldInput.removeAttribute('aria-invalid');
            fieldInput.removeAttribute('aria-describedby');
            feedback.textContent = '';
          }
        });
      }
      submitHost.append(button, feedback);
      form.onsubmit = async (event) => {
        event.preventDefault();
        const emptyNumber = inputs.find(
          ({ field, input: fieldInput }) =>
            field.type === 'number' && fieldInput.value.trim() === '',
        );
        if (emptyNumber) {
          feedback.textContent = `Enter a number for ${emptyNumber.field.label}.`;
          emptyNumber.input.setAttribute('aria-invalid', 'true');
          emptyNumber.input.setAttribute('aria-describedby', feedback.id);
          emptyNumber.input.focus();
          return;
        }
        for (const { input: fieldInput } of inputs) {
          fieldInput.removeAttribute('aria-invalid');
          if (fieldInput.getAttribute('aria-describedby') === feedback.id) {
            fieldInput.removeAttribute('aria-describedby');
          }
        }
        feedback.textContent = '';
        const input = Object.fromEntries(
          inputs.map(({ field, input: fieldInput }) => [
            field.name,
            field.type === 'checkbox'
              ? fieldInput.checked
              : field.type === 'number'
                ? Number(fieldInput.value)
                : fieldInput.value,
          ]),
        );
        button.disabled = true;
        feedback.textContent = 'Working…';
        try {
          const result = await pluginOperation(pluginId, node.operation, input);
          appendOperationResult(feedback, result, pluginId);
        } catch (error) {
          feedback.textContent = errorMessage(error, 'The plugin action failed.');
        } finally {
          button.disabled = false;
        }
      };
      form.append(submitHost);
      return form;
    }
    const tabs = document.createElement('div');
    tabs.className = 'plugin-component-tabs';
    const tabButtons = document.createElement('div');
    tabButtons.setAttribute('role', 'tablist');
    tabButtons.setAttribute('aria-label', 'Plugin sections');
    const panel = document.createElement('div');
    panel.className = 'plugin-component-tab-panel';
    const groupId = `${renderId}-${++pluginTabGroupSequence}`;
    panel.id = `plugin-tab-panel-${groupId}`;
    panel.setAttribute('role', 'tabpanel');
    panel.tabIndex = 0;
    const selectPluginTab = (index) => {
      const item = node.items[index];
      for (const [candidateIndex, candidate] of [...tabButtons.children].entries()) {
        const selected = candidateIndex === index;
        candidate.setAttribute('aria-selected', String(selected));
        candidate.tabIndex = selected ? 0 : -1;
      }
      panel.setAttribute('aria-labelledby', `plugin-tab-${groupId}-${index}`);
      panel.replaceChildren();
      renderChildren(item.children, panel);
    };
    node.items.forEach((item, index) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'soft-button';
      button.id = `plugin-tab-${groupId}-${index}`;
      button.setAttribute('aria-controls', panel.id);
      button.setAttribute('role', 'tab');
      button.setAttribute('aria-selected', String(index === 0));
      button.tabIndex = index === 0 ? 0 : -1;
      button.textContent = item.label;
      button.onclick = () => {
        selectPluginTab(index);
      };
      button.onkeydown = (event) => {
        const buttons = [...tabButtons.children];
        const destination = tabDestination(index, buttons.length, event.key);
        if (destination === undefined) return;
        event.preventDefault();
        selectPluginTab(destination);
        buttons[destination].focus();
      };
      tabButtons.append(button);
    });
    if (node.items.length) selectPluginTab(0);
    tabs.append(tabButtons, panel);
    return tabs;
  };
  return render(tree);
}

function appendOperationResult(target, result, pluginId) {
  if (result && typeof result === 'object' && !Array.isArray(result) && result.component_tree) {
    try {
      target.replaceChildren(renderPluginComponentTree(result.component_tree, pluginId));
    } catch (error) {
      target.textContent = errorMessage(error, 'The plugin returned an invalid UI component tree.');
    }
    return;
  }
  const resultCard = document.createElement('div');
  resultCard.className = 'operation-result';
  if (Array.isArray(result)) {
    resultCard.textContent = `${result.length} ${result.length === 1 ? 'item' : 'items'} updated.`;
  } else if (result && typeof result === 'object') {
    const values = Object.entries(result)
      .filter(
        ([, value]) => value === null || ['string', 'number', 'boolean'].includes(typeof value),
      )
      .slice(0, 6);
    if (!values.length) {
      resultCard.textContent = 'Changes saved successfully.';
    } else {
      for (const [key, value] of values) {
        const row = document.createElement('div');
        const label = document.createElement('span');
        label.textContent = humanizeField(key);
        const valueNode = document.createElement('strong');
        valueNode.textContent = value == null ? 'Not set' : String(value);
        row.append(label, valueNode);
        resultCard.append(row);
      }
    }
  } else {
    resultCard.textContent = result == null ? 'Changes saved successfully.' : String(result);
  }
  target.replaceChildren(resultCard);
}

function pluginOperationSchemaFields(schema) {
  if (
    !schema ||
    typeof schema !== 'object' ||
    Array.isArray(schema) ||
    schema.type !== 'object' ||
    schema.additionalProperties !== false ||
    !schema.properties ||
    typeof schema.properties !== 'object' ||
    Array.isArray(schema.properties) ||
    Object.keys(schema.properties).length > 64 ||
    Object.keys(schema).some(
      (key) =>
        ![
          'type',
          'additionalProperties',
          'properties',
          'required',
          'title',
          'description',
          '$id',
          '$schema',
        ].includes(key),
    ) ||
    (schema.required !== undefined &&
      (!Array.isArray(schema.required) || schema.required.some((name) => typeof name !== 'string')))
  ) {
    throw new Error('This plugin declares an unsupported input schema.');
  }
  let totalFields = 0;
  const parseProperties = (objectSchema, objectDepth) => {
    const properties = objectSchema.properties;
    if (Object.keys(properties).length > 64) {
      throw new Error('This plugin input object declares too many fields.');
    }
    const required = new Set(Array.isArray(objectSchema.required) ? objectSchema.required : []);
    if ([...required].some((name) => !Object.hasOwn(properties, name))) {
      throw new Error('This plugin declares a required field that does not exist.');
    }
    totalFields += Object.keys(properties).length;
    if (totalFields > 256) throw new Error('This plugin declares too many input fields.');
    return Object.entries(properties).map(([name, property]) => {
      if (
        !/^[A-Za-z0-9._-]{1,128}$/.test(name) ||
        !property ||
        typeof property !== 'object' ||
        Array.isArray(property)
      ) {
        throw new Error('This plugin declares an invalid input field.');
      }
      const type = property.type;
      const allowedKeys =
        type === 'object'
          ? ['type', 'title', 'description', 'additionalProperties', 'required', 'properties']
          : type === 'array'
            ? ['type', 'title', 'description', 'items']
            : ['type', 'title', 'description', 'format', 'enum'];
      if (Object.keys(property).some((key) => !allowedKeys.includes(key))) {
        throw new Error('This plugin declares an unsupported input field keyword.');
      }
      let itemType = null;
      let itemOptions = null;
      let itemChildren = null;
      let options = null;
      let children = null;
      if (type === 'object') {
        if (
          objectDepth >= 4 ||
          property.additionalProperties !== false ||
          !property.properties ||
          typeof property.properties !== 'object' ||
          Array.isArray(property.properties) ||
          Object.keys(property).some(
            (key) =>
              ![
                'type',
                'title',
                'description',
                'additionalProperties',
                'required',
                'properties',
              ].includes(key),
          )
        ) {
          throw new Error(
            'This plugin declares an unsupported object field or exceeds the nesting limit.',
          );
        }
        children = parseProperties(property, objectDepth + 1);
      } else if (type === 'array') {
        if (
          !property.items ||
          typeof property.items !== 'object' ||
          Array.isArray(property.items)
        ) {
          throw new Error('This plugin declares an unsupported array item schema.');
        }
        itemType = property.items?.type;
        if (Object.hasOwn(property, 'enum')) {
          throw new Error('This plugin declares unsupported array enum values.');
        }
        if (itemType === 'object') {
          if (
            objectDepth >= 4 ||
            property.items.additionalProperties !== false ||
            !property.items.properties ||
            typeof property.items.properties !== 'object' ||
            Array.isArray(property.items.properties) ||
            Object.keys(property.items).some(
              (key) =>
                ![
                  'type',
                  'title',
                  'description',
                  'additionalProperties',
                  'required',
                  'properties',
                ].includes(key),
            )
          ) {
            throw new Error('This plugin declares an unsupported array object item.');
          }
          itemChildren = parseProperties(property.items, objectDepth + 1);
        } else if (
          !['string', 'boolean', 'integer', 'number'].includes(itemType) ||
          Object.keys(property.items).some((key) => !['type', 'enum'].includes(key))
        ) {
          throw new Error('This plugin declares an unsupported array field.');
        }
        if (Object.hasOwn(property.items, 'enum')) {
          itemOptions = property.items.enum;
          if (
            itemType !== 'string' ||
            !Array.isArray(itemOptions) ||
            itemOptions.length < 1 ||
            itemOptions.length > 32 ||
            itemOptions.some(
              (value) => typeof value !== 'string' || value.length < 1 || value.length > 128,
            ) ||
            new Set(itemOptions).size !== itemOptions.length
          ) {
            throw new Error('This plugin declares invalid array enum options.');
          }
        }
      } else if (type === 'string' && Object.hasOwn(property, 'enum')) {
        options = property.enum;
        if (
          !Array.isArray(options) ||
          options.length < 1 ||
          options.length > 32 ||
          options.some(
            (value) => typeof value !== 'string' || value.length < 1 || value.length > 128,
          ) ||
          new Set(options).size !== options.length
        ) {
          throw new Error('This plugin declares invalid string enum options.');
        }
      } else if (!['string', 'boolean', 'integer', 'number'].includes(type)) {
        throw new Error('This plugin declares an unsupported input field type.');
      }
      if (Object.hasOwn(property, 'enum') && type !== 'string') {
        throw new Error('This plugin declares an enum for a non-string field.');
      }
      if (
        Object.hasOwn(property, 'format') &&
        (type !== 'integer' ||
          !['int8', 'int16', 'int32', 'int64', 'uint8', 'uint16', 'uint32', 'uint64'].includes(
            property.format,
          ))
      ) {
        throw new Error('This plugin declares an unsupported integer format.');
      }
      return {
        name,
        type,
        itemType,
        itemOptions,
        itemChildren,
        options,
        children,
        required: required.has(name),
        description: typeof property.description === 'string' ? property.description : '',
      };
    });
  };
  return parseProperties(schema, 0);
}

function renderSchemaOperationEditor(pluginId, operation, editor, feedback, form, submit) {
  let schemaFields;
  try {
    schemaFields = pluginOperationSchemaFields(operation.input_schema);
  } catch (error) {
    editor.append(
      ui.alert(errorMessage(error, 'The plugin input schema is invalid.'), { variant: 'danger' }),
    );
    return;
  }

  const examples = simpleOperationExample(operation.input_example ?? {})
    ? (operation.input_example ?? {})
    : {};
  const renderFields = (descriptors, exampleObject, parent) => {
    const fields = [];
    for (const field of descriptors) {
      const example = exampleObject[field.name];
      if (field.type === 'object') {
        const group = document.createElement('fieldset');
        group.className = 'ui-field ui-object-group';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        group.append(legend);
        let includeInput = null;
        if (!field.required) {
          const includeLabel = document.createElement('label');
          includeLabel.className = 'check-label';
          includeInput = document.createElement('input');
          includeInput.type = 'checkbox';
          includeInput.checked = example !== undefined && example !== null;
          includeLabel.append(includeInput, document.createTextNode('Include'));
          group.append(includeLabel);
        }
        const nestedExample =
          example && typeof example === 'object' && !Array.isArray(example) ? example : {};
        const nestedFields = renderFields(field.children, nestedExample, group);
        const toggleChildren = () => {
          const setDisabled = (items, disabled) => {
            for (const item of items) {
              if (item.input) item.input.disabled = disabled;
              if (item.choiceInputs)
                item.choiceInputs.forEach((choice) => {
                  choice.disabled = disabled;
                });
              if (item.includeInput) item.includeInput.disabled = disabled;
              if (item.fields) setDisabled(item.fields, disabled);
              if (item.itemGroups) {
                for (const entry of item.itemGroups) {
                  entry.remove.disabled = disabled;
                  setDisabled(entry.fields, disabled);
                }
              }
            }
          };
          setDisabled(nestedFields, !includeInput.checked);
        };
        if (includeInput) {
          includeInput.onchange = toggleChildren;
          toggleChildren();
        }
        parent.append(group);
        fields.push({ ...field, fields: nestedFields, includeInput });
        continue;
      }
      const validExample = field.options
        ? typeof example === 'string' && field.options.includes(example)
        : field.type === 'string'
          ? typeof example === 'string'
          : field.type === 'boolean'
            ? typeof example === 'boolean'
            : field.type === 'integer'
              ? Number.isSafeInteger(example)
              : field.type === 'number'
                ? typeof example === 'number' && Number.isFinite(example)
                : Array.isArray(example) &&
                  (field.itemChildren
                    ? example.every(
                        (item) => item && typeof item === 'object' && !Array.isArray(item),
                      )
                    : example.every((item) =>
                        field.itemOptions
                          ? typeof item === 'string' && field.itemOptions.includes(item)
                          : field.itemType === 'string'
                            ? typeof item === 'string'
                            : field.itemType === 'boolean'
                              ? typeof item === 'boolean'
                              : field.itemType === 'integer'
                                ? Number.isSafeInteger(item)
                                : typeof item === 'number' && Number.isFinite(item),
                      ));
      const initial =
        Object.hasOwn(exampleObject, field.name) && validExample ? example : undefined;
      let input;
      let choiceInputs = null;
      if (field.type === 'array' && field.itemChildren) {
        const group = document.createElement('fieldset');
        group.className = 'ui-field ui-object-array';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        group.append(legend);
        const rows = document.createElement('div');
        rows.className = 'ui-object-array-items';
        const itemGroups = [];
        const addItem = (item = {}) => {
          const row = document.createElement('fieldset');
          row.className = 'ui-field ui-object-group ui-object-array-item';
          const rowLegend = document.createElement('legend');
          rowLegend.textContent = `${humanizeField(field.name)} ${itemGroups.length + 1}`;
          const remove = document.createElement('button');
          remove.type = 'button';
          remove.className = 'button button-secondary button-small';
          remove.textContent = 'Remove';
          remove.setAttribute(
            'aria-label',
            `Remove ${humanizeField(field.name)} ${itemGroups.length + 1}`,
          );
          rowLegend.append(' ', remove);
          row.append(rowLegend);
          const itemFields = renderFields(field.itemChildren, item, row);
          remove.onclick = () => {
            const index = itemGroups.findIndex((entry) => entry.row === row);
            if (index >= 0) itemGroups.splice(index, 1);
            row.remove();
            itemGroups.forEach((entry, itemIndex) => {
              entry.legend.replaceChildren(
                document.createTextNode(`${humanizeField(field.name)} ${itemIndex + 1} `),
                entry.remove,
              );
              entry.remove.setAttribute(
                'aria-label',
                `Remove ${humanizeField(field.name)} ${itemIndex + 1}`,
              );
            });
          };
          rows.append(row);
          itemGroups.push({ row, legend: rowLegend, remove, fields: itemFields });
        };
        if (Array.isArray(initial)) initial.forEach((item) => addItem(item));
        const add = document.createElement('button');
        add.type = 'button';
        add.className = 'button button-secondary button-small';
        add.textContent = `Add ${humanizeField(field.name).replace(/s$/i, '')}`;
        add.onclick = () => addItem();
        group.append(rows, add);
        if (field.description) {
          const hint = document.createElement('span');
          hint.className = 'hint';
          hint.textContent = field.description;
          group.append(hint);
        }
        parent.append(group);
        fields.push({ ...field, input: add, itemGroups });
        continue;
      }
      if (field.type === 'array' && field.itemOptions) {
        input = document.createElement('fieldset');
        input.className = 'ui-field ui-enum-array';
        const legend = document.createElement('legend');
        legend.textContent = humanizeField(field.name);
        input.append(legend);
        choiceInputs = field.itemOptions.map((value) => {
          const label = document.createElement('label');
          label.className = 'check-label';
          const checkbox = document.createElement('input');
          checkbox.type = 'checkbox';
          checkbox.name = field.name;
          checkbox.value = value;
          checkbox.checked = Array.isArray(initial) && initial.includes(value);
          label.append(checkbox, document.createTextNode(value));
          input.append(label);
          return checkbox;
        });
        if (field.description) {
          const hint = document.createElement('span');
          hint.className = 'hint';
          hint.textContent = field.description;
          input.append(hint);
        }
        parent.append(input);
        fields.push({ ...field, input, choiceInputs });
        continue;
      }
      if (field.options) {
        input = document.createElement('select');
        if (!field.required) {
          const option = document.createElement('option');
          option.value = '';
          option.textContent = 'Not set';
          input.append(option);
        }
        for (const value of field.options) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = value;
          input.append(option);
        }
        input.value = typeof initial === 'string' ? initial : '';
      } else if (field.type === 'boolean' && field.required) {
        input = document.createElement('input');
        input.type = 'checkbox';
        input.checked = typeof initial === 'boolean' ? initial : false;
      } else if (field.type === 'boolean') {
        input = document.createElement('select');
        for (const [value, label] of [
          ['', 'Not set'],
          ['true', 'Enabled'],
          ['false', 'Disabled'],
        ]) {
          const option = document.createElement('option');
          option.value = value;
          option.textContent = label;
          input.append(option);
        }
        input.value = typeof initial === 'boolean' ? String(initial) : '';
      } else if (field.type === 'array') {
        input = document.createElement('textarea');
        input.rows = 3;
        input.value = initial === undefined ? '' : JSON.stringify(initial, null, 2);
        input.placeholder = '["value"]';
      } else {
        input = document.createElement('input');
        input.type =
          field.type === 'string' && /(password|secret|token|api_?key)$/i.test(field.name)
            ? 'password'
            : field.type === 'string'
              ? 'text'
              : 'number';
        input.step = field.type === 'integer' ? '1' : 'any';
        input.value = initial === undefined ? '' : String(initial);
      }
      input.name = field.name;
      input.className = 'ui-field-control';
      input.required = field.required && field.type !== 'boolean';
      const label = document.createElement('label');
      label.className = 'ui-field';
      label.append(document.createTextNode(humanizeField(field.name)));
      label.append(input);
      if (field.description) {
        const hint = document.createElement('span');
        hint.className = 'hint';
        hint.textContent = field.description;
        label.append(hint);
      }
      parent.append(label);
      fields.push({ ...field, input });
    }
    return fields;
  };
  const fields = renderFields(schemaFields, examples, form);

  form.onsubmit = async (event) => {
    event.preventDefault();
    const collectFields = (descriptors) => {
      const values = {};
      for (const field of descriptors) {
        if (field.type === 'object') {
          if (field.includeInput && !field.includeInput.checked) continue;
          values[field.name] = collectFields(field.fields);
          continue;
        }
        if (field.type === 'array' && field.itemChildren) {
          const value = field.itemGroups.map((item) => collectFields(item.fields));
          if (field.required || value.length) values[field.name] = value;
          continue;
        }
        if (field.type === 'array' && field.itemOptions) {
          const value = field.choiceInputs
            .filter((choice) => choice.checked)
            .map((choice) => choice.value);
          if (!value.every((item) => field.itemOptions.includes(item))) {
            throw new Error(`${humanizeField(field.name)} contains an invalid listed option.`);
          }
          if (field.required || value.length) values[field.name] = value;
          continue;
        }
        const raw = field.input.value;
        if (field.options) {
          if (raw === '' && !field.required) continue;
          if (!field.options.includes(raw)) {
            throw new Error(`${humanizeField(field.name)} must use one of its listed options.`);
          }
          values[field.name] = raw;
          continue;
        }
        if (field.type === 'boolean') {
          if (field.required) values[field.name] = field.input.checked;
          else if (raw !== '') values[field.name] = raw === 'true';
          continue;
        }
        if (field.type === 'array') {
          if (!raw.trim() && !field.required) continue;
          const value = JSON.parse(raw);
          if (!Array.isArray(value))
            throw new Error(`${humanizeField(field.name)} must be a JSON array.`);
          const matchesItemType = (item) =>
            field.itemType === 'string'
              ? typeof item === 'string'
              : field.itemType === 'boolean'
                ? typeof item === 'boolean'
                : field.itemType === 'integer'
                  ? Number.isSafeInteger(item)
                  : typeof item === 'number' && Number.isFinite(item);
          if (!value.every(matchesItemType)) {
            throw new Error(
              `${humanizeField(field.name)} contains an invalid ${field.itemType} value.`,
            );
          }
          values[field.name] = value;
          continue;
        }
        if ((field.type === 'integer' || field.type === 'number') && raw.trim() === '') {
          if (field.required) throw new Error(`Enter a number for ${humanizeField(field.name)}.`);
          continue;
        }
        if (field.type === 'string' && raw === '' && !field.required) continue;
        if (field.type === 'string') values[field.name] = raw;
        else {
          const value = Number(raw);
          if (
            !Number.isFinite(value) ||
            (field.type === 'integer' && !Number.isSafeInteger(value))
          ) {
            throw new Error(`${humanizeField(field.name)} must be a valid ${field.type}.`);
          }
          values[field.name] = value;
        }
      }
      return values;
    };
    try {
      const input = collectFields(fields);
      const result = await pluginOperation(pluginId, operation.id, input);
      appendOperationResult(feedback, result, pluginId);
      toast('Changes saved');
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    }
  };
  form.append(submit, feedback);
  editor.append(form);
}

function renderCleanOperationEditor(pluginId, title, operation, target) {
  target.replaceChildren();
  const back = ui.button('Back', {
    variant: 'ghost',
    icon: 'arrowUp',
    onClick: () => renderPluginWorkspace(pluginId, title, target),
  });
  const editor = ui.card([], { className: 'plugin-operation-editor ui-animate-in' });
  const heading = document.createElement('h2');
  heading.textContent = operation.title;
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = operation.description;
  if (operation.input_schema) {
    const schemaForm = document.createElement('form');
    schemaForm.className = 'manager-form';
    const feedback = document.createElement('div');
    feedback.setAttribute('role', 'status');
    feedback.setAttribute('aria-live', 'polite');
    feedback.setAttribute('aria-atomic', 'true');
    const submit = ui.button('Run action', { variant: 'primary' });
    submit.type = 'submit';
    editor.append(heading, description);
    renderSchemaOperationEditor(pluginId, operation, editor, feedback, schemaForm, submit);
    target.append(back, editor);
    return;
  }
  const example = operation.input_example ?? {};
  if (!simpleOperationExample(example)) {
    const notice = ui.alert(
      'This action needs a dedicated guided configuration screen. It is intentionally not exposed as a raw JSON editor.',
      { variant: 'info' },
    );
    editor.append(heading, description, notice);
    target.append(back, editor);
    return;
  }
  const form = document.createElement('form');
  form.className = 'manager-form';
  const fields = [];
  for (const [name, initial] of Object.entries(example)) {
    const field = ui.textField(humanizeField(name), name, {
      type: /(password|secret|token|api_?key)$/i.test(name)
        ? 'password'
        : typeof initial === 'number'
          ? 'number'
          : 'text',
      value: initial == null ? '' : String(initial),
    });
    const input = field.querySelector('input');
    if (typeof initial === 'number') input.step = 'any';
    if (name.includes('url') || name === 'endpoint') input.inputMode = 'url';
    fields.push({ name, initial, input });
    form.append(field);
  }
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  feedback.setAttribute('aria-atomic', 'true');
  const submit = ui.button('Save changes', { variant: 'primary' });
  submit.type = 'submit';
  form.append(submit, feedback);
  form.onsubmit = async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const input = Object.fromEntries(
        fields.map(({ name, initial, input: field }) => [
          name,
          typeof initial === 'number'
            ? Number(field.value)
            : initial === null
              ? field.value || null
              : field.value,
        ]),
      );
      const result = await pluginOperation(pluginId, operation.id, input);
      appendOperationResult(feedback, result, pluginId);
      toast('Changes saved');
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
  editor.append(heading, description, form);
  target.append(back, editor);
}

const luksRecoveryFlows = [
  {
    id: 'enroll_recovery_key',
    title: 'Add a recovery key',
    confirmation: (devicePath) => `ENROLL LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['recovery_secret_key', 'Recovery key reference'],
    ],
    description:
      'Add a separately stored recovery credential while keeping the current key active.',
  },
  {
    id: 'rotate_recovery_key',
    title: 'Replace a recovery key',
    confirmation: (devicePath) => `ROTATE LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['old_recovery_secret_key', 'Existing recovery key reference'],
      ['new_recovery_secret_key', 'Replacement recovery key reference'],
    ],
    description: 'Verify a replacement recovery credential before removing the previous one.',
  },
  {
    id: 'remove_recovery_key',
    title: 'Remove a recovery key',
    confirmation: (devicePath) => `REMOVE LUKS RECOVERY KEY ${devicePath}`,
    fields: [
      ['current_secret_key', 'Current key reference'],
      ['recovery_secret_key', 'Recovery key reference to remove'],
    ],
    description:
      'Remove the selected recovery credential after confirming the current key still works.',
  },
];

function validLuksSecretReference(value) {
  return /^[A-Za-z0-9._-]{1,128}$/.test(value);
}

async function renderLuksRecoveryManager(operations, target) {
  const declared = new Map(operations.map((operation) => [operation.id, operation]));
  const flows = luksRecoveryFlows.filter((flow) => {
    const example = declared.get(flow.id)?.input_example;
    return (
      example &&
      ['device', 'device_identity', 'confirmation', ...flow.fields.map(([name]) => name)].every(
        (name) => Object.hasOwn(example, name),
      )
    );
  });
  if (!flows.length) return;

  const section = ui.card([], { className: 'luks-recovery-manager' });
  const heading = document.createElement('h3');
  heading.textContent = 'Recovery keys';
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Manage recovery credentials stored in SecretStore. Enter key references only; raw key material is never requested in this page.';
  section.append(heading, intro);

  const form = document.createElement('form');
  form.className = 'manager-form luks-recovery-form';
  const deviceField = ui.element('label', 'ui-field');
  deviceField.append(document.createTextNode('Encrypted device'));
  const device = document.createElement('select');
  device.name = 'device';
  device.required = true;
  device.className = 'ui-field-control';
  device.setAttribute('aria-label', 'Encrypted device');
  deviceField.append(device);

  const flowField = ui.element('label', 'ui-field');
  flowField.append(document.createTextNode('Recovery-key action'));
  const flowSelect = document.createElement('select');
  flowSelect.name = 'flow';
  flowSelect.required = true;
  flowSelect.className = 'ui-field-control';
  flowSelect.setAttribute('aria-label', 'Recovery-key action');
  for (const flow of flows) {
    const option = document.createElement('option');
    option.value = flow.id;
    option.textContent = flow.title;
    flowSelect.append(option);
  }
  flowField.append(flowSelect);
  const flowDescription = document.createElement('p');
  flowDescription.className = 'hint luks-recovery-description';

  const referenceFields = document.createElement('div');
  referenceFields.className = 'luks-recovery-fields';
  const confirmationHint = document.createElement('p');
  confirmationHint.className = 'hint';
  const confirmationField = ui.textField('Exact confirmation', 'confirmation', {
    required: true,
    placeholder: 'Select a device to see the required text',
  });
  const confirmationInput = confirmationField.querySelector('input');
  confirmationInput.autocomplete = 'off';
  confirmationInput.spellcheck = false;
  const feedback = document.createElement('div');
  feedback.setAttribute('aria-live', 'polite');
  const submit = ui.button('Continue', { variant: 'primary' });
  submit.type = 'submit';
  form.append(
    deviceField,
    flowField,
    flowDescription,
    referenceFields,
    confirmationHint,
    confirmationField,
    submit,
    feedback,
  );
  section.append(form);

  const renderReferenceFields = () => {
    const flow = flows.find((candidate) => candidate.id === flowSelect.value) || flows[0];
    flowDescription.textContent = flow.description;
    referenceFields.replaceChildren();
    for (const [name, label] of flow.fields) {
      // Only reference names are accepted. The browser never asks for a credential value.
      const field = ui.textField(label, name, {
        required: true,
        placeholder: 'SecretStore reference ID',
      });
      const input = field.querySelector('input');
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.pattern = '[A-Za-z0-9._\\-]{1,128}';
      input.maxLength = 128;
      referenceFields.append(field);
    }
    const devicePath = device.value ? `/dev/${device.value}` : '';
    const expected = devicePath ? flow.confirmation(devicePath) : '';
    confirmationHint.replaceChildren();
    if (expected) {
      confirmationHint.append(document.createTextNode('Type exactly: '));
      const code = document.createElement('code');
      code.textContent = expected;
      confirmationHint.append(code);
      confirmationInput.placeholder = expected;
    } else {
      confirmationInput.placeholder = 'Select a device to see the required text';
    }
    confirmationInput.value = '';
  };
  flowSelect.onchange = renderReferenceFields;
  device.onchange = renderReferenceFields;
  renderReferenceFields();

  submit.disabled = true;
  const loading = ui.alert('Loading live storage devices…', { variant: 'info' });
  section.append(loading);
  try {
    const devices = await pluginOperation('storage.core', 'list', {});
    device.replaceChildren();
    const prompt = document.createElement('option');
    prompt.value = '';
    prompt.textContent = 'Choose an attached device';
    prompt.disabled = true;
    prompt.selected = true;
    device.append(prompt);
    for (const item of devices) {
      if (!item || typeof item.id !== 'string' || typeof item.identity !== 'string') continue;
      const option = document.createElement('option');
      option.value = item.id;
      option.dataset.identity = item.identity;
      option.textContent = `${item.id} · ${displayBytes(item.size_bytes || 0)}`;
      device.append(option);
    }
    loading.remove();
    if (!device.options.length || device.options.length === 1) {
      device.disabled = true;
      section.append(
        ui.emptyState(
          'No eligible device inventory',
          'No attached block devices with a live identity were reported by Storage.',
          { icon: 'folder' },
        ),
      );
    } else {
      device.disabled = false;
      submit.disabled = false;
    }
  } catch (error) {
    loading.replaceWith(
      ui.alert(errorMessage(error, 'Live storage inventory is unavailable.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }

  form.onsubmit = async (event) => {
    event.preventDefault();
    feedback.replaceChildren();
    const selected = device.selectedOptions[0];
    const flow = flows.find((candidate) => candidate.id === flowSelect.value);
    if (!selected?.value || !selected.dataset.identity || !flow || !declared.has(flow.id)) {
      feedback.append(
        ui.alert('Choose a device and an available recovery-key action.', { variant: 'danger' }),
      );
      return;
    }
    const references = Object.fromEntries(
      [...referenceFields.querySelectorAll('input')].map((input) => [
        input.name,
        input.value.trim(),
      ]),
    );
    if (flow.fields.some(([name]) => !validLuksSecretReference(references[name]))) {
      feedback.append(
        ui.alert('Enter a valid SecretStore reference ID for every key.', { variant: 'danger' }),
      );
      return;
    }
    if (new Set(Object.values(references)).size !== flow.fields.length) {
      feedback.append(
        ui.alert('Use a different SecretStore reference for each key.', { variant: 'danger' }),
      );
      return;
    }
    const devicePath = `/dev/${selected.value}`;
    const confirmation = flow.confirmation(devicePath);
    if (confirmationInput.value !== confirmation) {
      feedback.append(
        ui.alert('The confirmation text does not match the selected device and action.', {
          variant: 'danger',
        }),
      );
      confirmationInput.focus();
      return;
    }
    if (
      !window.confirm(
        `${flow.title} for ${selected.value}? HomeKhelper will resolve the selected SecretStore references and update LUKS keyslots.`,
      )
    ) {
      return;
    }
    submit.disabled = true;
    try {
      const result = await pluginOperation('storage.luks', flow.id, {
        device: devicePath,
        device_identity: selected.dataset.identity,
        ...references,
        confirmation,
      });
      feedback.append(
        ui.alert(
          `${flow.title} completed for ${selected.value}. The SecretStore entries were kept.`,
          { variant: 'success', icon: 'check' },
        ),
      );
      toast(`${flow.title} completed`);
      form.reset();
      device.value = '';
      flowSelect.value = flows[0].id;
      renderReferenceFields();
      // Do not render provider JSON or any secret value into the page.
      void result;
    } catch (error) {
      feedback.append(
        ui.alert(errorMessage(error, 'The recovery-key action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
  target.append(section);
}

async function renderLuksBootUnlockManager(operations, target) {
  const declared = new Set(operations.map((operation) => operation.id));
  if (!declared.has('enable_boot_unlock') || !declared.has('disable_boot_unlock')) return;

  const section = ui.card([], { className: 'luks-recovery-manager' });
  const heading = document.createElement('h3');
  heading.textContent = 'Boot unlock';
  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Use a SecretStore key encrypted by the machine TPM. Disabling removes the boot credential but keeps the mounted volume and SecretStore entry.';
  const form = document.createElement('form');
  form.className = 'manager-form luks-recovery-form';
  const deviceLabel = ui.element('label', 'ui-field');
  deviceLabel.append(document.createTextNode('Encrypted device'));
  const device = document.createElement('select');
  device.className = 'ui-field-control';
  device.required = true;
  deviceLabel.append(device);
  const actionLabel = ui.element('label', 'ui-field');
  actionLabel.append(document.createTextNode('Action'));
  const action = document.createElement('select');
  action.className = 'ui-field-control';
  for (const [value, title] of [
    ['enable_boot_unlock', 'Enable TPM-backed boot unlock'],
    ['disable_boot_unlock', 'Disable boot unlock'],
  ]) {
    if (!declared.has(value)) continue;
    const option = document.createElement('option');
    option.value = value;
    option.textContent = title;
    action.append(option);
  }
  actionLabel.append(action);
  const details = document.createElement('div');
  details.className = 'luks-recovery-fields';
  const confirmationHint = document.createElement('p');
  confirmationHint.className = 'hint';
  const confirmation = ui.textField('Exact confirmation', 'confirmation', {
    required: true,
    placeholder: 'Select a device and mount id to see the required text',
  });
  const confirmationInput = confirmation.querySelector('input');
  confirmationInput.autocomplete = 'off';
  confirmationInput.spellcheck = false;
  const feedback = document.createElement('div');
  feedback.setAttribute('aria-live', 'polite');
  const submit = ui.button('Continue', { variant: 'primary' });
  submit.type = 'submit';
  form.append(deviceLabel, actionLabel, details, confirmationHint, confirmation, submit, feedback);
  section.append(heading, intro, form);
  target.append(section);

  const mountId = document.createElement('input');
  const secretKey = document.createElement('input');
  const filesystemUuid = document.createElement('input');
  const filesystem = document.createElement('select');
  const addField = (labelText, input, placeholder) => {
    const label = ui.element('label', 'ui-field');
    label.append(document.createTextNode(labelText));
    input.className = 'ui-field-control';
    input.required = true;
    if (placeholder) input.placeholder = placeholder;
    label.append(input);
    details.append(label);
  };
  mountId.autocomplete = 'off';
  addField('Storage mount id', mountId, 'for example encrypted-media');
  secretKey.autocomplete = 'off';
  secretKey.spellcheck = false;
  secretKey.pattern = '[A-Za-z0-9._\\-]{1,128}';
  secretKey.maxLength = 128;
  addField('SecretStore key reference', secretKey, 'Reference ID only');
  filesystemUuid.autocomplete = 'off';
  addField('Filesystem UUID', filesystemUuid, 'UUID of the registered filesystem');
  filesystem.required = true;
  for (const value of ['btrfs', 'ext4', 'ntfs3']) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = value;
    filesystem.append(option);
  }
  addField('Filesystem', filesystem);
  const managedInputs = [mountId, secretKey, filesystemUuid, filesystem];
  const refresh = () => {
    const enabling = action.value === 'enable_boot_unlock';
    for (const input of managedInputs) {
      const isMount = input === mountId;
      input.closest('label').hidden = !isMount && !enabling;
      input.required = isMount || enabling;
    }
    const volumeId = mountId.value.trim();
    const selectedDevice = device.value;
    const phrase =
      volumeId && selectedDevice
        ? `${enabling ? 'ENABLE' : 'DISABLE'} LUKS BOOT UNLOCK ${volumeId} ON /dev/${selectedDevice} MOUNT ${volumeId}`
        : '';
    confirmationHint.replaceChildren();
    if (phrase) {
      confirmationHint.append(document.createTextNode('Type exactly: '));
      const code = document.createElement('code');
      code.textContent = phrase;
      confirmationHint.append(code);
    }
    confirmationInput.placeholder =
      phrase || 'Select a device and mount id to see the required text';
    confirmationInput.value = '';
    submit.disabled = !device.value;
  };
  action.onchange = refresh;
  device.onchange = refresh;
  mountId.oninput = refresh;
  refresh();

  const loading = ui.alert('Loading live storage devices…', { variant: 'info' });
  section.append(loading);
  try {
    const devices = await pluginOperation('storage.core', 'list', {});
    device.replaceChildren();
    const prompt = document.createElement('option');
    prompt.value = '';
    prompt.textContent = 'Choose an attached device';
    prompt.disabled = true;
    prompt.selected = true;
    device.append(prompt);
    for (const item of devices) {
      if (!item || typeof item.id !== 'string' || typeof item.identity !== 'string') continue;
      const option = document.createElement('option');
      option.value = item.id;
      option.dataset.identity = item.identity;
      option.textContent = `${item.id} · ${displayBytes(item.size_bytes || 0)}`;
      device.append(option);
    }
    loading.remove();
    device.disabled = device.options.length <= 1;
    if (device.disabled) {
      section.append(
        ui.emptyState(
          'No eligible devices',
          'Storage did not report any attached block device with a live identity.',
          { icon: 'folder' },
        ),
      );
    }
  } catch (error) {
    loading.replaceWith(
      ui.alert(errorMessage(error, 'Live storage inventory is unavailable.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }

  form.onsubmit = async (event) => {
    event.preventDefault();
    const selected = device.selectedOptions[0];
    const isEnable = action.value === 'enable_boot_unlock';
    const id = mountId.value.trim();
    const phrase = `${isEnable ? 'ENABLE' : 'DISABLE'} LUKS BOOT UNLOCK ${id} ON /dev/${device.value} MOUNT ${id}`;
    if (
      !selected?.dataset.identity ||
      (!validLuksSecretReference(secretKey.value.trim()) && isEnable)
    ) {
      feedback.replaceChildren(
        ui.alert('Choose a valid device and SecretStore reference.', { variant: 'danger' }),
      );
      return;
    }
    if (confirmationInput.value !== phrase) {
      feedback.replaceChildren(
        ui.alert('The confirmation text does not match this device and mount.', {
          variant: 'danger',
        }),
      );
      confirmationInput.focus();
      return;
    }
    if (!window.confirm(`${isEnable ? 'Enable' : 'Disable'} TPM-backed boot unlock for ${id}?`))
      return;
    submit.disabled = true;
    try {
      const input = {
        device: `/dev/${device.value}`,
        device_identity: selected.dataset.identity,
        mount_id: id,
        confirmation: phrase,
      };
      if (isEnable) {
        Object.assign(input, {
          secret_key: secretKey.value.trim(),
          filesystem_uuid: filesystemUuid.value.trim(),
          filesystem: filesystem.value,
        });
      }
      await pluginOperation('storage.luks', action.value, input);
      feedback.replaceChildren(
        ui.alert(`Boot unlock ${isEnable ? 'enabled' : 'disabled'} for ${id}.`, {
          variant: 'success',
          icon: 'check',
        }),
      );
      toast(`Boot unlock ${isEnable ? 'enabled' : 'disabled'}`);
    } catch (error) {
      feedback.replaceChildren(
        ui.alert(errorMessage(error, 'The boot-unlock action could not be completed.'), {
          variant: 'danger',
          icon: 'warning',
        }),
      );
    } finally {
      submit.disabled = false;
    }
  };
}

async function renderVpnProviderSummary(target) {
  const providers = await pluginOperation('vpn.core', 'providers', {});
  const section = document.createElement('section');
  section.className = 'provider-summary-grid';
  for (const provider of providers) {
    const card = ui.card([], { className: 'provider-summary-card' });
    const heading = document.createElement('h3');
    heading.textContent = provider.title;
    const detail = document.createElement('p');
    const capabilities = [];
    if (provider.supports_network_identity) capabilities.push('Identity-aware access');
    if (provider.supports_tunnel_configuration) capabilities.push('Tunnel configuration');
    detail.textContent = capabilities.length ? capabilities.join(' · ') : 'Policy integration';
    card.append(icon('network'), heading, detail);
    section.append(card);
  }
  target.append(section);
}

function queryHeading(title) {
  return title.replace(/^list\s+/i, '').replace(/\s+plans?$/i, '');
}

function recordSummary(record) {
  if (record == null || typeof record !== 'object' || Array.isArray(record)) {
    return { title: String(record ?? 'Not available'), details: [] };
  }
  const title =
    record.name ||
    record.title ||
    record.label ||
    record.device ||
    record.mount_point ||
    record.path ||
    record.id ||
    'Configured item';
  const ignored = new Set(['id', 'name', 'title', 'label', 'device', 'mount_point', 'path']);
  const details = Object.entries(record)
    .filter(
      ([key, value]) =>
        !ignored.has(key) &&
        !/(secret|password|token|credential|private.?key)/i.test(key) &&
        (value == null || ['string', 'number', 'boolean'].includes(typeof value)),
    )
    .slice(0, 3)
    .map(([key, value]) => `${humanizeField(key)}: ${value == null ? 'Not set' : value}`);
  return { title: String(title), details };
}

async function renderPluginInventory(pluginId, operations, target) {
  const queries = operations.filter(
    (operation) =>
      String(operation.kind).toLowerCase() === 'query' &&
      simpleOperationExample(operation.input_example ?? {}) &&
      Object.keys(operation.input_example ?? {}).length === 0,
  );
  if (!queries.length || pluginId === 'vpn.core') return false;
  const results = await Promise.all(
    queries.map(async (operation) => {
      try {
        return [operation, await pluginOperation(pluginId, operation.id, {})];
      } catch (error) {
        if (error.status === 403) return [operation, null];
        throw error;
      }
    }),
  );
  let rendered = false;
  for (const [operation, result] of results) {
    const records = Array.isArray(result)
      ? result
      : result && typeof result === 'object'
        ? [result]
        : [];
    if (!records.length) continue;
    const heading = document.createElement('h3');
    heading.className = 'workspace-section-heading';
    heading.textContent = queryHeading(operation.title);
    const grid = document.createElement('section');
    grid.className = 'provider-summary-grid';
    for (const record of records.slice(0, 24)) {
      const summary = recordSummary(record);
      const card = ui.card([], { className: 'provider-summary-card' });
      const title = document.createElement('h3');
      title.textContent = summary.title;
      card.append(icon('info'), title);
      for (const detail of summary.details) {
        const text = document.createElement('p');
        text.textContent = detail;
        card.append(text);
      }
      grid.append(card);
    }
    target.append(heading, grid);
    rendered = true;
  }
  return rendered;
}

async function renderNodeIdentityMappings(target, status = null) {
  const section = document.createElement('section');
  section.id = 'nodes-identity-mappings';
  section.className = 'settings-card';
  const heading = document.createElement('h3');
  heading.textContent = 'Peer identity mappings';
  const help = document.createElement('p');
  help.className = 'workspace-intro';
  help.textContent =
    'Map a peer account UUID to an enabled local account. Peer names and usernames are not used as identity.';
  section.append(heading, help);

  const feedback = document.createElement('p');
  feedback.className = 'hint';
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;

  let nodeStatus = status;
  try {
    nodeStatus ||= await pluginOperation('nodes.core', 'status', {});
  } catch (error) {
    const denied = ui.alert(errorMessage(error, 'Node identity mappings are unavailable.'), {
      variant: error.status === 403 ? 'warning' : 'danger',
      icon: 'warning',
    });
    section.append(denied);
    target.append(section);
    return;
  }

  let users = null;
  let userDirectoryAvailable = false;
  try {
    users = await json('/api/v1/users');
    userDirectoryAvailable = Array.isArray(users);
  } catch (error) {
    if (error.status !== 403) {
      feedback.hidden = false;
      feedback.textContent = errorMessage(error, 'Could not load local accounts.');
    }
  }

  let mappingsResult;
  try {
    mappingsResult = await pluginOperation('nodes.core', 'list_remote_user_mappings', {});
  } catch (error) {
    const denied = ui.alert(
      error.status === 403
        ? 'Managing peer identity mappings requires nodes.manage for this node.'
        : errorMessage(error, 'Could not load peer identity mappings.'),
      { variant: error.status === 403 ? 'warning' : 'danger', icon: 'warning' },
    );
    section.append(denied);
    const current = target.querySelector('#nodes-identity-mappings');
    if (current) current.replaceWith(section);
    else target.append(section);
    return;
  }

  const peers = Array.isArray(nodeStatus?.peers) ? nodeStatus.peers : [];
  const issuerSelect = document.createElement('select');
  issuerSelect.className = 'ui-input';
  issuerSelect.required = true;
  issuerSelect.setAttribute('aria-label', 'Peer node');
  const issuerPlaceholder = document.createElement('option');
  issuerPlaceholder.value = '';
  issuerPlaceholder.textContent = 'Choose peer';
  issuerSelect.append(issuerPlaceholder);
  for (const peer of peers.filter(
    (candidate) =>
      candidate?.revoked !== true &&
      candidate?.node_id !== nodeStatus?.configuration?.local_node_id,
  )) {
    const option = document.createElement('option');
    option.value = peer.node_id;
    option.textContent = peer.node_id;
    issuerSelect.append(option);
  }

  const form = document.createElement('form');
  form.className = 'settings-create-form';
  const issuerField = document.createElement('label');
  issuerField.textContent = 'Peer node';
  issuerField.append(issuerSelect);

  const sourceField = document.createElement('label');
  sourceField.textContent = 'Source account UUID';
  const sourceInput = document.createElement('input');
  sourceInput.type = 'text';
  sourceInput.name = 'source_subject_id';
  sourceInput.required = true;
  sourceInput.autocomplete = 'off';
  sourceInput.className = 'ui-input';
  sourceInput.placeholder = 'UUID from the peer account';
  sourceInput.pattern =
    '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
  sourceInput.setAttribute('aria-label', 'Source account UUID');
  sourceField.append(sourceInput);

  const targetField = document.createElement('label');
  targetField.textContent = 'Local account';
  let targetInput;
  const enabledUsers = Array.isArray(users) ? users.filter((user) => user?.enabled === true) : [];
  if (userDirectoryAvailable) {
    targetInput = document.createElement('select');
    targetInput.className = 'ui-input';
    targetInput.required = true;
    targetInput.setAttribute('aria-label', 'Local account');
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = enabledUsers.length
      ? 'Choose local account'
      : 'No enabled local accounts';
    targetInput.append(placeholder);
    for (const user of enabledUsers) {
      const option = document.createElement('option');
      option.value = String(user.id);
      option.textContent = `${user.display_name} (${user.username})`;
      targetInput.append(option);
    }
  } else {
    targetInput = document.createElement('input');
    targetInput.type = 'text';
    targetInput.name = 'target_user_id';
    targetInput.required = true;
    targetInput.autocomplete = 'off';
    targetInput.className = 'ui-input';
    targetInput.placeholder = 'Local account UUID';
    targetInput.pattern =
      '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
    targetInput.setAttribute('aria-label', 'Local account UUID');
    targetField.append(document.createElement('small'));
    targetField.lastChild.textContent =
      'Account listing is not available; enter an enabled local account UUID.';
  }
  targetField.append(targetInput);
  if (userDirectoryAvailable && !enabledUsers.length) {
    const noUsers = document.createElement('small');
    noUsers.textContent = 'Create or enable a local account before adding a mapping.';
    targetField.append(noUsers);
  }

  const submit = ui.button('Save identity mapping', { variant: 'primary' });
  submit.type = 'submit';
  form.append(issuerField, sourceField, targetField, submit, feedback);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const issuerNodeId = issuerSelect.value;
    const sourceSubjectId = sourceInput.value.trim();
    const targetUserId = targetInput.value.trim();
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    const knownPeer = peers.some((peer) => peer.node_id === issuerNodeId && peer.revoked !== true);
    const knownUser = userDirectoryAvailable
      ? enabledUsers.some((user) => String(user.id) === targetUserId)
      : true;
    if (
      !knownPeer ||
      !uuidPattern.test(sourceSubjectId) ||
      !uuidPattern.test(targetUserId) ||
      !knownUser
    ) {
      feedback.hidden = false;
      feedback.textContent =
        'Choose a valid peer and enabled local account, and enter both account UUIDs.';
      return;
    }

    submit.disabled = true;
    feedback.hidden = true;
    try {
      await json('/api/v1/nodes/identity-mappings', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          issuer_node_id: issuerNodeId,
          source_subject_id: sourceSubjectId,
          target_user_id: targetUserId,
        }),
      });
      feedback.hidden = false;
      feedback.textContent = 'Identity mapping saved.';
      const refreshed = await pluginOperation('nodes.core', 'status', {});
      await renderNodeIdentityMappings(target, refreshed);
    } catch (error) {
      feedback.hidden = false;
      feedback.textContent =
        error.status === 403
          ? 'This action requires nodes.manage for the selected peer.'
          : errorMessage(
              error,
              'Could not save this identity mapping. You can correct the fields and retry.',
            );
      if (error.status === 403) {
        form.hidden = true;
        for (const button of section.querySelectorAll('button')) button.hidden = true;
      }
    } finally {
      submit.disabled = false;
    }
  };

  const mappings = Array.isArray(mappingsResult)
    ? mappingsResult
    : Array.isArray(mappingsResult?.mappings)
      ? mappingsResult.mappings
      : [];
  const list = document.createElement('div');
  list.className = 'settings-list';
  if (!mappings.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No peer identity mappings have been approved.';
    list.append(empty);
  }
  for (const mapping of mappings) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const peerName = document.createElement('strong');
    peerName.textContent = mapping.issuer_node_id;
    const localUser = enabledUsers.find((user) => String(user.id) === mapping.target_user_id);
    const identity = document.createElement('span');
    identity.textContent = `Source UUID ${mapping.source_subject_id} → ${localUser ? `${localUser.display_name} (${localUser.username})` : `local UUID ${mapping.target_user_id}`}`;
    details.append(peerName, identity);
    const remove = ui.button('Remove mapping', { variant: 'ghost', icon: 'trash' });
    remove.onclick = async () => {
      if (!window.confirm(`Remove the identity mapping for ${mapping.issuer_node_id}?`)) return;
      remove.disabled = true;
      try {
        await json(
          `/api/v1/nodes/identity-mappings/${encodeURIComponent(mapping.issuer_node_id)}/${encodeURIComponent(mapping.source_subject_id)}`,
          { method: 'DELETE' },
        );
        const refreshed = await pluginOperation('nodes.core', 'status', {});
        await renderNodeIdentityMappings(target, refreshed);
      } catch (error) {
        feedback.hidden = false;
        feedback.textContent =
          error.status === 403
            ? 'This action requires nodes.manage for the selected peer.'
            : errorMessage(error, 'Could not remove this mapping. You can retry.');
        remove.disabled = false;
        if (error.status === 403) {
          form.hidden = true;
          for (const button of section.querySelectorAll('button')) button.hidden = true;
        }
      }
    };
    row.append(details, remove);
    list.append(row);
  }
  section.append(form, list);
  const current = target.querySelector('#nodes-identity-mappings');
  if (current) current.replaceWith(section);
  else target.append(section);
}

async function renderPodmanRuntimeManager(operations, target) {
  const declared = new Map(operations.map((operation) => [operation.id, operation]));
  if (!declared.has('podman.status') || !declared.has('podman.configure')) return;

  const card = ui.card([], { className: 'podman-runtime-manager ui-animate-in' });
  const heading = document.createElement('h3');
  heading.textContent = 'Podman runtime';
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent =
    'Enable Podman as an application runtime. HomeKhelper applies this setting through its privileged helper and restarts the daemon.';
  const state = document.createElement('p');
  state.className = 'hint';
  state.setAttribute('role', 'status');
  state.setAttribute('aria-live', 'polite');
  const feedback = document.createElement('div');
  feedback.setAttribute('role', 'status');
  feedback.setAttribute('aria-live', 'polite');
  feedback.setAttribute('aria-atomic', 'true');
  const toggle = ui.button('Loading…', {
    variant: 'primary',
    onClick: async () => {
      if (!runtimeStatus?.installed || busy) return;
      const desired = !runtimeStatus.enabled;
      const previous = runtimeStatus.enabled;
      busy = true;
      toggle.disabled = true;
      feedback.replaceChildren();
      state.textContent = `Applying Podman ${desired ? 'activation' : 'deactivation'} and waiting for HomeKhelper to restart…`;

      let requestError = null;
      try {
        await pluginOperation('system.core', 'podman.configure', { enabled: desired });
      } catch (error) {
        // Restarting homekhelperd can close the HTTP connection before its response reaches the
        // browser. Confirm the actual state through the new daemon before treating that as a
        // failed configuration.
        requestError = error;
      }

      let observed = null;
      let previousStateObservations = 0;
      // The helper closes its IPC response before asking systemd to restart HomeKhelper. Wait
      // through that handoff, then allow the bounded restart and rollback window to complete.
      await new Promise((resolve) => window.setTimeout(resolve, 2200));
      for (let attempt = 0; attempt < 200; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        try {
          const current = await pluginOperation('system.core', 'podman.status', {});
          if (
            current &&
            typeof current.enabled === 'boolean' &&
            typeof current.installed === 'boolean'
          ) {
            observed = current;
            if (current.enabled === desired) {
              requestError = null;
              break;
            }
            previousStateObservations =
              current.enabled === previous ? previousStateObservations + 1 : 0;
            if (previousStateObservations >= 3) break;
          }
        } catch (error) {
          requestError = requestError || error;
        }
      }

      if (observed) runtimeStatus = observed;
      renderState();
      if (runtimeStatus?.enabled === desired) {
        feedback.replaceChildren(
          ui.alert(`Podman is now ${desired ? 'enabled' : 'disabled'} for HomeKhelper.`, {
            variant: 'success',
            icon: 'check',
          }),
        );
        toast(`Podman ${desired ? 'enabled' : 'disabled'}`);
      } else {
        feedback.replaceChildren(
          ui.alert(
            errorMessage(
              requestError,
              'HomeKhelper returned to the previous Podman state. The runtime change was rolled back.',
            ),
            { variant: 'danger', icon: 'warning' },
          ),
        );
      }
      busy = false;
      toggle.disabled = !runtimeStatus?.installed;
    },
  });
  let runtimeStatus = null;
  let busy = false;
  const renderState = () => {
    if (!runtimeStatus) return;
    if (!runtimeStatus.installed) {
      state.textContent = 'Podman is not installed at the supported Linux system path.';
      toggle.textContent = 'Podman unavailable';
      toggle.disabled = true;
      return;
    }
    state.textContent = `Status: ${runtimeStatus.enabled ? 'enabled' : 'disabled'}`;
    toggle.textContent = runtimeStatus.enabled ? 'Disable Podman' : 'Enable Podman';
    toggle.disabled = busy;
  };
  card.append(heading, description, state, toggle, feedback);
  target.append(card);

  try {
    const result = await pluginOperation('system.core', 'podman.status', {});
    if (!result || typeof result.enabled !== 'boolean' || typeof result.installed !== 'boolean') {
      throw new Error('The server returned an invalid Podman runtime status.');
    }
    runtimeStatus = result;
    renderState();
  } catch (error) {
    state.textContent = 'Podman runtime status is unavailable.';
    toggle.textContent = 'Unavailable';
    toggle.disabled = true;
    feedback.replaceChildren(
      ui.alert(errorMessage(error, 'Could not read Podman runtime status.'), {
        variant: 'danger',
        icon: 'warning',
      }),
    );
  }
}

async function renderPluginWorkspace(pluginId, pageTitle, target) {
  const operations = await json(`/api/v1/plugins/${encodeURIComponent(pluginId)}/operations`);
  target.replaceChildren();
  const host = document.createElement('div');
  host.className = 'plugin-workspace';
  const heading = document.createElement('h2');
  heading.textContent = pageTitle;
  const description = document.createElement('p');
  description.className = 'workspace-intro';
  description.textContent = pluginToolDescription(pluginId, pageTitle);
  host.append(heading, description);
  if (pluginId.startsWith('backup.') && pluginId !== 'backup.core') {
    host.append(
      ui.button('Open restore center', {
        variant: 'ghost',
        icon: 'archive',
        onClick: () =>
          renderUnifiedBackupRestoreWorkspace(target, async () =>
            renderPluginWorkspace(pluginId, pageTitle, target),
          ),
      }),
    );
  }
  if (pluginId === 'nodes.core') {
    await renderNodeIdentityMappings(host);
  } else if (pluginId === 'vpn.core') {
    await renderVpnProviderSummary(host);
  } else {
    await renderPluginInventory(pluginId, operations, host);
  }
  if (pluginId === 'system.core') {
    await renderPodmanRuntimeManager(operations, host);
  }
  if (pluginId === 'storage.luks') {
    await renderLuksRecoveryManager(operations, host);
    await renderLuksBootUnlockManager(operations, host);
  }
  const recoveryFlowIds = new Set(luksRecoveryFlows.map((flow) => flow.id));
  const luksGuidedFlowIds = new Set(['enable_boot_unlock', 'disable_boot_unlock']);
  const commands = operations
    .filter((operation) => String(operation.kind).toLowerCase() === 'command')
    .filter(
      (operation) =>
        pluginId !== 'storage.luks' ||
        (!recoveryFlowIds.has(operation.id) && !luksGuidedFlowIds.has(operation.id)),
    );
  const visibleCommands =
    pluginId === 'nodes.core'
      ? commands.filter(
          (operation) => !['map_remote_user', 'unmap_remote_user'].includes(operation.id),
        )
      : pluginId === 'system.core'
        ? commands.filter((operation) => operation.id !== 'podman.configure')
        : commands;
  if (visibleCommands.length) {
    const heading = document.createElement('h3');
    heading.className = 'workspace-section-heading';
    heading.textContent = 'Management';
    const actions = document.createElement('div');
    actions.className = 'plugin-action-grid';
    for (const operation of visibleCommands) {
      const card = ui.card([], { interactive: true, className: 'plugin-action-card' });
      const operationTitle = document.createElement('h3');
      operationTitle.textContent = operation.title;
      const operationDescription = document.createElement('p');
      operationDescription.textContent = operation.description;
      const manage = ui.button('Manage', {
        variant: 'ghost',
        onClick: () => renderCleanOperationEditor(pluginId, pageTitle, operation, target),
      });
      card.append(operationTitle, operationDescription, manage);
      actions.append(card);
    }
    host.append(heading, actions);
  } else if (pluginId !== 'vpn.core' && pluginId !== 'system.core') {
    host.append(
      ui.emptyState(
        'No actions available',
        'This integration is installed and ready. Its available controls appear here when a provider exposes a guided workflow.',
        { icon: 'check' },
      ),
    );
  }
  target.append(host);
}
