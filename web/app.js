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
let installedApps = [];
let commandSelection = 0;
let fileBrowserPath = '';
let fileBrowserQuery = '';
let fileBrowserView = 'list';
let fileShowHidden = false;
let fileSort = { field: 'name', ascending: true };
const fileTabStates = new Map();
let fileFavorites = JSON.parse(localStorage.getItem('homekhelper.file-favorites') || '[]');
let hostFileBrowserPath = '/';
let appsUnavailable = false;
let visiblePluginIds = null;
let currentSubject = null;
let latestDashboard = null;
const key = 'homekhelper.bootstrap.layout';
const prefs = JSON.parse(localStorage.getItem(key) || '{}');
const csrfKey = 'homekhelper.csrf';
const hostAccessTokenKey = 'homekhelper.host-access-token';
const hostAccessExpiryKey = 'homekhelper.host-access-expiry';
let preferencesLoaded = false;
let preferenceSaveTimer;
let passkeysConfigured = false;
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

function activeWorkspaceRoute() {
  return workspaceTabs.find((tab) => tab.id === activeView)?.route || activeView;
}

function renderWorkspaceTabs() {
  const root = document.querySelector('#workspace-tabs');
  root.replaceChildren();
  for (const tab of workspaceTabs) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `workspace-tab${tab.id === activeView ? ' active' : ''}`;
    button.append(icon(tab.route === 'files' ? 'folder' : tab.route === 'apps' ? 'grid' : 'plug'));
    const label = document.createElement('span');
    label.textContent = tab.label;
    button.append(label);
    button.onclick = () => {
      if (tab.route.startsWith('plugin:')) selectPluginPage(tab.route.slice(7), tab.label, tab.id);
      else selectView(tab.route, tab.label, tab.id);
    };
    if (tab.closable) {
      const close = document.createElement('span');
      close.className = 'workspace-tab-close';
      close.textContent = '×';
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
      button.append(close);
    }
    root.append(button);
  }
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
  if (button) button.title = prefs.sidebarCollapsed ? 'Expand navigation' : 'Collapse navigation';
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
function resetWorkspaceForSession() {
  pluginUi = [];
  installedApps = [];
  visiblePluginIds = null;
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
}
function renderNav() {
  const root = document.querySelector('#nav');
  root.innerHTML = '';
  for (const [id, iconName, label] of orderedNavDefaults()) {
    if (!prefs.nav[id] || !defaultNavIsAvailable(id)) continue;
    const b = document.createElement('button');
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
async function json(url, options = {}) {
  const headers = new Headers(options.headers || {});
  const csrf = sessionStorage.getItem(csrfKey);
  if (csrf) headers.set('x-csrf-token', csrf);
  const r = await fetch(url, { ...options, headers, credentials: 'same-origin' });
  if (r.status === 401) {
    showLogin();
    throw new Error('Sign in required');
  }
  if (!r.ok) {
    const error = new Error(await r.text());
    error.status = r.status;
    throw error;
  }
  return r.json();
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
  try {
    const [health, plugins, performance, ui, apps] = await Promise.all([
      json('/api/v1/health'),
      json('/api/v1/plugins'),
      json('/api/v1/performance'),
      optionalJson('/api/v1/ui/contributions', []),
      dashboardApps(),
    ]);
    pluginUi = ui;
    visiblePluginIds = new Set(plugins.map((plugin) => plugin.id));
    installedApps = apps.filter((app) => app.enabled);
    latestDashboard = { health, plugins, performance };
    document.querySelector('#server-status').textContent = 'Server online';
    document.querySelector('#server-meta').textContent =
      `${health.platform.os} · ${health.platform.architecture} · ${plugins.length} plugin${plugins.length === 1 ? '' : 's'}`;
    renderApps(apps);
    renderWidgets(health, plugins, performance);
    renderPluginTools();
  } catch (e) {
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
    const open = document.createElement('a');
    open.className = 'link-button';
    open.href = app.url;
    open.target = '_blank';
    open.rel = 'noopener noreferrer';
    open.textContent = 'Open';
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
function openEmbeddedApp(app) {
  const dialog = document.querySelector('#embed-app-dialog');
  document.querySelector('#embed-app-title').textContent = app.name;
  const frame = document.querySelector('#embed-app-frame');
  frame.src = app.embed_url;
  dialog.showModal();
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
    let destination;
    if (event.key === 'ArrowRight') destination = (index + 1) % tabs.length;
    if (event.key === 'ArrowLeft') destination = (index - 1 + tabs.length) % tabs.length;
    if (event.key === 'Home') destination = 0;
    if (event.key === 'End') destination = tabs.length - 1;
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
      open: () => {
        if (app.embed_url) openEmbeddedApp(app);
        else window.open(app.url, '_blank', 'noopener,noreferrer');
      },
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
    let destination;
    if (event.key === 'ArrowRight') destination = (index + 1) % tabs.length;
    if (event.key === 'ArrowLeft') destination = (index - 1 + tabs.length) % tabs.length;
    if (event.key === 'Home') destination = 0;
    if (event.key === 'End') destination = tabs.length - 1;
    if (destination === undefined) return;
    event.preventDefault();
    const next = tabs[destination];
    selectSettingsTab(next.dataset.settingsTab);
    next.focus();
  };
});
document.querySelector('[data-action="settings"]').onclick = async () => {
  const root = document.querySelector('#server-settings');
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
  try {
    const health = await json('/api/v1/health');
    root.innerHTML = `<div class="setting-row"><span>Platform</span><strong>${health.platform.os} · ${health.platform.architecture}</strong></div><div class="setting-row"><span>Secret store</span><strong>${health.platform.secret_store}</strong></div><div class="setting-row"><span>Snapshot filesystem</span><strong>${health.platform.snapshot_fs}</strong></div>`;
    await renderPasskeyRegistration(root);
    renderHostFilesystemElevation(root);
  } catch (error) {
    root.textContent = error.message;
  }
  try {
    const [users, groups, rules, audit, externalPlugins, generationJobs] = await Promise.all([
      json('/api/v1/users'),
      json('/api/v1/groups'),
      json('/api/v1/policy/rules'),
      json('/api/v1/audit'),
      json('/api/v1/plugins/external'),
      json('/api/v1/generations/jobs'),
    ]);
    serverUsers = users;
    serverGroups = groups;
    renderServerUsers(users);
    renderServerGroups(groups);
    renderAclRules(rules);
    renderAuditLog(audit);
    renderExternalPlugins(pluginsRoot, externalPlugins);
    renderGenerationJobs(generationsRoot, generationJobs);
    renderServerApps(appsRoot);
    renderServerNetwork(networkRoot);
    await renderOidcProvider(oidcProviderRoot);
  } catch {
    // A regular user may inspect server status, but account management remains admin-only.
  }
};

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
    description.textContent = `${plugin.id} · ${plugin.kind} · v${plugin.version} · ${plugin.loaded ? 'loaded' : 'unloaded'}`;
    details.append(name, description);
    const button = document.createElement('button');
    button.className = plugin.enabled
      ? 'ui-button ui-button--ghost'
      : 'ui-button ui-button--primary';
    button.type = 'button';
    button.textContent = plugin.enabled ? 'Disable' : 'Enable';
    button.onclick = async () => {
      button.disabled = true;
      try {
        await json(`/api/v1/plugins/${encodeURIComponent(plugin.id)}/enabled`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ enabled: !plugin.enabled }),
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

function renderGenerationJobs(root, jobs) {
  root.replaceChildren();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = 'Signed generation updates';
  const intro = document.createElement('p');
  intro.className = 'access-intro';
  intro.textContent =
    'Import a signed generation folder. HomeKhelper copies it into protected staging, verifies every signature and payload hash, then activates it only when requested.';
  heading.append(title);
  root.append(heading, intro);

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
  input.setAttribute('aria-label', 'Signed generation folder');
  const upload = settingsLaunchButton('Import signed generation', async () => {
    const selected = [...(input.files || [])];
    if (!selected.length) {
      toast('Choose a signed generation folder first.');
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
      await json(`/api/v1/generations/jobs/${encodeURIComponent(job.id)}/start`, {
        method: 'POST',
      });
      toast('Signed generation deployment completed.');
      renderGenerationJobs(root, await json('/api/v1/generations/jobs'));
    } catch (error) {
      toast(errorMessage(error, 'Signed generation deployment failed.'));
    } finally {
      upload.disabled = false;
    }
  });
  root.append(activateLabel, input, upload);
  if (!jobs.length) {
    root.append(
      ui.emptyState(
        'No generation deployments have been submitted.',
        'A verified signed artifact will appear here after it is staged.',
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
    status.textContent = `${job.state}${job.activate ? ' · activation requested' : ' · install only'}`;
    details.append(id, status);
    row.append(details);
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

function renderServerApps(root) {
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
    'Manage launchers, Compose stacks, catalog imports, runtime networks and visibility from one workspace. Server policy still decides which actions are available.';
  root.append(heading, description);
  if (!installedApps.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = 'No application launchers are currently visible to this administrator.';
    root.append(empty);
    return;
  }
  for (const app of installedApps
    .slice()
    .sort((left, right) => left.name.localeCompare(right.name))) {
    const row = document.createElement('div');
    row.className = 'setting-row';
    const details = document.createElement('div');
    const name = document.createElement('strong');
    name.textContent = app.name;
    const summary = document.createElement('span');
    summary.textContent = `${app.enabled ? 'Visible' : 'Hidden'} · app:${app.id}`;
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
        label: app.name,
      }),
    );
    row.append(details, access, open);
    root.append(row);
  }
}

function renderServerNetwork(root) {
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
  button.onclick = () => {
    if (hostFilesystemElevationActive()) {
      clearHostFilesystemElevation();
      renderHostFilesystemElevation(root);
      toast('Host filesystem access locked.');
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
    const result = await json('/api/v1/auth/host-access-token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: form.get('password') }),
    });
    sessionStorage.setItem(hostAccessTokenKey, result.token);
    sessionStorage.setItem(hostAccessExpiryKey, String(result.expires_at_unix));
    document.querySelector('#host-access-dialog').close();
    toast('Protected host filesystem access is unlocked for five minutes.');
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
    membership.onclick = () => openMembershipEditor(user);
    const password = document.createElement('button');
    password.className = 'ui-button ui-button--ghost';
    password.type = 'button';
    password.textContent = 'Reset password';
    password.onclick = () => openPasswordReset(user);
    const enabled = document.createElement('button');
    enabled.className = 'ui-button ui-button--ghost';
    enabled.type = 'button';
    enabled.textContent = user.enabled ? 'Disable' : 'Enable';
    enabled.onclick = async () => {
      if (
        user.enabled &&
        !window.confirm(`Disable ${user.username}? This immediately revokes that user's access.`)
      ) {
        return;
      }
      try {
        await json(`/api/v1/users/${encodeURIComponent(user.username)}`, {
          method: 'PATCH',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ enabled: !user.enabled }),
        });
        renderServerUsers(await json('/api/v1/users'));
        toast(user.enabled ? 'User disabled' : 'User enabled');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be updated.'));
      }
    };
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${user.username}? This immediately revokes that user's access.`,
      );
      if (!confirmed) return;
      try {
        await json(`/api/v1/users/${encodeURIComponent(user.username)}`, { method: 'DELETE' });
        renderServerUsers(await json('/api/v1/users'));
        toast('User deleted');
      } catch (error) {
        toast(errorMessage(error, 'The user could not be deleted.'));
      }
    };
    actions.append(membership, password, enabled, remove);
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

document.querySelectorAll('[data-action="close-reset-password"]').forEach((button) => {
  button.onclick = () => document.querySelector('#reset-user-password-dialog').close();
});
document.querySelector('#reset-user-password-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#reset-user-password-dialog');
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#reset-user-password-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  error.hidden = true;
  submit.disabled = true;
  try {
    await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: form.get('password') }),
    });
    dialog.close();
    toast('Password reset and existing sessions revoked.');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The password could not be reset.');
    error.hidden = false;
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
    const name = document.createElement('span');
    name.textContent = group.display_name;
    const id = document.createElement('strong');
    id.textContent = group.name;
    const members = serverUsers.filter((user) => user.groups.includes(group.name));
    const memberSummary = document.createElement('small');
    memberSummary.className = 'group-members-summary';
    memberSummary.textContent = members.length
      ? `${members.length} member${members.length === 1 ? '' : 's'} · ${members
          .map((user) => user.username)
          .join(', ')}`
      : 'No members yet';
    const manageMembers = document.createElement('button');
    manageMembers.className = 'ui-button ui-button--ghost';
    manageMembers.type = 'button';
    manageMembers.textContent = 'Members';
    manageMembers.onclick = () => openGroupMembersEditor(group);
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Delete';
    remove.onclick = async () => {
      const confirmed = window.confirm(
        `Delete ${group.display_name}? This also removes the group from every user.`,
      );
      if (!confirmed) return;
      try {
        await json(`/api/v1/groups/${encodeURIComponent(group.name)}`, { method: 'DELETE' });
        renderServerGroups(await json('/api/v1/groups'));
        renderServerUsers(await json('/api/v1/users'));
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
    actions.append(identifier, manageMembers, remove);
    row.append(details, actions);
    root.append(row);
  }
}

function openGroupMembersEditor(group) {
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

function subjectLabel(subject) {
  if (subject === 'everyone') return 'everyone';
  const [[kind, value]] = Object.entries(subject);
  return `${kind}:${value}`;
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
    const description = document.createElement('span');
    description.textContent = `${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.resource} · ${rule.action}`;
    const remove = document.createElement('button');
    remove.className = 'ui-button ui-button--danger';
    remove.type = 'button';
    remove.textContent = 'Remove';
    remove.onclick = async () => {
      try {
        await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, { method: 'DELETE' });
        renderAclRules(await json('/api/v1/policy/rules'));
        toast('Access rule removed');
      } catch (error) {
        toast(errorMessage(error, 'The access rule could not be removed.'));
      }
    };
    row.append(description, remove);
    root.append(row);
  }
}

function accessSubjects() {
  return [
    ...serverGroups.map((group) => ({
      label: `Group · ${group.display_name}`,
      kind: 'group',
      value: group.name,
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
  // The Apps listing is a separate, deliberately narrow plugin boundary.  Quick access creates
  // this prerequisite alongside an app-specific allow rule, so an administrator does not need
  // to discover an unrelated plugin ACL before a family account can see its permitted launcher.
  form.dataset.ensureAppsWorkspace = seed.ensureAppsWorkspace ? 'true' : '';
  form.elements.id.value = seed.id || '';
  form.elements.priority.value = String(seed.priority ?? 100);
  form.elements.subject_kind.value = seed.subjectKind || 'group';
  form.elements.subject_value.value = seed.subjectValue || '';
  form.elements.resource.value = seed.resource || '';
  form.elements.action.value = seed.action || 'plugin.view';
  form.elements.effect.value = seed.effect || 'allow';
  document.querySelector('#create-acl-rule-error').hidden = true;
  dialog.showModal();
}

function openAccessRuleForResource({ id, resource, action, label }) {
  const selected = accessSubjects()[0];
  if (!selected) {
    toast('Create a user or group before assigning access.');
    return;
  }
  const safeId = `${selected.kind}-${selected.value}-${id}-allow`.replace(/[^A-Za-z0-9._-]/g, '-');
  openRuleDialog({
    id: safeId.slice(0, 128),
    subjectKind: selected.kind,
    subjectValue: selected.value,
    resource,
    action,
    effect: 'allow',
    ensureAppsWorkspace: resource.startsWith('app:') && action === 'app.view',
  });
  toast(`Choose the subject and access effect for ${label}.`);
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
    const deny = document.createElement('button');
    deny.type = 'button';
    deny.className = 'link-button danger-button';
    deny.textContent = 'Deny';
    const open = (effect) => {
      const separator = subject.value.indexOf(':');
      const kind = subject.value.slice(0, separator);
      const value = subject.value.slice(separator + 1);
      const selected = JSON.parse(resource.value);
      const safeId = `${kind}-${value}-${selected.id}-${effect}`.replace(/[^A-Za-z0-9._-]/g, '-');
      openRuleDialog({
        id: safeId.slice(0, 128),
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
  error.hidden = true;
  try {
    await json('/api/v1/users', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: form.get('username').trim(),
        display_name: form.get('display_name').trim(),
        password: form.get('password'),
        administrator: form.get('administrator') === 'on',
      }),
    });
    document.querySelector('#create-user-dialog').close();
    const users = await json('/api/v1/users');
    serverUsers = users;
    renderServerUsers(users);
    toast('User created');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The user could not be created.');
    error.hidden = false;
  }
};

document.querySelectorAll('[data-action="close-create-group"]').forEach((button) => {
  button.onclick = () => document.querySelector('#create-group-dialog').close();
});
document.querySelector('#create-group-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#create-group-error');
  error.hidden = true;
  try {
    await json('/api/v1/groups', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: form.get('name').trim(),
        display_name: form.get('display_name').trim(),
      }),
    });
    document.querySelector('#create-group-dialog').close();
    const groups = await json('/api/v1/groups');
    serverGroups = groups;
    renderServerGroups(groups);
    toast('Group created');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The group could not be created.');
    error.hidden = false;
  }
};

document.querySelectorAll('[data-action="close-membership"]').forEach((button) => {
  button.onclick = () => document.querySelector('#group-membership-dialog').close();
});
document.querySelector('#group-membership-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#group-membership-dialog');
  const error = document.querySelector('#group-membership-error');
  error.hidden = true;
  try {
    const groups = serverGroups
      .filter(
        (group) =>
          document.querySelector(
            `#group-membership-options input[name="${CSS.escape(group.name)}"]`,
          ).checked,
      )
      .map((group) => group.name);
    await json(`/api/v1/users/${encodeURIComponent(dialog.dataset.username)}/groups`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ groups }),
    });
    dialog.close();
    const users = await json('/api/v1/users');
    renderServerUsers(users);
    toast('Group membership saved');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Group membership could not be saved.');
    error.hidden = false;
  }
};
document.querySelectorAll('[data-action="close-manage-group-members"]').forEach((button) => {
  button.onclick = () => document.querySelector('#manage-group-members-dialog').close();
});
document.querySelector('#manage-group-members-form').onsubmit = async (event) => {
  event.preventDefault();
  const dialog = document.querySelector('#manage-group-members-dialog');
  const error = document.querySelector('#manage-group-members-error');
  const submit = event.currentTarget.querySelector('[type="submit"]');
  const group = dialog.dataset.group;
  error.hidden = true;
  submit.disabled = true;
  try {
    const changes = serverUsers.filter((user) => {
      const input = document.querySelector(
        `#manage-group-members-options input[name="${CSS.escape(user.username)}"]`,
      );
      return input && input.checked !== user.groups.includes(group);
    });
    await Promise.all(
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
    const [users, groups] = await Promise.all([json('/api/v1/users'), json('/api/v1/groups')]);
    serverUsers = users;
    serverGroups = groups;
    renderServerUsers(users);
    renderServerGroups(groups);
    dialog.close();
    toast(changes.length ? 'Group members saved' : 'No membership changes');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'Group membership could not be saved.');
    error.hidden = false;
  } finally {
    submit.disabled = false;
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
  const subjectValue = form.get('subject_value').trim();
  if (subjectKind !== 'everyone' && !subjectValue) {
    error.textContent = 'A subject value is required for this rule.';
    error.hidden = false;
    return;
  }
  try {
    const rule = {
      id: form.get('id').trim(),
      priority: Number(form.get('priority')),
      subject: subjectKind === 'everyone' ? 'everyone' : { [subjectKind]: subjectValue },
      resource: form.get('resource').trim(),
      action: form.get('action').trim(),
      effect: form.get('effect'),
    };
    await json('/api/v1/policy/rules', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(rule),
    });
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
        const workspaceId = `${subjectKind}-${subjectValue}-apps-core-view`.replace(
          /[^A-Za-z0-9._-]/g,
          '-',
        );
        await json('/api/v1/policy/rules', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            id: workspaceId.slice(0, 128),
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
    toast('Access rule saved');
  } catch (reason) {
    error.textContent = errorMessage(reason, 'The access rule could not be saved.');
    error.hidden = false;
  }
};
function selectView(id, label, tabId = id) {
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
  const panes = document.createElement('div');
  panes.className = 'plugin-tool-panes';
  let first = true;
  const orderedGroups = [...groups.values()].sort(
    (left, right) => (left.workspace.order || 0) - (right.workspace.order || 0),
  );
  for (const { workspace, entries } of orderedGroups) {
    entries.sort(([, left], [, right]) => left.title.localeCompare(right.title));
    const tab = document.createElement('button');
    tab.type = 'button';
    tab.className = 'plugin-tool-tab ui-segmented-button' + (first ? ' active' : '');
    tab.append(icon(workspace.icon), document.createTextNode(workspace.title));
    const pane = document.createElement('div');
    pane.className = 'plugin-tools-grid';
    pane.hidden = !first;
    tab.onclick = () => {
      tabs
        .querySelectorAll('button')
        .forEach((button) => button.classList.toggle('active', button === tab));
      panes
        .querySelectorAll(':scope > div')
        .forEach((candidate) => (candidate.hidden = candidate !== pane));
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
  }
  root.append(tabs, panes);
}

async function selectPluginPage(pluginId, title, tabId = `plugin:${pluginId}`) {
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
  if (['txt', 'md', 'pdf', 'doc', 'docx'].includes(extension)) return 'document';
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

function downloadManagedFile(path, name) {
  return fileOperation('read_binary', { path }).then((result) => {
    const binary = atob(result.base64);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes]));
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    URL.revokeObjectURL(url);
    toast(`Downloading ${name}`);
  });
}

function uploadManagedFiles(root, files) {
  const selected = [...files].map((item) =>
    item.file ? item : { file: item, path: item.webkitRelativePath || item.name },
  );
  if (!selected.length) return;
  const oversized = selected.find(({ file }) => file.size > 12 * 1024 * 1024);
  if (oversized) {
    toast(`${oversized.file.name} exceeds the current 12 MiB upload limit.`);
    return;
  }
  const upload = async () => {
    for (let index = 0; index < selected.length; index += 1) {
      const { file, path: relative } = selected[index];
      const path = filePath(fileBrowserPath, relative);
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
    input.setAttribute('aria-label', 'Managed folder path');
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
  root.replaceChildren();
  const shell = document.createElement('div');
  shell.className = 'file-browser';
  const heading = document.createElement('div');
  heading.className = 'file-browser-heading';
  const title = document.createElement('div');
  const eyebrow = document.createElement('div');
  eyebrow.className = 'eyebrow';
  eyebrow.textContent = 'Privileged provider · elevated writes';
  const h2 = document.createElement('h2');
  h2.textContent = 'System files';
  const warning = document.createElement('p');
  warning.className = 'hint';
  warning.textContent =
    'Only directories authorized by the server ACL are visible. Text-file writes require administrator elevation; kernel pseudo-filesystems are intentionally unavailable.';
  title.append(eyebrow, h2, warning);
  const actions = document.createElement('div');
  actions.className = 'file-browser-actions';
  const file = ui.button('Create file', {
    variant: 'primary',
    icon: 'file',
    onClick: () => actions.after(hostTextFileCreationForm(root)),
  });
  actions.append(file);
  heading.append(title, actions);
  shell.append(heading, hostFileBreadcrumb(root, hostFileBrowserPath));
  if (!hostFilesystemElevationActive()) {
    const locked = ui.card([], { className: 'file-access-card ui-animate-in' });
    const heading = document.createElement('h3');
    heading.textContent = 'Protected system files are locked';
    const detail = document.createElement('p');
    detail.textContent =
      'Confirm your administrator password to browse the host filesystem for five minutes.';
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
  const result = await hostFileOperation('list', { path: hostFileBrowserPath });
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
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
    row.title = entry.directory
      ? `Open folder ${entry.name}`
      : `Open ${entry.name}; right-click for file actions`;
    row.disabled = entry.kind !== 'directory';
    const iconWrap = document.createElement('span');
    iconWrap.className = 'file-row-icon';
    iconWrap.append(icon(entry.kind === 'directory' ? 'folder' : 'file'));
    const label = document.createElement('span');
    label.textContent = entry.name;
    const detail = document.createElement('small');
    detail.textContent = entry.kind === 'directory' ? 'Folder' : entry.kind;
    row.append(iconWrap, label, detail);
    row.onclick = () => {
      hostFileBrowserPath = entry.path;
      renderHostFileBrowser(root).catch((error) => renderPluginError(root, error));
    };
    list.append(row);
  }
  shell.append(list);
  root.append(shell);
}

function hostTextFileCreationForm(root) {
  const form = document.createElement('form');
  form.className = 'file-create-form';
  const name = document.createElement('input');
  name.required = true;
  name.maxLength = 255;
  name.placeholder = 'File name';
  const content = document.createElement('textarea');
  content.required = true;
  content.maxLength = 512 * 1024;
  content.placeholder = 'Text file contents';
  const cancel = ui.button('Cancel', { variant: 'ghost', onClick: () => form.remove() });
  const submit = ui.button('Write file', { variant: 'primary', type: 'submit', icon: 'file' });
  form.append(name, content, cancel, submit);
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
}

function managedFileOpeners(name) {
  const extension = name.includes('.') ? name.split('.').pop().toLocaleLowerCase() : '';
  return pluginUi.filter(
    ([, item]) =>
      item.type === 'file_opener' &&
      item.targets?.includes('managed') &&
      item.extensions?.includes(extension),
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
  description.className = 'plugin-console-intro';
  description.textContent = opener.description;
  const output = document.createElement('pre');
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
    output.textContent = JSON.stringify(result, null, 2);
  } catch (error) {
    output.textContent = errorMessage(error, 'The selected file opener could not open this file.');
  }
}

function openFileContextMenu(event, root, entry, path) {
  event.preventDefault();
  const menu = document.querySelector('#file-context-menu');
  menu.replaceChildren();
  const action = (label, callback, dangerous = false) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.role = 'menuitem';
    button.className = dangerous ? 'danger-button' : '';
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
  const maxX = window.innerWidth - 220;
  const maxY = window.innerHeight - 230;
  menu.style.left = `${Math.max(8, Math.min(event.clientX, maxX))}px`;
  menu.style.top = `${Math.max(8, Math.min(event.clientY, maxY))}px`;
  menu.hidden = false;
  menu.querySelector('button')?.focus();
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
  root.textContent = 'Loading applicable access rules…';
  dialog.showModal();
  try {
    const rules = await json('/api/v1/policy/rules');
    root.replaceChildren();
    const applicable = rules.filter(
      (rule) =>
        rule.resource === resource ||
        rule.resource === scopedResource ||
        rule.resource === 'file:/*',
    );
    if (!applicable.length) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.textContent = 'No exact or inherited managed-file rules are configured.';
      root.append(empty);
    }
    for (const rule of applicable) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      const text = document.createElement('span');
      text.textContent = `${rule.effect} · ${subjectLabel(rule.subject)} · ${rule.action}`;
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'link-button';
      remove.textContent = 'Remove';
      remove.onclick = async () => {
        await json(`/api/v1/policy/rules/${encodeURIComponent(rule.id)}`, { method: 'DELETE' });
        dialog.close();
        await openFileProperties(path, entry);
        toast('Permission rule removed');
      };
      row.append(text, remove);
      root.append(row);
    }
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'soft-button';
    add.textContent = 'Add permission rule';
    add.onclick = () => {
      dialog.close();
      openRuleDialog({
        id: `file-${path.replace(/[^A-Za-z0-9._-]/g, '-')}`,
        resource: scopedResource,
        action: entry.directory ? 'files.read' : 'files.read',
      });
    };
    root.append(add);
  } catch (error) {
    root.textContent =
      error.status === 403
        ? 'You can view this item, but only administrators can inspect or change its permission rules.'
        : errorMessage(error, 'Could not load access rules.');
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
  editor.replaceChildren();
  editor.showModal();
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = name;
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
    renderFileBrowser(root).catch((error) => renderPluginError(root, error));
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
  const filteredEntries = entries.filter(
    (entry) =>
      (fileShowHidden || !entry.name.startsWith('.')) &&
      (!query || entry.name.toLocaleLowerCase().includes(query)),
  );
  filteredEntries.sort((left, right) => {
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
  if (!filteredEntries.length) {
    const empty = ui.emptyState(
      query ? 'No files match this filter' : 'This folder is empty',
      query
        ? 'Try another search, or clear the filter to show every item.'
        : 'Create a file or folder, upload items, or drop them here.',
      { icon: query ? 'search' : 'folder' },
    );
    list.append(empty);
  }
  for (const entry of filteredEntries) {
    const path = filePath(fileBrowserPath, entry.name);
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'file-row';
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
    row.onclick = () => {
      if (entry.directory) {
        fileBrowserPath = path;
        renderFileBrowser(root).catch((error) => renderPluginError(root, error));
      } else {
        renderFileEditor(root, path, entry.name).catch((error) => renderPluginError(root, error));
      }
    };
    row.oncontextmenu = (event) => openFileContextMenu(event, root, entry, path);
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
  shell.append(workspace, pathbar);
  root.append(shell);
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
  intro.className = 'plugin-console-intro';
  intro.textContent =
    'Application launchers are personal entry points to services you are allowed to use. Removing a launcher does not delete an app workload.';
  shell.append(heading, intro);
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
    const open = document.createElement('a');
    open.className = 'ui-button ui-button--ghost';
    open.href = app.url;
    open.target = '_blank';
    open.rel = 'noopener noreferrer';
    open.textContent = 'Open';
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
  importCompose.onclick = () => renderComposeImportEditor(root);
  importCatalog.onclick = () => renderCatalogImportEditor(root);
  shell.append(grid);
  if (catalog.length) {
    const catalogHeading = document.createElement('div');
    catalogHeading.className = 'section-title';
    const catalogTitle = document.createElement('h2');
    catalogTitle.textContent = 'Catalog';
    const catalogHint = document.createElement('span');
    catalogHint.className = 'hint';
    catalogHint.textContent = 'Declarative, immutable workload definitions';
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
        ...(entry.package?.deployment?.networks?.length ? ['ensure_network'] : []),
        ...(entry.runtime !== 'apple_container' && entry.package?.deployment?.networks?.length > 1
          ? ['connect_network']
          : []),
      ];
      deploy.disabled =
        !['docker', 'podman', 'apple_container'].includes(entry.runtime) ||
        !entry.package ||
        !runtimeSupports(runtimeOperations, entry.runtime, ...deploymentOperations);
      deploy.title = deploy.disabled
        ? 'This catalog entry needs a runtime operation unsupported by the installed platform.'
        : 'Review and deploy this immutable workload.';
      deploy.onclick = () => renderCatalogDeploymentEditor(root, entry);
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
      controls.append(deploy, remove);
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
      metadata.textContent = `${stack.runtime.replaceAll('_', ' ')} · ${stack.network} · ${stack.app_ids.length} app${stack.app_ids.length === 1 ? '' : 's'}`;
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
        lifecycle.disabled = !runtimeSupports(runtimeOperations, stack.runtime, action);
        lifecycle.title = lifecycle.disabled
          ? 'This lifecycle operation is unsupported by the installed runtime.'
          : '';
        lifecycle.onclick = () => runStackLifecycle(root, stack, action, lifecycle);
        controls.append(lifecycle);
      }
      const manage = document.createElement('button');
      manage.type = 'button';
      manage.className = 'ui-button ui-button--primary';
      manage.textContent = 'Manage workloads';
      manage.onclick = () => renderStackManagementEditor(root, stack, catalog, runtimeOperations);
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
      controls.append(manage, remove);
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

async function runStackLifecycle(root, stack, action, trigger) {
  trigger.disabled = true;
  const runtimePlugin = runtimePluginId(stack.runtime);
  try {
    for (const id of stack.app_ids) {
      await pluginOperation(runtimePlugin, action, { id });
    }
    toast(
      `${stack.name}: ${action} completed for ${stack.app_ids.length} workload${stack.app_ids.length === 1 ? '' : 's'}`,
    );
  } catch (error) {
    toast(errorMessage(error, `${stack.name}: could not ${action} all workloads.`));
  } finally {
    trigger.disabled = false;
  }
}

// Stack metadata is intentionally separate from runtime state. This page makes that boundary
// explicit: it provides the operational lifecycle and a deliberately confirmed decommission
// flow, but it never turns a metadata "Remove stack" click into an implicit data deletion.
function renderStackManagementEditor(root, stack, catalog, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Manage ${stack.name}`;
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
  help.textContent =
    'Manage the runtime workloads behind this stack. Container data is retained unless it is separately and explicitly purged.';
  const runtimePlugin = runtimePluginId(stack.runtime);
  const packageById = new Map(catalog.map((entry) => [entry.id, entry.package]));
  const workloads = document.createElement('div');
  workloads.className = 'manager-stack-workloads';
  for (const id of stack.app_ids) {
    const item = document.createElement('div');
    item.className = 'ui-card manager-stack-workload';
    const name = document.createElement('strong');
    name.textContent = id;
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
      button.disabled = !runtimeSupports(runtimeOperations, stack.runtime, action);
      button.onclick = async () => {
        button.disabled = true;
        try {
          await pluginOperation(runtimePlugin, action, { id });
          toast(`${id}: ${action} completed`);
        } catch (error) {
          toast(errorMessage(error, `${id}: could not ${action}.`));
        } finally {
          button.disabled = false;
        }
      };
      controls.append(button);
    }
    const logs = document.createElement('button');
    logs.type = 'button';
    logs.className = 'ui-button ui-button--ghost';
    logs.textContent = 'Logs';
    logs.disabled = !runtimeSupports(runtimeOperations, stack.runtime, 'logs');
    logs.onclick = () => renderContainerLogs(root, stack, catalog, runtimeOperations, id);
    controls.append(logs);
    item.append(name, image, controls);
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
  warning.textContent =
    'This stops and removes the containers, the isolated network, stack metadata, and launchers. Managed volumes remain on disk and require a separate irreversible purge for each workload.';
  const acknowledge = document.createElement('label');
  acknowledge.className = 'field-label checkbox-field';
  const acknowledgement = document.createElement('input');
  acknowledgement.type = 'checkbox';
  acknowledgement.name = 'acknowledge';
  acknowledge.append(
    acknowledgement,
    document.createTextNode(
      ' I understand that workloads will be removed and data will be retained.',
    ),
  );
  const confirmation = managerTextField('Confirmation', 'confirmation', '', {
    required: true,
    placeholder: `REMOVE STACK ${stack.id}`,
    autocomplete: 'off',
  });
  const feedback = document.createElement('p');
  feedback.className = 'ui-alert ui-alert--danger';
  feedback.hidden = true;
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'ui-button ui-button--danger';
  remove.textContent = 'Remove workloads and stack';
  remove.disabled = !runtimeSupports(
    runtimeOperations,
    stack.runtime,
    'stop',
    'remove',
    'remove_network',
  );
  remove.title = remove.disabled
    ? 'The installed runtime does not expose the complete safe decommission operation.'
    : '';
  remove.onclick = async () => {
    feedback.hidden = true;
    if (
      !acknowledgement.checked ||
      confirmation.querySelector('input')?.value !== `REMOVE STACK ${stack.id}`
    ) {
      feedback.textContent = `Confirm with REMOVE STACK ${stack.id} and acknowledge the retained-data warning.`;
      feedback.hidden = false;
      return;
    }
    remove.disabled = true;
    const completed = [];
    try {
      for (const id of stack.app_ids) {
        await pluginOperation(runtimePlugin, 'stop', { id });
        await pluginOperation(runtimePlugin, 'remove', { id });
        completed.push(id);
      }
      await pluginOperation(runtimePlugin, 'remove_network', { id: stack.network });
      await pluginOperation('apps.core', 'remove_stack', { id: stack.id });
      for (const id of stack.app_ids) await pluginOperation('apps.core', 'remove', { id });
      toast(`Removed ${stack.name}; managed data for ${completed.join(', ')} was retained.`);
      await renderAppsManager(root);
      await refresh();
    } catch (error) {
      feedback.textContent = `${errorMessage(error, 'Could not decommission this stack.')} Completed workloads: ${completed.join(', ') || 'none'}. Review the runtime and retry only the remaining cleanup.`;
      feedback.hidden = false;
      remove.disabled = false;
    }
  };
  decommission.append(summary, warning, acknowledge, confirmation, feedback, remove);
  editor.append(title, help, workloads, decommission, back);
  root.append(editor);
}

function renderContainerLogs(root, stack, catalog, runtimeOperations, id) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `${id} logs`;
  const hint = document.createElement('p');
  hint.className = 'plugin-console-intro';
  hint.textContent =
    'The runtime returns a bounded recent log window. Refresh performs one on-demand request.';
  const output = document.createElement('pre');
  output.className = 'plugin-console-output';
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
      const result = await pluginOperation(runtimePluginId(stack.runtime), 'logs', { id });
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

function renderCatalogDeploymentEditor(root, entry) {
  const deployment = entry.package?.deployment || {};
  const networks = deployment.networks || [];
  const runtime = entry.runtime;
  const proxyProviders = [
    ['vpn.reverse-proxy.caddy', 'Caddy'],
    ['vpn.reverse-proxy.traefik', 'Traefik'],
  ].filter(([id]) => visiblePluginIds?.has(id));
  const proxyAvailable = visiblePluginIds?.has('vpn.reverse-proxy') && proxyProviders.length > 0;
  const unsupportedExposures = networks
    .filter((network) => network.exposure && network.exposure !== 'internal')
    .map((network) => `${network.name} (${network.exposure})`);
  const unsupported = [
    ...(deployment.secret_environment?.length ? ['secret environment'] : []),
    ...(deployment.privileged_access?.length ? ['privileged host access'] : []),
    ...(unsupportedExposures.length
      ? [`network exposure not yet materialized: ${unsupportedExposures.join(', ')}`]
      : []),
  ];
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = `Deploy ${entry.name}`;
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
  help.textContent =
    'Review the immutable image and launcher before HomeKhelper creates and starts this workload.';
  editor.append(title, help);
  if (unsupported.length) {
    const warning = document.createElement('p');
    warning.className = 'ui-alert ui-alert--danger';
    warning.textContent = `This definition requests ${unsupported.join(', ')}. Deployment is blocked until that typed runtime support is available; no fields will be ignored.`;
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
  const primaryNetwork = networks[0]?.name || '';
  const publishedPorts = (deployment.ports || []).filter((port) => port.host_port);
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
  actions.append(cancel, submit);
  if (proxyAvailable && publishedPorts.length) {
    const proxy = document.createElement('fieldset');
    proxy.className = 'manager-fieldset';
    const legend = document.createElement('legend');
    legend.textContent = 'Reverse proxy publication';
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent =
      'Optional. HomeKhelper stores a typed route, then applies it through the selected installed provider.';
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
    const externalBind = managerTextField(
      'External bind address',
      'proxy_external_bind',
      '0.0.0.0',
      {
        type: 'text',
      },
    );
    const fields = [providerLabel, modeLabel, hostname, vpnBind, externalBind];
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
    const createdProxyPublicationIds = [];
    let selectedProxyProvider = null;
    try {
      await pluginOperation(runtimePlugin, 'pull_image', { image: entry.package.image });
      for (const network of networks) {
        await pluginOperation(runtimePlugin, 'ensure_network', { id: network.name });
      }
      const createInput = {
        id: entry.id,
        image: entry.package.image,
        ports,
        volumes: deployment.volumes || [],
      };
      if (runtime === 'apple_container') {
        createInput.networks = networks.map((network) => network.name);
      } else {
        createInput.network = primaryNetwork || undefined;
      }
      await pluginOperation(runtimePlugin, 'create', createInput);
      try {
        if (runtime !== 'apple_container') {
          for (const network of networks.slice(1)) {
            await pluginOperation(runtimePlugin, 'connect_network', {
              id: entry.id,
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
        await pluginOperation(runtimePlugin, 'start', { id: entry.id });
        if (fields.get('proxy_enabled') === 'on') {
          const hostname = String(fields.get('proxy_hostname')).trim();
          const provider = String(fields.get('proxy_provider'));
          selectedProxyProvider = provider;
          const mode = String(fields.get('proxy_mode'));
          const upstreamPort = publishedPorts[0].host_port;
          const publications = [];
          if (mode === 'vpn' || mode === 'both') {
            publications.push({
              id: `${entry.id}-vpn`,
              app_id: entry.id,
              hostname,
              bind_address: String(fields.get('proxy_vpn_bind')).trim(),
              upstream_port: upstreamPort,
              mode: 'vpn_only',
            });
          }
          if (mode === 'external' || mode === 'both') {
            publications.push({
              id: `${entry.id}-external`,
              app_id: entry.id,
              hostname,
              bind_address: String(fields.get('proxy_external_bind')).trim(),
              upstream_port: upstreamPort,
              mode: 'external_tls',
            });
          }
          for (const publication of publications) {
            await pluginOperation('vpn.reverse-proxy', 'upsert', publication);
            createdProxyPublicationIds.push(publication.id);
          }
          await pluginOperation(provider, 'apply', {});
        }
      } catch (error) {
        for (const id of createdProxyPublicationIds.reverse()) {
          await pluginOperation('vpn.reverse-proxy', 'remove', { id }).catch(() => {});
        }
        if (createdProxyPublicationIds.length && selectedProxyProvider) {
          await pluginOperation(selectedProxyProvider, 'apply', {}).catch(() => {});
        }
        await pluginOperation('apps.core', 'remove', { id: entry.id }).catch(() => {});
        await pluginOperation(runtimePlugin, 'remove', { id: entry.id }).catch(() => {});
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

function renderComposeImportEditor(root) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import constrained Compose';
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
  help.textContent =
    'Imports immutable-image service metadata into the application catalog. It does not deploy, start, or grant extra host access to a workload.';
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
  for (const value of ['docker', 'podman', 'apple_container'].filter(runtimePluginAvailable)) {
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
  actions.append(cancel, submit);
  if (!runtime.options.length) {
    const unavailable = document.createElement('p');
    unavailable.className = 'ui-alert ui-alert--danger';
    unavailable.textContent =
      'Install Docker, Podman, or Apple Container before importing deployable Compose metadata.';
    form.append(unavailable);
  }
  form.append(
    source,
    runtimeLabel,
    managerTextField('Identifier prefix', 'prefix', '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'media',
    }),
    feedback,
    actions,
  );
  form.onsubmit = async (event) => {
    event.preventDefault();
    const [file] = chooser.files || [];
    if (!file) return;
    submit.disabled = true;
    feedback.hidden = true;
    try {
      if (file.size > 256 * 1024) throw new Error('Compose files are limited to 256 KiB.');
      const fields = new FormData(form);
      const entries = await pluginOperation('apps.core', 'import_compose', {
        runtime: String(fields.get('runtime')),
        prefix: String(fields.get('prefix')).trim(),
        document: await file.text(),
      });
      toast(`Imported ${entries.length} catalog entr${entries.length === 1 ? 'y' : 'ies'}.`);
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

function renderCatalogImportEditor(root) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Import reviewed catalog';
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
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

async function pluginOperation(pluginId, operation, input) {
  const headers = { 'content-type': 'application/json' };
  const requiresElevation =
    ['files.host', 'storage.format'].includes(pluginId) ||
    (pluginId === 'storage.apfs' && input?.id !== undefined) ||
    (pluginId === 'containers.apple' &&
      Array.isArray(input?.volumes) &&
      input.volumes.some((volume) => volume.apfs != null)) ||
    (['containers.docker', 'containers.podman'].includes(pluginId) &&
      Array.isArray(input?.devices) &&
      input.devices.length > 0);
  if (requiresElevation) {
    await confirmAdministratorElevation();
    headers['x-homekhelper-host-access-token'] = sessionStorage.getItem(hostAccessTokenKey);
  }
  return json(
    `/api/v1/plugins/${encodeURIComponent(pluginId)}/operations/${encodeURIComponent(operation)}`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify(input),
    },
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

function runtimePluginAvailable(runtime) {
  return visiblePluginIds?.has(runtimePluginId(runtime)) ?? false;
}

async function loadRuntimeOperationSets() {
  const runtimes = ['docker', 'podman', 'apple_container'].filter(runtimePluginAvailable);
  const results = await Promise.all(
    runtimes.map(async (runtime) => {
      try {
        const operations = await json(
          `/api/v1/plugins/${encodeURIComponent(runtimePluginId(runtime))}/operations`,
        );
        return [runtime, new Set(operations.map((operation) => operation.id))];
      } catch (error) {
        // A user who cannot discover a provider receives no operational hints about it. The
        // runtime itself remains hidden by the central plugin-visibility policy.
        if (error.status === 403) return [runtime, new Set()];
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

function runtimeSupportsStack(runtimeOperations, runtime) {
  return (
    runtimeSupports(runtimeOperations, runtime, 'ensure_network', 'start', 'stop', 'restart') &&
    (runtime === 'apple_container' ||
      runtimeSupports(runtimeOperations, runtime, 'connect_network'))
  );
}

function renderStackEditor(root, apps, catalog, runtimeOperations) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'ui-card ui-animate-in manager-editor';
  const title = document.createElement('h2');
  title.textContent = 'Create application stack';
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
  help.textContent =
    'A stack receives one isolated runtime network. Apple Container networking requires macOS 26 or later. Its application IDs remain under their existing ACLs.';
  const form = document.createElement('form');
  form.className = 'manager-form';
  form.append(
    managerTextField('Stack identifier', 'id', '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'media',
    }),
    managerTextField('Name', 'name', '', { required: true, placeholder: 'Media' }),
    managerTextField('Network name', 'network', '', {
      required: true,
      pattern: '[A-Za-z0-9._-]+',
      placeholder: 'media-private',
    }),
  );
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
  const appsById = new Map(apps.map((app) => [app.id, app]));
  const updateEligibleApps = () => {
    appIds.replaceChildren();
    const stackNetwork = String(form.elements.network?.value || '').trim();
    const eligible = catalog.filter(
      (entry) =>
        entry.runtime === runtime.value &&
        entry.package &&
        appsById.has(entry.id) &&
        (runtime.value !== 'apple_container' ||
          entry.package.deployment?.networks?.some((network) => network.name === stackNetwork)),
    );
    for (const entry of eligible) {
      const option = document.createElement('option');
      option.value = entry.id;
      option.textContent = appsById.get(entry.id).name;
      appIds.append(option);
    }
    appIds.required = eligible.length > 0;
    appIds.disabled = eligible.length === 0;
  };
  runtime.onchange = updateEligibleApps;
  form.elements.network.oninput = updateEligibleApps;
  updateEligibleApps();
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
  save.textContent = 'Create stack';
  save.disabled = runtime.options.length === 0;
  actions.append(cancel, save);
  form.append(runtimeLabel, appsLabel, feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const runtimeName = String(fields.get('runtime'));
    const runtimePlugin = runtimePluginId(runtimeName);
    const network = String(fields.get('network')).trim();
    const stack = {
      manifest_version: 1,
      id: String(fields.get('id')).trim(),
      name: String(fields.get('name')).trim(),
      runtime: runtimeName,
      app_ids: fields.getAll('app_ids').map(String),
      network,
      enabled: true,
    };
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation(runtimePlugin, 'ensure_network', { id: network });
      const attached = [];
      try {
        if (runtimeName !== 'apple_container') {
          for (const id of stack.app_ids) {
            await pluginOperation(runtimePlugin, 'connect_network', { id, network });
            attached.push(id);
          }
        }
        await pluginOperation('apps.core', 'upsert_stack', stack);
      } catch (error) {
        for (const id of attached.reverse()) {
          await pluginOperation(runtimePlugin, 'disconnect_network', { id, network }).catch(
            () => {},
          );
        }
        throw error;
      }
      toast('Application stack created');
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
  input.className = 'ui-field-control';
  input.value = value;
  if (!options.multiline) input.type = options.type || 'text';
  if (options.placeholder) input.placeholder = options.placeholder;
  if (options.required) input.required = true;
  if (options.pattern) input.pattern = options.pattern;
  if (options.min) input.min = options.min;
  if (options.max) input.max = options.max;
  label.append(input);
  return label;
}

function shareEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'card manager-editor';
  const heading = document.createElement('h3');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create a share';
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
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
  protocolLabel.className = 'field-label';
  protocolLabel.textContent = 'Protocol';
  const protocol = document.createElement('select');
  protocol.name = 'protocol';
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
  );
  const feedback = document.createElement('p');
  feedback.className = 'login-error';
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'link-button';
  cancel.textContent = 'Cancel';
  cancel.onclick = () => renderSharesManager(root).catch((error) => renderPluginError(root, error));
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'soft-button';
  save.textContent = 'Save share';
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const allowedClients = String(fields.get('allowed_clients') || '')
      .split(/[\s,]+/)
      .map((client) => client.trim())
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
  intro.className = 'plugin-console-intro';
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
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'link-button';
    edit.textContent = 'Edit';
    edit.onclick = () => shareEditor(root, share);
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'link-button danger-button';
    remove.textContent = 'Remove';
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
  root.append(shell);
}

function backupEditor(root, existing = null) {
  const editor = document.createElement('section');
  editor.className = 'card manager-editor';
  const heading = document.createElement('h3');
  heading.textContent = existing ? `Edit ${existing.name}` : 'Create backup job';
  const help = document.createElement('p');
  help.className = 'plugin-console-intro';
  help.textContent =
    'Backups copy an existing managed source to a versioned managed destination. The source and destination are always relative managed paths.';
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
  feedback.hidden = true;
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'link-button';
  cancel.textContent = 'Cancel';
  cancel.onclick = () =>
    renderBackupsManager(root).catch((error) => renderPluginError(root, error));
  const save = document.createElement('button');
  save.type = 'submit';
  save.className = 'soft-button';
  save.textContent = 'Save backup job';
  actions.append(cancel, save);
  form.append(feedback, actions);
  form.onsubmit = async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const retention = String(fields.get('keep_versions') || '').trim();
    save.disabled = true;
    feedback.hidden = true;
    try {
      await pluginOperation('backup.core', 'upsert', {
        id: String(fields.get('id')).trim(),
        name: String(fields.get('name')).trim(),
        source: String(fields.get('source')).trim(),
        destination: String(fields.get('destination')).trim(),
        enabled: fields.get('enabled') === 'on',
        keep_versions: retention ? Number(retention) : null,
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
  shell.append(
    managerHeading('Protected copies', 'Backups', '+ Create backup job', () => backupEditor(root)),
  );
  const intro = document.createElement('p');
  intro.className = 'plugin-console-intro';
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
    const run = document.createElement('button');
    run.type = 'button';
    run.className = 'link-button';
    run.textContent = 'Run now';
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
    const edit = document.createElement('button');
    edit.type = 'button';
    edit.className = 'link-button';
    edit.textContent = 'Edit';
    edit.onclick = () => backupEditor(root, job);
    const versions = document.createElement('button');
    versions.type = 'button';
    versions.className = 'link-button';
    versions.textContent = 'Versions';
    versions.onclick = () => backupVersionsEditor(root, job);
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'link-button danger-button';
    remove.textContent = 'Remove';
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
    controls.append(run, versions, edit, remove);
    card.append(top, paths, controls);
    grid.append(card);
  }
  shell.append(grid);
  root.append(shell);
}

async function backupVersionsEditor(root, job) {
  root.replaceChildren();
  const editor = document.createElement('section');
  editor.className = 'settings-panel';
  const heading = document.createElement('div');
  heading.className = 'section-title';
  const title = document.createElement('h2');
  title.textContent = `${job.name} · versions`;
  const back = document.createElement('button');
  back.type = 'button';
  back.className = 'link-button';
  back.textContent = 'Back to backups';
  back.onclick = () => renderBackupsManager(root);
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
      const row = document.createElement('div');
      row.className = 'setting-row';
      const label = document.createElement('span');
      label.textContent = `Version ${version.version}`;
      const restore = document.createElement('button');
      restore.type = 'button';
      restore.className = 'soft-button';
      restore.textContent = 'Restore';
      restore.onclick = async () => {
        const destination = window.prompt(
          'Restore into a new managed folder (for example restored/documents):',
          `restored/${job.id}-${version.version}`,
        );
        if (!destination) return;
        restore.disabled = true;
        try {
          await pluginOperation('backup.core', 'restore', {
            id: job.id,
            version: version.version,
            destination,
          });
          toast(`Restored into ${destination}`);
        } catch (error) {
          toast(errorMessage(error, 'The version could not be restored.'));
        } finally {
          restore.disabled = false;
        }
      };
      row.append(label, restore);
      editor.append(row);
    }
  } catch (error) {
    const failed = document.createElement('p');
    failed.className = 'login-error';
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
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.values(value).every(
      (item) => item === null || ['string', 'number', 'boolean'].includes(typeof item),
    )
  );
}

function humanizeField(value) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function appendOperationResult(target, result) {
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
  description.className = 'plugin-console-intro';
  description.textContent = operation.description;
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
      appendOperationResult(feedback, result);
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

async function renderPluginWorkspace(pluginId, pageTitle, target) {
  const operations = await json(`/api/v1/plugins/${encodeURIComponent(pluginId)}/operations`);
  target.replaceChildren();
  const host = document.createElement('div');
  host.className = 'plugin-workspace';
  const heading = document.createElement('h2');
  heading.textContent = pageTitle;
  const description = document.createElement('p');
  description.className = 'plugin-console-intro';
  description.textContent = pluginToolDescription(pluginId, pageTitle);
  host.append(heading, description);
  if (pluginId === 'vpn.core') {
    await renderVpnProviderSummary(host);
  } else {
    await renderPluginInventory(pluginId, operations, host);
  }
  const commands = operations.filter(
    (operation) => String(operation.kind).toLowerCase() === 'command',
  );
  if (commands.length) {
    const heading = document.createElement('h3');
    heading.className = 'workspace-section-heading';
    heading.textContent = 'Management';
    const actions = document.createElement('div');
    actions.className = 'plugin-action-grid';
    for (const operation of commands) {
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
  } else if (pluginId !== 'vpn.core') {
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
