const navDefaults = [
  ['home', '⌂', 'Home'],
  ['files', '⌘', 'Files'],
  ['apps', '◫', 'Apps'],
];
let pluginUi = [];
const key = 'homekhelper.bootstrap.layout';
const prefs = JSON.parse(localStorage.getItem(key) || '{}');
const csrfKey = 'homekhelper.csrf';
prefs.nav ??= Object.fromEntries(navDefaults.map(([id]) => [id, true]));
prefs.widgetOrder ??= ['platform', 'plugins', 'performance', 'security', 'filesystem'];
prefs.theme ??= 'light';
let activeView = 'home';
function save() {
  localStorage.setItem(key, JSON.stringify(prefs));
}
function applyTheme() {
  document.documentElement.dataset.theme = prefs.theme;
  document.querySelector('[data-action="theme"]').textContent = prefs.theme === 'dark' ? '☀' : '◐';
}
function renderNav() {
  const root = document.querySelector('#nav');
  root.innerHTML = '';
  for (const [id, icon, label] of navDefaults) {
    if (!prefs.nav[id]) continue;
    const b = document.createElement('button');
    b.className = 'nav-item' + (id === activeView ? ' active' : '');
    b.innerHTML = `<span>${icon}</span><span>${label}</span>`;
    b.onclick = () => selectView(id, label);
    root.append(b);
  }
}
function renderSettings() {
  const root = document.querySelector('#nav-settings');
  root.innerHTML = '';
  for (const [id, , label] of navDefaults) {
    const row = document.createElement('label');
    row.className = 'setting-row';
    row.innerHTML = `<span>${label}</span><input type="checkbox" ${prefs.nav[id] ? 'checked' : ''}>`;
    row.querySelector('input').onchange = (e) => {
      prefs.nav[id] = e.target.checked;
      save();
      renderNav();
    };
    root.append(row);
  }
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
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}
async function refresh() {
  try {
    const [health, plugins, performance, ui] = await Promise.all([
      json('/api/v1/health'),
      json('/api/v1/plugins'),
      json('/api/v1/performance'),
      json('/api/v1/ui/contributions'),
    ]);
    pluginUi = ui;
    document.querySelector('#server-status').textContent = 'Server online';
    document.querySelector('#server-meta').textContent =
      `${health.platform.os} · ${health.platform.architecture} · ${plugins.length} plugin${plugins.length === 1 ? '' : 's'}`;
    renderApps(plugins);
    renderWidgets(health, plugins, performance);
    renderPluginNav();
  } catch (e) {
    document.querySelector('#server-status').textContent = 'Daemon unavailable';
    document.querySelector('#server-meta').textContent = e.message;
  }
}
function renderApps(plugins) {
  const root = document.querySelector('#apps');
  const userApps = [];
  if (!userApps.length) {
    root.innerHTML = `<div class="empty-app"><strong>No applications installed yet.</strong><div class="app-sub">Apps managed by a runtime plugin will appear here automatically.</div></div>`;
    return;
  }
  root.innerHTML = userApps
    .map(
      (a) =>
        `<article class="app-card"><div class="app-icon">${a.name[0]}</div><div><div class="app-name">${a.name}</div><div class="app-sub">${a.status}</div></div></article>`,
    )
    .join('');
}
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
  for (const id of prefs.widgetOrder) {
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
  renderSettings();
  document.querySelector('#customize-dialog').showModal();
};
document.querySelector('#refresh').onclick = refresh;
document.querySelector('[data-action="theme"]').onclick = () => {
  prefs.theme = prefs.theme === 'dark' ? 'light' : 'dark';
  save();
  applyTheme();
  toast(`${prefs.theme[0].toUpperCase() + prefs.theme.slice(1)} theme enabled`);
};
document.querySelector('[data-action="search"]').onclick = () =>
  toast('Search will include apps, files, and plugins as they are installed.');
document.querySelector('[data-action="add-app"]').onclick = () =>
  toast('Install a container or native runtime plugin before adding apps.');
document.querySelector('[data-action="settings"]').onclick = async () => {
  const root = document.querySelector('#server-settings');
  root.textContent = 'Loading server information…';
  document.querySelector('#server-settings-dialog').showModal();
  try {
    const health = await json('/api/v1/health');
    root.innerHTML = `<div class="setting-row"><span>Platform</span><strong>${health.platform.os} · ${health.platform.architecture}</strong></div><div class="setting-row"><span>Secret store</span><strong>${health.platform.secret_store}</strong></div><div class="setting-row"><span>Snapshot filesystem</span><strong>${health.platform.snapshot_fs}</strong></div>`;
  } catch (error) {
    root.textContent = error.message;
  }
};
function selectView(id, label) {
  activeView = id;
  document.querySelector('#page-title').textContent = label;
  document.querySelector('#page-kicker').textContent =
    id === 'home' ? 'Good evening' : `Workspace · ${label}`;
  renderNav();
  toast(
    id === 'home'
      ? 'Dashboard selected'
      : `${label} is available when its supporting plugin is installed.`,
  );
}
function toast(message) {
  const node = document.querySelector('#toast');
  node.textContent = message;
  node.classList.add('visible');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove('visible'), 3200);
}
applyTheme();
renderNav();
refresh();

function showLogin() {
  const dialog = document.querySelector('#login-dialog');
  if (!dialog.open) dialog.showModal();
}
document.querySelector('#login-form').onsubmit = async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const error = document.querySelector('#login-error');
  error.hidden = true;
  try {
    const response = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ username: form.get('username'), password: form.get('password') }),
    });
    if (!response.ok) throw new Error('Invalid username or password');
    const session = await response.json();
    sessionStorage.setItem(csrfKey, session.csrf_token);
    document.querySelector('#login-dialog').close();
    refresh();
  } catch (reason) {
    error.textContent = reason.message;
    error.hidden = false;
  }
};

function renderPluginNav() {
  const root = document.querySelector('#nav');
  for (const [plugin, item] of pluginUi) {
    if (item.type !== 'page') continue;
    if (root.querySelector(`[data-plugin="${plugin}"]`)) continue;
    const b = document.createElement('button');
    b.className = 'nav-item';
    b.dataset.plugin = plugin;
    b.innerHTML = `<span>◇</span><span>${item.title}</span>`;
    b.title = item.route;
    root.append(b);
  }
}

function escapeHtml(value) {
  const node = document.createElement('span');
  node.textContent = String(value);
  return node.innerHTML;
}

async function hkPluginConsole(pluginId, target) {
  const operations = await json(`/api/v1/plugins/${encodeURIComponent(pluginId)}/operations`);
  target.innerHTML = '<div class="plugin-console"><h2></h2></div>';
  target.querySelector('h2').textContent = pluginId;
  const host = target.querySelector('.plugin-console');
  for (const op of operations) {
    const card = document.createElement('section');
    card.className = 'card operation';
    const example = JSON.stringify(op.input_example ?? {}, null, 2);
    card.innerHTML = `
      <h3>${escapeHtml(op.title)}</h3>
      <p>${escapeHtml(op.description)}</p>
      <small>${escapeHtml(op.kind)} · ${escapeHtml(op.capability)}</small>
      <textarea spellcheck="false">${escapeHtml(example)}</textarea>
      <button>Run</button>
      <pre></pre>`;
    card.querySelector('button').onclick = async () => {
      const output = card.querySelector('pre');
      try {
        const input = JSON.parse(card.querySelector('textarea').value || '{}');
        const result = await json(
          `/api/v1/plugins/${encodeURIComponent(pluginId)}/operations/${encodeURIComponent(op.id)}`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(input),
          },
        );
        output.textContent = JSON.stringify(result, null, 2);
      } catch (error) {
        output.textContent = String(error);
      }
    };
    host.appendChild(card);
  }
}
