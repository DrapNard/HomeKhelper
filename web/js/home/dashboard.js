// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { pluginOperation } from '../apps/runtime.js';
import { selectPluginPage } from '../admin/management-sections.js';
import { json, optionalJson } from '../core/api.js';
import { prefs, state } from '../core/state.js';
import { icon, setServerBloomState, ui } from '../core/ui-kit.js';
import { displayBytes } from '../files/core.js';
import { selectCustomizeTab } from './command-palette.js';
import { renderCustomWidgets } from './custom-widgets.js';
import { openWidgetCreatorDialog } from './widget-creator.js';
import {
  renderPluginCategoryWorkspace,
  renderWorkspaceSections,
  workspaceSectionDefinitions,
} from '../plugins/nav.js';
import { navRootForCurrentView, renderNav } from '../shell/account-nav.js';
import { errorMessage, toast } from '../shell/router.js';
import { finishPluginVisibilityReady, save } from '../shell/session.js';
import { renderSettings } from '../shell/settings.js';

export async function dashboardApps() {
  try {
    state.appsUnavailable = false;
    return await json('/api/v1/plugins/apps.core/operations/list', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });
  } catch (error) {
    if (error.status === 403 || error.status === 404) {
      state.appsUnavailable = true;
      return [];
    }
    throw error;
  }
}

export async function refresh() {
  setServerBloomState('loading');
  try {
    const [health, plugins, ui, apps, editorStatus, catalog] = await Promise.all([
      json('/api/v1/health'),
      json('/api/v1/plugins'),
      optionalJson('/api/v1/ui/contributions', []),
      dashboardApps(),
      optionalJson('/api/v1/openvscode/status', { ready: false, reason: 'unavailable' }),
      optionalJson('/api/v1/apps/catalog', []),
    ]);
    state.catalogEntries = Array.isArray(catalog) ? catalog : [];
    state.openVsCodeReadiness = editorStatus;
    state.pluginUi = ui;
    state.visiblePluginIds = new Set(plugins.map((plugin) => plugin.id));
    finishPluginVisibilityReady();
    renderNav();
    const activeRoot = navRootForCurrentView();
    if (workspaceSectionDefinitions[activeRoot]) renderWorkspaceSections(activeRoot);
    if (
      !document.querySelector('#plugin-page').hidden &&
      state.activeView === activeRoot &&
      (activeRoot === 'network' ||
        (activeRoot === 'files' && state.activeWorkspaceSection.files !== 'file') ||
        (activeRoot === 'apps' && state.activeWorkspaceSection.apps !== 'apps'))
    ) {
      renderPluginCategoryWorkspace(
        activeRoot,
        state.activeWorkspaceSection[activeRoot],
        document.querySelector('#plugin-page'),
      );
    }
    state.installedApps = apps.filter((app) => app.enabled);
    let monitoring = null;
    if (
      state.activeView === 'home' &&
      !document.querySelector('#dashboard-content').hidden &&
      state.visiblePluginIds.has('monitoring.core')
    ) {
      try {
        monitoring = await pluginOperation('monitoring.core', 'snapshot', {});
      } catch {
        // A user may see the dashboard without monitoring.view. Keep the rest of Home usable.
      }
    }
    state.latestDashboard = { health, plugins, monitoring };
    setServerBloomState('online');
    document.querySelector('#server-status').textContent = 'Server online';
    document.querySelector('#server-meta').textContent =
      `${health.platform.os} · ${health.platform.architecture} · ${plugins.length} plugin${plugins.length === 1 ? '' : 's'}`;
    renderApps(apps);
    renderWidgets(health, plugins, monitoring);
  } catch (e) {
    if (state.visiblePluginIds === null) finishPluginVisibilityReady();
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

export function renderApps(apps) {
  const root = document.querySelector('#apps');
  const add = document.querySelector('[data-action="add-app"]');
  // Launcher creation is an administrative catalogue action.  App-specific ACLs may grant a
  // household user visibility/opening rights, but must not leave a misleading create control in
  // their dashboard (the API independently enforces this too).
  add.hidden = state.appsUnavailable || !state.currentSubject?.roles?.includes('administrator');
  root.replaceChildren();
  const enabled = apps.filter((app) => app.enabled);
  if (!enabled.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-app';
    const title = document.createElement('strong');
    title.textContent = state.appsUnavailable
      ? 'Applications are not available for this account.'
      : 'No applications installed yet.';
    const description = document.createElement('div');
    description.className = 'app-sub';
    description.textContent = state.appsUnavailable
      ? 'Ask an administrator to grant app access if you need it.'
      : 'Add an application launcher from an authorized app runtime.';
    empty.append(title, description);
    root.append(empty);
    return;
  }
  for (const app of enabled) {
    const card = document.createElement('article');
    card.className = 'app-card';
    const icon = createApplicationIcon(app);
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
    card.oncontextmenu = (event) => {
      const items = [
        { label: 'Open', icon: 'apps', onSelect: () => openApplication(app) },
        ...(app.embed_url
          ? [{ label: 'Embed', icon: 'grid', onSelect: () => openEmbeddedApp(app) }]
          : []),
        ...(app.url
          ? [
              {
                label: 'Copy URL',
                icon: 'document',
                onSelect: async () => {
                  try {
                    await navigator.clipboard?.writeText(app.url);
                    toast('Application URL copied');
                  } catch {
                    toast(app.url);
                  }
                },
              },
            ]
          : []),
        { separator: true },
        {
          label: 'Manage in Apps',
          icon: 'settings',
          onSelect: () => import('../shell/router.js').then((m) => m.selectView('apps', 'Apps')),
        },
      ];
      ui.contextMenu.open(event, items, { label: app.name, invoker: card });
    };
    card.append(icon, details, actions);
    root.append(card);
  }
}

export function createApplicationIcon(app, className = 'app-icon') {
  const container = document.createElement('div');
  container.className = className;
  const fallback = () => {
    container.replaceChildren();
    container.textContent =
      String(app?.name || 'A')
        .trim()
        .slice(0, 1)
        .toUpperCase() || 'A';
  };
  let source = null;
  if (typeof app?.icon === 'string' && app.icon.includes('://')) {
    try {
      const url = new URL(app.icon);
      if (['http:', 'https:'].includes(url.protocol)) source = url.href;
    } catch {
      // Fall back to the app's own conventional favicon path below.
    }
  }
  if (!source && typeof app?.url === 'string') {
    try {
      const url = new URL(app.url);
      if (['http:', 'https:'].includes(url.protocol)) {
        source = new URL('/favicon.ico', url.origin).href;
      }
    } catch {
      // A malformed launcher is rejected by apps.core; keep a safe letter fallback here.
    }
  }
  if (!source) {
    fallback();
    return container;
  }
  const image = document.createElement('img');
  image.src = source;
  image.alt = '';
  image.loading = 'lazy';
  image.decoding = 'async';
  image.referrerPolicy = 'no-referrer';
  image.onerror = fallback;
  container.append(image);
  return container;
}

export async function requestAppOpen(app) {
  return await json(`/api/v1/apps/${encodeURIComponent(app.id)}/open`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{}',
  });
}

export function submitAppHandoff(targetWindow, redemptionUrl, handoff) {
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

export async function openApplication(app) {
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

export async function openEmbeddedApp(app) {
  const dialog = document.querySelector('#embed-app-dialog');
  document.querySelector('#embed-app-title').textContent = app.name;
  const frame = document.querySelector('#embed-app-frame');
  try {
    const result = await requestAppOpen(app);
    if (result.mode === 'handoff') {
      toast('This application is hosted on another node and will open in a new tab.');
      const destination = window.open('about:blank', '_blank');
      if (destination) {
        destination.opener = null;
        submitAppHandoff(destination, result.redemption_url, result.handoff);
      } else submitAppHandoff(window, result.redemption_url, result.handoff);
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

export function renderWidgets(health, plugins, monitoring) {
  const memoryTotal = Number(monitoring?.memory_total_bytes);
  const memoryAvailable = Number(monitoring?.memory_available_bytes);
  const memoryUsed =
    Number.isFinite(memoryTotal) && Number.isFinite(memoryAvailable)
      ? Math.max(0, memoryTotal - memoryAvailable)
      : null;
  const memoryPercent = memoryUsed !== null && memoryTotal > 0 ? memoryUsed / memoryTotal : null;
  const uptimeSeconds = Number(monitoring?.uptime_seconds);
  const duration = (seconds) => {
    if (!Number.isFinite(seconds) || seconds < 0) return 'Unavailable';
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return days ? `${days}d ${hours}h` : hours ? `${hours}h ${minutes}m` : `${minutes}m`;
  };
  const data = {
    load: [
      'Load · 1 min',
      Number.isFinite(monitoring?.load_1) ? Number(monitoring.load_1).toFixed(2) : 'Unavailable',
      'System load average',
    ],
    memory: [
      'Memory',
      memoryUsed === null
        ? 'Unavailable'
        : `${displayBytes(memoryUsed)} / ${displayBytes(memoryTotal)}`,
      memoryPercent === null
        ? 'Install or allow Monitoring to see live usage.'
        : `${Math.round(memoryPercent * 100)}% in use`,
      memoryPercent,
    ],
    uptime: ['Uptime', duration(uptimeSeconds), 'Since the server last started'],
    platform: [
      'System',
      health.platform.os,
      `${health.platform.architecture} · ${plugins.length} installed plugins`,
    ],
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
    const [label, value, detail, progress] = data[id] || [];
    if (!label) continue;
    const el = document.createElement('article');
    el.className = 'widget';
    el.draggable = true;
    el.dataset.id = id;
    el.oncontextmenu = (event) => {
      ui.contextMenu.open(
        event,
        [
          { label: 'Refresh dashboard', icon: 'refresh', onSelect: () => refresh() },
          {
            label: 'Create custom widget',
            icon: 'apps',
            onSelect: () => openWidgetCreatorDialog(),
          },
          {
            label: 'Customize layout',
            icon: 'sliders',
            onSelect: () => selectCustomizeTab('widgets'),
          },
        ],
        { label, invoker: el },
      );
    };
    const labelNode = document.createElement('div');
    labelNode.className = 'widget-label';
    labelNode.textContent = label;
    const valueNode = document.createElement('div');
    valueNode.className = 'widget-value';
    valueNode.textContent = value;
    const detailNode = document.createElement('div');
    detailNode.className = 'widget-detail';
    detailNode.textContent = detail;
    el.append(labelNode, valueNode, detailNode);
    if (Number.isFinite(progress)) {
      const meter = document.createElement('meter');
      meter.className = 'widget-meter';
      meter.min = 0;
      meter.max = 1;
      meter.value = Math.max(0, Math.min(1, progress));
      meter.setAttribute('aria-label', `Memory use ${Math.round(progress * 100)} percent`);
      el.append(meter);
    }
    root.append(el);
  }
  for (const [pluginId, contribution] of state.pluginUi) {
    if (contribution.type !== 'widget') continue;
    const widgetCard = document.createElement('article');
    widgetCard.className = 'widget';
    const labelNode = document.createElement('div');
    labelNode.className = 'widget-label';
    labelNode.textContent = contribution.title;
    const valueNode = document.createElement('div');
    valueNode.className = 'widget-value';
    valueNode.textContent = contribution.description || 'Plugin widget';
    const detailNode = document.createElement('div');
    detailNode.className = 'widget-detail';
    const page = state.pluginUi.find(([id, item]) => id === pluginId && item.type === 'page')?.[1];
    if (page) {
      detailNode.append(
        ui.button(`Open ${page.title}`, {
          variant: 'ghost',
          onClick: () => selectPluginPage(pluginId, page.title),
        }),
      );
    } else {
      detailNode.textContent = pluginId;
    }
    widgetCard.append(labelNode, valueNode, detailNode);
    root.append(widgetCard);
  }
  const createWidgetBtn = document.querySelector('[data-action="create-widget"]');
  if (createWidgetBtn) {
    createWidgetBtn.hidden =
      state.widgetAcl?.canCreateLocal === false && !state.widgetAcl?.canManageGlobal;
  }
  renderCustomWidgets(root, () => refresh());
  wireDrag();
}

export function wireDrag() {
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

export function wireDashboard() {
  document.querySelector('#embed-app-dialog').addEventListener('close', () => {
    document.querySelector('#embed-app-frame').src = 'about:blank';
  });

  document.querySelector('[data-action="close-embed-app"]').onclick = () =>
    document.querySelector('#embed-app-dialog').close();

  document.querySelector('[data-action="create-widget"]')?.addEventListener('click', () => {
    openWidgetCreatorDialog(null, () => refresh());
  });

  document.querySelector('[data-action="customize"]').onclick = () => {
    renderSettings(false, undefined, false);
    renderSettings(true, document.querySelector('#customize-theme'));
    selectCustomizeTab('layout');
    document.querySelector('#customize-dialog').showModal();
  };
}
