import { json } from '../core/api.js';
import { prefs, state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { save } from '../shell/session.js';
import { openWidgetCreatorDialog } from './widget-creator.js';

const activeSockets = new Set();
const activeTimers = new Set();

export function cleanupCustomWidgetConnections() {
  for (const socket of activeSockets) {
    try {
      socket.close();
    } catch {
      // Ignore already-closed sockets.
    }
  }
  activeSockets.clear();
  for (const timer of activeTimers) clearInterval(timer);
  activeTimers.clear();
}

export function extractJsonPath(payload, path) {
  if (!path || payload === null || payload === undefined) return payload;
  let current = payload;
  for (const segment of String(path).split('.').filter(Boolean)) {
    if (current === null || current === undefined || typeof current !== 'object') return undefined;
    current = current[segment];
  }
  return current;
}

function formatWidgetValue(raw, suffix = '') {
  if (raw === null || raw === undefined) return 'Unavailable';
  const text =
    typeof raw === 'object' ? JSON.stringify(raw).slice(0, 140) : String(raw).slice(0, 140);
  return suffix ? `${text} ${suffix}`.trim() : text;
}

function safeOrigin(urlString) {
  try {
    const parsed = new URL(urlString, window.location.href);
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function renderJsonOrPluginWidget(widget, valueNode, detailNode, signal) {
  const load = async () => {
    try {
      let data;
      if (widget.sourceType === 'plugin') {
        data = await json(
          `/api/v1/plugins/${encodeURIComponent(widget.pluginId)}/operations/${encodeURIComponent(widget.operation)}`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: '{}',
            signal,
          },
        );
      } else {
        const parsed = safeOrigin(widget.url);
        if (!parsed) throw new Error('Invalid HTTP(S) source URL.');
        data = await json(parsed.href, { signal });
      }
      const extracted = extractJsonPath(data, widget.jsonPath);
      valueNode.textContent = formatWidgetValue(extracted, widget.suffix);
      detailNode.textContent = `${widget.subtitle ? `${widget.subtitle} · ` : ''}Updated ${new Date().toLocaleTimeString()}`;
    } catch (error) {
      if (error?.name === 'AbortError') return;
      valueNode.textContent = 'Error';
      detailNode.textContent = error?.message || 'Could not load widget data.';
    }
  };
  void load();
  const intervalSec = Number(widget.refreshSeconds);
  if (Number.isFinite(intervalSec) && intervalSec >= 5) {
    const timer = setInterval(() => void load(), intervalSec * 1000);
    activeTimers.add(timer);
  }
}

function renderWebSocketWidget(widget, valueNode, detailNode) {
  let parsed;
  try {
    parsed = new URL(widget.url, window.location.href);
    if (!['ws:', 'wss:'].includes(parsed.protocol))
      throw new Error('WebSocket URL must use ws:// or wss://');
  } catch (error) {
    valueNode.textContent = 'Invalid URL';
    detailNode.textContent = error.message;
    return;
  }
  valueNode.textContent = 'Connecting…';
  detailNode.textContent = widget.subtitle || parsed.host;
  try {
    const socket = new WebSocket(parsed.href);
    activeSockets.add(socket);
    socket.onopen = () => {
      detailNode.textContent = `${widget.subtitle ? `${widget.subtitle} · ` : ''}Live`;
    };
    socket.onmessage = (event) => {
      let payload = event.data;
      try {
        payload = JSON.parse(event.data);
      } catch {
        // Keep plain text payload.
      }
      const extracted =
        typeof payload === 'object' ? extractJsonPath(payload, widget.jsonPath) : payload;
      valueNode.textContent = formatWidgetValue(extracted, widget.suffix);
    };
    socket.onerror = () => {
      detailNode.textContent = 'WebSocket connection error';
    };
  } catch (error) {
    valueNode.textContent = 'Unavailable';
    detailNode.textContent = error?.message || 'Could not open WebSocket.';
  }
}

function renderIframeWidget(widget, card) {
  const parsed = safeOrigin(widget.url);
  if (!parsed) {
    const err = document.createElement('div');
    err.className = 'widget-detail';
    err.textContent = 'Invalid iframe URL (http/https required).';
    card.append(err);
    return;
  }
  const frame = document.createElement('iframe');
  frame.className = 'custom-widget-frame';
  frame.src = parsed.href;
  frame.title = widget.title;
  frame.loading = 'lazy';
  frame.referrerPolicy = 'no-referrer';
  frame.setAttribute('sandbox', 'allow-scripts allow-forms');
  const height = Math.min(360, Math.max(110, Number(widget.iframeHeight) || 160));
  frame.style.height = `${height}px`;
  if (widget.passAccessToken) {
    frame.addEventListener('load', () => {
      try {
        frame.contentWindow?.postMessage(
          {
            type: 'homekhelper:widget-context',
            user: state.currentSubject?.username || null,
            token: widget.scopedToken || null,
          },
          parsed.origin,
        );
      } catch {
        // Ignore cross-origin postMessage restrictions.
      }
    });
  }
  card.append(frame);
}

export async function saveForcedWidgets(widgets) {
  const saved = await json('/api/v1/widgets/global', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(widgets),
  });
  state.forcedWidgets = Array.isArray(saved) ? saved : widgets;
  return state.forcedWidgets;
}

export function collectWidgetLibraryEntries() {
  const entries = [];
  for (const app of [...(state.installedApps || []), ...(state.catalogEntries || [])]) {
    const manifestWidgets = app.widgets || app.manifest?.widgets || [];
    if (!Array.isArray(manifestWidgets)) continue;
    for (const widget of manifestWidgets) {
      entries.push({
        source: `App · ${app.name}`,
        config: {
          id: `app-${app.id}-${widget.id || widget.title}`,
          title: widget.title || app.name,
          subtitle: widget.description || widget.subtitle || app.name,
          sourceType: widget.sourceType || widget.source_type || 'json',
          url: widget.url || '',
          pluginId: widget.pluginId || widget.plugin_id || '',
          operation: widget.operation || '',
          jsonPath: widget.jsonPath || widget.json_path || '',
          suffix: widget.suffix || '',
          refreshSeconds: widget.refreshSeconds ?? 30,
          iframeHeight: widget.iframeHeight ?? 160,
          passAccessToken: Boolean(widget.passAccessToken || widget.pass_access_token),
        },
      });
    }
  }
  for (const [pluginId, contribution] of state.pluginUi || []) {
    if (contribution.type !== 'widget') continue;
    entries.push({
      source: `Plugin · ${pluginId}`,
      config: {
        id: `plugin-${pluginId}-${contribution.id || 'widget'}`,
        title: contribution.title,
        subtitle: contribution.description || pluginId,
        sourceType: 'plugin',
        pluginId,
        operation: contribution.operation || 'stats',
        jsonPath: '',
        suffix: '',
        refreshSeconds: 30,
      },
    });
  }
  return entries;
}

export function renderCustomWidgets(root, onRefresh) {
  cleanupCustomWidgetConnections();
  const forced = Array.isArray(state.forcedWidgets)
    ? state.forcedWidgets.map((w) => ({ ...w, forced: true }))
    : [];
  const local = Array.isArray(prefs.customWidgets) ? prefs.customWidgets : [];
  const list = [...forced, ...local];
  const signal = state.navigationSignal || undefined;
  for (const widget of list) {
    const isForced = Boolean(widget.forced);
    const canEdit = isForced
      ? Boolean(state.widgetAcl?.canManageGlobal)
      : state.widgetAcl?.canCreateLocal !== false;
    const card = document.createElement('article');
    card.className =
      'widget widget--custom' + (widget.sourceType === 'iframe' ? ' widget--wide' : '');
    const head = document.createElement('div');
    head.className = 'custom-widget-head';
    const labelNode = document.createElement('div');
    labelNode.className = 'widget-label';
    labelNode.textContent = isForced ? `${widget.title} · Required` : widget.title;
    const actions = document.createElement('div');
    actions.className = 'custom-widget-actions';
    if (canEdit) {
      const editBtn = ui.button('Edit', {
        variant: 'ghost',
        size: 'small',
        onClick: () => openWidgetCreatorDialog(widget, onRefresh),
      });
      const removeBtn = ui.button('×', {
        variant: 'ghost',
        size: 'small',
        onClick: async () => {
          if (
            !(await ui.confirm('Remove widget', `Remove widget “${widget.title}”?`, {
              confirmLabel: 'Remove',
              danger: true,
            }))
          )
            return;
          if (isForced) {
            await saveForcedWidgets((state.forcedWidgets || []).filter((w) => w.id !== widget.id));
          } else {
            prefs.customWidgets = (prefs.customWidgets || []).filter((w) => w.id !== widget.id);
            save();
          }
          onRefresh?.();
        },
      });
      removeBtn.setAttribute('aria-label', `Remove ${widget.title}`);
      actions.append(editBtn, removeBtn);
    }
    head.append(labelNode, actions);
    card.append(head);

    if (widget.sourceType === 'iframe') {
      if (widget.subtitle) {
        const sub = document.createElement('div');
        sub.className = 'widget-detail';
        sub.textContent = widget.subtitle;
        card.append(sub);
      }
      renderIframeWidget(widget, card);
    } else {
      const valueNode = document.createElement('div');
      valueNode.className = 'widget-value';
      valueNode.textContent = 'Loading…';
      const detailNode = document.createElement('div');
      detailNode.className = 'widget-detail';
      detailNode.textContent = widget.subtitle || widget.sourceType;
      card.append(valueNode, detailNode);
      if (widget.sourceType === 'websocket') {
        renderWebSocketWidget(widget, valueNode, detailNode);
      } else {
        renderJsonOrPluginWidget(widget, valueNode, detailNode, signal);
      }
    }
    root.append(card);
  }
}
