import { json } from '../core/api.js';
import { prefs, state } from '../core/state.js';
import { ui } from '../core/ui-kit.js';
import { save } from '../shell/session.js';
import {
  collectWidgetLibraryEntries,
  extractJsonPath,
  saveForcedWidgets,
} from './custom-widgets.js';

export function openWidgetCreatorDialog(existing = null, onSaved = null) {
  document.querySelector('#widget-creator-dialog')?.remove();
  const canCreateLocal = state.widgetAcl?.canCreateLocal !== false;
  const canManageGlobal = Boolean(state.widgetAcl?.canManageGlobal);
  if (!canCreateLocal && !canManageGlobal) return;

  const dialog = document.createElement('dialog');
  dialog.id = 'widget-creator-dialog';
  dialog.className = 'ui-dialog widget-creator-dialog';
  dialog.setAttribute('aria-label', existing ? `Edit widget · ${existing.title}` : 'Widget studio');

  const shell = document.createElement('div');
  shell.className = 'manager-form';

  const head = document.createElement('div');
  head.className = 'section-title';
  const titleHeading = document.createElement('h2');
  titleHeading.textContent = existing ? 'Edit widget' : 'Widget studio';
  const close = ui.button('Close', { variant: 'ghost', onClick: () => dialog.close() });
  head.append(titleHeading, close);

  const tabs = document.createElement('div');
  tabs.className = 'admin-directory-switch';
  tabs.setAttribute('role', 'tablist');
  tabs.setAttribute('aria-label', 'Widget studio sections');
  const libraryTab = ui.button('Widget library', { variant: 'ghost' });
  libraryTab.setAttribute('role', 'tab');
  const customTab = ui.button(existing ? 'Edit widget' : 'Create custom', { variant: 'ghost' });
  customTab.setAttribute('role', 'tab');
  tabs.append(libraryTab, customTab);
  ui.wireTablistKeyboard?.(tabs);

  const libraryPanel = document.createElement('section');
  libraryPanel.setAttribute('role', 'tabpanel');
  const customPanel = document.createElement('section');
  customPanel.setAttribute('role', 'tabpanel');

  const selectTab = (mode) => {
    const isLibrary = mode === 'library';
    libraryTab.classList.toggle('active', isLibrary);
    libraryTab.setAttribute('aria-selected', String(isLibrary));
    customTab.classList.toggle('active', !isLibrary);
    customTab.setAttribute('aria-selected', String(!isLibrary));
    libraryPanel.hidden = !isLibrary;
    customPanel.hidden = isLibrary;
  };
  libraryTab.onclick = () => selectTab('library');
  customTab.onclick = () => selectTab('custom');

  // --- Widget library (App manifests + Plugin widgets) ---
  const libraryIntro = document.createElement('p');
  libraryIntro.className = 'workspace-intro';
  libraryIntro.textContent =
    'Add widgets declared by installed apps, catalog manifests, or plugins directly to Home.';
  libraryPanel.append(libraryIntro);

  const libraryEntries = collectWidgetLibraryEntries();
  if (!libraryEntries.length) {
    libraryPanel.append(
      ui.emptyState(
        'No manifest or plugin widgets available',
        'Apps and plugins can declare widgets in their manifest, or you can create a custom widget.',
        { icon: 'grid' },
      ),
    );
  } else {
    const grid = document.createElement('div');
    grid.className = 'settings-list';
    for (const item of libraryEntries) {
      const row = document.createElement('div');
      row.className = 'setting-row';
      const info = document.createElement('div');
      const name = document.createElement('strong');
      name.textContent = item.config.title;
      const meta = document.createElement('div');
      meta.className = 'hint';
      meta.textContent = `${item.source} · ${item.config.subtitle}`;
      info.append(name, meta);
      const btns = document.createElement('div');
      btns.className = 'custom-widget-actions';
      if (canCreateLocal) {
        btns.append(
          ui.button('Add to Home', {
            variant: 'secondary',
            size: 'small',
            onClick: () => {
              const list = Array.isArray(prefs.customWidgets) ? [...prefs.customWidgets] : [];
              const next = { ...item.config, id: `${item.config.id}-${Date.now()}`, forced: false };
              list.push(next);
              prefs.customWidgets = list;
              save();
              dialog.close();
              onSaved?.();
            },
          }),
        );
      }
      if (canManageGlobal) {
        btns.append(
          ui.button('Force for all', {
            variant: 'ghost',
            size: 'small',
            onClick: async () => {
              const next = { ...item.config, id: `${item.config.id}-${Date.now()}`, forced: true };
              await saveForcedWidgets([...(state.forcedWidgets || []), next]);
              dialog.close();
              onSaved?.();
            },
          }),
        );
      }
      row.append(info, btns);
      grid.append(row);
    }
    libraryPanel.append(grid);
  }

  // --- Custom Widget Form ---
  const form = document.createElement('form');
  form.className = 'manager-form';

  const intro = document.createElement('p');
  intro.className = 'workspace-intro';
  intro.textContent =
    'Bind a widget to a JSON endpoint, WebSocket stream, plugin operation, or data-driven iframe.';

  const titleField = ui.textField('Widget title', 'widget-title', {
    value: existing?.title || '',
    placeholder: 'Unread mail, Solar output, Cluster status…',
    required: true,
  });
  const subtitleField = ui.textField('Subtitle (optional)', 'widget-subtitle', {
    value: existing?.subtitle || '',
    placeholder: 'Personal inbox, Live feed…',
  });

  const sourceSelect = ui.selectField(
    'Data source type',
    'widget-source-type',
    [
      { value: 'json', label: 'JSON / HTTP endpoint' },
      { value: 'websocket', label: 'WebSocket stream (live)' },
      { value: 'iframe', label: 'Data-driven iframe (scoped micro-page)' },
      { value: 'plugin', label: 'Installed plugin operation' },
    ],
    { value: existing?.sourceType || 'json' },
  );

  const urlField = ui.textField('Source URL', 'widget-url', {
    value: existing?.url || '',
    placeholder: 'https://mail.example/widget/unread or wss://host/ws',
  });
  const pluginIdField = ui.textField('Plugin ID', 'widget-plugin-id', {
    value: existing?.pluginId || '',
    placeholder: 'system.core',
  });
  const operationField = ui.textField('Operation ID', 'widget-operation', {
    value: existing?.operation || '',
    placeholder: 'stats',
  });
  const jsonPathField = ui.textField('JSON field path (optional)', 'widget-json-path', {
    value: existing?.jsonPath || '',
    placeholder: 'unread_count or stats.active',
  });
  const suffixField = ui.textField('Unit / suffix (optional)', 'widget-suffix', {
    value: existing?.suffix || '',
    placeholder: 'unread, %, ms…',
  });
  const refreshField = ui.textField('Refresh interval (seconds, 0 = manual)', 'widget-refresh', {
    value: String(existing?.refreshSeconds ?? 30),
    type: 'number',
  });
  const iframeHeightField = ui.textField('Iframe height (px)', 'widget-iframe-height', {
    value: String(existing?.iframeHeight ?? 160),
    type: 'number',
  });

  const tokenWrap = document.createElement('div');
  tokenWrap.className = 'widget-creator-token-box';
  const tokenToggleLabel = document.createElement('label');
  tokenToggleLabel.className = 'setting-row setting-row--control';
  const tokenToggleText = document.createElement('span');
  tokenToggleText.textContent = 'Grant scoped access token via postMessage to iframe origin';
  const tokenToggle = document.createElement('input');
  tokenToggle.type = 'checkbox';
  tokenToggle.checked = Boolean(existing?.passAccessToken);
  tokenToggleLabel.append(tokenToggleText, tokenToggle);
  const scopedTokenField = ui.textField('Scoped token (optional)', 'widget-scoped-token', {
    value: existing?.scopedToken || '',
    type: 'password',
    placeholder: 'Read-only widget token for target origin',
  });
  tokenWrap.append(tokenToggleLabel, scopedTokenField);

  const forcedLabel = document.createElement('label');
  forcedLabel.className = 'setting-row setting-row--control';
  const forcedText = document.createElement('span');
  forcedText.textContent = 'Force this widget on Home for all users (Admin policy)';
  const forcedToggle = document.createElement('input');
  forcedToggle.type = 'checkbox';
  forcedToggle.checked = Boolean(existing?.forced) || !canCreateLocal;
  forcedToggle.disabled = !canCreateLocal || Boolean(existing);
  forcedLabel.append(forcedText, forcedToggle);
  forcedLabel.hidden = !canManageGlobal;

  const previewBox = document.createElement('div');
  previewBox.className = 'hint';
  previewBox.setAttribute('role', 'status');

  const syncVisibility = () => {
    const kind = sourceSelect.control.value;
    const isPlugin = kind === 'plugin';
    const isIframe = kind === 'iframe';
    const isPolling = kind === 'json' || kind === 'plugin';
    urlField.hidden = isPlugin;
    urlField.control.required = !isPlugin;
    pluginIdField.hidden = !isPlugin;
    pluginIdField.control.required = isPlugin;
    operationField.hidden = !isPlugin;
    operationField.control.required = isPlugin;
    jsonPathField.hidden = isIframe;
    suffixField.hidden = isIframe;
    refreshField.hidden = !isPolling;
    iframeHeightField.hidden = !isIframe;
    tokenWrap.hidden = !isIframe;
    scopedTokenField.hidden = !isIframe || !tokenToggle.checked;
  };
  sourceSelect.control.onchange = syncVisibility;
  tokenToggle.onchange = syncVisibility;
  syncVisibility();

  const testBtn = ui.button('Test source', {
    variant: 'ghost',
    onClick: async () => {
      const kind = sourceSelect.control.value;
      if (kind === 'iframe' || kind === 'websocket') {
        try {
          const parsed = new URL(urlField.control.value.trim(), window.location.href);
          previewBox.textContent = `Valid ${kind} target: ${parsed.origin}${parsed.pathname}`;
        } catch {
          previewBox.textContent = 'Invalid URL.';
        }
        return;
      }
      previewBox.textContent = 'Testing…';
      try {
        const data =
          kind === 'plugin'
            ? await json(
                `/api/v1/plugins/${encodeURIComponent(pluginIdField.control.value.trim())}/operations/${encodeURIComponent(operationField.control.value.trim())}`,
                { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' },
              )
            : await json(urlField.control.value.trim());
        const extracted = extractJsonPath(data, jsonPathField.control.value.trim());
        previewBox.textContent = `Preview: ${typeof extracted === 'object' ? JSON.stringify(extracted).slice(0, 120) : String(extracted)}`;
      } catch (err) {
        previewBox.textContent = `Test failed: ${err?.message || err}`;
      }
    },
  });

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancelBtn = ui.button('Cancel', { variant: 'ghost', onClick: () => dialog.close() });
  const saveBtn = ui.button(existing ? 'Save widget' : 'Create widget', { variant: 'primary' });
  saveBtn.type = 'submit';
  actions.append(testBtn, cancelBtn, saveBtn);

  form.onsubmit = async (event) => {
    event.preventDefault();
    const isForced = Boolean(canManageGlobal && forcedToggle.checked);
    const entry = {
      id: existing?.id || `widget-${Date.now()}`,
      title: titleField.control.value.trim(),
      subtitle: subtitleField.control.value.trim(),
      sourceType: sourceSelect.control.value,
      url: urlField.control.value.trim(),
      pluginId: pluginIdField.control.value.trim(),
      operation: operationField.control.value.trim(),
      jsonPath: jsonPathField.control.value.trim(),
      suffix: suffixField.control.value.trim(),
      refreshSeconds: Number(refreshField.control.value) || 0,
      iframeHeight: Number(iframeHeightField.control.value) || 160,
      passAccessToken: tokenToggle.checked,
      scopedToken: tokenToggle.checked ? scopedTokenField.control.value : '',
      forced: isForced,
    };
    if (isForced) {
      const list = [...(state.forcedWidgets || [])];
      const index = list.findIndex((item) => item.id === entry.id);
      if (index >= 0) list[index] = entry;
      else list.push(entry);
      await saveForcedWidgets(list);
    } else {
      const list = Array.isArray(prefs.customWidgets) ? [...prefs.customWidgets] : [];
      const index = list.findIndex((item) => item.id === entry.id);
      if (index >= 0) list[index] = entry;
      else list.push(entry);
      prefs.customWidgets = list;
      save();
    }
    dialog.close();
    onSaved?.();
  };

  form.append(
    intro,
    titleField,
    subtitleField,
    sourceSelect,
    urlField,
    pluginIdField,
    operationField,
    jsonPathField,
    suffixField,
    refreshField,
    iframeHeightField,
    tokenWrap,
    forcedLabel,
    previewBox,
    actions,
  );
  customPanel.append(form);

  shell.append(head, ...(existing ? [] : [tabs]), libraryPanel, customPanel);
  selectTab(existing || !libraryEntries.length ? 'custom' : 'library');
  dialog.append(shell);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  document.body.append(dialog);
  dialog.showModal();
}
