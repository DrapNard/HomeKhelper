// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { key, prefs, state } from '../core/state.js';
import { renderWidgets } from '../home/dashboard.js';
import { openWidgetCreatorDialog } from '../home/widget-creator.js';
import { defaultNavIsAvailable, orderedNavDefaults, renderNav } from './account-nav.js';
import { toast } from './router.js';
import { applyTheme, save } from './session.js';

export function renderSettings(
  themeOnly = false,
  root = document.querySelector('#nav-settings'),
  showTheme = true,
) {
  root.innerHTML = '';
  for (const [id, , label] of orderedNavDefaults()) {
    if (!defaultNavIsAvailable(id)) continue;
    const requiredAdminEntry =
      id === 'management' && state.currentSubject?.roles?.includes('administrator');
    const row = document.createElement('div');
    row.className = 'setting-row setting-row--control';
    const labelNode = document.createElement('label');
    labelNode.className = 'setting-row-label';
    const labelText = document.createElement('span');
    labelText.textContent = `${label}${requiredAdminEntry ? ' · required for server administration' : ''}`;
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = Boolean(prefs.nav[id] || requiredAdminEntry);
    checkbox.disabled = Boolean(requiredAdminEntry);
    checkbox.onchange = (e) => {
      prefs.nav[id] = e.target.checked;
      save();
      renderNav();
    };
    labelNode.append(labelText, checkbox);
    row.append(labelNode);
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
  const createWidgetBtn = document.createElement('button');
  createWidgetBtn.type = 'button';
  createWidgetBtn.className = 'ui-button ui-button--secondary ui-button--small';
  createWidgetBtn.textContent = '+ Create custom widget';
  createWidgetBtn.onclick = () =>
    openWidgetCreatorDialog(null, () => {
      if (state.latestDashboard) {
        const { health, plugins, monitoring } = state.latestDashboard;
        renderWidgets(health, plugins, monitoring);
      }
    });
  root.append(widgetsHeading, createWidgetBtn);
  const widgetLabels = {
    load: 'Server load',
    memory: 'Memory',
    uptime: 'Uptime',
    platform: 'System',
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
      if (state.latestDashboard) {
        renderWidgets(
          state.latestDashboard.health,
          state.latestDashboard.plugins,
          state.latestDashboard.monitoring,
        );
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
