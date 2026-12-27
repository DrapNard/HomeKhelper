// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { prefs, state } from '../core/state.js';
import { icon, icons, navDefaults, ui } from '../core/ui-kit.js';
import { openApplication, refresh, renderWidgets } from './dashboard.js';
import { workspaceSectionsFor } from '../plugins/nav.js';
import {
  defaultNavIsAvailable,
  openAccountMenu,
  orderedNavDefaults,
  renderNav,
} from '../shell/account-nav.js';
import { selectView, selectWorkspaceSection, toast } from '../shell/router.js';
import { applyTheme, save } from '../shell/session.js';
import { renderSettings } from '../shell/settings.js';
import { tabDestination } from '../shell/workspace-tabs.js';

export function selectCustomizeTab(name) {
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

export function commandEntries() {
  const entries = orderedNavDefaults()
    .filter(([id]) => prefs.nav[id] && defaultNavIsAvailable(id))
    .map(([id, iconName, label]) => ({
      kind: 'Page',
      icon: iconName,
      label,
      detail: 'HomeKhelper workspace',
      open: () => selectView(id, label),
    }));
  for (const app of state.installedApps) {
    entries.push({
      kind: 'App',
      icon: (app.icon || app.name).slice(0, 1).toUpperCase(),
      label: app.name,
      detail: app.embed_url ? 'Open or embed application' : 'Open application',
      open: () => openApplication(app),
    });
  }
  for (const [workspaceId, , workspaceLabel] of orderedNavDefaults()) {
    if (!['files', 'apps', 'network', 'management'].includes(workspaceId)) continue;
    if (!defaultNavIsAvailable(workspaceId)) continue;
    for (const section of workspaceSectionsFor(workspaceId)) {
      if (
        section.id === workspaceId ||
        section.id === 'overview' ||
        section.id === 'file' ||
        section.id === 'apps'
      )
        continue;
      entries.push({
        kind: workspaceLabel,
        icon: section.icon || 'plug',
        label: section.title,
        detail: `${workspaceLabel} · ${section.title}`,
        open: () => selectWorkspaceSection(workspaceId, section.id, section.title),
      });
    }
  }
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
      detail: state.currentSubject?.username || 'Signed-in account',
      open: openAccountMenu,
    },
  );
  return entries;
}

export function filteredCommandEntries() {
  const query = document.querySelector('#command-query').value.trim().toLocaleLowerCase();
  return commandEntries().filter((entry) => {
    if (!query) return true;
    return `${entry.label} ${entry.detail} ${entry.kind}`.toLocaleLowerCase().includes(query);
  });
}

export function renderCommandResults() {
  const root = document.querySelector('#command-results');
  const entries = filteredCommandEntries();
  state.commandSelection = Math.min(state.commandSelection, Math.max(0, entries.length - 1));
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
    button.className = 'command-result' + (index === state.commandSelection ? ' selected' : '');
    button.setAttribute('role', 'option');
    button.setAttribute('aria-selected', String(index === state.commandSelection));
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
      if (state.commandSelection !== index) {
        state.commandSelection = index;
        renderCommandResults();
      }
    };
    root.append(button);
  });
  if (document.querySelector('#command-dialog').open) {
    document
      .querySelector('#command-query')
      .setAttribute('aria-activedescendant', `command-result-${state.commandSelection}`);
  }
  return entries;
}

export function openCommandEntry(entry) {
  document.querySelector('#command-dialog').close();
  entry.open();
}

export function openCommandPalette() {
  const dialog = document.querySelector('#command-dialog');
  if (!dialog.open) dialog.showModal();
  const query = document.querySelector('#command-query');
  query.value = '';
  state.commandSelection = 0;
  renderCommandResults();
  const selected = document.querySelector(`#command-result-${state.commandSelection}`);
  query.setAttribute('aria-activedescendant', selected?.id || '');
  query.focus();
}

export function wireCommandPalette() {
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

  document.querySelector('[data-action="reset-customization"]').onclick = async () => {
    if (
      !(await ui.confirm(
        'Reset personalization',
        'Reset your navigation, dashboard widgets, and theme to their defaults?',
        { confirmLabel: 'Reset', danger: true },
      ))
    ) {
      return;
    }
    prefs.nav = Object.fromEntries(navDefaults.map(([id]) => [id, true]));
    prefs.navOrder = navDefaults.map(([id]) => id);
    prefs.widgetOrder = ['load', 'memory', 'uptime', 'platform'];
    prefs.widgetVisibility = Object.fromEntries(prefs.widgetOrder.map((id) => [id, true]));
    prefs.theme = 'light';
    prefs.accent = 'violet';
    prefs.motion = 'full';
    save();
    applyTheme();
    renderNav();
    renderSettings(false, undefined, false);
    if (state.latestDashboard) {
      renderWidgets(
        state.latestDashboard.health,
        state.latestDashboard.plugins,
        state.latestDashboard.monitoring,
      );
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

  document.querySelector('[data-action="search"]').onclick = openCommandPalette;

  document.querySelector('#mobile-more').onclick = openCommandPalette;

  document.querySelector('#command-query').oninput = () => {
    state.commandSelection = 0;
    renderCommandResults();
  };

  document.querySelector('#command-query').onkeydown = (event) => {
    const entries = filteredCommandEntries();
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      state.commandSelection = Math.min(
        state.commandSelection + 1,
        Math.max(0, entries.length - 1),
      );
      renderCommandResults();
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      state.commandSelection = Math.max(state.commandSelection - 1, 0);
      renderCommandResults();
    } else if (event.key === 'Enter' && entries[state.commandSelection]) {
      event.preventDefault();
      openCommandEntry(entries[state.commandSelection]);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      document.querySelector('#command-dialog').close();
    }
  };

  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLocaleLowerCase() === 'k') {
      event.preventDefault();
      openCommandPalette();
    } else if (event.key === 'Escape' && document.querySelector('#command-dialog')?.open) {
      event.preventDefault();
      document.querySelector('#command-dialog').close();
    }
  });
}
