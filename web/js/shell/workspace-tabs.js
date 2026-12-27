// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { selectPluginPage } from '../admin/management-sections.js';
import { fileTabStates, key, state } from '../core/state.js';
import { icon } from '../core/ui-kit.js';
import { selectView } from './router.js';

export function activeWorkspaceRoute() {
  return state.workspaceTabs.find((tab) => tab.id === state.activeView)?.route || state.activeView;
}

export function renderWorkspaceTabs() {
  const root = document.querySelector('#workspace-tabs');
  root.replaceChildren();
  for (const tab of state.workspaceTabs) {
    const shell = document.createElement('div');
    shell.className = `workspace-tab-shell${tab.id === state.activeView ? ' active' : ''}`;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'workspace-tab';
    button.title = tab.label;
    if (tab.id === state.activeView) button.setAttribute('aria-current', 'page');
    const tabIcon =
      tab.route === 'home'
        ? 'home'
        : tab.route === 'files'
          ? 'folder'
          : tab.route === 'apps'
            ? 'grid'
            : tab.route === 'network'
              ? 'network'
              : tab.route === 'terminal'
                ? 'terminal'
                : tab.route === 'management'
                  ? 'settings'
                  : 'plug';
    button.append(icon(tabIcon));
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
        state.workspaceTabs = state.workspaceTabs.filter((candidate) => candidate.id !== tab.id);
        fileTabStates.delete(tab.id);
        if (state.activeView === tab.id) {
          const next = state.workspaceTabs.at(-1);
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

export function tabDestination(index, count, key) {
  if (!count) return undefined;
  if (key === 'ArrowRight') return (index + 1) % count;
  if (key === 'ArrowLeft') return (index - 1 + count) % count;
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return undefined;
}

export function visibleTabDestination(tabs, current, key) {
  const visibleTabs = tabs.filter((tab) => !tab.hidden);
  const index = visibleTabs.indexOf(current);
  if (index < 0) return undefined;
  const destination = tabDestination(index, visibleTabs.length, key);
  return destination === undefined ? undefined : visibleTabs[destination];
}

export function menuFocusDestination(index, count, key) {
  if (!count) return undefined;
  if (key === 'ArrowDown') return (index + 1) % count;
  if (key === 'ArrowUp') return (index - 1 + count) % count;
  if (key === 'Home') return 0;
  if (key === 'End') return count - 1;
  return undefined;
}

export function openWorkspaceTab(id, route, label) {
  const existing = state.workspaceTabs.find((tab) => tab.id === id);
  if (existing) existing.label = label;
  else state.workspaceTabs.push({ id, route, label, closable: route !== 'home' });
  renderWorkspaceTabs();
}

export function homeKicker() {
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
