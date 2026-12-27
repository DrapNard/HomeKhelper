import { icon } from './ui-kit.js';

let activeMenu = null;
let activeInvoker = null;
let listenersBound = false;

function ensureGlobalListeners() {
  if (listenersBound) return;
  listenersBound = true;
  document.addEventListener('click', (event) => {
    if (activeMenu && !activeMenu.hidden && !activeMenu.contains(event.target)) {
      closeContextMenu();
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && activeMenu && !activeMenu.hidden) {
      event.preventDefault();
      const invoker = activeInvoker;
      closeContextMenu();
      if (invoker?.isConnected) invoker.focus();
    }
  });
  window.addEventListener('scroll', () => closeContextMenu(), true);
  window.addEventListener('resize', () => closeContextMenu());
}

export function closeContextMenu() {
  if (!activeMenu) return;
  activeMenu.hidden = true;
  activeMenu.replaceChildren();
  activeInvoker = null;
}

export function openContextMenu(event, items, { label = 'Actions', invoker = null } = {}) {
  event?.preventDefault?.();
  event?.stopPropagation?.();
  ensureGlobalListeners();
  if (!activeMenu) {
    activeMenu = document.createElement('div');
    activeMenu.id = 'global-context-menu';
    activeMenu.className = 'file-context-menu ui-context-menu';
    activeMenu.setAttribute('role', 'menu');
    activeMenu.hidden = true;
    document.body.append(activeMenu);
  }
  activeInvoker = invoker || document.activeElement;
  activeMenu.setAttribute('aria-label', label);
  activeMenu.replaceChildren();

  for (const item of items) {
    if (!item) continue;
    if (item.separator) {
      const sep = document.createElement('div');
      sep.className = 'ui-context-menu-separator';
      sep.setAttribute('role', 'separator');
      activeMenu.append(sep);
      continue;
    }
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    if (item.danger) button.className = 'danger-button';
    button.disabled = Boolean(item.disabled);
    if (item.icon) button.append(icon(item.icon));
    button.append(document.createTextNode(item.label));
    button.onclick = () => {
      closeContextMenu();
      void item.onSelect?.();
    };
    activeMenu.append(button);
  }

  activeMenu.hidden = false;
  const x = Number(event?.clientX ?? 16);
  const y = Number(event?.clientY ?? 16);
  activeMenu.style.left = `${x}px`;
  activeMenu.style.top = `${y}px`;
  const rect = activeMenu.getBoundingClientRect();
  const clampedX = Math.max(8, Math.min(x, window.innerWidth - rect.width - 8));
  const clampedY = Math.max(8, Math.min(y, window.innerHeight - rect.height - 8));
  activeMenu.style.left = `${clampedX}px`;
  activeMenu.style.top = `${clampedY}px`;

  activeMenu.onkeydown = (keyEvent) => {
    const buttons = [...activeMenu.querySelectorAll('[role="menuitem"]:not(:disabled)')];
    if (!buttons.length) return;
    const index = buttons.indexOf(document.activeElement);
    let next = -1;
    if (keyEvent.key === 'ArrowDown') next = (index + 1) % buttons.length;
    else if (keyEvent.key === 'ArrowUp') next = (index - 1 + buttons.length) % buttons.length;
    else if (keyEvent.key === 'Home') next = 0;
    else if (keyEvent.key === 'End') next = buttons.length - 1;
    if (next < 0) return;
    keyEvent.preventDefault();
    buttons[next].focus();
  };

  activeMenu.querySelector('[role="menuitem"]:not(:disabled)')?.focus();
  return activeMenu;
}

export const contextMenuKit = {
  open: openContextMenu,
  close: closeContextMenu,
};
