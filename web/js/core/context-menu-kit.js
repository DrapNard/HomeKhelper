import { icon } from './ui-kit.js';

let activeMenu = null;
let activeSubmenu = null;
let activeInvoker = null;
let listenersBound = false;

function closeSubmenu() {
  if (!activeSubmenu) return;
  activeSubmenu.remove();
  activeSubmenu = null;
}

function ensureGlobalListeners() {
  if (listenersBound) return;
  listenersBound = true;
  document.addEventListener('click', (event) => {
    const inMain = activeMenu && !activeMenu.hidden && activeMenu.contains(event.target);
    const inSub = activeSubmenu && activeSubmenu.contains(event.target);
    if (!inMain && !inSub) closeContextMenu();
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
  closeSubmenu();
  if (!activeMenu) return;
  activeMenu.hidden = true;
  activeMenu.replaceChildren();
  activeInvoker = null;
}

function buildMenuButtons(container, items, isSubmenu = false) {
  for (const item of items) {
    if (!item) continue;
    if (item.separator) {
      const sep = document.createElement('div');
      sep.className = 'ui-context-menu-separator';
      sep.setAttribute('role', 'separator');
      container.append(sep);
      continue;
    }
    const button = document.createElement('button');
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    if (item.danger) button.className = 'danger-button';
    button.disabled = Boolean(item.disabled);
    if (item.icon) button.append(icon(item.icon));
    const labelSpan = document.createElement('span');
    labelSpan.className = 'ui-context-menu-label';
    labelSpan.textContent = item.label;
    button.append(labelSpan);

    if (Array.isArray(item.children) && item.children.length) {
      button.setAttribute('aria-haspopup', 'menu');
      const caret = document.createElement('span');
      caret.className = 'ui-context-menu-caret';
      caret.textContent = '▸';
      button.append(caret);
      const showSub = () => {
        closeSubmenu();
        const sub = document.createElement('div');
        sub.className = 'file-context-menu ui-context-menu ui-context-submenu';
        sub.setAttribute('role', 'menu');
        sub.setAttribute('aria-label', item.label);
        buildMenuButtons(sub, item.children, true);
        document.body.append(sub);
        const parentRect = button.getBoundingClientRect();
        const subRect = sub.getBoundingClientRect();
        const left =
          parentRect.right + subRect.width + 8 <= window.innerWidth
            ? parentRect.right - 2
            : Math.max(8, parentRect.left - subRect.width + 2);
        const top = Math.max(8, Math.min(parentRect.top, window.innerHeight - subRect.height - 8));
        sub.style.left = `${left}px`;
        sub.style.top = `${top}px`;
        activeSubmenu = sub;
      };
      button.onmouseenter = showSub;
      button.onclick = (e) => {
        e.stopPropagation();
        showSub();
        activeSubmenu?.querySelector('[role="menuitem"]:not(:disabled)')?.focus();
      };
    } else {
      if (!isSubmenu) button.onmouseenter = () => closeSubmenu();
      button.onclick = () => {
        closeContextMenu();
        void item.onSelect?.();
      };
    }
    container.append(button);
  }
}

export function openContextMenu(event, items, { label = 'Actions', invoker = null } = {}) {
  event?.preventDefault?.();
  event?.stopPropagation?.();
  ensureGlobalListeners();
  closeSubmenu();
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
  buildMenuButtons(activeMenu, items, false);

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
    else if (
      keyEvent.key === 'ArrowRight' &&
      document.activeElement?.getAttribute('aria-haspopup')
    ) {
      keyEvent.preventDefault();
      document.activeElement.click();
      return;
    }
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
