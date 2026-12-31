// Generated from the legacy web/app.js by tools/split_web_app.mjs, then maintained by hand.
import { state as appState } from './state.js';
import { contextMenuKit } from './context-menu-kit.js';

export const navDefaults = [
  ['home', 'home', 'Home'],
  ['network', 'network', 'Network'],
  ['files', 'folder', 'Files'],
  ['apps', 'grid', 'Apps'],
  ['terminal', 'terminal', 'Terminal'],
  ['management', 'settings', 'Management'],
];

export const icons = {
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
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  users:
    '<path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM20 8v6M23 11h-6"/>',
  sync: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 7l2 5M4 12l2 5a7 7 0 0 0 12.5-2"/>',
  storage:
    '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  globe:
    '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>',
  server:
    '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  chevronDown: '<path d="m6 9 6 6 6-6"/>',
  terminal: '<path d="m4 17 6-5-6-5M12 19h8"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/>',
  shield: '<path d="M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  apps: '<rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/>',
  nvme: '<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 11h4v2H7zM14 11h3M14 13h3M6 17v2M10 17v2"/>',
  ssd: '<rect x="4" y="5" width="16" height="14" rx="2"/><path d="M8 9h8M8 13h5M8 16h2"/>',
  hdd: '<rect x="4" y="3" width="16" height="18" rx="2"/><circle cx="12" cy="10" r="4"/><circle cx="12" cy="10" r="1"/><path d="M8 17h8"/>',
};

export function icon(name, label = '') {
  const node = document.createElement('span');
  node.className = 'ui-icon';
  if (label) node.setAttribute('aria-label', label);
  else node.setAttribute('aria-hidden', 'true');
  node.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${icons[name] || icons.grid}</svg>`;
  return node;
}

export function createBloom({ state = 'idle', label = '', progress } = {}) {
  const namespace = 'http://www.w3.org/2000/svg';
  const instanceId = `homekhelper-bloom-${++appState.bloomInstance}`;
  const progressValue = Number.isFinite(progress) ? Math.min(100, Math.max(0, progress)) : null;
  const svg = document.createElementNS(namespace, 'svg');
  svg.classList.add('bloom-symbol', `bloom--${state}`);
  svg.setAttribute('viewBox', '0 0 140 140');
  svg.setAttribute('focusable', 'false');
  if (label) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  if (progressValue !== null) {
    svg.classList.remove(`bloom--${state}`);
    svg.classList.add('bloom--progress');
    svg.setAttribute('role', 'progressbar');
    svg.setAttribute('aria-label', label || 'Operation progress');
    svg.setAttribute('aria-valuemin', '0');
    svg.setAttribute('aria-valuemax', '100');
    svg.setAttribute('aria-valuenow', String(progressValue));
    svg.style.setProperty('--bloom-progress', `${progressValue}%`);
  }

  const definitions = document.createElementNS(namespace, 'defs');
  const gradient = document.createElementNS(namespace, 'linearGradient');
  gradient.id = `${instanceId}-gradient`;
  gradient.setAttribute('gradientUnits', 'userSpaceOnUse');
  gradient.setAttribute('x1', '-51');
  gradient.setAttribute('y1', '-51');
  gradient.setAttribute('x2', '51');
  gradient.setAttribute('y2', '51');
  for (const [offset, color] of [
    ['0%', 'var(--bloom-start)'],
    ['50%', 'var(--bloom-middle)'],
    ['100%', 'var(--bloom-end)'],
  ]) {
    const stop = document.createElementNS(namespace, 'stop');
    stop.setAttribute('offset', offset);
    stop.style.stopColor = color;
    gradient.append(stop);
  }
  definitions.append(gradient);
  svg.append(definitions);

  const center = document.createElementNS(namespace, 'g');
  center.setAttribute('transform', 'translate(70 70)');
  const rotor = document.createElementNS(namespace, 'g');
  rotor.classList.add('bloom-rotor');
  rotor.setAttribute('fill', `url(#${gradient.id})`);
  const petals = [
    'M -8 -8 V -38 Q -8 -51 5 -51 H 18 Q 31 -51 31 -38 V -23 Q 31 -8 16 -8 Z',
    'M 8 -8 H 38 Q 51 -8 51 5 V 18 Q 51 31 38 31 H 23 Q 8 31 8 16 Z',
    'M 8 8 V 38 Q 8 51 -5 51 H -18 Q -31 51 -31 38 V 23 Q -31 8 -16 8 Z',
    'M -8 8 H -38 Q -51 8 -51 -5 V -18 Q -51 -31 -38 -31 H -23 Q -8 -31 -8 -16 Z',
  ];
  for (const [index, pathData] of petals.entries()) {
    const petal = document.createElementNS(namespace, 'path');
    petal.id = `${instanceId}-petal-${index}`;
    petal.classList.add('bloom-petal', `bloom-petal--${index}`);
    petal.setAttribute('d', pathData);
    if (progressValue !== null) {
      const progressInPetal = Math.min(1, Math.max(0, (progressValue - index * 25) / 25));
      petal.style.opacity = String(0.2 + progressInPetal * 0.8);
    }
    rotor.append(petal);
  }
  center.append(rotor);
  svg.append(center);
  return svg;
}

export function hydrateBlooms() {
  document.querySelectorAll('[data-bloom-mark]').forEach((root) => {
    root.replaceChildren(createBloom());
  });
  document.querySelectorAll('[data-bloom-status]').forEach((root) => {
    const state = root.dataset.state || 'loading';
    const bloom = createBloom({ state });
    bloom.dataset.state = state;
    root.replaceChildren(bloom);
  });
}

export function setServerBloomState(state) {
  const bloom = document.querySelector('[data-bloom-status] .bloom-symbol');
  if (!bloom) return;
  const previousState = bloom.dataset.state || 'idle';
  const nextState = state === 'loading' && previousState === 'error' ? 'retry' : state;
  bloom.setAttribute('class', `bloom-symbol bloom--${nextState}`);
  bloom.dataset.state = nextState;
  if (nextState === 'retry') {
    clearTimeout(setServerBloomState.retryTimer);
    setServerBloomState.retryTimer = setTimeout(() => {
      if (bloom.isConnected) {
        bloom.setAttribute('class', 'bloom-symbol bloom--loading');
        bloom.dataset.state = 'loading';
      }
    }, 750);
  }
  if (state === 'success') {
    clearTimeout(setServerBloomState.successTimer);
    setServerBloomState.successTimer = setTimeout(() => {
      if (bloom.isConnected) {
        bloom.setAttribute('class', 'bloom-symbol bloom--idle');
        bloom.dataset.state = 'idle';
      }
    }, 1100);
  }
}

export function hydrateStaticIcons() {
  document.querySelectorAll('[data-icon]').forEach((node) => {
    node.replaceChildren(icon(node.dataset.icon));
  });
}

// Small, dependency-free design-system primitives.  Plugin integrations stay declarative and
// the shell owns the resulting DOM, focus behavior, accent color, and motion.  Keeping these
// factories here avoids every workspace inventing subtly different buttons, fields, empty
// states, and alerts.
export const ui = {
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
  confirm(
    title,
    message,
    { confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false } = {},
  ) {
    return new Promise((resolve) => {
      if (typeof document === 'undefined' || typeof HTMLDialogElement === 'undefined') {
        resolve(
          typeof window !== 'undefined' && typeof window.confirm === 'function'
            ? window.confirm(message)
            : false,
        );
        return;
      }
      const dialog = document.createElement('dialog');
      dialog.className = 'ui-dialog';
      dialog.setAttribute('aria-label', title);
      const card = document.createElement('div');
      card.className = 'manager-editor';
      const heading = document.createElement('h2');
      heading.textContent = title;
      const body = document.createElement('p');
      body.className = 'workspace-intro';
      body.textContent = message;
      const actions = document.createElement('div');
      actions.className = 'dialog-actions';
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        if (dialog.open) dialog.close();
        resolve(value);
      };
      const cancel = ui.button(cancelLabel, {
        variant: 'ghost',
        onClick: () => finish(false),
      });
      const confirmBtn = ui.button(confirmLabel, {
        variant: danger ? 'danger' : 'primary',
        onClick: () => finish(true),
      });
      actions.append(cancel, confirmBtn);
      card.append(heading, body, actions);
      dialog.append(card);
      dialog.addEventListener(
        'close',
        () => {
          dialog.remove();
          finish(false);
        },
        { once: true },
      );
      document.body.append(dialog);
      dialog.showModal();
      (danger ? cancel : confirmBtn).focus();
    });
  },
  wireTablistKeyboard(tablist) {
    if (!tablist) return;
    tablist.addEventListener('keydown', (event) => {
      const tabs = [...tablist.querySelectorAll('[role="tab"]:not([disabled])')];
      if (!tabs.length) return;
      const index = tabs.indexOf(document.activeElement);
      if (index === -1) return;
      let nextIndex = -1;
      if (event.key === 'ArrowRight') nextIndex = (index + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') nextIndex = 0;
      else if (event.key === 'End') nextIndex = tabs.length - 1;
      if (nextIndex < 0) return;
      event.preventDefault();
      tabs[nextIndex].focus();
      tabs[nextIndex].click();
    });
  },
  contextMenu: contextMenuKit,
  pickFile: (options) => import('../files/picker.js').then((m) => m.openFilePicker(options)),
  attachPathPicker: (input, options) =>
    import('../files/picker.js').then((m) => m.attachPathPickerButton(input, options)),
};
